//! Pure-Rust TrueType/OpenType font parsing, glyph subsetting, advance-width text
//! measurement/wrapping, and PDF Type0 / CIDFontType2 / `Identity-H` embedding.

use crate::PadesError;
use firmica_signing::format::EmbeddedFontData;
use flate2::{write::ZlibEncoder, Compression};
use lopdf::{dictionary, Document, Object, ObjectId, Stream};
use read_fonts::{
    tables::glyf::Glyph,
    types::{GlyphId, Tag},
    FontRef, TableProvider,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    io::Write as _,
};

const MAX_FONT_GLYPHS: usize = 65_535;
const MAX_COMPOSITE_CLOSURE: usize = 8_192;

/// Parsed metrics and glyph mapping for a validated caller-supplied TrueType font.
pub(crate) struct LoadedTrueTypeFont {
    sanitized_name: String,
    raw_bytes: Vec<u8>,
    ascent: i16,
    descent: i16,
    cap_height: i16,
    bbox: [i16; 4],
    num_glyphs: u16,
    char_to_gid: BTreeMap<char, u16>,
    gid_to_advance_1000: BTreeMap<u16, u16>,
}

impl LoadedTrueTypeFont {
    /// Parse and validate a TrueType-outline font (`glyf` + `loca` + `cmap` + `hmtx`)
    /// and collect glyph IDs and exact advance widths for every character in `text`.
    pub(crate) fn parse_for_text(
        font_data: &EmbeddedFontData,
        text: &str,
    ) -> Result<Self, PadesError> {
        if !font_data.is_valid() {
            return Err(PadesError::InvalidAppearance);
        }
        let font = FontRef::new(&font_data.bytes).map_err(|_| PadesError::InvalidAppearance)?;
        let head = font.head().map_err(|_| PadesError::InvalidAppearance)?;
        let hhea = font.hhea().map_err(|_| PadesError::InvalidAppearance)?;
        let maxp = font.maxp().map_err(|_| PadesError::InvalidAppearance)?;
        let cmap = font.cmap().map_err(|_| PadesError::InvalidAppearance)?;
        let hmtx = font.hmtx().map_err(|_| PadesError::InvalidAppearance)?;
        // Require TrueType outlines (`glyf` + `loca`) for CIDFontType2 /FontFile2 embedding.
        let _loca = font.loca(None).map_err(|_| PadesError::InvalidAppearance)?;
        let _glyf = font.glyf().map_err(|_| PadesError::InvalidAppearance)?;

        let units_per_em = head.units_per_em();
        let num_glyphs = maxp.num_glyphs();
        if units_per_em == 0 || num_glyphs == 0 || usize::from(num_glyphs) > MAX_FONT_GLYPHS {
            return Err(PadesError::InvalidAppearance);
        }
        let scale = 1000.0 / f64::from(units_per_em);
        let to_1000_i16 = |v: i16| -> i16 { (f64::from(v) * scale).round() as i16 };
        let to_1000_u16 =
            |v: u16| -> u16 { (f64::from(v) * scale).round().clamp(0.0, 65535.0) as u16 };

        let ascent = to_1000_i16(hhea.ascender().to_i16());
        let descent = to_1000_i16(hhea.descender().to_i16());
        let cap_height = font
            .os2()
            .ok()
            .and_then(|os2| os2.s_cap_height())
            .map(to_1000_i16)
            .unwrap_or(ascent);
        let bbox = [
            to_1000_i16(head.x_min()),
            to_1000_i16(head.y_min()),
            to_1000_i16(head.x_max()),
            to_1000_i16(head.y_max()),
        ];

        let mut char_to_gid = BTreeMap::new();
        let mut gid_to_advance_1000 = BTreeMap::new();
        let default_adv = hmtx
            .advance(GlyphId::new(0))
            .map(to_1000_u16)
            .unwrap_or(500);
        gid_to_advance_1000.insert(0, default_adv);

        for ch in text.chars() {
            if ch == '\n' || ch == '\r' {
                continue;
            }
            if char_to_gid.contains_key(&ch) {
                continue;
            }
            let gid_u32 = cmap
                .map_codepoint(ch as u32)
                .map(|g| g.to_u32())
                .unwrap_or(0);
            let gid = if gid_u32 < u32::from(num_glyphs) {
                gid_u32 as u16
            } else {
                0
            };
            char_to_gid.insert(ch, gid);
            let adv = hmtx
                .advance(GlyphId::new(u32::from(gid)))
                .map(to_1000_u16)
                .unwrap_or(default_adv);
            gid_to_advance_1000.insert(gid, adv);
        }

        let sanitized_name = sanitize_pdf_font_name(&font_data.name);

        Ok(Self {
            sanitized_name,
            raw_bytes: font_data.bytes.clone(),
            ascent,
            descent,
            cap_height,
            bbox,
            num_glyphs,
            char_to_gid,
            gid_to_advance_1000,
        })
    }

    /// Measure the exact advance width of a single line in 1000-unit EM coordinates.
    pub(crate) fn measure_line_1000(&self, line: &str) -> f32 {
        let mut total = 0.0_f32;
        for ch in line.chars() {
            let gid = self.char_to_gid.get(&ch).copied().unwrap_or(0);
            let adv = self.gid_to_advance_1000.get(&gid).copied().unwrap_or(500);
            total += f32::from(adv);
        }
        total
    }

    /// Encode a single line as an uppercase hex string of 16-bit big-endian glyph IDs
    /// for a PDF Type0 `Identity-H` font.
    pub(crate) fn encode_line_hex(&self, line: &str) -> String {
        let mut hex = String::with_capacity(line.len() * 4);
        for ch in line.chars() {
            let gid = self.char_to_gid.get(&ch).copied().unwrap_or(0);
            let _ = write!(hex, "{gid:04X}");
        }
        hex
    }

    /// Subset the font to only `.notdef`, used glyphs, and their recursive composite
    /// components, then embed it as a PDF Type0 / CIDFontType2 / `Identity-H` font with
    /// `/FontFile2`, `/W` widths, and a `/ToUnicode` CMap.
    pub(crate) fn embed_in_pdf(&self, document: &mut Document) -> Result<ObjectId, PadesError> {
        let subset_bytes = self.build_truetype_subset()?;
        let subset_tag = compute_subset_tag(&subset_bytes);
        let base_font = format!("{subset_tag}+{}", self.sanitized_name);

        let compressed_font = flate_compress(&subset_bytes)?;
        let font_file2_id = document.add_object(Stream::new(
            dictionary! {
                "Length1" => i64::try_from(subset_bytes.len()).map_err(|_| PadesError::InputTooLarge)?,
                "Filter" => "FlateDecode",
            },
            compressed_font,
        ));

        let descriptor_id = document.add_object(dictionary! {
            "Type" => "FontDescriptor",
            "FontName" => Object::Name(base_font.as_bytes().to_vec()),
            "Flags" => 4_i64,
            "FontBBox" => vec![
                Object::Integer(i64::from(self.bbox[0])),
                Object::Integer(i64::from(self.bbox[1])),
                Object::Integer(i64::from(self.bbox[2])),
                Object::Integer(i64::from(self.bbox[3])),
            ],
            "ItalicAngle" => 0_i64,
            "Ascent" => i64::from(self.ascent),
            "Descent" => i64::from(self.descent),
            "CapHeight" => i64::from(self.cap_height),
            "StemV" => 80_i64,
            "FontFile2" => font_file2_id,
        });

        // Build `/W` width array `[ gid [w] ... ]`.
        let mut widths = Vec::with_capacity(self.gid_to_advance_1000.len() * 2);
        for (&gid, &adv) in &self.gid_to_advance_1000 {
            widths.push(Object::Integer(i64::from(gid)));
            widths.push(Object::Array(vec![Object::Integer(i64::from(adv))]));
        }

        let cid_font_id = document.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "CIDFontType2",
            "BaseFont" => Object::Name(base_font.as_bytes().to_vec()),
            "CIDSystemInfo" => dictionary! {
                "Registry" => Object::string_literal("Adobe"),
                "Ordering" => Object::string_literal("Identity"),
                "Supplement" => 0_i64,
            },
            "FontDescriptor" => descriptor_id,
            "DW" => i64::from(self.gid_to_advance_1000.get(&0).copied().unwrap_or(500)),
            "W" => Object::Array(widths),
            "CIDToGIDMap" => "Identity",
        });

        let to_unicode = build_to_unicode_cmap(&self.char_to_gid);
        let compressed_cmap = flate_compress(to_unicode.as_bytes())?;
        let to_unicode_id = document.add_object(Stream::new(
            dictionary! {
                "Filter" => "FlateDecode",
            },
            compressed_cmap,
        ));

        let type0_id = document.add_object(dictionary! {
            "Type" => "Font",
            "Subtype" => "Type0",
            "BaseFont" => Object::Name(base_font.as_bytes().to_vec()),
            "Encoding" => "Identity-H",
            "DescendantFonts" => vec![Object::Reference(cid_font_id)],
            "ToUnicode" => to_unicode_id,
        });

        Ok(type0_id)
    }

    fn build_truetype_subset(&self) -> Result<Vec<u8>, PadesError> {
        let font = FontRef::new(&self.raw_bytes).map_err(|_| PadesError::InvalidAppearance)?;
        let loca = font.loca(None).map_err(|_| PadesError::InvalidAppearance)?;
        let glyf = font.glyf().map_err(|_| PadesError::InvalidAppearance)?;
        let glyf_raw = font
            .table_data(Tag::new(b"glyf"))
            .ok_or(PadesError::InvalidAppearance)?
            .as_bytes();

        // Recursively collect all needed GIDs (including composite glyph components).
        let mut kept_gids: BTreeSet<u16> = BTreeSet::new();
        let mut queue: Vec<u16> = Vec::with_capacity(self.gid_to_advance_1000.len() + 1);
        kept_gids.insert(0);
        queue.push(0);
        for &gid in self.gid_to_advance_1000.keys() {
            if kept_gids.insert(gid) {
                queue.push(gid);
            }
        }
        while let Some(gid) = queue.pop() {
            if kept_gids.len() > MAX_COMPOSITE_CLOSURE {
                return Err(PadesError::InvalidAppearance);
            }
            if let Ok(Some(Glyph::Composite(comp))) =
                loca.get_glyf(GlyphId::new(u32::from(gid)), &glyf)
            {
                for component in comp.components() {
                    let comp_gid_u32 = component.glyph.to_u32();
                    if comp_gid_u32 < u32::from(self.num_glyphs) {
                        let comp_gid = comp_gid_u32 as u16;
                        if kept_gids.insert(comp_gid) {
                            queue.push(comp_gid);
                        }
                    }
                }
            }
        }

        // Rebuild `glyf` and 32-bit `loca`, keeping GID indices unchanged so `hmtx` and
        // composite component references stay valid without renumbering.
        let mut new_glyf: Vec<u8> = Vec::new();
        let mut new_loca: Vec<u8> = Vec::with_capacity((usize::from(self.num_glyphs) + 1) * 4);
        for gid in 0..self.num_glyphs {
            let offset = u32::try_from(new_glyf.len()).map_err(|_| PadesError::InputTooLarge)?;
            new_loca.extend_from_slice(&offset.to_be_bytes());
            if kept_gids.contains(&gid) {
                let idx = usize::from(gid);
                if let (Some(start), Some(end)) = (loca.get_raw(idx), loca.get_raw(idx + 1)) {
                    let (start, end) = (start as usize, end as usize);
                    if end > start {
                        let slice = glyf_raw
                            .get(start..end)
                            .ok_or(PadesError::InvalidAppearance)?;
                        new_glyf.extend_from_slice(slice);
                        while !new_glyf.len().is_multiple_of(4) {
                            new_glyf.push(0);
                        }
                    }
                }
            }
        }
        let end_offset = u32::try_from(new_glyf.len()).map_err(|_| PadesError::InputTooLarge)?;
        new_loca.extend_from_slice(&end_offset.to_be_bytes());
        // TrueType spec requires non-empty `glyf` table in some viewers even if all glyphs are empty.
        if new_glyf.is_empty() {
            new_glyf.extend_from_slice(&[0u8; 4]);
        }

        // Patch `head`: clear `checkSumAdjustment` (bytes 8..12) and set `indexToLocFormat = 1` (bytes 50..52).
        let mut new_head = font
            .table_data(Tag::new(b"head"))
            .ok_or(PadesError::InvalidAppearance)?
            .as_bytes()
            .to_vec();
        if new_head.len() < 54 {
            return Err(PadesError::InvalidAppearance);
        }
        new_head[8..12].copy_from_slice(&[0, 0, 0, 0]);
        new_head[50..52].copy_from_slice(&1_i16.to_be_bytes());

        // Collect tables to include in the subset SFNT (sorted by 4-byte tag).
        let mut tables: BTreeMap<[u8; 4], Vec<u8>> = BTreeMap::new();
        tables.insert(*b"head", new_head);
        tables.insert(*b"loca", new_loca);
        tables.insert(*b"glyf", new_glyf);

        for tag_bytes in [b"hhea", b"maxp", b"hmtx"] {
            let data = font
                .table_data(Tag::new(tag_bytes))
                .ok_or(PadesError::InvalidAppearance)?
                .as_bytes()
                .to_vec();
            tables.insert(*tag_bytes, data);
        }
        // Preserve optional hinting / metrics tables when present (avoiding `cmap` bloat).
        for tag_bytes in [b"OS/2", b"cvt ", b"fpgm", b"prep", b"name", b"post"] {
            if let Some(data) = font.table_data(Tag::new(tag_bytes)) {
                tables.insert(*tag_bytes, data.as_bytes().to_vec());
            }
        }

        assemble_sfnt(&tables)
    }
}

fn assemble_sfnt(tables: &BTreeMap<[u8; 4], Vec<u8>>) -> Result<Vec<u8>, PadesError> {
    let num_tables = u16::try_from(tables.len()).map_err(|_| PadesError::Encoding)?;
    let max_pow2 = num_tables.next_power_of_two() >> usize::from(!num_tables.is_power_of_two());
    let search_range = max_pow2 * 16;
    let entry_selector = max_pow2.trailing_zeros() as u16;
    let range_shift = num_tables * 16 - search_range;

    let header_len = 12 + usize::from(num_tables) * 16;
    let mut out = Vec::with_capacity(header_len + 4096);
    // SFNT version 1.0 (TrueType outlines)
    out.extend_from_slice(&0x0001_0000_u32.to_be_bytes());
    out.extend_from_slice(&num_tables.to_be_bytes());
    out.extend_from_slice(&search_range.to_be_bytes());
    out.extend_from_slice(&entry_selector.to_be_bytes());
    out.extend_from_slice(&range_shift.to_be_bytes());

    let mut offset = header_len;
    let mut head_offset = None;
    for (tag, data) in tables {
        if tag == b"head" {
            head_offset = Some(offset);
        }
        let checksum = sfnt_table_checksum(data);
        let len_u32 = u32::try_from(data.len()).map_err(|_| PadesError::InputTooLarge)?;
        let off_u32 = u32::try_from(offset).map_err(|_| PadesError::InputTooLarge)?;
        out.extend_from_slice(tag);
        out.extend_from_slice(&checksum.to_be_bytes());
        out.extend_from_slice(&off_u32.to_be_bytes());
        out.extend_from_slice(&len_u32.to_be_bytes());
        offset += (data.len() + 3) & !3;
    }

    for data in tables.values() {
        out.extend_from_slice(data);
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
    }

    let head_off = head_offset.ok_or(PadesError::Encoding)?;
    let whole_checksum = sfnt_table_checksum(&out);
    let adjustment = 0xB1B0_AFBA_u32.wrapping_sub(whole_checksum);
    out[head_off + 8..head_off + 12].copy_from_slice(&adjustment.to_be_bytes());

    Ok(out)
}

fn sfnt_table_checksum(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = data.as_chunks::<4>();
    for &chunk in chunks {
        sum = sum.wrapping_add(u32::from_be_bytes(chunk));
    }
    if !rem.is_empty() {
        let mut padded = [0u8; 4];
        padded[..rem.len()].copy_from_slice(rem);
        sum = sum.wrapping_add(u32::from_be_bytes(padded));
    }
    sum
}

fn sanitize_pdf_font_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_'))
        .take(40)
        .collect();
    if cleaned.is_empty() {
        "EmbeddedFont".to_owned()
    } else {
        cleaned
    }
}

fn compute_subset_tag(bytes: &[u8]) -> String {
    // Deterministic 6-letter uppercase PDF subset prefix (`A`..`Z`) via FNV-1a.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let mut tag = String::with_capacity(6);
    for _ in 0..6 {
        let idx = (hash % 26) as u8;
        tag.push(char::from(b'A' + idx));
        hash /= 26;
    }
    tag
}

fn build_to_unicode_cmap(char_to_gid: &BTreeMap<char, u16>) -> String {
    let mut gid_to_char: BTreeMap<u16, char> = BTreeMap::new();
    for (&ch, &gid) in char_to_gid {
        if gid != 0 {
            gid_to_char.entry(gid).or_insert(ch);
        }
    }
    let entries: Vec<(u16, char)> = gid_to_char.into_iter().collect();
    let mut cmap = String::from(
        "/CIDInit /ProcSet findresource begin\n\
         12 dict begin\n\
         begincmap\n\
         /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
         /CMapName /Adobe-Identity-UCS def\n\
         /CMapType 2 def\n\
         1 begincodespacerange\n\
         <0000> <FFFF>\n\
         endcodespacerange\n",
    );
    // Adobe Technical Note #5411 caps each beginbfchar block at 100 entries.
    for chunk in entries.chunks(100) {
        let _ = writeln!(cmap, "{} beginbfchar", chunk.len());
        for &(gid, ch) in chunk {
            let mut buf = [0u16; 2];
            let units = ch.encode_utf16(&mut buf);
            let _ = write!(cmap, "<{gid:04X}> <");
            for unit in units {
                let _ = write!(cmap, "{unit:04X}");
            }
            cmap.push_str(">\n");
        }
        cmap.push_str("endbfchar\n");
    }
    cmap.push_str(
        "endcmap\n\
         CMapName currentdict /CMap defineresource pop\n\
         end\n\
         end\n",
    );
    cmap
}

fn flate_compress(bytes: &[u8]) -> Result<Vec<u8>, PadesError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).map_err(|_| PadesError::Encoding)?;
    encoder.finish().map_err(|_| PadesError::Encoding)
}

/// Conservative per-character advance width estimate in 1000-unit EM space for
/// PDF Standard 14 Type 1 fonts (`Courier`, `Helvetica`, `Times`).
pub(crate) fn estimate_standard_line_1000(line: &str, family: crate::AppearanceFont) -> f32 {
    if family == crate::AppearanceFont::Courier {
        return line.chars().count() as f32 * 600.0;
    }
    let mut total = 0.0_f32;
    for ch in line.chars() {
        let w = match ch {
            ' ' | 'i' | 'l' | 'I' | '!' | '.' | ',' | ':' | ';' | '|' | '\'' => 278.0,
            'f' | 'j' | 'r' | 't' | '(' | ')' | '[' | ']' | '-' | '/' => 333.0,
            'm' | 'w' | 'M' | 'W' | '@' | '%' | '—' | 'Œ' | 'œ' => 833.0,
            'A'..='Z' | 'À'..='Ö' | 'Ø'..='Þ' => 667.0,
            _ => 556.0,
        };
        total += w;
    }
    total
}

/// Word-wrap explicit newline-delimited paragraphs so each rendered line fits
/// within `max_width_1000` (in 1000-unit EM coordinates), bounded by `max_lines`.
pub(crate) fn wrap_text_lines<F>(
    text: &str,
    max_width_1000: f32,
    max_lines: usize,
    measure: F,
) -> Vec<String>
where
    F: Fn(&str) -> f32,
{
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let trimmed = raw_line.trim_end();
        if trimmed.is_empty() {
            continue;
        }
        if measure(trimmed) <= max_width_1000 || !trimmed.contains(' ') {
            out.push(trimmed.to_owned());
            if out.len() >= max_lines {
                break;
            }
            continue;
        }
        let mut current = String::new();
        for word in trimmed.split_whitespace() {
            if current.is_empty() {
                current.push_str(word);
                continue;
            }
            let candidate = format!("{current} {word}");
            if measure(&candidate) <= max_width_1000 {
                current = candidate;
            } else {
                out.push(current);
                if out.len() >= max_lines {
                    current = String::new();
                    break;
                }
                current = word.to_owned();
            }
        }
        if !current.is_empty() && out.len() < max_lines {
            out.push(current);
        }
        if out.len() >= max_lines {
            break;
        }
    }
    out
}
