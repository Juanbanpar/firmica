use crate::{
    preflight::{
        appended_page_media_box, find_signature_field, parse, resolve_box, resolve_placements,
        resolve_rotate,
    },
    Appearance, AppearanceFont, AppearanceFontStyle, AppearanceStyle, DrawingPosition, PadesError,
    PdfOptions,
};
use encoding_rs::WINDOWS_1252;
use firmica_signing::format::{
    RubricImage, RubricImageData, MAX_APPEARANCE_FONT_SIZE, MAX_APPEARANCE_PLACEMENTS,
    MIN_APPEARANCE_FONT_SIZE,
};
use flate2::{write::ZlibEncoder, Compression};
use lopdf::{dictionary, Dictionary, Document, IncrementalDocument, Object, ObjectId, Stream};
use std::{collections::BTreeMap, fmt::Write as _, io::Write as _};

/// Maximum number of points across all strokes in an appearance.
pub const MAX_DRAWING_POINTS: usize = 4096;

/// Maximum number of visual placements allowed per PDF signature.
pub const MAX_PLACEMENTS: usize = MAX_APPEARANCE_PLACEMENTS;

/// Whether a label fits the PDF appearance's text and character limits.
/// The built-in font supports Western European text, including Spanish accents.
pub fn supports_appearance_text(text: &str) -> bool {
    firmica_signing::format::supports_appearance_text(text)
}

pub(super) fn valid(appearance: &Appearance) -> bool {
    let count = appearance.drawing.iter().map(Vec::len).sum::<usize>();
    let has_rubric = appearance.rubric_image.is_some();
    appearance.template.is_none()
        && !appearance.placements.is_empty()
        && appearance.placements.len() <= MAX_PLACEMENTS
        && (!appearance.text.trim().is_empty() || count > 0 || has_rubric)
        && supports_appearance_text(&appearance.text)
        && appearance
            .rubric_image
            .as_ref()
            .is_none_or(RubricImage::is_valid)
        && appearance.style.font_size.is_none_or(|size| {
            (MIN_APPEARANCE_FONT_SIZE..=MAX_APPEARANCE_FONT_SIZE).contains(&size)
        })
        && matches!(appearance.style.rotation, 0 | 90 | 180 | 270)
        && count <= MAX_DRAWING_POINTS
        && appearance
            .drawing
            .iter()
            .all(|stroke| !stroke.is_empty() && stroke.iter().flatten().all(|coord| *coord <= 1000))
}

/// Compute the PDF-to-normalized-top-left-display transform `[a, b, c, d, tx, ty]`
/// for every page of a valid PDF, in one-based page order.
///
/// Uses the same strict parser bounds as [`crate::preflight`] and never decodes
/// page content streams.
pub fn page_transforms(pdf: &[u8]) -> Result<Vec<[f64; 6]>, PadesError> {
    let doc = parse(pdf, &PdfOptions::default())?;
    let pages = doc.get_pages();
    let mut transforms = Vec::with_capacity(pages.len());
    for page_id in pages.values().copied() {
        let media = resolve_box(&doc, page_id, b"MediaBox")?.ok_or(PadesError::InvalidPdf)?;
        let visible = match resolve_box(&doc, page_id, b"CropBox")? {
            Some(crop) => [
                media[0].max(crop[0]),
                media[1].max(crop[1]),
                media[2].min(crop[2]),
                media[3].min(crop[3]),
            ],
            None => media,
        };
        let (x0, y0, x1, y1) = (
            f64::from(visible[0]),
            f64::from(visible[1]),
            f64::from(visible[2]),
            f64::from(visible[3]),
        );
        let (w, h) = (x1 - x0, y1 - y0);
        if w <= 0.0 || h <= 0.0 || !w.is_finite() || !h.is_finite() {
            return Err(PadesError::InvalidPdf);
        }
        let transform = match resolve_rotate(&doc, page_id)? {
            90 => [0.0, 1.0 / w, 1.0 / h, 0.0, -y0 / h, -x0 / w],
            180 => [-1.0 / w, 0.0, 0.0, 1.0 / h, x1 / w, -y0 / h],
            270 => [0.0, -1.0 / w, -1.0 / h, 0.0, y1 / h, x1 / w],
            _ => [1.0 / w, 0.0, 0.0, -1.0 / h, -x0 / w, y1 / h],
        };
        transforms.push(transform);
    }
    Ok(transforms)
}

/// Make an unsigned preview copy containing the exact appearance stream the
/// signer will use across every configured placement. The original bytes remain
/// the signing input.
pub fn preview(pdf: &[u8], options: &PdfOptions) -> Result<Option<Vec<u8>>, PadesError> {
    let parsed = parse(pdf, options)?;
    let Some(appearance) = &options.appearance else {
        return Ok(None);
    };
    let mut page_map = parsed.get_pages();
    let (placements, appended) = if let Some(field_name) = &options.signature_field {
        let field = find_signature_field(&parsed, &page_map, field_name)?;
        let rect = if appearance.placements[0].rectangle == [0.0, 0.0, 0.0, 0.0] {
            field.rect
        } else {
            appearance.placements[0].rectangle
        };
        (
            vec![crate::SignaturePlacement {
                page: field.page_number,
                rectangle: rect,
            }],
            false,
        )
    } else {
        let (placements, deferred_append) =
            resolve_placements(&page_map, appearance, &options.deferred_pages)?;
        (placements, options.append_page || deferred_append)
    };
    let append_box = if appended {
        Some(appended_page_media_box(&parsed, &page_map)?)
    } else {
        None
    };

    let mut touched_pages: BTreeMap<ObjectId, (Dictionary, Vec<Object>)> = BTreeMap::new();
    let mut page_rotations: BTreeMap<ObjectId, u16> = BTreeMap::new();
    for placement in &placements {
        if let Some(&page_id) = page_map.get(&placement.page) {
            if let std::collections::btree_map::Entry::Vacant(slot) = touched_pages.entry(page_id) {
                let page = parsed.get_dictionary(page_id)?.clone();
                let annotations = crate::revision::array_value(&parsed, &page, b"Annots")?;
                slot.insert((page, annotations));
                page_rotations.insert(
                    page_id,
                    normalized_rotate(resolve_rotate(&parsed, page_id)?),
                );
            }
        }
    }
    let mut copy = IncrementalDocument::create_from(pdf.to_vec(), parsed);
    if let Some(media_box) = append_box {
        let next_page_num = page_map
            .keys()
            .next_back()
            .copied()
            .and_then(|n| n.checked_add(1))
            .ok_or(PadesError::InvalidPdf)?;
        let (new_page_id, new_page_dict) =
            crate::revision::append_blank_page(&mut copy, media_box)?;
        page_map.insert(next_page_num, new_page_id);
        touched_pages.insert(new_page_id, (new_page_dict, Vec::new()));
        page_rotations.insert(new_page_id, 0);
    }
    let doc = &mut copy.new_document;
    let font = (!appearance.text.trim().is_empty()).then(|| {
        add_font(
            doc,
            appearance.style.font_family,
            appearance.style.font_style,
        )
    });
    let rubric = appearance
        .rubric_image
        .as_ref()
        .map(|img| Ok::<_, PadesError>((add_rubric_image(doc, img)?, img.width, img.height)))
        .transpose()?;
    for placement in &placements {
        let page_id = *page_map
            .get(&placement.page)
            .ok_or(PadesError::InvalidAppearance)?;
        let page_rotate = page_rotations.get(&page_id).copied().unwrap_or(0);
        let stream = add(
            doc,
            placement.rectangle,
            page_rotate,
            &appearance.text,
            &appearance.drawing,
            rubric,
            appearance.style,
            font,
        );
        let annotation = doc.add_object(dictionary! {
            "Type" => "Annot",
            "Subtype" => "Stamp",
            "Rect" => placement.rectangle.into_iter().map(Object::Real).collect::<Vec<_>>(),
            "F" => 4,
            "AP" => dictionary! { "N" => stream },
        });
        if let Some((_, annotations)) = touched_pages.get_mut(&page_id) {
            annotations.push(annotation.into());
        }
    }
    for (page_id, (mut page, annotations)) in touched_pages {
        page.set("Annots", annotations);
        doc.set_object(page_id, page);
    }
    let mut output = Vec::new();
    copy.save_to(&mut output)
        .map_err(|_| PadesError::Encoding)?;
    if output.len() > crate::MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    Ok(Some(output))
}

pub(super) fn add_font(
    document: &mut Document,
    family: AppearanceFont,
    style: AppearanceFontStyle,
) -> ObjectId {
    document.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => family.base_font(style),
        "Encoding" => "WinAnsiEncoding",
    })
}

pub(super) fn add_rubric_image(
    document: &mut Document,
    image: &RubricImage,
) -> Result<ObjectId, PadesError> {
    match &image.data {
        RubricImageData::Jpeg { components, bytes } => {
            let color_space = if *components == 1 {
                "DeviceGray"
            } else {
                "DeviceRGB"
            };
            Ok(document.add_object(Stream::new(
                dictionary! {
                    "Type" => "XObject",
                    "Subtype" => "Image",
                    "Width" => i64::from(image.width),
                    "Height" => i64::from(image.height),
                    "ColorSpace" => color_space,
                    "BitsPerComponent" => 8,
                    "Filter" => "DCTDecode",
                },
                bytes.clone(),
            )))
        }
        RubricImageData::Rgb { rgb, alpha } => {
            let compressed_rgb = flate_compress(rgb)?;
            let mut dict = dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => i64::from(image.width),
                "Height" => i64::from(image.height),
                "ColorSpace" => "DeviceRGB",
                "BitsPerComponent" => 8,
                "Filter" => "FlateDecode",
            };
            if let Some(alpha_bytes) = alpha {
                let compressed_alpha = flate_compress(alpha_bytes)?;
                let smask_id = document.add_object(Stream::new(
                    dictionary! {
                        "Type" => "XObject",
                        "Subtype" => "Image",
                        "Width" => i64::from(image.width),
                        "Height" => i64::from(image.height),
                        "ColorSpace" => "DeviceGray",
                        "BitsPerComponent" => 8,
                        "Filter" => "FlateDecode",
                    },
                    compressed_alpha,
                ));
                dict.set("SMask", smask_id);
            }
            Ok(document.add_object(Stream::new(dict, compressed_rgb)))
        }
    }
}

fn flate_compress(bytes: &[u8]) -> Result<Vec<u8>, PadesError> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(bytes).map_err(|_| PadesError::Encoding)?;
    encoder.finish().map_err(|_| PadesError::Encoding)
}

pub(super) fn normalized_rotate(raw: i64) -> u16 {
    match raw {
        90 => 90,
        180 => 180,
        270 => 270,
        _ => 0,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn add(
    document: &mut Document,
    rectangle: [f32; 4],
    page_rotate: u16,
    text: &str,
    drawing: &[Vec<[u16; 2]>],
    rubric_image: Option<(ObjectId, u32, u32)>,
    style: AppearanceStyle,
    font: Option<ObjectId>,
) -> ObjectId {
    let [x0, y0, x1, y1] = rectangle;
    let (rect_w, rect_h) = (x1 - x0, y1 - y0);
    // Compensate for page /Rotate (CW) and apply style.rotation (CCW) via the
    // Form XObject /Matrix so the transformed BBox maps cleanly onto [0, 0, rect_w, rect_h].
    let effective_ccw = (page_rotate + style.rotation) % 360;
    let (width, height, matrix) = match effective_ccw {
        90 => (rect_h, rect_w, Some([0.0_f32, 1.0, -1.0, 0.0, rect_w, 0.0])),
        180 => (
            rect_w,
            rect_h,
            Some([-1.0_f32, 0.0, 0.0, -1.0, rect_w, rect_h]),
        ),
        270 => (rect_h, rect_w, Some([0.0_f32, -1.0, 1.0, 0.0, 0.0, rect_h])),
        _ => (rect_w, rect_h, None),
    };
    let mut graphics = format!("q 0 0 {width:.4} {height:.4} re W n 0 g 0 G ");
    if style.border && width > 2.0 && height > 2.0 {
        let bw = 0.6_f32.min(width * 0.04).min(height * 0.04);
        let inset = bw * 0.5;
        let _ = write!(
            graphics,
            "q {bw:.4} w 0.55 G {inset:.4} {inset:.4} {:.4} {:.4} re S Q ",
            width - bw,
            height - bw
        );
    }
    let pad = if style.border {
        2.5_f32.min(width * 0.05).min(height * 0.05)
    } else {
        0.0
    };
    let inner_x = pad;
    let inner_y = pad;
    let inner_w = (width - 2.0 * pad).max(1.0);
    let inner_h = (height - 2.0 * pad).max(1.0);
    let has_drawing = !drawing.is_empty();
    let has_rubric = rubric_image.is_some();
    let has_graphic = has_drawing || has_rubric;
    let trimmed = text.trim();
    let has_text = !trimmed.is_empty();

    let (text_x, text_y, text_w, text_h) = match (has_graphic, has_text, style.drawing_position) {
        (true, false, _) => {
            if let Some((_, iw, ih)) = rubric_image {
                draw_image(&mut graphics, iw, ih, inner_x, inner_y, inner_w, inner_h);
            }
            if has_drawing {
                draw(&mut graphics, drawing, inner_x, inner_y, inner_w, inner_h);
            }
            (inner_x, inner_y, inner_w, inner_h)
        }
        (true, true, DrawingPosition::AboveText) => {
            let split = inner_h * 0.42;
            if let Some((_, iw, ih)) = rubric_image {
                draw_image(
                    &mut graphics,
                    iw,
                    ih,
                    inner_x,
                    inner_y + split,
                    inner_w,
                    inner_h - split,
                );
            }
            if has_drawing {
                draw(
                    &mut graphics,
                    drawing,
                    inner_x,
                    inner_y + split,
                    inner_w,
                    inner_h - split,
                );
            }
            (inner_x, inner_y, inner_w, split)
        }
        (true, true, DrawingPosition::BesideText) => {
            let gap = 3.0_f32.min(inner_w * 0.04);
            let draw_w = (inner_w - gap) * 0.36;
            if let Some((_, iw, ih)) = rubric_image {
                draw_image(&mut graphics, iw, ih, inner_x, inner_y, draw_w, inner_h);
            }
            if has_drawing {
                draw(&mut graphics, drawing, inner_x, inner_y, draw_w, inner_h);
            }
            (
                inner_x + draw_w + gap,
                inner_y,
                (inner_w - draw_w - gap).max(1.0),
                inner_h,
            )
        }
        (false, _, _) => (inner_x, inner_y, inner_w, inner_h),
    };

    if has_text {
        let lines: Vec<_> = trimmed
            .lines()
            .map(|line| WINDOWS_1252.encode(line).0)
            .collect();
        let longest = lines.iter().map(|line| line.len()).max().unwrap_or(1) as f32;
        // A conservative glyph advance bound leaves room for wide glyphs; clamp explicit size to box.
        let margin = 2.0_f32.min(text_w * 0.05).min(text_h * 0.05);
        let max_size = style.font_size.map(f32::from).unwrap_or(12.0);
        let size = ((text_w - 2.0 * margin) / (longest * 1.05))
            .min((text_h - 2.0 * margin) / (lines.len() as f32 * 1.22))
            .min(max_size);
        if let Some([r, g, b]) = style.font_color {
            let _ = write!(
                graphics,
                "{:.4} {:.4} {:.4} rg ",
                f32::from(r) / 255.0,
                f32::from(g) / 255.0,
                f32::from(b) / 255.0
            );
        }
        let _ = write!(graphics, "BT /F1 {size:.4} Tf ");
        let total_text_h = size * (1.0 + (lines.len().saturating_sub(1)) as f32 * 1.22);
        let top_baseline = if style.drawing_position == DrawingPosition::BesideText && has_graphic {
            text_y + (text_h + total_text_h) * 0.5 - size
        } else {
            text_y + text_h - margin - size
        };
        for (index, line) in lines.iter().enumerate() {
            let y = top_baseline - size * (index as f32 * 1.22);
            let x = text_x + margin;
            let _ = write!(graphics, "1 0 0 1 {x:.4} {y:.4} Tm <");
            for byte in line.as_ref() {
                let _ = write!(graphics, "{byte:02X}");
            }
            graphics.push_str("> Tj ");
        }
        graphics.push_str("ET ");
    }
    graphics.push('Q');
    let mut resources = Dictionary::new();
    if let Some(font_id) = font.filter(|_| has_text) {
        resources.set("Font", dictionary! { "F1" => font_id });
    }
    if let Some((img_id, _, _)) = rubric_image {
        resources.set("XObject", dictionary! { "Im1" => img_id });
    }
    let mut form_dict = dictionary! {
        "Type" => "XObject", "Subtype" => "Form", "FormType" => 1,
        "BBox" => vec![0.into(), 0.into(), Object::Real(width), Object::Real(height)],
        "Resources" => resources,
    };
    if let Some(matrix) = matrix {
        form_dict.set(
            "Matrix",
            matrix.into_iter().map(Object::Real).collect::<Vec<_>>(),
        );
    }
    document.add_object(Stream::new(form_dict, graphics.into_bytes()))
}

fn draw_image(
    graphics: &mut String,
    img_w: u32,
    img_h: u32,
    box_x: f32,
    box_y: f32,
    box_w: f32,
    box_h: f32,
) {
    let iw = img_w as f32;
    let ih = img_h as f32;
    let scale = (box_w / iw).min(box_h / ih);
    let draw_w = (iw * scale).max(1.0);
    let draw_h = (ih * scale).max(1.0);
    let dx = box_x + (box_w - draw_w) * 0.5;
    let dy = box_y + (box_h - draw_h) * 0.5;
    let _ = write!(
        graphics,
        "q {draw_w:.4} 0 0 {draw_h:.4} {dx:.4} {dy:.4} cm /Im1 Do Q "
    );
}

fn draw(
    graphics: &mut String,
    drawing: &[Vec<[u16; 2]>],
    left_origin: f32,
    bottom_origin: f32,
    width: f32,
    height: f32,
) {
    let points = drawing.iter().flatten();
    let (mut left, mut right, mut low, mut high) = (1000_u16, 0_u16, 1000_u16, 0_u16);
    for &[x, y] in points {
        left = left.min(x);
        right = right.max(x);
        low = low.min(y);
        high = high.max(y);
    }
    let stroke_width = 1.25_f32.min(height * 0.08).min(width * 0.08);
    let available_width = (width - 4.0 * stroke_width).max(1.0);
    let available_height = (height - 4.0 * stroke_width).max(1.0);
    let dx = f32::from(right - left) * 2.5;
    let dy = f32::from(high - low);
    let scale = (available_width / dx.max(1.0)).min(available_height / dy.max(1.0));
    let offset_x = left_origin + (width - dx * scale) * 0.5;
    let offset_y = bottom_origin + (height + dy * scale) * 0.5;
    let _ = write!(graphics, "{stroke_width:.4} w 1 J 1 j ");
    for stroke in drawing {
        for (index, &[x, y]) in stroke.iter().enumerate() {
            let x = offset_x + f32::from(x - left) * 2.5 * scale;
            let y = offset_y - f32::from(y - low) * scale;
            let operator = if index == 0 { "m" } else { "l" };
            let _ = write!(graphics, "{x:.4} {y:.4} {operator} ");
            if stroke.len() == 1 {
                let _ = write!(graphics, "{x:.4} {y:.4} l ");
            }
        }
        graphics.push_str("S ");
    }
}
