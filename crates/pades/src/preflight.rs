use crate::{PadesError, PdfOptions, MAX_CONTENT_BYTES};
use lopdf::{Dictionary, Document, LoadOptions, Object, ObjectId};
use std::collections::BTreeMap;

/// Validate the PDF and appearance without accessing a private key.
///
/// Uses strict parsing, a 16-MiB per-structural-stream decompression limit and
/// rejects more than 100,000 loaded objects. These are parser limits, not a
/// process memory/CPU sandbox. No streams containing page graphics are decoded.
pub fn preflight(pdf: &[u8], options: &PdfOptions) -> Result<(), PadesError> {
    parse(pdf, options).map(|_| ())
}

/// Resolve `options.last_page` (AutoFirma `signaturePage=-1`) into concrete
/// 1-based page numbers using the PDF's page count.
pub fn resolve_last_page(pdf: &[u8], options: &mut PdfOptions) -> Result<(), PadesError> {
    if !options.last_page {
        return Ok(());
    }
    let doc = parse(pdf, options)?;
    let last_page = *doc
        .get_pages()
        .keys()
        .last()
        .ok_or(PadesError::InvalidPdf)?;
    let appearance = options
        .appearance
        .as_mut()
        .ok_or(PadesError::InvalidAppearance)?;
    for placement in &mut appearance.placements {
        placement.page = last_page;
    }
    options.last_page = false;
    Ok(())
}

pub(super) fn parse(pdf: &[u8], options: &PdfOptions) -> Result<Document, PadesError> {
    if pdf.len() > MAX_CONTENT_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    if !pdf.starts_with(b"%PDF-") || !pdf.trim_ascii_end().ends_with(b"%%EOF") {
        return Err(PadesError::InvalidPdf);
    }
    let doc = Document::load_mem_with_options(
        pdf,
        LoadOptions {
            strict: true,
            max_decompressed_size: Some(MAX_CONTENT_BYTES),
            ..Default::default()
        },
    )?;
    if doc.objects.len() > 100_000 {
        return Err(PadesError::InputTooLarge);
    }
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") || doc.encryption_state.is_some() {
        return Err(PadesError::UnsupportedPdf);
    }
    if !matches!(
        doc.version.as_str(),
        "1.3" | "1.4" | "1.5" | "1.6" | "1.7" | "2.0"
    ) {
        return Err(PadesError::InvalidPdf);
    }
    let catalog = doc.catalog()?;
    if catalog.has(b"Perms") {
        return Err(PadesError::UnsupportedPdf);
    }
    if dictionary_value(&doc, catalog, b"AcroForm")?.has(b"XFA") {
        return Err(PadesError::UnsupportedPdf);
    }
    inspect_objects(&doc)?;
    let pages = doc.get_pages();
    if pages.is_empty() {
        return Err(PadesError::InvalidPdf);
    }
    for value in [&options.reason, &options.location, &options.contact_info]
        .into_iter()
        .flatten()
    {
        if !firmica_signing::format::is_valid_pdf_metadata(value) {
            return Err(PadesError::InvalidAppearance);
        }
    }
    if options.last_page && options.appearance.is_none() {
        return Err(PadesError::InvalidAppearance);
    }
    let last_page = *pages.keys().last().ok_or(PadesError::InvalidPdf)?;
    if let Some(appearance) = &options.appearance {
        if !crate::appearance::valid(appearance) {
            return Err(PadesError::InvalidAppearance);
        }
        let mut media_boxes = BTreeMap::new();
        for placement in &appearance.placements {
            let target_page = if options.last_page {
                last_page
            } else {
                placement.page
            };
            let page = *pages
                .get(&target_page)
                .ok_or(PadesError::InvalidAppearance)?;
            let [x0, y0, x1, y1] = placement.rectangle;
            if ![x0, y0, x1, y1].iter().all(|v| v.is_finite())
                || x1 <= x0
                || y1 <= y0
                || !(x1 - x0).is_finite()
                || !(y1 - y0).is_finite()
            {
                return Err(PadesError::InvalidAppearance);
            }
            let [mx0, my0, mx1, my1] = if let Some(&cached) = media_boxes.get(&page) {
                cached
            } else {
                let resolved =
                    resolve_box(&doc, page, b"MediaBox")?.ok_or(PadesError::InvalidPdf)?;
                media_boxes.insert(page, resolved);
                resolved
            };
            if x0 < mx0 || y0 < my0 || x1 > mx1 || y1 > my1 {
                return Err(PadesError::InvalidAppearance);
            }
        }
    }
    Ok(doc)
}

fn resolve_inherited<'a>(
    doc: &'a Document,
    page: ObjectId,
    key: &[u8],
) -> Result<Option<&'a Object>, PadesError> {
    let mut current = page;
    for _ in 0..100 {
        let dict = doc.get_dictionary(current)?;
        if let Ok(value) = dict.get(key) {
            return Ok(Some(doc.dereference(value)?.1));
        }
        let Ok(parent) = dict.get(b"Parent") else {
            return Ok(None);
        };
        current = parent.as_reference()?;
    }
    Err(PadesError::InvalidPdf)
}

pub(super) fn resolve_box(
    doc: &Document,
    page: ObjectId,
    key: &[u8],
) -> Result<Option<[f32; 4]>, PadesError> {
    let Some(value) = resolve_inherited(doc, page, key)? else {
        return Ok(None);
    };
    let values = value.as_array()?;
    if values.len() != 4 {
        return Err(PadesError::InvalidPdf);
    }
    let coords = [
        values[0].as_float()?,
        values[1].as_float()?,
        values[2].as_float()?,
        values[3].as_float()?,
    ];
    if !coords.iter().all(|v| v.is_finite()) {
        return Err(PadesError::InvalidPdf);
    }
    Ok(Some([
        coords[0].min(coords[2]),
        coords[1].min(coords[3]),
        coords[0].max(coords[2]),
        coords[1].max(coords[3]),
    ]))
}

pub(super) fn resolve_rotate(doc: &Document, page: ObjectId) -> Result<i64, PadesError> {
    match resolve_inherited(doc, page, b"Rotate")? {
        Some(value) => Ok(value.as_i64()?.rem_euclid(360)),
        None => Ok(0),
    }
}

pub(super) fn dictionary_value(
    doc: &Document,
    dict: &Dictionary,
    key: &[u8],
) -> Result<Dictionary, PadesError> {
    if !dict.has(key) {
        return Ok(Dictionary::new());
    }
    Ok(doc.dereference(dict.get(key)?)?.1.as_dict()?.clone())
}

pub(super) fn has_field_name(doc: &Document, target: &str) -> Result<bool, PadesError> {
    let mut stack: Vec<_> = doc.objects.values().map(|object| (object, 0)).collect();
    let mut count = 0;
    while let Some((object, depth)) = stack.pop() {
        count += 1;
        if count > 1_000_000 || depth > 128 {
            return Err(PadesError::InputTooLarge);
        }
        let dictionary = match object {
            Object::Dictionary(dictionary) => Some(dictionary),
            Object::Stream(stream) => Some(&stream.dict),
            Object::Array(values) => {
                stack.extend(values.iter().map(|v| (v, depth + 1)));
                None
            }
            _ => None,
        };
        if let Some(dictionary) = dictionary {
            if let Ok(value) = dictionary.get(b"T") {
                if lopdf::decode_text_string(doc.dereference(value)?.1)
                    .ok()
                    .as_deref()
                    == Some(target)
                {
                    return Ok(true);
                }
            }
            stack.extend(dictionary.iter().map(|(_, value)| (value, depth + 1)));
        }
    }
    Ok(false)
}

fn inspect_objects(doc: &Document) -> Result<(), PadesError> {
    let mut stack: Vec<_> = doc.objects.values().map(|object| (object, 0)).collect();
    let mut count = 0;
    while let Some((object, depth)) = stack.pop() {
        count += 1;
        if count > 1_000_000 || depth > 128 {
            return Err(PadesError::InputTooLarge);
        }
        let dictionary = match object {
            Object::Dictionary(dictionary) => Some(dictionary),
            Object::Stream(stream) => Some(&stream.dict),
            Object::Array(values) => {
                stack.extend(values.iter().map(|v| (v, depth + 1)));
                None
            }
            _ => None,
        };
        if let Some(dictionary) = dictionary {
            if dictionary.has(b"Lock")
                || dictionary.has(b"XFA")
                || dictionary.has(b"TransformMethod")
            {
                return Err(PadesError::UnsupportedPdf);
            }
            stack.extend(dictionary.iter().map(|(_, value)| (value, depth + 1)));
        }
    }
    Ok(())
}
