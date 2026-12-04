use crate::{preflight::parse, Appearance, PadesError, PdfOptions};
use encoding_rs::WINDOWS_1252;
use lopdf::{dictionary, Document, IncrementalDocument, Object, ObjectId, Stream};
use std::fmt::Write as _;

/// Maximum number of points across all strokes in an appearance.
pub const MAX_DRAWING_POINTS: usize = 4096;

/// Whether a label fits the PDF appearance's text and character limits.
/// The built-in font supports Western European text, including Spanish accents.
pub fn supports_appearance_text(text: &str) -> bool {
    text.len() <= 2048
        && text.lines().count() <= 8
        && text.chars().all(|c| c == '\n' || !c.is_control())
        && !WINDOWS_1252.encode(text).2
}

pub(super) fn valid(appearance: &Appearance) -> bool {
    let count = appearance.drawing.iter().map(Vec::len).sum::<usize>();
    appearance.caption.is_none()
        && (!appearance.text.trim().is_empty() || count > 0)
        && supports_appearance_text(&appearance.text)
        && count <= MAX_DRAWING_POINTS
        && appearance
            .drawing
            .iter()
            .all(|stroke| !stroke.is_empty() && stroke.iter().flatten().all(|coord| *coord <= 1000))
}

/// Make an unsigned preview copy containing the exact appearance stream the
/// signer will use. The original bytes remain the signing input.
pub fn preview(pdf: &[u8], options: &PdfOptions) -> Result<Option<Vec<u8>>, PadesError> {
    let parsed = parse(pdf, options)?;
    let Some(appearance) = &options.appearance else {
        return Ok(None);
    };
    let page_id = *parsed
        .get_pages()
        .get(&appearance.page)
        .ok_or(PadesError::InvalidAppearance)?;
    let mut page = parsed.get_dictionary(page_id)?.clone();
    let mut annotations = crate::revision::array_value(&parsed, &page, b"Annots")?;
    let mut copy = IncrementalDocument::create_from(pdf.to_vec(), parsed);
    let doc = &mut copy.new_document;
    let stream = add(doc, appearance);
    let annotation = doc.add_object(dictionary! {
        "Type" => "Annot",
        "Subtype" => "Stamp",
        "Rect" => appearance.rectangle.into_iter().map(Object::Real).collect::<Vec<_>>(),
        "F" => 4,
        "AP" => dictionary! { "N" => stream },
    });
    annotations.push(annotation.into());
    page.set("Annots", annotations);
    doc.set_object(page_id, page);
    let mut output = Vec::new();
    copy.save_to(&mut output)
        .map_err(|_| PadesError::Encoding)?;
    if output.len() > crate::MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    Ok(Some(output))
}

pub(super) fn add(document: &mut Document, appearance: &Appearance) -> ObjectId {
    let [x0, y0, x1, y1] = appearance.rectangle;
    let (width, height) = (x1 - x0, y1 - y0);
    let font = document.add_object(dictionary! {
        "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Helvetica",
        "Encoding" => "WinAnsiEncoding",
    });
    let mut graphics = format!("q 0 0 {width:.4} {height:.4} re W n 0 g 0 G ");
    let mut text_height = height;
    if !appearance.drawing.is_empty() {
        let bottom = if appearance.text.trim().is_empty() {
            0.0
        } else {
            height * 0.42
        };
        text_height = bottom;
        draw(&mut graphics, &appearance.drawing, width, height, bottom);
    }
    let text = appearance.text.trim();
    if !text.is_empty() {
        let lines: Vec<_> = text
            .lines()
            .map(|line| WINDOWS_1252.encode(line).0)
            .collect();
        let longest = lines.iter().map(|line| line.len()).max().unwrap_or(1) as f32;
        // A conservative Helvetica advance bound leaves room for wide glyphs.
        let margin = 2.0_f32.min(width * 0.05).min(text_height * 0.05);
        let size = ((width - 2.0 * margin) / (longest * 1.05))
            .min((text_height - 2.0 * margin) / (lines.len() as f32 * 1.22))
            .min(12.0);
        let _ = write!(graphics, "BT /F1 {size:.4} Tf ");
        for (index, line) in lines.iter().enumerate() {
            let y = text_height - margin - size * (1.0 + index as f32 * 1.22);
            let _ = write!(graphics, "1 0 0 1 {margin:.4} {y:.4} Tm <");
            for byte in line.as_ref() {
                let _ = write!(graphics, "{byte:02X}");
            }
            graphics.push_str("> Tj ");
        }
        graphics.push_str("ET ");
    }
    graphics.push('Q');
    document.add_object(Stream::new(
        dictionary! {
            "Type" => "XObject", "Subtype" => "Form", "FormType" => 1,
            "BBox" => vec![0.into(), 0.into(), Object::Real(width), Object::Real(height)],
            "Resources" => dictionary! { "Font" => dictionary! { "F1" => font } },
        },
        graphics.into_bytes(),
    ))
}

fn draw(graphics: &mut String, drawing: &[Vec<[u16; 2]>], width: f32, top: f32, bottom: f32) {
    let points = drawing.iter().flatten();
    let (mut left, mut right, mut low, mut high) = (1000_u16, 0_u16, 1000_u16, 0_u16);
    for &[x, y] in points {
        left = left.min(x);
        right = right.max(x);
        low = low.min(y);
        high = high.max(y);
    }
    let stroke_width = 1.25_f32.min((top - bottom) * 0.08).min(width * 0.08);
    let available_width = width - 4.0 * stroke_width;
    let available_height = top - bottom - 4.0 * stroke_width;
    let dx = f32::from(right - left) * 2.5;
    let dy = f32::from(high - low);
    let scale = (available_width / dx.max(1.0)).min(available_height / dy.max(1.0));
    let offset_x = (width - dx * scale) * 0.5;
    let offset_y = (top + bottom + dy * scale) * 0.5;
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
