use crate::{
    font::{estimate_standard_line_1000, wrap_text_lines, LoadedTrueTypeFont},
    pdfa::{flatten_rgba_on_white, inspect_pdfa_document, PdfAProfile},
    preflight::{
        appended_page_media_box, find_signature_field, parse_rect, parse_with_password,
        resolve_box, resolve_placements, resolve_rotate,
    },
    Appearance, AppearanceFont, AppearanceFontStyle, AppearanceStyle, DrawingPosition, PadesError,
    PdfOptions,
};
use encoding_rs::WINDOWS_1252;
use firmica_signing::format::{
    ImageScaling, ImageTextLayout, RubricImage, RubricImageData, TextHorizontalAlign,
    TextVerticalAlign, MAX_APPEARANCE_FONT_SIZE, MAX_APPEARANCE_LINES, MAX_APPEARANCE_PLACEMENTS,
    MIN_APPEARANCE_FONT_SIZE,
};
use flate2::{write::ZlibEncoder, Compression};
use lopdf::{
    dictionary, encryption, Dictionary, Document, IncrementalDocument, Object, ObjectId, Stream,
};
use secrecy::SecretString;
use std::{collections::BTreeMap, fmt::Write as _, io::Write as _};

/// Maximum number of points across all strokes in an appearance.
pub const MAX_DRAWING_POINTS: usize = 4096;

/// Maximum number of visual placements allowed per PDF signature.
pub const MAX_PLACEMENTS: usize = MAX_APPEARANCE_PLACEMENTS;

/// Overlap detected between a proposed signature placement and an existing page annotation/widget.
#[derive(Clone, Debug, PartialEq)]
pub struct PlacementOverlap {
    /// Zero-based index into the resolved signature placements list.
    pub placement_index: usize,
    /// One-based page number where the overlap occurs.
    pub page: u32,
    /// Rectangle `[x0, y0, x1, y1]` of the existing overlapping annotation.
    pub existing_rect: [f32; 4],
    /// PDF annotation `/Subtype` (e.g. `"Widget"`, `"Link"`, `"Stamp"`), if present.
    pub annotation_subtype: Option<String>,
    /// AcroForm field `/T` name, when the overlapping annotation is a form widget.
    pub field_name: Option<String>,
}

/// Whether a label fits the PDF appearance's text and character limits.
/// The built-in font supports Western European text, including Spanish accents.
pub fn supports_appearance_text(text: &str) -> bool {
    firmica_signing::format::supports_appearance_text(text)
}

fn supports_unicode_appearance_text(text: &str, max_lines: usize) -> bool {
    text.len() <= 4096
        && text.lines().count() <= max_lines
        && text
            .chars()
            .all(|ch| matches!(ch, '\n' | '\r') || !ch.is_control())
}

fn supports_winansi_text_with_limit(text: &str, max_lines: usize) -> bool {
    text.len() <= 4096
        && text.lines().count() <= max_lines
        && text
            .lines()
            .all(firmica_signing::format::supports_appearance_text)
}

pub(super) fn valid(appearance: &Appearance) -> bool {
    let count = appearance.drawing.iter().map(Vec::len).sum::<usize>();
    let has_rubric = appearance.rubric_image.is_some();
    let max_lines = usize::from(appearance.style.max_lines.unwrap_or(8));
    let max_lines_ok = appearance
        .style
        .max_lines
        .is_none_or(|n| (1..=MAX_APPEARANCE_LINES).contains(&n));
    let text_ok = if let Some(font) = &appearance.embedded_font {
        font.is_valid()
            && supports_unicode_appearance_text(
                &appearance.text,
                appearance
                    .style
                    .max_lines
                    .map_or(usize::from(MAX_APPEARANCE_LINES), usize::from),
            )
    } else if appearance.style.max_lines.is_some() {
        supports_winansi_text_with_limit(&appearance.text, max_lines)
    } else {
        supports_appearance_text(&appearance.text)
    };
    let border_width_ok = appearance
        .style
        .border_width_tenths
        .is_none_or(|w| (1..=100).contains(&w));
    let opacity_ok = appearance
        .style
        .opacity_percent
        .is_none_or(|p| (1..=100).contains(&p));

    appearance.template.is_none()
        && !appearance.placements.is_empty()
        && appearance.placements.len() <= MAX_PLACEMENTS
        && (!appearance.text.trim().is_empty() || count > 0 || has_rubric)
        && max_lines_ok
        && text_ok
        && border_width_ok
        && opacity_ok
        && appearance
            .rubric_image
            .as_ref()
            .is_none_or(RubricImage::is_valid)
        && appearance.style.font_size.is_none_or(|size| {
            (MIN_APPEARANCE_FONT_SIZE..=MAX_APPEARANCE_FONT_SIZE).contains(&size)
        })
        && appearance.style.rotation < 360
        && count <= MAX_DRAWING_POINTS
        && appearance
            .drawing
            .iter()
            .all(|stroke| !stroke.is_empty() && stroke.iter().flatten().all(|coord| *coord <= 1000))
}

/// Detect overlaps between the proposed signature appearance placements in `options` and
/// existing annotations/widgets on the target pages (excluding the target `signature_field`
/// itself when signing an existing empty field).
pub fn detect_placement_overlaps(
    pdf: &[u8],
    options: &PdfOptions,
) -> Result<Vec<PlacementOverlap>, PadesError> {
    detect_placement_overlaps_with_password(pdf, options, None)
}

/// Password-aware variant of [`detect_placement_overlaps`].
pub fn detect_placement_overlaps_with_password(
    pdf: &[u8],
    options: &PdfOptions,
    password: Option<&SecretString>,
) -> Result<Vec<PlacementOverlap>, PadesError> {
    let doc = parse_with_password(pdf, options, password)?;
    let Some(appearance) = &options.appearance else {
        return Ok(Vec::new());
    };
    let page_map = doc.get_pages();
    let (placements, ignored_widget) = if let Some(field_name) = &options.signature_field {
        let field = find_signature_field(&doc, &page_map, field_name)?;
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
            Some(field.widget_id),
        )
    } else {
        let (placements, _) = resolve_placements(&page_map, appearance, &options.deferred_pages)?;
        (placements, None)
    };

    let mut overlaps = Vec::new();
    for (idx, placement) in placements.iter().enumerate() {
        let Some(&page_id) = page_map.get(&placement.page) else {
            continue;
        };
        let Ok(page_dict) = doc.get_dictionary(page_id) else {
            continue;
        };
        let Ok(annots_obj) = page_dict.get(b"Annots") else {
            continue;
        };
        let Ok((_, Object::Array(annots))) = doc.dereference(annots_obj) else {
            continue;
        };
        for item in annots {
            let widget_id = item.as_reference().ok();
            if widget_id.is_some() && widget_id == ignored_widget {
                continue;
            }
            let Ok((_, Object::Dictionary(annot))) = doc.dereference(item) else {
                continue;
            };
            let Some(existing_rect) = parse_rect(&doc, annot) else {
                continue;
            };
            if existing_rect[2] <= existing_rect[0] || existing_rect[3] <= existing_rect[1] {
                continue;
            }
            if rects_overlap(placement.rectangle, existing_rect) {
                let annotation_subtype = annot
                    .get(b"Subtype")
                    .and_then(Object::as_name)
                    .ok()
                    .and_then(|n| std::str::from_utf8(n).ok())
                    .map(str::to_owned);
                let field_name = annot
                    .get(b"T")
                    .ok()
                    .and_then(|t| doc.dereference(t).ok())
                    .and_then(|(_, v)| lopdf::decode_text_string(v).ok());
                overlaps.push(PlacementOverlap {
                    placement_index: idx,
                    page: placement.page,
                    existing_rect,
                    annotation_subtype,
                    field_name,
                });
            }
        }
    }
    Ok(overlaps)
}

fn rects_overlap(a: [f32; 4], b: [f32; 4]) -> bool {
    a[0] < b[2] && a[2] > b[0] && a[1] < b[3] && a[3] > b[1]
}

/// Compute the PDF-to-normalized-top-left-display transform `[a, b, c, d, tx, ty]`
/// for every page of a valid PDF, in one-based page order.
///
/// Uses the same strict parser bounds as [`crate::preflight`] and never decodes
/// page content streams.
pub fn page_transforms(pdf: &[u8]) -> Result<Vec<[f64; 6]>, PadesError> {
    page_transforms_with_password(pdf, None)
}

/// Password-aware variant of [`page_transforms`].
pub fn page_transforms_with_password(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Vec<[f64; 6]>, PadesError> {
    let doc = parse_with_password(pdf, &PdfOptions::default(), password)?;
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
    preview_with_password(pdf, options, None)
}

/// Password-aware variant of [`preview`].
pub fn preview_with_password(
    pdf: &[u8],
    options: &PdfOptions,
    password: Option<&SecretString>,
) -> Result<Option<Vec<u8>>, PadesError> {
    let mut parsed = parse_with_password(pdf, options, password)?;
    let Some(appearance) = &options.appearance else {
        return Ok(None);
    };
    let forbid_transparency =
        inspect_pdfa_document(&parsed).is_some_and(|p: PdfAProfile| p.forbids_transparency());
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
    let encryption_state = parsed.encryption_state.take();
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
    let loaded_ttf = if !appearance.text.trim().is_empty() {
        appearance
            .embedded_font
            .as_ref()
            .map(|f| LoadedTrueTypeFont::parse_for_text(f, &appearance.text))
            .transpose()?
    } else {
        None
    };
    let font = if !appearance.text.trim().is_empty() {
        if let Some(ttf) = &loaded_ttf {
            Some(ttf.embed_in_pdf(doc)?)
        } else {
            Some(add_font(
                doc,
                appearance.style.font_family,
                appearance.style.font_style,
            ))
        }
    } else {
        None
    };
    let rubric = appearance
        .rubric_image
        .as_ref()
        .map(|img| {
            Ok::<_, PadesError>((
                add_rubric_image(doc, img, forbid_transparency)?,
                img.width,
                img.height,
            ))
        })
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
            loaded_ttf.as_ref(),
            forbid_transparency,
        );
        let annotation = doc.add_object(dictionary! {
            "Type" => "Annot",
            "Subtype" => "Stamp",
            "Rect" => placement
                .rectangle
                .into_iter()
                .map(|v| Object::Real(f64::from(v)))
                .collect::<Vec<_>>(),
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
    if let Some(state) = encryption_state {
        let encrypt_id = state
            .encrypt_object_id()
            .ok_or(PadesError::UnsupportedPdf)?;
        for (&obj_id, obj) in &mut copy.new_document.objects {
            encryption::encrypt_object(&state, obj_id, obj).map_err(|_| PadesError::Encoding)?;
        }
        copy.new_document
            .trailer
            .set(b"Encrypt", Object::Reference(encrypt_id));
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
    forbid_transparency: bool,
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
            let (effective_rgb, effective_alpha) = match (alpha, forbid_transparency) {
                (Some(alpha_bytes), true) => (flatten_rgba_on_white(rgb, alpha_bytes), None),
                (Some(alpha_bytes), false) => (rgb.clone(), Some(alpha_bytes.as_slice())),
                (None, _) => (rgb.clone(), None),
            };
            let compressed_rgb = flate_compress(&effective_rgb)?;
            let mut dict = dictionary! {
                "Type" => "XObject",
                "Subtype" => "Image",
                "Width" => i64::from(image.width),
                "Height" => i64::from(image.height),
                "ColorSpace" => "DeviceRGB",
                "BitsPerComponent" => 8,
                "Filter" => "FlateDecode",
            };
            if let Some(alpha_bytes) = effective_alpha {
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
    loaded_ttf: Option<&LoadedTrueTypeFont>,
    forbid_transparency: bool,
) -> ObjectId {
    let [x0, y0, x1, y1] = rectangle;
    let (rect_w, rect_h) = (x1 - x0, y1 - y0);
    let effective_ccw = (page_rotate + style.rotation) % 360;
    let (width, height, matrix, free_angle_deg) = match effective_ccw {
        90 => (
            rect_h,
            rect_w,
            Some([0.0_f32, 1.0, -1.0, 0.0, rect_w, 0.0]),
            None,
        ),
        180 => (
            rect_w,
            rect_h,
            Some([-1.0_f32, 0.0, 0.0, -1.0, rect_w, rect_h]),
            None,
        ),
        270 => (
            rect_h,
            rect_w,
            Some([0.0_f32, -1.0, 1.0, 0.0, 0.0, rect_h]),
            None,
        ),
        0 => (rect_w, rect_h, None, None),
        deg => (rect_w, rect_h, None, Some(deg)),
    };

    let use_opacity = !forbid_transparency
        && style
            .opacity_percent
            .is_some_and(|pct| (1..100).contains(&pct));
    let gs_id = if use_opacity {
        let alpha = f32::from(style.opacity_percent.unwrap_or(100)) / 100.0;
        Some(document.add_object(dictionary! {
            "Type" => "ExtGState",
            "ca" => Object::Real(f64::from(alpha)),
            "CA" => Object::Real(f64::from(alpha)),
        }))
    } else {
        None
    };

    let mut graphics = format!("q 0 0 {width:.4} {height:.4} re W n ");
    if gs_id.is_some() {
        graphics.push_str("/GS1 gs ");
    }
    if let Some(deg) = free_angle_deg {
        let rad = f32::from(deg).to_radians();
        let (sin, cos) = rad.sin_cos();
        let cx = width * 0.5;
        let cy = height * 0.5;
        let tx = cx - cx * cos + cy * sin;
        let ty = cy - cx * sin - cy * cos;
        let _ = write!(
            graphics,
            "{cos:.5} {sin:.5} {:.5} {cos:.5} {tx:.4} {ty:.4} cm ",
            -sin
        );
    }
    if let Some([r, g, b]) = style.background_color {
        let _ = write!(
            graphics,
            "q {:.4} {:.4} {:.4} rg 0 0 {width:.4} {height:.4} re f Q ",
            f32::from(r) / 255.0,
            f32::from(g) / 255.0,
            f32::from(b) / 255.0
        );
    }
    graphics.push_str("0 g 0 G ");

    let show_border =
        style.border || style.border_color.is_some() || style.border_width_tenths.is_some();
    if show_border && width > 2.0 && height > 2.0 {
        let requested_bw = style
            .border_width_tenths
            .map(|t| f32::from(t) / 10.0)
            .unwrap_or(0.6);
        let bw = requested_bw.min(width * 0.08).min(height * 0.08);
        let inset = bw * 0.5;
        let _ = write!(graphics, "q {bw:.4} w ");
        if let Some([r, g, b]) = style.border_color {
            let _ = write!(
                graphics,
                "{:.4} {:.4} {:.4} RG ",
                f32::from(r) / 255.0,
                f32::from(g) / 255.0,
                f32::from(b) / 255.0
            );
        } else {
            graphics.push_str("0.55 G ");
        }
        let _ = write!(
            graphics,
            "{inset:.4} {inset:.4} {:.4} {:.4} re S Q ",
            width - bw,
            height - bw
        );
    }

    let pad = if show_border {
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

    let effective_layout = style
        .image_text_layout
        .unwrap_or(match style.drawing_position {
            DrawingPosition::AboveText => ImageTextLayout::Above,
            DrawingPosition::BesideText => ImageTextLayout::Left,
        });

    let (text_x, text_y, text_w, text_h) = match (has_graphic, has_text, effective_layout) {
        (true, false, _) => {
            render_graphic_region(
                &mut graphics,
                rubric_image,
                drawing,
                style.image_scaling,
                inner_x,
                inner_y,
                inner_w,
                inner_h,
            );
            (inner_x, inner_y, inner_w, inner_h)
        }
        (true, true, ImageTextLayout::Above) => {
            let split = inner_h * 0.42;
            render_graphic_region(
                &mut graphics,
                rubric_image,
                drawing,
                style.image_scaling,
                inner_x,
                inner_y + split,
                inner_w,
                inner_h - split,
            );
            (inner_x, inner_y, inner_w, split)
        }
        (true, true, ImageTextLayout::Below) => {
            let text_h = inner_h * 0.42;
            let graphic_h = inner_h - text_h;
            render_graphic_region(
                &mut graphics,
                rubric_image,
                drawing,
                style.image_scaling,
                inner_x,
                inner_y,
                inner_w,
                graphic_h,
            );
            (inner_x, inner_y + graphic_h, inner_w, text_h)
        }
        (true, true, ImageTextLayout::Left) => {
            let gap = 3.0_f32.min(inner_w * 0.04);
            let draw_w = (inner_w - gap) * 0.36;
            render_graphic_region(
                &mut graphics,
                rubric_image,
                drawing,
                style.image_scaling,
                inner_x,
                inner_y,
                draw_w,
                inner_h,
            );
            (
                inner_x + draw_w + gap,
                inner_y,
                (inner_w - draw_w - gap).max(1.0),
                inner_h,
            )
        }
        (true, true, ImageTextLayout::Right) => {
            let gap = 3.0_f32.min(inner_w * 0.04);
            let draw_w = (inner_w - gap) * 0.36;
            let text_w = (inner_w - draw_w - gap).max(1.0);
            render_graphic_region(
                &mut graphics,
                rubric_image,
                drawing,
                style.image_scaling,
                inner_x + text_w + gap,
                inner_y,
                draw_w,
                inner_h,
            );
            (inner_x, inner_y, text_w, inner_h)
        }
        (true, true, ImageTextLayout::BehindWatermark) => {
            render_graphic_region(
                &mut graphics,
                rubric_image,
                drawing,
                style.image_scaling,
                inner_x,
                inner_y,
                inner_w,
                inner_h,
            );
            (inner_x, inner_y, inner_w, inner_h)
        }
        (false, _, _) => (inner_x, inner_y, inner_w, inner_h),
    };

    if has_text {
        let margin = 2.0_f32.min(text_w * 0.05).min(text_h * 0.05);
        let avail_w = (text_w - 2.0 * margin).max(1.0);
        let avail_h = (text_h - 2.0 * margin).max(1.0);
        let max_lines = usize::from(style.max_lines.unwrap_or(if loaded_ttf.is_some() {
            MAX_APPEARANCE_LINES
        } else {
            8
        }));
        let max_size = style.font_size.map(f32::from).unwrap_or(12.0);
        let measure_1000 = |line: &str| -> f32 {
            if let Some(ttf) = loaded_ttf {
                ttf.measure_line_1000(line)
            } else {
                estimate_standard_line_1000(line, style.font_family)
            }
        };

        // Wrap words when an explicit font size or narrow box would otherwise shrink text too far.
        let min_wrap_size = max_size.clamp(4.0, 7.0);
        let wrap_width_1000 = (avail_w / min_wrap_size) * 1000.0;
        let lines = wrap_text_lines(trimmed, wrap_width_1000, max_lines, measure_1000);
        let lines = if lines.is_empty() {
            vec![trimmed.to_owned()]
        } else {
            lines
        };

        let longest_1000 = lines
            .iter()
            .map(|l| measure_1000(l))
            .fold(1.0_f32, f32::max);
        let size = ((avail_w / (longest_1000 / 1000.0)) * 0.96)
            .min(avail_h / (lines.len() as f32 * 1.22))
            .min(max_size)
            .max(1.0);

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
        let effective_valign = if style.image_text_layout.is_none()
            && style.vertical_align == TextVerticalAlign::Top
            && style.drawing_position == DrawingPosition::BesideText
            && has_graphic
        {
            TextVerticalAlign::Middle
        } else {
            style.vertical_align
        };
        let top_baseline = match effective_valign {
            TextVerticalAlign::Top => text_y + text_h - margin - size,
            TextVerticalAlign::Middle => text_y + (text_h + total_text_h) * 0.5 - size,
            TextVerticalAlign::Bottom => text_y + margin + total_text_h - size,
        };

        for (index, line) in lines.iter().enumerate() {
            let y = top_baseline - size * (index as f32 * 1.22);
            let line_w = (measure_1000(line) / 1000.0) * size;
            let x = match style.horizontal_align {
                TextHorizontalAlign::Left => text_x + margin,
                TextHorizontalAlign::Center => {
                    text_x + margin + ((avail_w - line_w) * 0.5).max(0.0)
                }
                TextHorizontalAlign::Right => text_x + margin + (avail_w - line_w).max(0.0),
            };
            let _ = write!(graphics, "1 0 0 1 {x:.4} {y:.4} Tm <");
            if let Some(ttf) = loaded_ttf {
                graphics.push_str(&ttf.encode_line_hex(line));
            } else {
                let encoded = WINDOWS_1252.encode(line).0;
                for byte in encoded.as_ref() {
                    let _ = write!(graphics, "{byte:02X}");
                }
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
    if let Some(gs_obj_id) = gs_id {
        resources.set("ExtGState", dictionary! { "GS1" => gs_obj_id });
    }
    let mut form_dict = dictionary! {
        "Type" => "XObject", "Subtype" => "Form", "FormType" => 1,
        "BBox" => vec![
            0.into(),
            0.into(),
            Object::Real(f64::from(width)),
            Object::Real(f64::from(height)),
        ],
        "Resources" => resources,
    };
    if let Some(matrix) = matrix {
        form_dict.set(
            "Matrix",
            matrix
                .into_iter()
                .map(|v| Object::Real(f64::from(v)))
                .collect::<Vec<_>>(),
        );
    }
    document.add_object(Stream::new(form_dict, graphics.into_bytes()))
}

/// Render either `rubric_image`, `drawing`, or BOTH side-by-side without overlapping.
#[allow(clippy::too_many_arguments)]
fn render_graphic_region(
    graphics: &mut String,
    rubric_image: Option<(ObjectId, u32, u32)>,
    drawing: &[Vec<[u16; 2]>],
    scaling: ImageScaling,
    box_x: f32,
    box_y: f32,
    box_w: f32,
    box_h: f32,
) {
    let has_drawing = !drawing.is_empty();
    match (rubric_image, has_drawing) {
        (Some((_, iw, ih)), true) => {
            let gap = 2.0_f32.min(box_w * 0.04);
            let half_w = ((box_w - gap) * 0.5).max(1.0);
            draw_image(graphics, iw, ih, scaling, box_x, box_y, half_w, box_h);
            draw(
                graphics,
                drawing,
                box_x + half_w + gap,
                box_y,
                half_w,
                box_h,
            );
        }
        (Some((_, iw, ih)), false) => {
            draw_image(graphics, iw, ih, scaling, box_x, box_y, box_w, box_h);
        }
        (None, true) => {
            draw(graphics, drawing, box_x, box_y, box_w, box_h);
        }
        (None, false) => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn draw_image(
    graphics: &mut String,
    img_w: u32,
    img_h: u32,
    scaling: ImageScaling,
    box_x: f32,
    box_y: f32,
    box_w: f32,
    box_h: f32,
) {
    let iw = img_w as f32;
    let ih = img_h as f32;
    let (draw_w, draw_h, clip) = match scaling {
        ImageScaling::Fit => {
            let scale = (box_w / iw).min(box_h / ih);
            ((iw * scale).max(1.0), (ih * scale).max(1.0), false)
        }
        ImageScaling::Stretch => (box_w.max(1.0), box_h.max(1.0), false),
        ImageScaling::ZoomAndCenter => {
            let scale = (box_w / iw).max(box_h / ih);
            ((iw * scale).max(1.0), (ih * scale).max(1.0), true)
        }
        ImageScaling::Center => (iw.max(1.0), ih.max(1.0), true),
    };
    let dx = box_x + (box_w - draw_w) * 0.5;
    let dy = box_y + (box_h - draw_h) * 0.5;
    if clip {
        let _ = write!(
            graphics,
            "q {box_x:.4} {box_y:.4} {box_w:.4} {box_h:.4} re W n {draw_w:.4} 0 0 {draw_h:.4} {dx:.4} {dy:.4} cm /Im1 Do Q "
        );
    } else {
        let _ = write!(
            graphics,
            "q {draw_w:.4} 0 0 {draw_h:.4} {dx:.4} {dy:.4} cm /Im1 Do Q "
        );
    }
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
