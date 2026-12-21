//! Fine-grained post-signature PDF modification detection (structural revision diffing
//! and optional `hayro`-backed per-page RGBA visual pixel diffing).

use crate::{
    verification::{
        extract_doc_mdp_permission, extract_field_lock, footer_xref, load_with_password, range,
        signature_values, LaterRevisionKind, VerificationError,
    },
    DocMdpPermission, PdfFieldLock, MAX_SIGNATURE_BYTES,
};
use lopdf::{Document, Object, ObjectId};
use secrecy::SecretString;
use std::collections::{BTreeMap, BTreeSet};

const MAX_REVISIONS: usize = 32;
const MAX_SIGNATURES: usize = 32;

/// Classification of one post-signature change detected between a signature's signed
/// revision and the final PDF revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PdfModificationKind {
    /// A form field value (`/V`) was filled in after signing.
    FormFieldFilled,
    /// A new annotation was appended to a page's `/Annots` array.
    AnnotationAdded,
    /// An existing annotation dictionary was modified.
    AnnotationModified,
    /// An existing annotation was removed from a page's `/Annots` array.
    AnnotationRemoved,
    /// A new page was added to the document's page tree.
    PageAdded,
    /// An existing page was removed from the document's page tree.
    PageRemoved,
    /// An existing page dictionary or its content/resource stream was modified.
    PageModified,
    /// Another pre-existing PDF object was modified in a later revision.
    ObjectModified,
    /// A structural modification strongly indicative of a PDF Shadow Attack (e.g.
    /// replacing `/Root`, rewriting a signed signature dictionary, or altering page content).
    ShadowAttackSuspected,
    /// A post-signature change violates the signature's `/DocMDP` certification level.
    DocMdpViolation,
    /// A post-signature change violates the signature's `/FieldMDP` / `/SigFieldLock` policy.
    FieldMdpViolation,
}

/// One structured post-signature modification entry.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfModificationEntry {
    /// Category of the detected post-signature modification.
    pub kind: PdfModificationKind,
    /// Indirect PDF object ID involved, when applicable.
    pub object_id: Option<(u32, u16)>,
    /// One-based page number affected, when applicable.
    pub page: Option<u32>,
    /// Human-readable technical summary of the change (no document content or secrets).
    pub detail: String,
}

/// Per-page pixel difference between a signature's signed revision and the final PDF
/// (populated by [`analyze_visual_modifications`] when the `visual-diff` feature is enabled).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfVisualPageDiff {
    /// One-based page number compared.
    pub page: u32,
    /// Rendered image width in pixels.
    pub width: u32,
    /// Rendered image height in pixels.
    pub height: u32,
    /// Number of pixels whose RGB/alpha values changed between revisions.
    pub changed_pixels: usize,
    /// Total number of pixels in the rendered page bitmap.
    pub total_pixels: usize,
    /// Pixel bounding box `[min_x, min_y, max_x, max_y]` encompassing all changed pixels,
    /// or `None` when `changed_pixels == 0`.
    pub bounding_box: Option<[u32; 4]>,
}

/// Complete post-signature modification report for one signature in a PDF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfModificationReport {
    /// Zero-based index of the signature (matching [`crate::verify`] output order).
    pub signature_index: usize,
    /// True when bytes other than trailing whitespace follow this signature's revision.
    pub later_revision: bool,
    /// Coarse summary classification matching [`crate::PdfSignatureCheck::later_revision_kind`].
    pub later_revision_kind: LaterRevisionKind,
    /// Fine-grained structural changes observed between the signed revision and final PDF.
    pub entries: Vec<PdfModificationEntry>,
    /// Per-page pixel diffs (populated only by [`analyze_visual_modifications`]).
    pub visual_diffs: Vec<PdfVisualPageDiff>,
}

/// Analyze structural post-signature modifications for every signature in a PDF.
pub fn analyze_modifications(pdf: &[u8]) -> Result<Vec<PdfModificationReport>, VerificationError> {
    analyze_modifications_with_password(pdf, None)
}

/// Password-aware variant of [`analyze_modifications`].
pub fn analyze_modifications_with_password(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Vec<PdfModificationReport>, VerificationError> {
    analyze_inner(pdf, password, false)
}

/// Analyze both structural modifications and per-page rendered RGBA visual differences
/// (using `hayro`) between each signature's signed revision and the final PDF.
#[cfg(feature = "visual-diff")]
pub fn analyze_visual_modifications(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Vec<PdfModificationReport>, VerificationError> {
    analyze_inner(pdf, password, true)
}

fn analyze_inner(
    pdf: &[u8],
    password: Option<&SecretString>,
    include_visual: bool,
) -> Result<Vec<PdfModificationReport>, VerificationError> {
    if pdf.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let final_document = load_with_password(pdf, password)?;
    let checks = crate::verification::verify_with_password(pdf, password)?;
    let mut reports = Vec::with_capacity(checks.len());
    let mut seen = BTreeSet::new();
    let mut revisions = 0usize;
    let mut sig_index = 0usize;

    for marker in pdf
        .windows(5)
        .enumerate()
        .rev()
        .filter_map(|(i, v)| (v == b"%%EOF").then_some(i))
    {
        let Some(xref) = footer_xref(&pdf[..marker]) else {
            continue;
        };
        revisions += 1;
        if revisions > MAX_REVISIONS {
            return Err(VerificationError::Unsupported);
        }
        let end = marker + 5;
        let revision = &pdf[..end];
        let historical;
        let document = if pdf[end..].trim_ascii().is_empty() {
            &final_document
        } else {
            historical = match load_with_password(revision, password) {
                Ok(doc) if doc.xref_start == xref => doc,
                _ => continue,
            };
            &historical
        };

        for field in signature_values(document)? {
            let signature = document
                .dereference(field)
                .and_then(|(_, data)| data.as_dict())
                .map_err(|_| VerificationError::Invalid)?;
            let id = field.as_reference().ok();
            let byte_range = range(signature).ok();
            if let Some(id) = id {
                if !seen.insert((id, byte_range)) {
                    continue;
                }
            }
            if sig_index >= MAX_SIGNATURES {
                return Err(VerificationError::Unsupported);
            }
            let check = checks.get(sig_index);
            let later_revision = check.is_some_and(|c| c.later_revision);
            let later_revision_kind =
                check.map_or(LaterRevisionKind::None, |c| c.later_revision_kind);

            let mut entries = Vec::new();
            #[allow(unused_mut)]
            let mut visual_diffs = Vec::new();

            if let (Some(sig_id), Some([_, _, size])) = (id, byte_range) {
                if size < pdf.len() && !pdf[size..].trim_ascii().is_empty() {
                    if let Some(signed_bytes) = pdf.get(..size) {
                        if let Ok(signed_doc) = load_with_password(signed_bytes, password) {
                            let doc_mdp = extract_doc_mdp_permission(&signed_doc, signature);
                            let field_lock = extract_field_lock(&signed_doc, signature);
                            diff_documents(
                                &signed_doc,
                                &final_document,
                                sig_id,
                                doc_mdp,
                                field_lock.as_ref(),
                                &mut entries,
                            );
                            #[cfg(feature = "visual-diff")]
                            if include_visual {
                                if let Ok(diffs) = compute_visual_diffs(signed_bytes, pdf, password)
                                {
                                    visual_diffs = diffs;
                                }
                            }
                            #[cfg(not(feature = "visual-diff"))]
                            let _ = include_visual;
                        }
                    }
                }
            }

            reports.push(PdfModificationReport {
                signature_index: sig_index,
                later_revision,
                later_revision_kind,
                entries,
                visual_diffs,
            });
            sig_index += 1;
        }
    }
    if revisions == 0 {
        return Err(VerificationError::Invalid);
    }
    Ok(reports)
}

fn diff_documents(
    signed_doc: &Document,
    final_doc: &Document,
    sig_id: ObjectId,
    doc_mdp: Option<DocMdpPermission>,
    field_lock: Option<&PdfFieldLock>,
    entries: &mut Vec<PdfModificationEntry>,
) {
    let signed_root = signed_doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .ok();
    let final_root = final_doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .ok();
    if signed_root != final_root {
        entries.push(PdfModificationEntry {
            kind: PdfModificationKind::ShadowAttackSuspected,
            object_id: final_root,
            page: None,
            detail: "Trailer /Root object reference changed after signing".to_owned(),
        });
    }

    let signed_pages = signed_doc.get_pages();
    let final_pages = final_doc.get_pages();
    let signed_page_by_id: BTreeMap<ObjectId, u32> =
        signed_pages.iter().map(|(&n, &id)| (id, n)).collect();
    let signed_page_ids: BTreeSet<ObjectId> = signed_pages.values().copied().collect();
    let final_page_ids: BTreeSet<ObjectId> = final_pages.values().copied().collect();

    for (&page_num, &page_id) in &final_pages {
        if !signed_page_ids.contains(&page_id) {
            entries.push(PdfModificationEntry {
                kind: PdfModificationKind::PageAdded,
                object_id: Some(page_id),
                page: Some(page_num),
                detail: format!("Page {page_num} added after signing"),
            });
            if doc_mdp.is_some() {
                entries.push(PdfModificationEntry {
                    kind: PdfModificationKind::DocMdpViolation,
                    object_id: Some(page_id),
                    page: Some(page_num),
                    detail: "Page insertion is forbidden on certified PDFs".to_owned(),
                });
            }
        }
    }
    for (&page_num, &page_id) in &signed_pages {
        if !final_page_ids.contains(&page_id) {
            entries.push(PdfModificationEntry {
                kind: PdfModificationKind::PageRemoved,
                object_id: Some(page_id),
                page: Some(page_num),
                detail: format!("Page {page_num} removed after signing"),
            });
            if doc_mdp.is_some() {
                entries.push(PdfModificationEntry {
                    kind: PdfModificationKind::DocMdpViolation,
                    object_id: Some(page_id),
                    page: Some(page_num),
                    detail: "Page removal is forbidden on certified PDFs".to_owned(),
                });
            }
        }
    }

    // Collect page content & resource object IDs to detect shadow content rewrites.
    let mut page_content_ids: BTreeMap<ObjectId, u32> = BTreeMap::new();
    for (&page_num, &page_id) in &signed_pages {
        if let Ok(page_dict) = signed_doc.get_dictionary(page_id) {
            if let Ok(contents) = page_dict.get(b"Contents") {
                match contents {
                    Object::Reference(cid) => {
                        page_content_ids.insert(*cid, page_num);
                    }
                    Object::Array(arr) => {
                        for item in arr {
                            if let Ok(cid) = item.as_reference() {
                                page_content_ids.insert(cid, page_num);
                            }
                        }
                    }
                    _ => {}
                }
            }
            if let Ok(res_id) = page_dict.get(b"Resources").and_then(Object::as_reference) {
                page_content_ids.insert(res_id, page_num);
            }
        }
    }

    // Track page-level annotation additions/removals.
    let mut known_annot_ids: BTreeMap<ObjectId, u32> = BTreeMap::new();
    for (&page_num, &page_id) in &signed_pages {
        let old_annots = page_annot_refs(signed_doc, page_id);
        for &aid in &old_annots {
            known_annot_ids.insert(aid, page_num);
        }
        if !final_page_ids.contains(&page_id) {
            continue;
        }
        let new_annots = page_annot_refs(final_doc, page_id);
        for &aid in &new_annots {
            if !old_annots.contains(&aid) {
                let is_sig_widget = final_doc.get_dictionary(aid).ok().is_some_and(|d| {
                    d.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Widget")
                        && d.get(b"FT").and_then(Object::as_name).ok() == Some(b"Sig")
                });
                entries.push(PdfModificationEntry {
                    kind: PdfModificationKind::AnnotationAdded,
                    object_id: Some(aid),
                    page: Some(page_num),
                    detail: if is_sig_widget {
                        format!("Signature widget annotation added on page {page_num}")
                    } else {
                        format!("Non-signature annotation added on page {page_num}")
                    },
                });
                if !is_sig_widget
                    && matches!(
                        doc_mdp,
                        Some(DocMdpPermission::NoChanges | DocMdpPermission::FormFillAndSign)
                    )
                {
                    entries.push(PdfModificationEntry {
                        kind: PdfModificationKind::DocMdpViolation,
                        object_id: Some(aid),
                        page: Some(page_num),
                        detail: "Non-signature annotation violates DocMDP /P 1 or /P 2".to_owned(),
                    });
                }
            }
        }
        for &aid in &old_annots {
            if !new_annots.contains(&aid) {
                entries.push(PdfModificationEntry {
                    kind: PdfModificationKind::AnnotationRemoved,
                    object_id: Some(aid),
                    page: Some(page_num),
                    detail: format!("Annotation removed from page {page_num}"),
                });
            }
        }
    }

    let signed_acroform_id = signed_doc
        .catalog()
        .ok()
        .and_then(|c| c.get(b"AcroForm").ok())
        .and_then(|o| o.as_reference().ok());
    let signed_dss_id = signed_doc
        .catalog()
        .ok()
        .and_then(|c| c.get(b"DSS").ok())
        .and_then(|o| o.as_reference().ok());

    for (&obj_id, final_obj) in &final_doc.objects {
        let Some(old_obj) = signed_doc.objects.get(&obj_id) else {
            continue;
        };
        if old_obj == final_obj {
            continue;
        }
        if obj_id == sig_id {
            entries.push(PdfModificationEntry {
                kind: PdfModificationKind::ShadowAttackSuspected,
                object_id: Some(obj_id),
                page: None,
                detail: "Signed /Sig dictionary was rewritten in a later revision".to_owned(),
            });
            continue;
        }
        if Some(obj_id) == signed_root
            || Some(obj_id) == signed_acroform_id
            || Some(obj_id) == signed_dss_id
        {
            continue;
        }
        if let Some(&page_num) = page_content_ids.get(&obj_id) {
            entries.push(PdfModificationEntry {
                kind: PdfModificationKind::ShadowAttackSuspected,
                object_id: Some(obj_id),
                page: Some(page_num),
                detail: format!(
                    "Page {page_num} content or resources stream modified after signing"
                ),
            });
            continue;
        }
        if let Some(&page_num) = signed_page_by_id.get(&obj_id) {
            // Check whether keys other than /Annots changed on the Page dict.
            if let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) {
                let non_annot_changed = old_d
                    .iter()
                    .any(|(k, v)| k.as_slice() != b"Annots" && new_d.get(k).ok() != Some(v))
                    || new_d
                        .iter()
                        .any(|(k, v)| k.as_slice() != b"Annots" && old_d.get(k).ok() != Some(v));
                if non_annot_changed {
                    entries.push(PdfModificationEntry {
                        kind: PdfModificationKind::PageModified,
                        object_id: Some(obj_id),
                        page: Some(page_num),
                        detail: format!("Page {page_num} dictionary modified beyond /Annots"),
                    });
                }
            }
            continue;
        }
        if let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) {
            let is_form_field = old_d.has(b"FT") || old_d.has(b"T");
            if is_form_field && old_d.get(b"V").ok() != new_d.get(b"V").ok() {
                let field_name = old_d
                    .get(b"T")
                    .ok()
                    .and_then(|t| signed_doc.dereference(t).ok())
                    .and_then(|(_, v)| lopdf::decode_text_string(v).ok())
                    .unwrap_or_else(|| "<unnamed>".to_owned());
                let page_num = known_annot_ids.get(&obj_id).copied();
                entries.push(PdfModificationEntry {
                    kind: PdfModificationKind::FormFieldFilled,
                    object_id: Some(obj_id),
                    page: page_num,
                    detail: format!("Form field '{field_name}' value modified"),
                });
                if doc_mdp == Some(DocMdpPermission::NoChanges) {
                    entries.push(PdfModificationEntry {
                        kind: PdfModificationKind::DocMdpViolation,
                        object_id: Some(obj_id),
                        page: page_num,
                        detail: format!("Field '{field_name}' modified under DocMDP /P 1"),
                    });
                }
                if let Some(lock) = field_lock {
                    let locked = match lock {
                        PdfFieldLock::All => true,
                        PdfFieldLock::Include(names) => names.iter().any(|n| n == &field_name),
                        PdfFieldLock::Exclude(names) => !names.iter().any(|n| n == &field_name),
                    };
                    if locked {
                        entries.push(PdfModificationEntry {
                            kind: PdfModificationKind::FieldMdpViolation,
                            object_id: Some(obj_id),
                            page: page_num,
                            detail: format!("Field '{field_name}' modified despite FieldMDP lock"),
                        });
                    }
                }
                continue;
            }
        }
        if let Some(&page_num) = known_annot_ids.get(&obj_id) {
            entries.push(PdfModificationEntry {
                kind: PdfModificationKind::AnnotationModified,
                object_id: Some(obj_id),
                page: Some(page_num),
                detail: format!("Existing annotation modified on page {page_num}"),
            });
            continue;
        }
        entries.push(PdfModificationEntry {
            kind: PdfModificationKind::ObjectModified,
            object_id: Some(obj_id),
            page: None,
            detail: format!("Pre-existing object {} {} modified", obj_id.0, obj_id.1),
        });
    }
}

fn page_annot_refs(doc: &Document, page_id: ObjectId) -> Vec<ObjectId> {
    let Ok(page) = doc.get_dictionary(page_id) else {
        return Vec::new();
    };
    let Ok(annots_obj) = page.get(b"Annots") else {
        return Vec::new();
    };
    let Ok((_, Object::Array(annots))) = doc.dereference(annots_obj) else {
        return Vec::new();
    };
    annots
        .iter()
        .filter_map(|o| o.as_reference().ok())
        .collect()
}

#[cfg(feature = "visual-diff")]
fn compute_visual_diffs(
    signed_bytes: &[u8],
    final_bytes: &[u8],
    password: Option<&SecretString>,
) -> Result<Vec<PdfVisualPageDiff>, VerificationError> {
    use hayro::{
        hayro_interpret::InterpreterSettings, hayro_syntax::Pdf,
        vello_cpu::color::palette::css::WHITE, PixmapSettings, RenderCache, RenderSettings,
    };
    use secrecy::ExposeSecret;

    let open = |bytes: &[u8]| -> Result<Pdf, VerificationError> {
        match password {
            Some(pw) => Pdf::new_with_password(bytes.to_vec(), pw.expose_secret())
                .map_err(|_| VerificationError::Unsupported),
            None => Pdf::new(bytes.to_vec()).map_err(|_| VerificationError::Invalid),
        }
    };

    let signed_pdf = open(signed_bytes)?;
    let final_pdf = open(final_bytes)?;
    let signed_pages = signed_pdf.pages();
    let final_pages = final_pdf.pages();
    let shared_count = signed_pages.len().min(final_pages.len());

    let mut diffs = Vec::with_capacity(shared_count);
    let max_dim = 800.0_f32;
    for idx in 0..shared_count {
        let p1 = &signed_pages[idx];
        let p2 = &final_pages[idx];
        let (w1, h1) = p1.render_dimensions();
        let scale = (max_dim / w1.max(h1).max(max_dim)).clamp(0.25, 1.0);
        let pixmap_settings = PixmapSettings {
            x_scale: scale,
            y_scale: scale,
            bg_color: WHITE,
        };
        let img1 = hayro::render(
            p1,
            &RenderCache::new(),
            &InterpreterSettings::default(),
            &RenderSettings::default(),
            &pixmap_settings,
        );
        let img2 = hayro::render(
            p2,
            &RenderCache::new(),
            &InterpreterSettings::default(),
            &RenderSettings::default(),
            &pixmap_settings,
        );
        let width = u32::from(img1.width());
        let height = u32::from(img1.height());
        let total_pixels = (width as usize) * (height as usize);
        let b1 = img1.data_as_u8_slice();
        let b2 = img2.data_as_u8_slice();

        let mut changed_pixels = 0usize;
        let mut min_x = u32::MAX;
        let mut min_y = u32::MAX;
        let mut max_x = 0u32;
        let mut max_y = 0u32;

        if img1.width() != img2.width() || img1.height() != img2.height() || b1.len() != b2.len() {
            changed_pixels = total_pixels;
            if width > 0 && height > 0 {
                min_x = 0;
                min_y = 0;
                max_x = width - 1;
                max_y = height - 1;
            }
        } else {
            for (pix_idx, (c1, c2)) in b1
                .as_chunks::<4>()
                .0
                .iter()
                .zip(b2.as_chunks::<4>().0.iter())
                .enumerate()
            {
                if c1 != c2 {
                    changed_pixels += 1;
                    let x = (pix_idx as u32) % width;
                    let y = (pix_idx as u32) / width;
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);
                }
            }
        }

        let bounding_box = (changed_pixels > 0).then_some([min_x, min_y, max_x, max_y]);
        diffs.push(PdfVisualPageDiff {
            page: (idx + 1) as u32,
            width,
            height,
            changed_pixels,
            total_pixels,
            bounding_box,
        });
    }
    Ok(diffs)
}
