use crate::{
    external::resolve_reserved_bytes, font::LoadedTrueTypeFont, pdfa::inspect_pdfa_document,
    PadesError, PageTarget, PdfFieldLock, PdfOptions, SignaturePlacement, MAX_CONTENT_BYTES,
};
use firmica_signing::format::MAX_APPEARANCE_PLACEMENTS;
use lopdf::{
    encryption::{EncryptionState, Permissions},
    Dictionary, Document, LoadOptions, Object, ObjectId,
};
use secrecy::{ExposeSecret, SecretString};
use std::collections::{BTreeMap, BTreeSet};

const DEFAULT_APPEND_MEDIA_BOX: [f32; 4] = [0.0, 0.0, 595.0, 842.0];

/// Resolved target for filling an existing empty `/FT /Sig` AcroForm field.
#[derive(Clone, Debug)]
pub(super) struct ExistingSignatureField {
    /// Indirect object ID of the `/FT /Sig` field dictionary.
    pub(super) field_id: ObjectId,
    /// Indirect object ID of the `/Subtype /Widget` annotation (equals `field_id` when merged).
    pub(super) widget_id: ObjectId,
    /// One-based page number hosting the widget annotation.
    pub(super) page_number: u32,
    /// Page dictionary object ID hosting the widget annotation.
    pub(super) page_id: ObjectId,
    /// Widget `/Rect` in page user-space coordinates (`[x0, y0, x1, y1]`).
    pub(super) rect: [f32; 4],
    /// Fully qualified AcroForm field name (`Parent.Child`) per ISO 32000-1 §12.7.3.2.
    pub(super) qualified_name: String,
    /// Pre-configured `/Lock` dictionary attached to this empty field, if any.
    pub(super) existing_lock: Option<PdfFieldLock>,
}

/// Validate the PDF and appearance without accessing a private key.
///
/// Uses strict parsing, a 16-MiB per-structural-stream decompression limit and
/// rejects more than 100,000 loaded objects. These are parser limits, not a
/// process memory/CPU sandbox. No streams containing page graphics are decoded.
pub fn preflight(pdf: &[u8], options: &PdfOptions) -> Result<(), PadesError> {
    parse_with_password(pdf, options, None).map(|_| ())
}

/// Password-aware variant of [`preflight`] supporting user- or owner-password encrypted PDFs.
pub fn preflight_with_password(
    pdf: &[u8],
    options: &PdfOptions,
    password: Option<&SecretString>,
) -> Result<(), PadesError> {
    parse_with_password(pdf, options, password).map(|_| ())
}

/// Resolve `options.deferred_pages` (AutoFirma `signaturePage=-1` / `append` / `signaturePages`)
/// and placeholder `signatureField` placements into concrete 1-based page placements
/// using the PDF's structure.
pub fn resolve_pages(pdf: &[u8], options: &mut PdfOptions) -> Result<(), PadesError> {
    resolve_pages_with_password(pdf, options, None)
}

/// Password-aware variant of [`resolve_pages`].
pub fn resolve_pages_with_password(
    pdf: &[u8],
    options: &mut PdfOptions,
    password: Option<&SecretString>,
) -> Result<(), PadesError> {
    let has_field_placeholder = options.signature_field.is_some()
        && options.appearance.as_ref().is_some_and(|a| {
            a.placements.len() == 1 && a.placements[0].rectangle == [0.0, 0.0, 0.0, 0.0]
        });
    if options.deferred_pages.is_empty() && !has_field_placeholder {
        return Ok(());
    }
    let doc = parse_with_password(pdf, options, password)?;
    let pages = doc.get_pages();
    if has_field_placeholder {
        let field_name = options
            .signature_field
            .as_deref()
            .ok_or(PadesError::InvalidAppearance)?;
        let field = find_signature_field(&doc, &pages, field_name)?;
        if field.rect[2] <= field.rect[0] || field.rect[3] <= field.rect[1] {
            return Err(PadesError::InvalidAppearance);
        }
        let appearance = options
            .appearance
            .as_mut()
            .ok_or(PadesError::InvalidAppearance)?;
        appearance.placements = vec![SignaturePlacement {
            page: field.page_number,
            rectangle: field.rect,
        }];
        return Ok(());
    }
    let appearance = options
        .appearance
        .as_mut()
        .ok_or(PadesError::InvalidAppearance)?;
    let (resolved, appended) = resolve_placements(&pages, appearance, &options.deferred_pages)?;
    appearance.placements = resolved;
    options.append_page = options.append_page || appended;
    options.deferred_pages.clear();
    Ok(())
}

pub(super) fn resolve_placements(
    pages: &BTreeMap<u32, ObjectId>,
    appearance: &crate::Appearance,
    deferred: &[PageTarget],
) -> Result<(Vec<SignaturePlacement>, bool), PadesError> {
    if deferred.is_empty() {
        return Ok((appearance.placements.clone(), false));
    }
    let [template] = appearance.placements.as_slice() else {
        return Err(PadesError::InvalidAppearance);
    };
    let page_numbers: Vec<u32> = pages.keys().copied().collect();
    if page_numbers.is_empty() {
        return Err(PadesError::InvalidPdf);
    }
    let count = page_numbers.len();
    let max_page = *page_numbers.last().unwrap();
    let mut seen = BTreeSet::new();
    let mut resolved = Vec::new();
    let mut appended = false;
    let mut push_page = |page: u32, is_append: bool| -> Result<(), PadesError> {
        if !is_append && !pages.contains_key(&page) {
            return Err(PadesError::InvalidAppearance);
        }
        if seen.insert(page) {
            if resolved.len() >= MAX_APPEARANCE_PLACEMENTS {
                return Err(PadesError::InvalidAppearance);
            }
            resolved.push(SignaturePlacement {
                page,
                rectangle: template.rectangle,
            });
        }
        Ok(())
    };
    for &target in deferred {
        match target {
            PageTarget::Page(page) => push_page(page, false)?,
            PageTarget::FromEnd(offset) => {
                if offset == 0 {
                    return Err(PadesError::InvalidAppearance);
                }
                let index = count
                    .checked_sub(offset as usize)
                    .ok_or(PadesError::InvalidAppearance)?;
                push_page(page_numbers[index], false)?;
            }
            PageTarget::Range(start, end) => {
                if start == 0 || start > end {
                    return Err(PadesError::InvalidAppearance);
                }
                let total = usize::try_from(end - start)
                    .ok()
                    .and_then(|diff| diff.checked_add(1))
                    .ok_or(PadesError::InvalidAppearance)?;
                if total > MAX_APPEARANCE_PLACEMENTS {
                    return Err(PadesError::InvalidAppearance);
                }
                for page in start..=end {
                    push_page(page, false)?;
                }
            }
            PageTarget::All => {
                if count > MAX_APPEARANCE_PLACEMENTS {
                    return Err(PadesError::InvalidAppearance);
                }
                for &page in &page_numbers {
                    push_page(page, false)?;
                }
            }
            PageTarget::Append => {
                let next = max_page.checked_add(1).ok_or(PadesError::InvalidPdf)?;
                appended = true;
                push_page(next, true)?;
            }
        }
    }
    if resolved.is_empty() {
        return Err(PadesError::InvalidAppearance);
    }
    Ok((resolved, appended))
}

pub(super) fn appended_page_media_box(
    doc: &Document,
    pages: &BTreeMap<u32, ObjectId>,
) -> Result<[f32; 4], PadesError> {
    if let Some(&last_page_id) = pages.values().next_back() {
        if let Some(media) = resolve_box(doc, last_page_id, b"MediaBox")? {
            return Ok(media);
        }
    }
    Ok(DEFAULT_APPEND_MEDIA_BOX)
}

/// Load and decrypt (when `password` is provided) a PDF strictly within size/object limits.
pub(crate) fn load_pdf_document(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Document, PadesError> {
    load_pdf_document_with_limit(pdf, password, MAX_CONTENT_BYTES)
}

pub(crate) fn load_pdf_document_with_limit(
    pdf: &[u8],
    password: Option<&SecretString>,
    max_len: usize,
) -> Result<Document, PadesError> {
    if pdf.len() > max_len {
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
            password: password.map(|pw| pw.expose_secret().to_owned()),
            ..Default::default()
        },
    )
    .map_err(|err| match err {
        lopdf::Error::InvalidPassword | lopdf::Error::Decryption(_) => PadesError::UnsupportedPdf,
        _ => PadesError::InvalidPdf,
    })?;
    if doc.objects.len() > 100_000 {
        return Err(PadesError::InputTooLarge);
    }
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(PadesError::UnsupportedPdf);
    }
    Ok(doc)
}

/// Check whether `password` authenticates as the PDF's owner password, which lifts user
/// permission restrictions such as `!Permissions::FILLABLE` per ISO 32000-1 §7.6.3.2.
pub(crate) fn is_owner_password_authenticated(
    doc: &Document,
    state: &EncryptionState,
    password: &SecretString,
) -> bool {
    let Ok(encrypt_dict) = state.encode() else {
        return false;
    };
    let mut stub = Document::new();
    let enc_id = stub.add_object(encrypt_dict);
    stub.trailer.set(b"Encrypt", Object::Reference(enc_id));
    if let Ok(id_obj) = doc.trailer.get(b"ID") {
        stub.trailer.set(b"ID", id_obj.clone());
    }
    stub.authenticate_owner_password(password.expose_secret())
        .is_ok()
}

/// Parse a PDF strictly for appending an LTV `/DocTimeStamp` incremental revision.
///
/// Unlike [`parse`], this does not reject certified `/DocMDP /P 1` or `/Lock /All`
/// PDFs, because ISO 32000-2 §12.8.5 and ETSI EN 319 142-1 explicitly permit
/// appending document timestamps and `/DSS` updates without invalidating prior locks.
pub(super) fn parse_for_timestamp_with_password(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Document, PadesError> {
    let doc = load_pdf_document(pdf, password)?;
    if let Some(state) = doc.encryption_state.as_ref() {
        let is_owner = password.is_some_and(|pw| is_owner_password_authenticated(&doc, state, pw));
        if state.encrypt_object_id().is_none()
            || (!is_owner && !state.permissions().contains(Permissions::FILLABLE))
        {
            return Err(PadesError::UnsupportedPdf);
        }
    }
    if !matches!(
        doc.version.as_str(),
        "1.3" | "1.4" | "1.5" | "1.6" | "1.7" | "2.0"
    ) {
        return Err(PadesError::InvalidPdf);
    }
    let catalog = doc.catalog()?;
    if dictionary_value(&doc, catalog, b"AcroForm")?.has(b"XFA") {
        return Err(PadesError::UnsupportedPdf);
    }
    if doc.get_pages().is_empty() {
        return Err(PadesError::InvalidPdf);
    }
    Ok(doc)
}

pub(super) fn parse_with_password(
    pdf: &[u8],
    options: &PdfOptions,
    password: Option<&SecretString>,
) -> Result<Document, PadesError> {
    parse_with_password_and_font(pdf, options, password).map(|(doc, _)| doc)
}

pub(super) fn parse_with_password_and_font(
    pdf: &[u8],
    options: &PdfOptions,
    password: Option<&SecretString>,
) -> Result<(Document, Option<LoadedTrueTypeFont>), PadesError> {
    let doc = load_pdf_document(pdf, password)?;
    if let Some(state) = doc.encryption_state.as_ref() {
        let is_owner = password.is_some_and(|pw| is_owner_password_authenticated(&doc, state, pw));
        if state.encrypt_object_id().is_none()
            || (!is_owner && !state.permissions().contains(Permissions::FILLABLE))
        {
            return Err(PadesError::UnsupportedPdf);
        }
    }
    if !matches!(
        doc.version.as_str(),
        "1.3" | "1.4" | "1.5" | "1.6" | "1.7" | "2.0"
    ) {
        return Err(PadesError::InvalidPdf);
    }
    let catalog = doc.catalog()?;
    if dictionary_value(&doc, catalog, b"AcroForm")?.has(b"XFA") {
        return Err(PadesError::UnsupportedPdf);
    }
    let doc_mdp_level = inspect_perms(&doc, catalog)?;
    if options.certification_level.is_some()
        && (doc_mdp_level.is_some() || has_existing_signature_value(&doc, catalog)?)
    {
        // ISO 32000-2 §12.8.2.2.1: a certification signature must be the first signature.
        return Err(PadesError::UnsupportedPdf);
    }
    let pages = doc.get_pages();
    if pages.is_empty() {
        return Err(PadesError::InvalidPdf);
    }
    let mut target_field_names: Vec<String> = Vec::new();
    if let Some(field_name) = &options.signature_field {
        target_field_names.push(field_name.clone());
        if let Ok(resolved) = find_signature_field(&doc, &pages, field_name) {
            if resolved.qualified_name != *field_name {
                target_field_names.push(resolved.qualified_name);
            }
        }
    }
    let target_refs: Vec<&str> = target_field_names.iter().map(String::as_str).collect();
    inspect_objects(&doc, doc_mdp_level, &target_refs)?;
    for value in [
        &options.signer_name,
        &options.prop_build_app,
        &options.reason,
        &options.location,
        &options.contact_info,
    ]
    .into_iter()
    .flatten()
    {
        if !firmica_signing::format::is_valid_pdf_metadata(value) {
            return Err(PadesError::InvalidAppearance);
        }
    }
    if options.commitments.len() > 8 || options.commitments.iter().any(|c| !c.is_valid()) {
        return Err(PadesError::InvalidAppearance);
    }
    if let Some(place) = &options.production_place {
        if !place.is_valid() {
            return Err(PadesError::InvalidAppearance);
        }
    }
    if let Some(store) = &options.policy_store {
        if !firmica_signing::format::is_valid_oid(&store.sp_doc_spec_oid)
            || (store.policy_document.is_none() && store.local_uri.is_none())
        {
            return Err(PadesError::InvalidAppearance);
        }
    }
    if let Some(reserved) = options.reserved_contents_bytes {
        resolve_reserved_bytes(Some(reserved), reserved)?;
    }
    if let Some(field_name) = &options.signature_field {
        if !firmica_signing::format::is_valid_pdf_metadata(field_name) {
            return Err(PadesError::InvalidAppearance);
        }
        if options.append_page || !options.deferred_pages.is_empty() {
            return Err(PadesError::InvalidAppearance);
        }
    }
    if let Some(policy) = &options.policy {
        if !policy.is_valid() || policy.oid().is_none() {
            return Err(PadesError::InvalidAppearance);
        }
    }
    if options.claimed_roles.len() > firmica_signing::format::MAX_CLAIMED_ROLES
        || options
            .claimed_roles
            .iter()
            .any(|role| !firmica_signing::format::is_valid_claimed_role(role))
    {
        return Err(PadesError::InvalidAppearance);
    }
    if !options.deferred_pages.is_empty() && options.appearance.is_none() {
        return Err(PadesError::InvalidAppearance);
    }
    let mut loaded_ttf: Option<LoadedTrueTypeFont> = None;
    if let Some(appearance) = &options.appearance {
        if let Some(font_data) = &appearance.embedded_font {
            if !appearance.text.trim().is_empty() {
                loaded_ttf = Some(LoadedTrueTypeFont::parse_for_text(
                    font_data,
                    &appearance.text,
                )?);
            } else if !font_data.is_valid() {
                return Err(PadesError::InvalidAppearance);
            }
        }
        // PDF/A (ISO 19005) mandates that every font used in visible appearance text is embedded.
        if inspect_pdfa_document(&doc).is_some()
            && !appearance.text.trim().is_empty()
            && appearance.embedded_font.is_none()
        {
            return Err(PadesError::InvalidAppearance);
        }
    }

    let mut will_append = options.append_page;
    let mut placement_count = 0usize;
    if let Some(field_name) = &options.signature_field {
        let field = find_signature_field(&doc, &pages, field_name)?;
        if let Some(appearance) = &options.appearance {
            if !crate::appearance::valid(appearance) {
                return Err(PadesError::InvalidAppearance);
            }
            if appearance.placements.len() != 1 {
                return Err(PadesError::InvalidAppearance);
            }
            let rect = if appearance.placements[0].rectangle == [0.0, 0.0, 0.0, 0.0] {
                field.rect
            } else {
                appearance.placements[0].rectangle
            };
            validate_rect_in_page(&doc, field.page_id, rect)?;
            placement_count = 1;
        }
    } else if let Some(appearance) = &options.appearance {
        if !crate::appearance::valid(appearance) {
            return Err(PadesError::InvalidAppearance);
        }
        let (placements, appended) =
            resolve_placements(&pages, appearance, &options.deferred_pages)?;
        will_append = will_append || appended;
        placement_count = placements.len();
        let append_page_num = pages
            .keys()
            .next_back()
            .copied()
            .and_then(|n| n.checked_add(1));
        let mut media_boxes = BTreeMap::new();
        for placement in &placements {
            let [x0, y0, x1, y1] = placement.rectangle;
            if ![x0, y0, x1, y1].iter().all(|v| v.is_finite())
                || x1 <= x0
                || y1 <= y0
                || !(x1 - x0).is_finite()
                || !(y1 - y0).is_finite()
            {
                return Err(PadesError::InvalidAppearance);
            }
            let [mx0, my0, mx1, my1] = if will_append && Some(placement.page) == append_page_num {
                appended_page_media_box(&doc, &pages)?
            } else {
                let page = *pages
                    .get(&placement.page)
                    .ok_or(PadesError::InvalidAppearance)?;
                if let Some(&cached) = media_boxes.get(&page) {
                    cached
                } else {
                    let resolved =
                        resolve_box(&doc, page, b"MediaBox")?.ok_or(PadesError::InvalidPdf)?;
                    media_boxes.insert(page, resolved);
                    resolved
                }
            };
            if x0 < mx0 || y0 < my0 || x1 > mx1 || y1 > my1 {
                return Err(PadesError::InvalidAppearance);
            }
        }
    } else if will_append {
        return Err(PadesError::InvalidAppearance);
    }

    if let Some(level) = doc_mdp_level {
        if options.allow_certified == Some(false) {
            return Err(PadesError::UnsupportedPdf);
        }
        // Certified PDFs never permit page insertion, and /P 2 forbids extra stamp annotations.
        if will_append || (level == 2 && placement_count > 1) {
            return Err(PadesError::UnsupportedPdf);
        }
    }

    Ok((doc, loaded_ttf))
}

pub(crate) fn validate_rect_in_page(
    doc: &Document,
    page: ObjectId,
    rectangle: [f32; 4],
) -> Result<(), PadesError> {
    let [x0, y0, x1, y1] = rectangle;
    if ![x0, y0, x1, y1].iter().all(|v| v.is_finite())
        || x1 <= x0
        || y1 <= y0
        || !(x1 - x0).is_finite()
        || !(y1 - y0).is_finite()
    {
        return Err(PadesError::InvalidAppearance);
    }
    let [mx0, my0, mx1, my1] =
        resolve_box(doc, page, b"MediaBox")?.ok_or(PadesError::InvalidPdf)?;
    if x0 < mx0 || y0 < my0 || x1 > mx1 || y1 > my1 {
        return Err(PadesError::InvalidAppearance);
    }
    Ok(())
}

/// Inspect `Catalog /Perms`. Returns `Ok(None)` for uncertified PDFs,
/// `Ok(Some(2 | 3))` for certified PDFs allowing signing, or `Err(UnsupportedPdf)`
/// for `/P 1`, `/UR3`, empty/malformed `/Perms`, or unknown keys.
fn inspect_perms(doc: &Document, catalog: &Dictionary) -> Result<Option<i64>, PadesError> {
    if !catalog.has(b"Perms") {
        return Ok(None);
    }
    let perms = doc
        .dereference(catalog.get(b"Perms")?)?
        .1
        .as_dict()
        .map_err(|_| PadesError::UnsupportedPdf)?;
    if perms.is_empty() {
        return Err(PadesError::UnsupportedPdf);
    }
    let mut level: Option<i64> = None;
    for (key, value) in perms.iter() {
        if key.as_slice() != b"DocMDP" {
            // Reject /UR3 usage rights and any unknown permission entry.
            return Err(PadesError::UnsupportedPdf);
        }
        let sig = doc
            .dereference(value)?
            .1
            .as_dict()
            .map_err(|_| PadesError::UnsupportedPdf)?;
        let refs = doc
            .dereference(
                sig.get(b"Reference")
                    .map_err(|_| PadesError::UnsupportedPdf)?,
            )?
            .1
            .as_array()
            .map_err(|_| PadesError::UnsupportedPdf)?;
        let mut found_p = None;
        for entry in refs {
            let entry = doc
                .dereference(entry)?
                .1
                .as_dict()
                .map_err(|_| PadesError::UnsupportedPdf)?;
            if entry.get(b"TransformMethod").and_then(Object::as_name).ok() == Some(b"DocMDP") {
                let p = match entry.get(b"TransformParams") {
                    Ok(params) => {
                        let params = doc
                            .dereference(params)?
                            .1
                            .as_dict()
                            .map_err(|_| PadesError::UnsupportedPdf)?;
                        params.get(b"P").and_then(Object::as_i64).unwrap_or(2)
                    }
                    Err(_) => 2,
                };
                found_p = Some(p);
            }
        }
        let p = found_p.ok_or(PadesError::UnsupportedPdf)?;
        if !matches!(p, 2 | 3) {
            return Err(PadesError::UnsupportedPdf);
        }
        level = Some(p);
    }
    Ok(level)
}

fn has_existing_signature_value(doc: &Document, catalog: &Dictionary) -> Result<bool, PadesError> {
    let Ok(form_obj) = catalog.get(b"AcroForm") else {
        return Ok(false);
    };
    let form = doc
        .dereference(form_obj)?
        .1
        .as_dict()
        .map_err(|_| PadesError::InvalidPdf)?;
    let Ok(fields_obj) = form.get(b"Fields") else {
        return Ok(false);
    };
    let fields = doc
        .dereference(fields_obj)?
        .1
        .as_array()
        .map_err(|_| PadesError::InvalidPdf)?;
    let mut stack: Vec<(&Object, bool)> = fields.iter().map(|f| (f, false)).collect();
    let mut seen = BTreeSet::new();
    while let Some((field, inherited)) = stack.pop() {
        if let Ok(id) = field.as_reference() {
            if !seen.insert(id) {
                return Err(PadesError::InvalidPdf);
            }
        }
        let dict = doc
            .dereference(field)?
            .1
            .as_dict()
            .map_err(|_| PadesError::InvalidPdf)?;
        let is_sig = dict
            .get(b"FT")
            .and_then(Object::as_name)
            .map_or(inherited, |name| name == b"Sig");
        if is_sig && dict.has(b"V") {
            return Ok(true);
        }
        if let Ok(kids) = dict.get(b"Kids") {
            let kids = doc
                .dereference(kids)?
                .1
                .as_array()
                .map_err(|_| PadesError::InvalidPdf)?;
            stack.extend(kids.iter().map(|k| (k, is_sig)));
        }
    }
    Ok(false)
}

/// Locate an existing empty `/FT /Sig` field by exact qualified (`Parent.Child`) or
/// unambiguous local name. If multiple fields share the same local name, callers must
/// supply the full qualified name to disambiguate.
pub(super) fn find_signature_field(
    doc: &Document,
    pages: &BTreeMap<u32, ObjectId>,
    target: &str,
) -> Result<ExistingSignatureField, PadesError> {
    let catalog = doc.catalog()?;
    let Ok(acroform_obj) = catalog.get(b"AcroForm") else {
        return Err(PadesError::InvalidAppearance);
    };
    let acroform = doc.dereference(acroform_obj)?.1.as_dict()?;
    let Ok(fields_obj) = acroform.get(b"Fields") else {
        return Err(PadesError::InvalidAppearance);
    };
    let fields = doc.dereference(fields_obj)?.1.as_array()?;
    let page_by_id: BTreeMap<ObjectId, u32> = pages.iter().map(|(&num, &id)| (id, num)).collect();

    let mut stack: Vec<(ObjectId, String, Option<Vec<u8>>)> = Vec::new();
    for item in fields {
        if let Ok(id) = item.as_reference() {
            stack.push((id, String::new(), None));
        }
    }
    let mut visited = BTreeSet::new();
    let mut exact_qualified_matches: Vec<(ObjectId, String)> = Vec::new();
    let mut local_matches: Vec<(ObjectId, String)> = Vec::new();

    while let Some((id, prefix, inherited_ft)) = stack.pop() {
        if !visited.insert(id) || visited.len() > 10_000 {
            return Err(PadesError::InvalidPdf);
        }
        let dict = doc.get_dictionary(id)?;
        let local_name = dict
            .get(b"T")
            .ok()
            .and_then(|v| doc.dereference(v).ok())
            .and_then(|(_, v)| lopdf::decode_text_string(v).ok());
        let qualified = match (prefix.is_empty(), &local_name) {
            (true, Some(name)) => name.clone(),
            (false, Some(name)) => format!("{prefix}.{name}"),
            (_, None) => prefix.clone(),
        };
        let ft = dict
            .get(b"FT")
            .and_then(Object::as_name)
            .ok()
            .map(|n| n.to_vec())
            .or(inherited_ft);

        if ft.as_deref() == Some(b"Sig") {
            if qualified == target {
                exact_qualified_matches.push((id, qualified.clone()));
            } else if local_name.as_deref() == Some(target) {
                local_matches.push((id, qualified.clone()));
            }
        }

        if let Ok(kids_obj) = dict.get(b"Kids") {
            if let Ok(kids) = doc.dereference(kids_obj)?.1.as_array() {
                for kid in kids {
                    if let Ok(kid_id) = kid.as_reference() {
                        stack.push((kid_id, qualified.clone(), ft.clone()));
                    }
                }
            }
        }
    }

    let (id, qualified) = if exact_qualified_matches.len() == 1 {
        exact_qualified_matches.pop().unwrap()
    } else if exact_qualified_matches.is_empty() && local_matches.len() == 1 {
        local_matches.pop().unwrap()
    } else {
        // Missing or ambiguous duplicate field name.
        return Err(PadesError::InvalidAppearance);
    };

    let dict = doc.get_dictionary(id)?;
    // Reject already-signed fields.
    if let Ok(v) = dict.get(b"V") {
        if !matches!(doc.dereference(v)?.1, Object::Null) {
            return Err(PadesError::InvalidAppearance);
        }
    }
    // Locate the widget annotation (either merged with the field or its single Widget kid).
    let widget_id = if dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Widget") {
        id
    } else if let Ok(kids_obj) = dict.get(b"Kids") {
        let kids = doc.dereference(kids_obj)?.1.as_array()?;
        let mut found = None;
        for kid in kids {
            if let Ok(kid_id) = kid.as_reference() {
                let kid_dict = doc.get_dictionary(kid_id)?;
                if kid_dict.get(b"Subtype").and_then(Object::as_name).ok() == Some(b"Widget") {
                    found = Some(kid_id);
                    break;
                }
            }
        }
        found.ok_or(PadesError::InvalidAppearance)?
    } else {
        id
    };
    let widget = doc.get_dictionary(widget_id)?;
    let page_id = widget
        .get(b"P")
        .and_then(Object::as_reference)
        .ok()
        .filter(|pid| page_by_id.contains_key(pid))
        .or_else(|| find_widget_page(doc, pages, widget_id))
        .ok_or(PadesError::InvalidAppearance)?;
    let page_number = *page_by_id.get(&page_id).ok_or(PadesError::InvalidPdf)?;
    let rect = parse_rect(doc, widget).unwrap_or([0.0, 0.0, 0.0, 0.0]);
    let existing_lock = dict
        .get(b"Lock")
        .ok()
        .and_then(|lock_obj| parse_lock_dict(doc, lock_obj));
    Ok(ExistingSignatureField {
        field_id: id,
        widget_id,
        page_number,
        page_id,
        rect,
        qualified_name: qualified,
        existing_lock,
    })
}

pub(crate) fn parse_lock_dict(doc: &Document, lock_obj: &Object) -> Option<PdfFieldLock> {
    let lock = doc.dereference(lock_obj).ok()?.1.as_dict().ok()?;
    let action = lock.get(b"Action").and_then(Object::as_name).ok()?;
    match action {
        b"All" => Some(PdfFieldLock::All),
        b"Include" | b"Exclude" => {
            let fields_arr = doc
                .dereference(lock.get(b"Fields").ok()?)
                .ok()?
                .1
                .as_array()
                .ok()?;
            let mut names = Vec::with_capacity(fields_arr.len());
            for item in fields_arr {
                let obj = doc.dereference(item).ok()?.1;
                names.push(lopdf::decode_text_string(obj).ok()?);
            }
            if action == b"Include" {
                Some(PdfFieldLock::Include(names))
            } else {
                Some(PdfFieldLock::Exclude(names))
            }
        }
        _ => None,
    }
}

fn find_widget_page(
    doc: &Document,
    pages: &BTreeMap<u32, ObjectId>,
    widget_id: ObjectId,
) -> Option<ObjectId> {
    for &page_id in pages.values() {
        let Ok(page) = doc.get_dictionary(page_id) else {
            continue;
        };
        let Ok(annots_obj) = page.get(b"Annots") else {
            continue;
        };
        let Ok((_, Object::Array(annots))) = doc.dereference(annots_obj) else {
            continue;
        };
        if annots
            .iter()
            .any(|a| a.as_reference().ok() == Some(widget_id))
        {
            return Some(page_id);
        }
    }
    None
}

pub(crate) fn parse_rect(doc: &Document, dict: &Dictionary) -> Option<[f32; 4]> {
    let rect_obj = dict.get(b"Rect").ok()?;
    let values = doc.dereference(rect_obj).ok()?.1.as_array().ok()?;
    if values.len() != 4 {
        return None;
    }
    let coords = [
        values[0].as_float().ok()?,
        values[1].as_float().ok()?,
        values[2].as_float().ok()?,
        values[3].as_float().ok()?,
    ];
    if !coords.iter().all(|v| v.is_finite()) {
        return None;
    }
    Some([
        coords[0].min(coords[2]),
        coords[1].min(coords[3]),
        coords[0].max(coords[2]),
        coords[1].max(coords[3]),
    ])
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

fn inspect_objects(
    doc: &Document,
    doc_mdp_level: Option<i64>,
    target_fields: &[&str],
) -> Result<(), PadesError> {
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
            if dictionary.has(b"XFA") {
                return Err(PadesError::UnsupportedPdf);
            }
            if let Ok(method) = dictionary.get(b"TransformMethod") {
                let allowed_doc_mdp =
                    doc_mdp_level.is_some() && method.as_name().ok() == Some(b"DocMDP");
                let allowed_field_mdp = method.as_name().ok() == Some(b"FieldMDP");
                if !allowed_doc_mdp && !allowed_field_mdp {
                    return Err(PadesError::UnsupportedPdf);
                }
            }
            if let Ok(lock_obj) = dictionary.get(b"Lock") {
                inspect_lock(doc, dictionary, lock_obj, target_fields)?;
            }
            stack.extend(dictionary.iter().map(|(_, value)| (value, depth + 1)));
        }
    }
    Ok(())
}

fn inspect_lock(
    doc: &Document,
    owner_dict: &Dictionary,
    lock_obj: &Object,
    target_fields: &[&str],
) -> Result<(), PadesError> {
    let lock = doc
        .dereference(lock_obj)?
        .1
        .as_dict()
        .map_err(|_| PadesError::UnsupportedPdf)?;
    let action = lock
        .get(b"Action")
        .and_then(Object::as_name)
        .map_err(|_| PadesError::UnsupportedPdf)?;
    // Only an active lock on an already-signed field restricts further edits,
    // except malformed /Lock dicts without /Action which always fail closed above.
    let is_signed_owner = owner_dict
        .get(b"V")
        .ok()
        .and_then(|v| doc.dereference(v).ok())
        .is_some_and(|(_, v)| !matches!(v, Object::Null));
    if !is_signed_owner {
        return Ok(());
    }
    match action {
        b"All" => Err(PadesError::UnsupportedPdf),
        b"Include" => {
            let fields = doc
                .dereference(
                    lock.get(b"Fields")
                        .map_err(|_| PadesError::UnsupportedPdf)?,
                )?
                .1
                .as_array()
                .map_err(|_| PadesError::UnsupportedPdf)?;
            if !target_fields.is_empty() {
                for f in fields {
                    if let Ok(name) = lopdf::decode_text_string(doc.dereference(f)?.1) {
                        if target_fields.iter().any(|t| *t == name) {
                            return Err(PadesError::UnsupportedPdf);
                        }
                    }
                }
            }
            Ok(())
        }
        b"Exclude" => {
            let fields = doc
                .dereference(
                    lock.get(b"Fields")
                        .map_err(|_| PadesError::UnsupportedPdf)?,
                )?
                .1
                .as_array()
                .map_err(|_| PadesError::UnsupportedPdf)?;
            if target_fields.is_empty() {
                return Err(PadesError::UnsupportedPdf);
            }
            let allowed = fields.iter().any(|f| {
                doc.dereference(f)
                    .ok()
                    .and_then(|(_, v)| lopdf::decode_text_string(v).ok())
                    .is_some_and(|name| target_fields.iter().any(|t| *t == name))
            });
            if allowed {
                Ok(())
            } else {
                Err(PadesError::UnsupportedPdf)
            }
        }
        _ => Err(PadesError::UnsupportedPdf),
    }
}
