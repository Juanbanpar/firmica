use crate::{
    appearance::{self, add_font, add_rubric_image, normalized_rotate},
    byte_range::{embed, embed_doc_timestamp},
    external::resolve_reserved_bytes,
    font::LoadedTrueTypeFont,
    pdfa::{inspect_pdfa_document, PdfAProfile},
    preflight::{
        appended_page_media_box, dictionary_value, find_signature_field, has_field_name,
        parse_for_timestamp_with_password, parse_with_password, resolve_placements, resolve_rotate,
    },
    PadesError, PdfFieldLock, PdfOptions, MAX_SIGNATURE_BYTES,
};
use firmica_cades::CadesExtendedOptions;
use firmica_signing::{DigestAlgorithm, SignatureAlgorithm, SigningKey};
use lopdf::{
    dictionary, encryption, Dictionary, Document, IncrementalDocument, Object, ObjectId,
    StringFormat,
};
use secrecy::SecretString;
use std::{collections::BTreeMap, time::SystemTime};

/// Sign a PDF in an incremental update, preserving the original document bytes.
///
/// The original bytes are copied verbatim as the prefix of the returned PDF.
/// Multiple placements share one signed revision: the first holds the `/Sig`
/// widget and additional placements render matching visual stamp annotations.
/// `signing_time` is a caller claim, not trusted time. Provider verification and
/// certificate restrictions/consent are caller responsibilities. Errors return
/// no partial output. Close the provider successfully before publishing bytes.
pub fn sign(
    key: &mut dyn SigningKey,
    pdf: &[u8],
    algorithm: SignatureAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, PadesError> {
    sign_with_password(key, pdf, algorithm, options, signing_time, None)
}

/// Password-aware variant of [`sign`] supporting user- or owner-password encrypted PDFs.
pub fn sign_with_password(
    key: &mut dyn SigningKey,
    pdf: &[u8],
    algorithm: SignatureAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
    password: Option<&SecretString>,
) -> Result<Vec<u8>, PadesError> {
    sign_inner(
        key,
        pdf,
        algorithm,
        options,
        signing_time,
        password,
        None::<fn(&[u8]) -> Result<Vec<u8>, PadesError>>,
    )
}

/// Sign a PDF in an incremental update and upgrade the embedded CMS signature to
/// **PAdES-T** by calling `timestamp_fn` with only the raw CMS signature bytes
/// and embedding the verified RFC 3161 `TimeStampToken` in `unsignedAttrs`.
pub fn sign_with_timestamp<F>(
    key: &mut dyn SigningKey,
    pdf: &[u8],
    algorithm: SignatureAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
    timestamp_fn: F,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    sign_with_timestamp_and_password(
        key,
        pdf,
        algorithm,
        options,
        signing_time,
        None,
        timestamp_fn,
    )
}

/// Password-aware variant of [`sign_with_timestamp`].
pub fn sign_with_timestamp_and_password<F>(
    key: &mut dyn SigningKey,
    pdf: &[u8],
    algorithm: SignatureAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
    password: Option<&SecretString>,
    timestamp_fn: F,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    sign_inner(
        key,
        pdf,
        algorithm,
        options,
        signing_time,
        password,
        Some(timestamp_fn),
    )
}

/// Append an incremental RFC 3161 Document Timestamp (`/Type /DocTimeStamp`,
/// `/SubFilter /ETSI.RFC3161`) to a PDF (signed or unsigned) using SHA-256,
/// preserving all prior bytes verbatim.
pub fn timestamp_pdf<F>(pdf: &[u8], nonce: u64, exchange_tsa: F) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    timestamp_pdf_with_digest_and_password(pdf, DigestAlgorithm::Sha256, nonce, None, exchange_tsa)
}

/// Password-aware variant of [`timestamp_pdf`].
pub fn timestamp_pdf_with_password<F>(
    pdf: &[u8],
    nonce: u64,
    password: Option<&SecretString>,
    exchange_tsa: F,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    timestamp_pdf_with_digest_and_password(
        pdf,
        DigestAlgorithm::Sha256,
        nonce,
        password,
        exchange_tsa,
    )
}

/// Crypto-agile variant of [`timestamp_pdf`] allowing SHA-256, SHA-384, or SHA-512
/// for the RFC 3161 `TimeStampReq` message imprint digest.
pub fn timestamp_pdf_with_digest<F>(
    pdf: &[u8],
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    timestamp_pdf_with_digest_and_password(pdf, digest_alg, nonce, None, exchange_tsa)
}

/// Password-aware variant of [`timestamp_pdf_with_digest`].
pub fn timestamp_pdf_with_digest_and_password<F>(
    pdf: &[u8],
    digest_alg: DigestAlgorithm,
    nonce: u64,
    password: Option<&SecretString>,
    exchange_tsa: F,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    if nonce == 0 {
        return Err(PadesError::Encoding);
    }
    let mut doc = parse_for_timestamp_with_password(pdf, password)?;
    let pdfa_profile = inspect_pdfa_document(&doc);
    let forbid_version_bump = pdfa_profile
        .as_ref()
        .is_some_and(|p| p.forbids_version_bump());
    // ISO 19005-2/-3 §6.1.13 limits PDF strings (including /Contents) to 32,767 bytes.
    let reserve: usize = if pdfa_profile.is_some_and(|p| p.part <= 3) {
        32_000
    } else {
        64 * 1024
    };
    let root = doc.trailer.get(b"Root")?.as_reference()?;
    let mut catalog = doc.catalog()?.clone();
    let mut acroform = dictionary_value(&doc, &catalog, b"AcroForm")?;
    let mut fields = array_value(&doc, &acroform, b"Fields")?;
    let page_map = doc.get_pages();
    let primary_page_id = *page_map.get(&1).ok_or(PadesError::InvalidPdf)?;
    let mut page_dict = doc.get_dictionary(primary_page_id)?.clone();
    let mut annotations = array_value(&doc, &page_dict, b"Annots")?;

    let encryption_state = doc.encryption_state.take();
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), doc);

    let sig = {
        let new = &mut update.new_document;
        let sig_dict = dictionary! {
            "Type" => "DocTimeStamp",
            "Filter" => "Adobe.PPKLite",
            "SubFilter" => "ETSI.RFC3161",
            "ByteRange" => vec![0_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into()],
            "Contents" => Object::String(vec![0; reserve], StringFormat::Hexadecimal),
        };
        new.add_object(sig_dict)
    };

    let mut field_name = format!("FirmicaTimestamp{}", sig.0);
    while has_field_name(update.get_prev_documents(), &field_name)? {
        field_name.push('_');
    }
    let widget = dictionary! {
        "Type" => "Annot",
        "Subtype" => "Widget",
        "FT" => "Sig",
        "T" => Object::string_literal(field_name),
        "V" => sig,
        "P" => primary_page_id,
        "Rect" => vec![0.into(), 0.into(), 0.into(), 0.into()],
        "F" => 132,
    };
    let widget_id = update.new_document.add_object(widget);
    fields.push(widget_id.into());
    annotations.push(widget_id.into());

    let flags = acroform
        .get(b"SigFlags")
        .and_then(Object::as_i64)
        .unwrap_or(0);
    acroform.set("Fields", fields);
    acroform.set("SigFlags", flags | 3);
    catalog.set("AcroForm", update.new_document.add_object(acroform));
    if !forbid_version_bump && update.get_prev_documents().version != "2.0" {
        catalog.set("Version", Object::Name(b"1.7".to_vec()));
        let mut extensions =
            dictionary_value(update.get_prev_documents(), &catalog, b"Extensions")?;
        if dictionary_value(update.get_prev_documents(), &extensions, b"ADBE")?
            .get(b"ExtensionLevel")
            .and_then(Object::as_i64)
            .unwrap_or(0)
            < 8
        {
            extensions.set(
                "ADBE",
                dictionary! {"BaseVersion" => "1.7", "ExtensionLevel" => 8},
            );
        }
        catalog.set("Extensions", extensions);
    }
    update.new_document.set_object(root, catalog);
    page_dict.set("Annots", annotations);
    update.new_document.set_object(primary_page_id, page_dict);

    if let Some(state) = encryption_state {
        let encrypt_id = state
            .encrypt_object_id()
            .ok_or(PadesError::UnsupportedPdf)?;
        for (&obj_id, obj) in &mut update.new_document.objects {
            if obj_id == sig {
                let dict = obj.as_dict_mut().map_err(|_| PadesError::Encoding)?;
                let placeholder = dict.remove(b"Contents").ok_or(PadesError::Encoding)?;
                encryption::encrypt_object(&state, obj_id, obj)
                    .map_err(|_| PadesError::Encoding)?;
                obj.as_dict_mut()
                    .map_err(|_| PadesError::Encoding)?
                    .set("Contents", placeholder);
            } else {
                encryption::encrypt_object(&state, obj_id, obj)
                    .map_err(|_| PadesError::Encoding)?;
            }
        }
        update
            .new_document
            .trailer
            .set(b"Encrypt", Object::Reference(encrypt_id));
    }

    let mut output = Vec::new();
    update
        .save_to(&mut output)
        .map_err(|_| PadesError::Encoding)?;
    if output.len() > MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    embed_doc_timestamp(
        output,
        pdf.len(),
        sig.0,
        reserve,
        digest_alg,
        nonce,
        exchange_tsa,
    )
}

fn sign_inner<F>(
    key: &mut dyn SigningKey,
    pdf: &[u8],
    algorithm: SignatureAlgorithm,
    options: &PdfOptions,
    signing_time: SystemTime,
    password: Option<&SecretString>,
    timestamp_fn: Option<F>,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    let identity = key.identity();
    if !identity.within_limits() {
        return Err(PadesError::InputTooLarge);
    }
    // Leave room for ASN.1, signed attributes, optional RFC 3161 token, and the 64-KiB signature cap.
    let extra_reserve = if timestamp_fn.is_some() {
        256 * 1024
    } else {
        128 * 1024
    };
    let policy_store_extra = options
        .policy_store
        .as_ref()
        .and_then(|s| s.policy_document.as_ref())
        .map_or(0, Vec::len);
    let mut default_reserve = std::iter::once(&identity.certificate_der)
        .chain(&identity.additional_certificates)
        .map(Vec::len)
        .sum::<usize>()
        + extra_reserve
        + policy_store_extra;
    // ISO 19005-2/-3 §6.1.13 (PDF/A-2 and PDF/A-3) caps PDF string objects at 32,767 bytes
    // (ISO 19005-1 §6.1.12 caps at 65,535 bytes). Keep automatic /Contents reservations within
    // 32,767 bytes on PDF/A-1/2/3 inputs so signed PDF/A files stay veraPDF-compliant.
    if options.reserved_contents_bytes.is_none()
        && crate::pdfa::inspect_pdfa_with_password(pdf, password)
            .ok()
            .flatten()
            .is_some_and(|p| p.part <= 3)
    {
        default_reserve = default_reserve.min(32_767);
    }
    let reserve = resolve_reserved_bytes(options.reserved_contents_bytes, default_reserve)?;

    let (output, sig_obj_num) =
        prepare_signature_revision(pdf, options, signing_time, reserve, password)?;
    let ext = CadesExtendedOptions {
        commitments: options.commitments.clone(),
        production_place: options.production_place.clone(),
        ..CadesExtendedOptions::default()
    };
    embed(
        key,
        algorithm,
        output,
        pdf.len(),
        sig_obj_num,
        reserve,
        options.policy.as_ref(),
        &options.claimed_roles,
        &ext,
        options.policy_store.as_ref(),
        timestamp_fn,
    )
}

/// Build an incremental PDF signature revision with zero-padded `/Contents` of `reserve` bytes
/// and return `(prepared_pdf_bytes, signature_object_number)`.
pub(crate) fn prepare_signature_revision(
    pdf: &[u8],
    options: &PdfOptions,
    signing_time: SystemTime,
    reserve: usize,
    password: Option<&SecretString>,
) -> Result<(Vec<u8>, u32), PadesError> {
    let mut doc = parse_with_password(pdf, options, password)?;
    let pdfa = inspect_pdfa_document(&doc);
    let forbid_transparency = pdfa.as_ref().is_some_and(PdfAProfile::forbids_transparency);
    let forbid_version_bump = pdfa.as_ref().is_some_and(PdfAProfile::forbids_version_bump);

    let time =
        der::DateTime::from_system_time(signing_time).map_err(|_| PadesError::InvalidTime)?;
    let date = format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}Z",
        time.year(),
        time.month(),
        time.day(),
        time.hour(),
        time.minutes(),
        time.seconds()
    );
    let root = doc.trailer.get(b"Root")?.as_reference()?;
    let mut catalog = doc.catalog()?.clone();
    let mut acroform = dictionary_value(&doc, &catalog, b"AcroForm")?;
    let mut fields = array_value(&doc, &acroform, b"Fields")?;
    let mut page_map = doc.get_pages();

    let existing_field = options
        .signature_field
        .as_deref()
        .map(|name| find_signature_field(&doc, &page_map, name))
        .transpose()?;

    // Automatically honor any pre-existing `/Lock` dictionary on an existing empty signature field
    // when the caller did not specify an explicit `options.field_lock`.
    let effective_field_lock: Option<PdfFieldLock> = options.field_lock.clone().or_else(|| {
        existing_field
            .as_ref()
            .and_then(|field| field.existing_lock.clone())
    });

    let (placements, appended) = if let Some(field) = &existing_field {
        let placements = match &options.appearance {
            Some(appearance) => {
                let rect = if appearance.placements[0].rectangle == [0.0, 0.0, 0.0, 0.0] {
                    field.rect
                } else {
                    appearance.placements[0].rectangle
                };
                vec![crate::SignaturePlacement {
                    page: field.page_number,
                    rectangle: rect,
                }]
            }
            None => Vec::new(),
        };
        (placements, false)
    } else {
        match &options.appearance {
            Some(appearance) => {
                let (placements, deferred_append) =
                    resolve_placements(&page_map, appearance, &options.deferred_pages)?;
                (placements, options.append_page || deferred_append)
            }
            None => (Vec::new(), false),
        }
    };

    let append_box = if appended {
        Some(appended_page_media_box(&doc, &page_map)?)
    } else {
        None
    };

    let mut touched_pages: BTreeMap<ObjectId, (Dictionary, Vec<Object>)> = BTreeMap::new();
    let mut page_rotations: BTreeMap<ObjectId, u16> = BTreeMap::new();
    let mut register_page = |page_id: ObjectId| -> Result<(), PadesError> {
        if let std::collections::btree_map::Entry::Vacant(slot) = touched_pages.entry(page_id) {
            let page = doc.get_dictionary(page_id)?.clone();
            let annotations = array_value(&doc, &page, b"Annots")?;
            slot.insert((page, annotations));
            page_rotations.insert(page_id, normalized_rotate(resolve_rotate(&doc, page_id)?));
        }
        Ok(())
    };
    if let Some(field) = &existing_field {
        page_rotations.insert(
            field.page_id,
            normalized_rotate(resolve_rotate(&doc, field.page_id)?),
        );
    } else {
        let primary_page = placements.first().map_or(1, |placement| placement.page);
        if let Some(&primary_page_id) = page_map.get(&primary_page) {
            register_page(primary_page_id)?;
        }
        for placement in &placements {
            if let Some(&page_id) = page_map.get(&placement.page) {
                register_page(page_id)?;
            }
        }
    }

    let encryption_state = doc.encryption_state.take();
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), doc);
    if let Some(media_box) = append_box {
        let next_page_num = page_map
            .keys()
            .next_back()
            .copied()
            .and_then(|n| n.checked_add(1))
            .ok_or(PadesError::InvalidPdf)?;
        let (new_page_id, new_page_dict) = append_blank_page(&mut update, media_box)?;
        page_map.insert(next_page_num, new_page_id);
        touched_pages.insert(new_page_id, (new_page_dict, Vec::new()));
        page_rotations.insert(new_page_id, 0);
    }

    let subfilter = if options.legacy_adbe_pkcs7_detached {
        "adbe.pkcs7.detached"
    } else {
        "ETSI.CAdES.detached"
    };

    let sig = {
        let new = &mut update.new_document;
        let mut sig_dict = dictionary! {
            "Type" => "Sig", "Filter" => "Adobe.PPKLite", "SubFilter" => subfilter,
            "M" => Object::string_literal(date),
            "ByteRange" => vec![0_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into(), 9_999_999_999_i64.into()],
            "Contents" => Object::String(vec![0; reserve], StringFormat::Hexadecimal),
        };
        if let Some(name) = &options.signer_name {
            sig_dict.set("Name", pdf_text_string(name));
        }
        if let Some(app_name) = &options.prop_build_app {
            sig_dict.set(
                "Prop_Build",
                dictionary! {
                    "App" => dictionary! {
                        "Name" => Object::Name(app_name.as_bytes().to_vec()),
                    },
                },
            );
        }
        if let Some(reason) = &options.reason {
            sig_dict.set("Reason", pdf_text_string(reason));
        }
        if let Some(location) = &options.location {
            sig_dict.set("Location", pdf_text_string(location));
        }
        if let Some(contact_info) = &options.contact_info {
            sig_dict.set("ContactInfo", pdf_text_string(contact_info));
        }
        let mut references: Vec<Object> = Vec::new();
        if let Some(perm) = options.certification_level {
            references.push(Object::Dictionary(dictionary! {
                "Type" => "SigRef",
                "TransformMethod" => "DocMDP",
                "TransformParams" => dictionary! {
                    "Type" => "TransformParams",
                    "P" => perm.pdf_p_value(),
                    "V" => "1.2",
                },
                "Data" => root,
            }));
        }
        if let Some(lock) = &effective_field_lock {
            let params = build_field_mdp_params(lock)?;
            references.push(Object::Dictionary(dictionary! {
                "Type" => "SigRef",
                "TransformMethod" => "FieldMDP",
                "TransformParams" => params,
                "Data" => root,
            }));
        }
        if !references.is_empty() {
            sig_dict.set("Reference", references);
        }
        new.add_object(sig_dict)
    };

    let field_lock_id = match &options.field_lock {
        Some(lock) => {
            let lock_dict = build_sig_field_lock_dict(lock)?;
            Some(update.new_document.add_object(lock_dict))
        }
        None => None,
    };

    let (font, loaded_ttf, rubric) = match &options.appearance {
        Some(appearance) => {
            let new = &mut update.new_document;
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
                    Some(ttf.embed_in_pdf(new)?)
                } else {
                    Some(add_font(
                        new,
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
                        add_rubric_image(new, img, forbid_transparency)?,
                        img.width,
                        img.height,
                    ))
                })
                .transpose()?;
            (font, loaded_ttf, rubric)
        }
        None => (None, None, None),
    };

    if let Some(field) = existing_field {
        let mut field_dict = update
            .get_prev_documents()
            .get_dictionary(field.field_id)?
            .clone();
        field_dict.set("V", sig);
        if let Some(lock_id) = field_lock_id {
            field_dict.set("Lock", lock_id);
        }
        let field_rotate = page_rotations.get(&field.page_id).copied().unwrap_or(0);
        let stream = match (&options.appearance, placements.first()) {
            (Some(appearance), Some(primary)) => Some(appearance::add(
                &mut update.new_document,
                primary.rectangle,
                field_rotate,
                &appearance.text,
                &appearance.drawing,
                rubric,
                appearance.style,
                font,
                loaded_ttf.as_ref(),
                forbid_transparency,
            )),
            _ => None,
        };
        let custom_rect = placements
            .first()
            .map(|p| p.rectangle)
            .filter(|r| r[2] > r[0] && r[3] > r[1]);
        if field.widget_id == field.field_id {
            if let Some(stream) = stream {
                field_dict.set("AP", dictionary! { "N" => stream });
                if let Some(rect) = custom_rect {
                    field_dict.set(
                        "Rect",
                        rect.into_iter()
                            .map(|v| Object::Real(f64::from(v)))
                            .collect::<Vec<_>>(),
                    );
                }
            }
            update.new_document.set_object(field.field_id, field_dict);
        } else {
            update.new_document.set_object(field.field_id, field_dict);
            if let Some(stream) = stream {
                let mut widget_dict = update
                    .get_prev_documents()
                    .get_dictionary(field.widget_id)?
                    .clone();
                widget_dict.set("AP", dictionary! { "N" => stream });
                if let Some(rect) = custom_rect {
                    widget_dict.set(
                        "Rect",
                        rect.into_iter()
                            .map(|v| Object::Real(f64::from(v)))
                            .collect::<Vec<_>>(),
                    );
                }
                update.new_document.set_object(field.widget_id, widget_dict);
            }
        }
    } else {
        let primary_page = placements.first().map_or(1, |placement| placement.page);
        let primary_page_id = *page_map.get(&primary_page).ok_or(PadesError::InvalidPdf)?;
        let mut field_name = format!("FirmicaSignature{}", sig.0);
        while has_field_name(update.get_prev_documents(), &field_name)? {
            field_name.push('_');
        }
        let mut widget = dictionary! {
            "Type" => "Annot", "Subtype" => "Widget", "FT" => "Sig",
            "T" => Object::string_literal(field_name),
            "V" => sig, "P" => primary_page_id,
            "Rect" => vec![0.into(), 0.into(), 0.into(), 0.into()],
            "F" => 132,
        };
        if let Some(lock_id) = field_lock_id {
            widget.set("Lock", lock_id);
        }
        if let (Some(appearance), Some(primary)) = (&options.appearance, placements.first()) {
            let primary_rotate = page_rotations.get(&primary_page_id).copied().unwrap_or(0);
            let stream = appearance::add(
                &mut update.new_document,
                primary.rectangle,
                primary_rotate,
                &appearance.text,
                &appearance.drawing,
                rubric,
                appearance.style,
                font,
                loaded_ttf.as_ref(),
                forbid_transparency,
            );
            widget.set(
                "Rect",
                primary
                    .rectangle
                    .into_iter()
                    .map(|v| Object::Real(f64::from(v)))
                    .collect::<Vec<_>>(),
            );
            widget.set("AP", dictionary! { "N" => stream });
        }
        let widget_id = update.new_document.add_object(widget);
        fields.push(widget_id.into());
        if let Some((_, annotations)) = touched_pages.get_mut(&primary_page_id) {
            annotations.push(widget_id.into());
        }

        if let Some(appearance) = &options.appearance {
            for placement in placements.iter().skip(1) {
                let page_id = *page_map
                    .get(&placement.page)
                    .ok_or(PadesError::InvalidAppearance)?;
                let page_rotate = page_rotations.get(&page_id).copied().unwrap_or(0);
                let stream = appearance::add(
                    &mut update.new_document,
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
                let stamp = update.new_document.add_object(dictionary! {
                    "Type" => "Annot",
                    "Subtype" => "Stamp",
                    "P" => page_id,
                    "Rect" => placement
                        .rectangle
                        .into_iter()
                        .map(|v| Object::Real(f64::from(v)))
                        .collect::<Vec<_>>(),
                    "F" => 4,
                    "AP" => dictionary! { "N" => stream },
                });
                if let Some((_, annotations)) = touched_pages.get_mut(&page_id) {
                    annotations.push(stamp.into());
                }
            }
        }
    }

    let flags = acroform
        .get(b"SigFlags")
        .and_then(Object::as_i64)
        .unwrap_or(0);
    acroform.set("Fields", fields);
    acroform.set("SigFlags", flags | 3);
    if options.appearance.is_some() {
        // ISO 32000-2 §12.7.3.2: NeedAppearances is deprecated and causes viewers to regenerate
        // appearance streams, undermining visual signature fidelity.
        acroform.remove(b"NeedAppearances");
    }
    catalog.set("AcroForm", update.new_document.add_object(acroform));
    if !forbid_version_bump && update.get_prev_documents().version != "2.0" {
        catalog.set("Version", Object::Name(b"1.7".to_vec()));
        let mut extensions =
            dictionary_value(update.get_prev_documents(), &catalog, b"Extensions")?;
        if dictionary_value(update.get_prev_documents(), &extensions, b"ESIC")?
            .get(b"ExtensionLevel")
            .and_then(Object::as_i64)
            .unwrap_or(0)
            < 2
        {
            extensions.set(
                "ESIC",
                dictionary! {"BaseVersion" => "1.7", "ExtensionLevel" => 2},
            );
        }
        catalog.set("Extensions", extensions);
    }
    if options.certification_level.is_some() {
        let mut perms = dictionary_value(update.get_prev_documents(), &catalog, b"Perms")?;
        perms.set("DocMDP", sig);
        catalog.set("Perms", perms);
    }
    update.new_document.set_object(root, catalog);
    for (page_id, (mut page, annotations)) in touched_pages {
        page.set("Annots", annotations);
        update.new_document.set_object(page_id, page);
    }

    // ISO 32000-1 §7.6.1: In encrypted PDFs, every new/updated string and stream
    // must be encrypted EXCEPT `/Contents` of the `/Type /Sig` dictionary.
    if let Some(state) = encryption_state {
        let encrypt_id = state
            .encrypt_object_id()
            .ok_or(PadesError::UnsupportedPdf)?;
        for (&obj_id, obj) in &mut update.new_document.objects {
            if obj_id == sig {
                let dict = obj.as_dict_mut().map_err(|_| PadesError::Encoding)?;
                let placeholder = dict.remove(b"Contents").ok_or(PadesError::Encoding)?;
                encryption::encrypt_object(&state, obj_id, obj)
                    .map_err(|_| PadesError::Encoding)?;
                obj.as_dict_mut()
                    .map_err(|_| PadesError::Encoding)?
                    .set("Contents", placeholder);
            } else {
                encryption::encrypt_object(&state, obj_id, obj)
                    .map_err(|_| PadesError::Encoding)?;
            }
        }
        update
            .new_document
            .trailer
            .set(b"Encrypt", Object::Reference(encrypt_id));
    }

    let mut output = Vec::new();
    update
        .save_to(&mut output)
        .map_err(|_| PadesError::Encoding)?;
    if output.len() > MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    Ok((output, sig.0))
}

/// Append a new blank page directly under the root `/Pages` tree node in an incremental update.
pub(super) fn append_blank_page(
    update: &mut IncrementalDocument,
    media_box: [f32; 4],
) -> Result<(ObjectId, Dictionary), PadesError> {
    let (pages_id, mut pages_dict, mut kids, count) = {
        let prev = update.get_prev_documents();
        let catalog = prev.catalog()?;
        let pages_id = catalog.get(b"Pages")?.as_reference()?;
        let pages_dict = prev.get_dictionary(pages_id)?.clone();
        let kids = array_value(prev, &pages_dict, b"Kids")?;
        let count = pages_dict
            .get(b"Count")
            .and_then(Object::as_i64)
            .map_err(|_| PadesError::InvalidPdf)?;
        (pages_id, pages_dict, kids, count)
    };
    let page_dict = dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => media_box
            .into_iter()
            .map(|v| Object::Real(f64::from(v)))
            .collect::<Vec<_>>(),
        "Resources" => Dictionary::new(),
    };
    let page_id = update.new_document.add_object(page_dict.clone());
    kids.push(page_id.into());
    pages_dict.set("Kids", kids);
    pages_dict.set("Count", count.checked_add(1).ok_or(PadesError::InvalidPdf)?);
    update.new_document.set_object(pages_id, pages_dict);
    Ok((page_id, page_dict))
}

pub(super) fn array_value(
    doc: &Document,
    dict: &Dictionary,
    key: &[u8],
) -> Result<Vec<Object>, PadesError> {
    if !dict.has(key) {
        return Ok(Vec::new());
    }
    Ok(doc.dereference(dict.get(key)?)?.1.as_array()?.clone())
}

/// Encode a PDF text string: ASCII stays a plain literal string; non-ASCII
/// (such as Spanish accents or Unicode) uses UTF-16BE with BOM per ISO 32000-1 §7.9.2.2.
pub(crate) fn pdf_text_string(value: &str) -> Object {
    if value.is_ascii() {
        return Object::string_literal(value);
    }
    let mut bytes = Vec::with_capacity(2 + value.len() * 2);
    bytes.extend_from_slice(&[0xFE, 0xFF]);
    for unit in value.encode_utf16() {
        bytes.extend_from_slice(&unit.to_be_bytes());
    }
    Object::String(bytes, StringFormat::Literal)
}

fn validate_lock_field_names(fields: &[String]) -> Result<Vec<Object>, PadesError> {
    if fields.is_empty() || fields.len() > 256 {
        return Err(PadesError::InvalidAppearance);
    }
    let mut out = Vec::with_capacity(fields.len());
    for name in fields {
        let trimmed = name.trim();
        if trimmed.is_empty() || trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
            return Err(PadesError::InvalidAppearance);
        }
        out.push(pdf_text_string(trimmed));
    }
    Ok(out)
}

fn build_field_mdp_params(lock: &PdfFieldLock) -> Result<Dictionary, PadesError> {
    let mut dict = dictionary! {
        "Type" => "TransformParams",
        "V" => "1.2",
    };
    match lock {
        PdfFieldLock::All => {
            dict.set("Action", Object::Name(b"All".to_vec()));
        }
        PdfFieldLock::Include(fields) => {
            dict.set("Action", Object::Name(b"Include".to_vec()));
            dict.set("Fields", validate_lock_field_names(fields)?);
        }
        PdfFieldLock::Exclude(fields) => {
            dict.set("Action", Object::Name(b"Exclude".to_vec()));
            dict.set("Fields", validate_lock_field_names(fields)?);
        }
    }
    Ok(dict)
}

pub(crate) fn build_sig_field_lock_dict(lock: &PdfFieldLock) -> Result<Dictionary, PadesError> {
    let mut dict = dictionary! {
        "Type" => "SigFieldLock",
    };
    match lock {
        PdfFieldLock::All => {
            dict.set("Action", Object::Name(b"All".to_vec()));
        }
        PdfFieldLock::Include(fields) => {
            dict.set("Action", Object::Name(b"Include".to_vec()));
            dict.set("Fields", validate_lock_field_names(fields)?);
        }
        PdfFieldLock::Exclude(fields) => {
            dict.set("Action", Object::Name(b"Exclude".to_vec()));
            dict.set("Fields", validate_lock_field_names(fields)?);
        }
    }
    Ok(dict)
}
