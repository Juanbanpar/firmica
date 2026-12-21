use crate::{
    dss::inspect_dss_document,
    pdfa::{inspect_pdfa_document, PdfAProfile},
    DocMdpPermission, PdfFieldLock, MAX_SIGNATURE_BYTES,
};
use firmica_signing::{
    limits::MAX_CONTENT_BYTES,
    verification::{legacy_sha1_digest, Integrity, SignatureCheck},
};
use lopdf::{encryption, Dictionary, Document, LoadOptions, Object, ObjectId, StringFormat};
use secrecy::{ExposeSecret, SecretString};
use std::{collections::BTreeSet, fmt::Write as _};

const MAX_REVISIONS: usize = 32;
const MAX_SIGNATURES: usize = 32;

/// Classification of incremental PDF updates appended after a verified signature revision.
///
/// Helps distinguish standard PAdES-B-LT / B-LTA upgrades (`/DSS` + `/DocTimeStamp`) and
/// parallel co-signatures from modifications to page content, resources, or non-signature
/// annotations (potential PDF Shadow Attacks).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaterRevisionKind {
    /// Signature covers the entire PDF (no bytes other than trailing whitespace follow).
    None,
    /// Later incremental updates only add `/DSS` validation data and/or `/DocTimeStamp` (`ETSI.RFC3161`) revisions.
    PermittedLtvOrTimestamp,
    /// Later incremental updates add another signature (plus optional `/DSS`/`/DocTimeStamp`) without modifying existing page content or resources.
    Cosignature,
    /// Later incremental updates modify existing page content, resources, non-signature annotations, or unrecognized objects.
    SuspiciousContentChange,
}

/// One signature and its relation to the opened PDF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfSignatureCheck {
    /// Integrity of the signed revision and identity claimed by its signing certificate.
    pub signature: SignatureCheck,
    /// True when bytes other than trailing whitespace follow a verified revision.
    pub later_revision: bool,
    /// Classification of any incremental updates following this signature's revision.
    pub later_revision_kind: LaterRevisionKind,
    /// True when the final PDF catalog contains a Document Security Store (`/DSS`).
    pub has_dss: bool,
    /// Optional `/Name` claimed in the PDF `/Sig` dictionary (signer display name).
    pub signer_name: Option<String>,
    /// Optional `/Prop_Build /App /Name` application identifier from the PDF `/Sig` dictionary.
    pub prop_build_app: Option<String>,
    /// Optional `/Filter` name (e.g. `"Adobe.PPKLite"`).
    pub filter: Option<String>,
    /// Optional `/SubFilter` name (e.g. `"ETSI.CAdES.detached"`, `"ETSI.RFC3161"`, `"adbe.pkcs7.detached"`).
    pub subfilter: Option<String>,
    /// Uppercase SHA-1 hex key of raw `/Contents` matching `/DSS /VRI` entries.
    pub vri_key: Option<String>,
    /// Optional `/Reason` claimed in the PDF `/Sig` dictionary.
    pub reason: Option<String>,
    /// Optional `/Location` claimed in the PDF `/Sig` dictionary.
    pub location: Option<String>,
    /// Optional `/ContactInfo` claimed in the PDF `/Sig` dictionary.
    pub contact_info: Option<String>,
    /// Optional ISO 32000 `/DocMDP` certification permission level (`/P 1`/`2`/`3`), when certified.
    pub doc_mdp_permission: Option<DocMdpPermission>,
    /// Optional ISO 32000 §12.8.2.3 `/FieldMDP` form-field lock action, when present.
    pub field_lock: Option<PdfFieldLock>,
    /// Detected PDF/A profile of the document, when present.
    pub pdfa_profile: Option<PdfAProfile>,
}

/// Failure to inspect the PDF for signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VerificationError {
    /// The PDF is malformed or has an invalid signature-field tree.
    #[error("invalid PDF")]
    Invalid,
    /// Encrypted PDF, or a parser size or work limit was reached.
    #[error("unsupported PDF")]
    Unsupported,
}

/// Check signatures in a PDF and in its earlier incremental revisions. An empty result
/// indicates that no signatures were found. Cryptographic integrity applies to the signed
/// revision. Later revisions are reported separately and are not classified as safe edits.
/// This operation does not render PDF content or check certificate trust or permissions.
pub fn verify(pdf: &[u8]) -> Result<Vec<PdfSignatureCheck>, VerificationError> {
    verify_with_password(pdf, None)
}

/// Password-aware variant of [`verify`] supporting user- or owner-password encrypted PDFs.
pub fn verify_with_password(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Vec<PdfSignatureCheck>, VerificationError> {
    if pdf.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let final_document = load_with_password(pdf, password)?;
    let has_dss = inspect_dss_document(&final_document)?.is_some();
    let pdfa_profile = inspect_pdfa_document(&final_document);
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut revisions = 0;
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
            // Content streams can contain footer-like text. Require a strict parse of
            // the candidate prefix with its actual cross reference at the footer offset.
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
                // Deduplicate on (id, byte_range) rather than xref offset so an unsigned later
                // incremental update rewriting the signature dictionary cannot spoof metadata
                // or emit duplicate signature entries.
                if !seen.insert((id, byte_range)) {
                    continue;
                }
            }
            if result.len() >= MAX_SIGNATURES {
                return Err(VerificationError::Unsupported);
            }
            let check = match (id, byte_range) {
                (Some(id), Some([start, end, size])) => check_pdf(
                    pdf,
                    &final_document,
                    id,
                    signature,
                    document.encryption_state.as_ref(),
                    password,
                    start,
                    end,
                    size,
                ),
                (Some(_), None) => Err(Integrity::Invalid),
                (None, _) => Err(Integrity::Unsupported),
            };
            let (check_result, later_revision, later_revision_kind, meta) = match check {
                Ok((sig, later, kind, meta)) => (sig, later, kind, meta),
                Err(status) => (
                    status.into(),
                    false,
                    LaterRevisionKind::None,
                    SignedPdfMetadata {
                        signer_name: None,
                        prop_build_app: None,
                        filter: pdf_name_field(document, signature, b"Filter"),
                        subfilter: pdf_name_field(document, signature, b"SubFilter"),
                        vri_key: None,
                        reason: None,
                        location: None,
                        contact_info: None,
                        doc_mdp_permission: extract_doc_mdp_permission(document, signature),
                        field_lock: extract_field_lock(document, signature),
                    },
                ),
            };
            result.push(PdfSignatureCheck {
                signature: check_result,
                later_revision,
                later_revision_kind,
                has_dss,
                signer_name: meta.signer_name,
                prop_build_app: meta.prop_build_app,
                filter: meta.filter,
                subfilter: meta.subfilter,
                vri_key: meta.vri_key,
                reason: meta.reason,
                location: meta.location,
                contact_info: meta.contact_info,
                doc_mdp_permission: meta.doc_mdp_permission,
                field_lock: meta.field_lock,
                pdfa_profile: pdfa_profile.clone(),
            });
        }
    }
    if revisions == 0 {
        return Err(VerificationError::Invalid);
    }
    Ok(result)
}

pub(crate) fn extract_doc_mdp_permission(
    doc: &Document,
    signature: &Dictionary,
) -> Option<DocMdpPermission> {
    let refs = doc
        .dereference(signature.get(b"Reference").ok()?)
        .ok()?
        .1
        .as_array()
        .ok()?;
    for entry in refs {
        let dict = doc.dereference(entry).ok()?.1.as_dict().ok()?;
        if dict.get(b"TransformMethod").and_then(Object::as_name).ok() == Some(b"DocMDP") {
            let p = match dict.get(b"TransformParams") {
                Ok(params) => doc
                    .dereference(params)
                    .ok()?
                    .1
                    .as_dict()
                    .ok()?
                    .get(b"P")
                    .and_then(Object::as_i64)
                    .unwrap_or(2),
                Err(_) => 2,
            };
            return DocMdpPermission::from_pdf_p_value(p);
        }
    }
    None
}

pub(crate) fn extract_field_lock(doc: &Document, signature: &Dictionary) -> Option<PdfFieldLock> {
    let refs = doc
        .dereference(signature.get(b"Reference").ok()?)
        .ok()?
        .1
        .as_array()
        .ok()?;
    for entry in refs {
        let dict = doc.dereference(entry).ok()?.1.as_dict().ok()?;
        if dict.get(b"TransformMethod").and_then(Object::as_name).ok() == Some(b"FieldMDP") {
            let params = doc
                .dereference(dict.get(b"TransformParams").ok()?)
                .ok()?
                .1
                .as_dict()
                .ok()?;
            let action = params.get(b"Action").and_then(Object::as_name).ok()?;
            return match action {
                b"All" => Some(PdfFieldLock::All),
                b"Include" | b"Exclude" => {
                    let fields_arr = doc
                        .dereference(params.get(b"Fields").ok()?)
                        .ok()?
                        .1
                        .as_array()
                        .ok()?;
                    let mut names = Vec::with_capacity(fields_arr.len());
                    for item in fields_arr {
                        let obj = doc.dereference(item).ok()?.1;
                        let name = lopdf::decode_text_string(obj).ok()?;
                        names.push(name);
                    }
                    if action == b"Include" {
                        Some(PdfFieldLock::Include(names))
                    } else {
                        Some(PdfFieldLock::Exclude(names))
                    }
                }
                _ => None,
            };
        }
    }
    None
}

pub(crate) fn load_with_password(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Document, VerificationError> {
    if !pdf.starts_with(b"%PDF-") || !pdf.trim_ascii_end().ends_with(b"%%EOF") {
        return Err(VerificationError::Invalid);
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
        lopdf::Error::InvalidPassword | lopdf::Error::Decryption(_) => {
            VerificationError::Unsupported
        }
        _ => VerificationError::Invalid,
    })?;
    if doc.objects.len() > 100_000 || doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(VerificationError::Unsupported);
    }
    Ok(doc)
}

pub(crate) fn footer_xref(prefix: &[u8]) -> Option<usize> {
    let footer = prefix.trim_ascii_end();
    let digits = footer
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let (leading, digits) = footer.split_at(footer.len() - digits);
    let offset: usize = std::str::from_utf8(digits).ok()?.parse().ok()?;
    (offset < prefix.len() && leading.trim_ascii_end().ends_with(b"startxref")).then_some(offset)
}

pub(crate) fn signature_values(doc: &Document) -> Result<Vec<&Object>, VerificationError> {
    let root = doc.catalog().map_err(|_| VerificationError::Invalid)?;
    let Ok(form) = root.get(b"AcroForm") else {
        return Ok(Vec::new());
    };
    let form = doc
        .dereference(form)
        .and_then(|(_, form)| form.as_dict())
        .map_err(|_| VerificationError::Invalid)?;
    let Ok(fields) = form.get(b"Fields") else {
        return Ok(Vec::new());
    };
    let fields = doc
        .dereference(fields)
        .and_then(|(_, fields)| fields.as_array())
        .map_err(|_| VerificationError::Invalid)?;
    let mut stack: Vec<_> = fields.iter().map(|field| (field, false)).collect();
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    let mut count = 0;
    while let Some((field, inherited)) = stack.pop() {
        if let Ok(id) = field.as_reference() {
            if !seen.insert(id) {
                return Err(VerificationError::Invalid);
            }
        }
        count += 1;
        if count > 100_000 {
            return Err(VerificationError::Unsupported);
        }
        let dict = doc
            .dereference(field)
            .and_then(|(_, field)| field.as_dict())
            .map_err(|_| VerificationError::Invalid)?;
        let signed = dict
            .get(b"FT")
            .and_then(Object::as_name)
            .map_or(inherited, |name| name == b"Sig");
        if signed {
            if let Ok(value) = dict.get(b"V") {
                let resolved_non_null = doc
                    .dereference(value)
                    .map(|(_, resolved)| !resolved.is_null())
                    .unwrap_or(!value.is_null());
                if resolved_non_null {
                    values.push(value);
                }
            }
        }
        if let Ok(kids) = dict.get(b"Kids") {
            let kids = doc
                .dereference(kids)
                .and_then(|(_, kids)| kids.as_array())
                .map_err(|_| VerificationError::Invalid)?;
            stack.extend(kids.iter().map(|kid| (kid, signed)));
        }
    }
    Ok(values)
}

pub(crate) fn range(signature: &Dictionary) -> Result<[usize; 3], Integrity> {
    let fields = signature
        .get(b"ByteRange")
        .and_then(Object::as_array)
        .map_err(|_| Integrity::Invalid)?;
    let [first, start, end, length] = fields.as_slice() else {
        return Err(Integrity::Invalid);
    };
    let number = |value: &Object| {
        value
            .as_i64()
            .ok()
            .and_then(|value| usize::try_from(value).ok())
            .ok_or(Integrity::Invalid)
    };
    if number(first)? != 0 {
        return Err(Integrity::Invalid);
    }
    let (start, end, length) = (number(start)?, number(end)?, number(length)?);
    let size = end.checked_add(length).ok_or(Integrity::Invalid)?;
    if start == 0 || start >= end || end >= size {
        return Err(Integrity::Invalid);
    }
    Ok([start, end, size])
}

struct SignedPdfMetadata {
    signer_name: Option<String>,
    prop_build_app: Option<String>,
    filter: Option<String>,
    subfilter: Option<String>,
    vri_key: Option<String>,
    reason: Option<String>,
    location: Option<String>,
    contact_info: Option<String>,
    doc_mdp_permission: Option<DocMdpPermission>,
    field_lock: Option<PdfFieldLock>,
}

#[allow(clippy::too_many_arguments)]
fn check_pdf(
    pdf: &[u8],
    final_document: &Document,
    id: lopdf::ObjectId,
    signature: &Dictionary,
    encryption_state: Option<&encryption::EncryptionState>,
    password: Option<&SecretString>,
    start: usize,
    end: usize,
    size: usize,
) -> Result<(SignatureCheck, bool, LaterRevisionKind, SignedPdfMetadata), Integrity> {
    let subfilter = signature
        .get(b"SubFilter")
        .and_then(Object::as_name)
        .map_err(|_| Integrity::Unsupported)?;
    if !matches!(
        subfilter,
        b"ETSI.CAdES.detached"
            | b"adbe.pkcs7.detached"
            | b"adbe.pkcs7.sha1"
            | b"adbe.x509.rsa_sha1"
            | b"ETSI.RFC3161"
    ) {
        return Err(Integrity::Unsupported);
    }
    let revision = pdf.get(..size).ok_or(Integrity::Invalid)?;
    let footer = revision
        .trim_ascii_end()
        .strip_suffix(b"%%EOF")
        .ok_or(Integrity::Invalid)?;
    let xref = footer_xref(footer).ok_or(Integrity::Invalid)?;
    let gap = revision[start..end]
        .strip_prefix(b"<")
        .and_then(|gap| gap.strip_suffix(b">"))
        .ok_or(Integrity::Invalid)?;
    let parsed_contents = signature
        .get(b"Contents")
        .and_then(Object::as_str)
        .map_err(|_| Integrity::Invalid)?;
    if gap.len() > 2 * 1024 * 1024
        || !gap
            .iter()
            .all(|b| b.is_ascii_hexdigit() || b.is_ascii_whitespace())
    {
        return Err(Integrity::Invalid);
    }

    let mut raw_contents = Vec::with_capacity(gap.len() / 2 + 1);
    let mut digits = gap
        .iter()
        .filter(|byte| !byte.is_ascii_whitespace())
        .filter_map(|byte| char::from(*byte).to_digit(16).map(|digit| digit as u8));
    while let Some(high) = digits.next() {
        raw_contents.push(high * 16 + digits.next().unwrap_or_default());
    }
    if let Some(state) = encryption_state {
        // lopdf::Document::decrypt runs decrypt_object on /Sig /Contents even though
        // ISO 32000-1 §7.6.1 leaves /Contents unencrypted; verify exact equivalence.
        let mut expected = Object::String(raw_contents.clone(), StringFormat::Hexadecimal);
        let _ = encryption::decrypt_object(state, id, &mut expected);
        if expected.as_str().ok() != Some(parsed_contents) {
            return Err(Integrity::Invalid);
        }
    } else if raw_contents.as_slice() != parsed_contents {
        return Err(Integrity::Invalid);
    }

    // Replace exactly the bytes excluded from the digest. The parsed value must
    // change to the sentinel on the reachable signature in the signed revision.
    // This rules out a gap covering another hex string elsewhere in the PDF.
    let mut proof = revision.to_vec();
    let marker = if raw_contents == b"\x00" {
        b"FF"
    } else {
        b"00"
    };
    proof[start + 1..end - 1].fill(b' ');
    proof
        .get_mut(start + 1..start + 3)
        .filter(|_| gap.len() >= 2)
        .ok_or(Integrity::Invalid)?
        .copy_from_slice(marker);
    let doc = load_with_password(&proof, password).map_err(|_| Integrity::Invalid)?;
    if doc.xref_start != xref
        || !signature_values(&doc)
            .map_err(|_| Integrity::Invalid)?
            .iter()
            .any(|value| value.as_reference().ok() == Some(id))
    {
        return Err(Integrity::Invalid);
    }
    let dict = doc.get_dictionary(id).map_err(|_| Integrity::Invalid)?;
    let sentinel_byte = if marker == b"00" { 0u8 } else { 255u8 };
    let expected_sentinel = if let Some(state) = doc.encryption_state.as_ref() {
        let mut obj = Object::String(vec![sentinel_byte], StringFormat::Hexadecimal);
        let _ = encryption::decrypt_object(state, id, &mut obj);
        obj.as_str().map_err(|_| Integrity::Invalid)?.to_vec()
    } else {
        vec![sentinel_byte]
    };
    if dict.get(b"Contents").and_then(Object::as_str).ok() != Some(expected_sentinel.as_slice())
        || range(dict)? != [start, end, size]
        || dict.get(b"SubFilter").and_then(Object::as_name).ok() != Some(subfilter)
    {
        return Err(Integrity::Invalid);
    }
    let mut signature = if subfilter == b"ETSI.RFC3161" {
        // ISO 32000-2 §12.8.5: Document timestamps must carry /Type /DocTimeStamp.
        if dict.get(b"Type").and_then(Object::as_name).ok() != Some(b"DocTimeStamp") {
            return Err(Integrity::Invalid);
        }
        let ts = firmica_cades::verify_pdf_timestamp_slices(
            &raw_contents,
            &[&revision[..start], &revision[end..]],
        );
        SignatureCheck {
            subject: ts.tsa_subject.clone(),
            issuer: ts.tsa_issuer.clone(),
            status: ts.status,
            algorithm: None,
            claimed_signing_time: None,
            policy: ts.policy_oid.clone(),
            claimed_roles: Vec::new(),
            production_place: None,
            is_countersignature: false,
            is_document_timestamp: true,
            certificate_der: ts.certificate_der.clone(),
            timestamp: Some(ts),
        }
    } else if subfilter == b"adbe.pkcs7.sha1" {
        let checks = firmica_cades::verify_pdf_pkcs7_sha1(
            &raw_contents,
            &[&revision[..start], &revision[end..]],
        )
        .map_err(|error| match error {
            firmica_cades::VerificationError::Invalid => Integrity::Invalid,
            firmica_cades::VerificationError::Unsupported => Integrity::Unsupported,
        })?;
        checks.into_iter().next().ok_or(Integrity::Invalid)?
    } else if subfilter == b"adbe.x509.rsa_sha1" {
        verify_x509_rsa_sha1(
            &doc,
            dict,
            &raw_contents,
            &[&revision[..start], &revision[end..]],
        )?
    } else {
        let is_etsi_cades = subfilter == b"ETSI.CAdES.detached";
        let checks = firmica_cades::verify_pdf_slices(
            &raw_contents,
            &[&revision[..start], &revision[end..]],
            is_etsi_cades,
        )
        .map_err(|error| match error {
            firmica_cades::VerificationError::Invalid => Integrity::Invalid,
            firmica_cades::VerificationError::Unsupported => Integrity::Unsupported,
        })?;
        let check = checks.into_iter().next().ok_or(Integrity::Invalid)?;
        // ETSI EN 319 142-1 §6.3: ETSI.CAdES.detached signatures must NOT carry CMS signing-time.
        if is_etsi_cades && check.claimed_signing_time.is_some() {
            return Err(Integrity::Invalid);
        }
        check
    };
    let vri_key = Some(upper_hex(&legacy_sha1_digest(&raw_contents)));
    let filter = pdf_name_field(&doc, dict, b"Filter");
    let subfilter_str = std::str::from_utf8(subfilter).ok().map(str::to_owned);
    let doc_mdp_permission = extract_doc_mdp_permission(&doc, dict);
    let field_lock = extract_field_lock(&doc, dict);
    let metadata = if signature.status == Integrity::Valid {
        // Read /M, /Name, /Prop_Build, /Reason, /Location, /ContactInfo, /DocMDP, and /FieldMDP
        // exclusively from the verified signed revision (`doc`, `dict`), never from an untrusted update.
        if !signature.is_document_timestamp && signature.claimed_signing_time.is_none() {
            signature.claimed_signing_time =
                pdf_text_field(&doc, dict, b"M").and_then(parse_pdf_date);
        }
        SignedPdfMetadata {
            signer_name: pdf_text_field(&doc, dict, b"Name"),
            prop_build_app: extract_prop_build_app(&doc, dict),
            filter,
            subfilter: subfilter_str,
            vri_key,
            reason: pdf_text_field(&doc, dict, b"Reason"),
            location: pdf_text_field(&doc, dict, b"Location"),
            contact_info: pdf_text_field(&doc, dict, b"ContactInfo"),
            doc_mdp_permission,
            field_lock: field_lock.clone(),
        }
    } else {
        SignedPdfMetadata {
            signer_name: None,
            prop_build_app: None,
            filter,
            subfilter: subfilter_str,
            vri_key,
            reason: None,
            location: None,
            contact_info: None,
            doc_mdp_permission,
            field_lock: field_lock.clone(),
        }
    };
    let later = signature.status == Integrity::Valid && !pdf[size..].trim_ascii().is_empty();
    let later_kind = if later {
        classify_later_revisions(
            &doc,
            final_document,
            id,
            &raw_contents,
            doc_mdp_permission,
            field_lock.as_ref(),
        )
    } else {
        LaterRevisionKind::None
    };
    Ok((signature, later, later_kind, metadata))
}

/// Classify incremental updates between the verified signed revision `signed_doc` and
/// `final_doc` to flag potential PDF Shadow Attacks and DocMDP/FieldMDP policy violations
/// while recognizing legitimate PAdES-B-LT (`/DSS`), PAdES-B-LTA (`/DocTimeStamp`), and
/// permitted parallel co-signatures.
fn classify_later_revisions(
    signed_doc: &Document,
    final_doc: &Document,
    sig_id: ObjectId,
    sig_raw_contents: &[u8],
    doc_mdp_permission: Option<DocMdpPermission>,
    field_lock: Option<&PdfFieldLock>,
) -> LaterRevisionKind {
    let Ok(signed_root_id) = signed_doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
    else {
        return LaterRevisionKind::SuspiciousContentChange;
    };
    let Ok(final_root_id) = final_doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
    else {
        return LaterRevisionKind::SuspiciousContentChange;
    };
    if signed_root_id != final_root_id {
        return LaterRevisionKind::SuspiciousContentChange;
    }

    let signed_pages: BTreeSet<ObjectId> = signed_doc.get_pages().into_values().collect();
    let final_pages: BTreeSet<ObjectId> = final_doc.get_pages().into_values().collect();
    if signed_pages != final_pages {
        return LaterRevisionKind::SuspiciousContentChange;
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
    let mut signed_annot_array_ids = BTreeSet::new();
    for &page_id in &signed_pages {
        if let Ok(page_dict) = signed_doc.get_dictionary(page_id) {
            if let Ok(annots_ref) = page_dict.get(b"Annots").and_then(Object::as_reference) {
                signed_annot_array_ids.insert(annots_ref);
            }
        }
    }

    let mut saw_cosignature = false;
    let mut filled_sig_field_names: Vec<String> = Vec::new();

    // Always validate AcroForm transition across the signed revision -> final revision,
    // even if Catalog /AcroForm was reassigned to a brand-new indirect object ID.
    let signed_acroform_dict = signed_doc
        .catalog()
        .ok()
        .and_then(|c| c.get(b"AcroForm").ok())
        .and_then(|o| signed_doc.dereference(o).ok())
        .and_then(|(_, o)| o.as_dict().ok());
    let final_acroform_dict = final_doc
        .catalog()
        .ok()
        .and_then(|c| c.get(b"AcroForm").ok())
        .and_then(|o| final_doc.dereference(o).ok())
        .and_then(|(_, o)| o.as_dict().ok());
    match (signed_acroform_dict, final_acroform_dict) {
        (Some(old_af), Some(new_af)) => {
            if new_af.has(b"XFA")
                || !only_allowed_dict_changes(
                    old_af,
                    new_af,
                    &[b"Fields", b"SigFlags", b"NeedAppearances", b"DR", b"DA"],
                )
                || !array_is_append_only(
                    signed_doc,
                    final_doc,
                    old_af.get(b"Fields").ok(),
                    new_af.get(b"Fields").ok(),
                )
            {
                return LaterRevisionKind::SuspiciousContentChange;
            }
        }
        (Some(_), None) => return LaterRevisionKind::SuspiciousContentChange,
        (None, Some(new_af)) => {
            if new_af.has(b"XFA") {
                return LaterRevisionKind::SuspiciousContentChange;
            }
        }
        (None, None) => {}
    }

    for (&obj_id, final_obj) in &final_doc.objects {
        if let Some(old_obj) = signed_doc.objects.get(&obj_id) {
            if old_obj == final_obj {
                continue;
            }
            // `signed_doc` was parsed from `proof`, where only `sig_id`'s `/Contents` was
            // replaced with the sentinel marker. Confirm every other key is unchanged and
            // `/Contents` in `final_doc` still matches the verified `sig_raw_contents`.
            if obj_id == sig_id {
                let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) else {
                    return LaterRevisionKind::SuspiciousContentChange;
                };
                let expected_final_contents =
                    if let Some(state) = final_doc.encryption_state.as_ref() {
                        let mut obj =
                            Object::String(sig_raw_contents.to_vec(), StringFormat::Hexadecimal);
                        let _ = encryption::decrypt_object(state, sig_id, &mut obj);
                        obj.as_str().ok().map(ToOwned::to_owned)
                    } else {
                        Some(sig_raw_contents.to_vec())
                    };
                if only_allowed_dict_changes(old_d, new_d, &[b"Contents"])
                    && new_d.get(b"Contents").and_then(Object::as_str).ok()
                        == expected_final_contents.as_deref()
                {
                    continue;
                }
                return LaterRevisionKind::SuspiciousContentChange;
            }
            if obj_id == signed_root_id {
                let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) else {
                    return LaterRevisionKind::SuspiciousContentChange;
                };
                if !only_allowed_dict_changes(
                    old_d,
                    new_d,
                    &[b"DSS", b"AcroForm", b"Extensions", b"Version", b"Metadata"],
                ) {
                    return LaterRevisionKind::SuspiciousContentChange;
                }
                continue;
            }
            if Some(obj_id) == signed_acroform_id {
                let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) else {
                    return LaterRevisionKind::SuspiciousContentChange;
                };
                if !only_allowed_dict_changes(
                    old_d,
                    new_d,
                    &[b"Fields", b"SigFlags", b"NeedAppearances", b"DR", b"DA"],
                ) {
                    return LaterRevisionKind::SuspiciousContentChange;
                }
                if !array_is_append_only(
                    signed_doc,
                    final_doc,
                    old_d.get(b"Fields").ok(),
                    new_d.get(b"Fields").ok(),
                ) {
                    return LaterRevisionKind::SuspiciousContentChange;
                }
                continue;
            }
            if Some(obj_id) == signed_dss_id {
                let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) else {
                    return LaterRevisionKind::SuspiciousContentChange;
                };
                if !only_allowed_dict_changes(old_d, new_d, &[b"Certs", b"CRLs", b"OCSPs", b"VRI"])
                {
                    return LaterRevisionKind::SuspiciousContentChange;
                }
                continue;
            }
            if signed_pages.contains(&obj_id) {
                let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) else {
                    return LaterRevisionKind::SuspiciousContentChange;
                };
                if !only_allowed_dict_changes(old_d, new_d, &[b"Annots"]) {
                    return LaterRevisionKind::SuspiciousContentChange;
                }
                if !verify_added_annots_are_signature_widgets(
                    signed_doc,
                    final_doc,
                    old_d.get(b"Annots").ok(),
                    new_d.get(b"Annots").ok(),
                    &mut saw_cosignature,
                ) {
                    return LaterRevisionKind::SuspiciousContentChange;
                }
                continue;
            }
            if signed_annot_array_ids.contains(&obj_id) {
                if !verify_added_annots_are_signature_widgets(
                    signed_doc,
                    final_doc,
                    Some(old_obj),
                    Some(final_obj),
                    &mut saw_cosignature,
                ) {
                    return LaterRevisionKind::SuspiciousContentChange;
                }
                continue;
            }
            // Allow filling a pre-existing unsigned /FT /Sig field with a later signature.
            if let (Ok(old_d), Ok(new_d)) = (old_obj.as_dict(), final_obj.as_dict()) {
                let is_unsigned_sig_field = old_d.get(b"FT").and_then(Object::as_name).ok()
                    == Some(b"Sig")
                    && old_d.get(b"V").is_err();
                if is_unsigned_sig_field
                    && only_allowed_dict_changes(old_d, new_d, &[b"V", b"AP", b"Rect", b"F"])
                {
                    if let Ok(v) = new_d.get(b"V") {
                        if let Ok((_, Object::Dictionary(sig_d))) = final_doc.dereference(v) {
                            if sig_d.get(b"SubFilter").and_then(Object::as_name).ok()
                                != Some(b"ETSI.RFC3161")
                            {
                                saw_cosignature = true;
                                if let Ok(t_obj) = old_d.get(b"T") {
                                    if let Ok((_, t_val)) = signed_doc.dereference(t_obj) {
                                        if let Ok(name) = lopdf::decode_text_string(t_val) {
                                            filled_sig_field_names.push(name);
                                        }
                                    }
                                }
                            }
                            continue;
                        }
                    }
                }
            }
            // Any other modification to a pre-existing object (e.g. page /Contents, /Resources,
            // /XObject, /Font, /Pages, or another signature) flags a potential Shadow Attack.
            return LaterRevisionKind::SuspiciousContentChange;
        } else if let Ok(dict) = final_obj.as_dict() {
            // Check newly added signature dictionaries to distinguish DocTimeStamp vs co-signature.
            if dict.get(b"Type").and_then(Object::as_name).ok() == Some(b"Sig")
                && dict.get(b"SubFilter").and_then(Object::as_name).ok() != Some(b"ETSI.RFC3161")
            {
                saw_cosignature = true;
            }
        }
    }

    if saw_cosignature {
        if doc_mdp_permission == Some(DocMdpPermission::NoChanges) {
            return LaterRevisionKind::SuspiciousContentChange;
        }
        if let Some(lock) = field_lock {
            let violates_lock = match lock {
                PdfFieldLock::All => true,
                PdfFieldLock::Include(locked) => filled_sig_field_names
                    .iter()
                    .any(|name| locked.iter().any(|l| l == name)),
                PdfFieldLock::Exclude(unlocked) => {
                    filled_sig_field_names.is_empty()
                        || filled_sig_field_names
                            .iter()
                            .any(|name| !unlocked.iter().any(|u| u == name))
                }
            };
            if violates_lock {
                return LaterRevisionKind::SuspiciousContentChange;
            }
        }
        LaterRevisionKind::Cosignature
    } else {
        LaterRevisionKind::PermittedLtvOrTimestamp
    }
}

fn only_allowed_dict_changes(old: &Dictionary, new: &Dictionary, allowed_keys: &[&[u8]]) -> bool {
    for (k, v) in old.iter() {
        if allowed_keys.contains(&k.as_slice()) {
            continue;
        }
        if new.get(k).ok() != Some(v) {
            return false;
        }
    }
    for (k, v) in new.iter() {
        if allowed_keys.contains(&k.as_slice()) {
            continue;
        }
        if old.get(k).ok() != Some(v) {
            return false;
        }
    }
    true
}

fn array_is_append_only(
    signed_doc: &Document,
    final_doc: &Document,
    old_obj: Option<&Object>,
    new_obj: Option<&Object>,
) -> bool {
    let old_items: Vec<&Object> = old_obj
        .and_then(|o| signed_doc.dereference(o).ok())
        .and_then(|(_, o)| o.as_array().ok())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let Some(new_items) = new_obj
        .and_then(|o| final_doc.dereference(o).ok())
        .and_then(|(_, o)| o.as_array().ok())
    else {
        return old_items.is_empty();
    };
    new_items.len() >= old_items.len()
        && old_items
            .iter()
            .all(|old_item| new_items.iter().any(|new_item| new_item == *old_item))
}

fn verify_added_annots_are_signature_widgets(
    signed_doc: &Document,
    final_doc: &Document,
    old_obj: Option<&Object>,
    new_obj: Option<&Object>,
    saw_cosignature: &mut bool,
) -> bool {
    if !array_is_append_only(signed_doc, final_doc, old_obj, new_obj) {
        return false;
    }
    let old_items: Vec<&Object> = old_obj
        .and_then(|o| signed_doc.dereference(o).ok())
        .and_then(|(_, o)| o.as_array().ok())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    let Some(new_items) = new_obj
        .and_then(|o| final_doc.dereference(o).ok())
        .and_then(|(_, o)| o.as_array().ok())
    else {
        return true;
    };
    for item in new_items {
        if old_items.contains(&item) {
            continue;
        }
        let Ok((_, Object::Dictionary(annot))) = final_doc.dereference(item) else {
            return false;
        };
        let subtype = annot.get(b"Subtype").and_then(Object::as_name).ok();
        let ft = annot.get(b"FT").and_then(Object::as_name).ok();
        if subtype == Some(b"Widget") && ft == Some(b"Sig") {
            let is_doc_ts = annot
                .get(b"V")
                .ok()
                .and_then(|v| final_doc.dereference(v).ok())
                .and_then(|(_, o)| o.as_dict().ok())
                .and_then(|d| d.get(b"SubFilter").ok())
                .and_then(|o| o.as_name().ok())
                == Some(b"ETSI.RFC3161");
            if !is_doc_ts {
                *saw_cosignature = true;
            }
        } else {
            // Non-signature annotations (e.g. Stamp/FreeText/Link overlays) could obscure signed content.
            return false;
        }
    }
    true
}

fn pdf_text_field(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<String> {
    let value = doc.dereference(dict.get(key).ok()?).ok()?.1;
    let decoded = lopdf::decode_text_string(value).ok()?;
    let clean: String = decoded
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(firmica_signing::format::MAX_PDF_METADATA_BYTES)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn pdf_name_field(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<String> {
    let value = doc.dereference(dict.get(key).ok()?).ok()?.1;
    let raw = value.as_name().ok()?;
    let s = std::str::from_utf8(raw).ok()?.trim();
    (!s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)).then(|| s.to_owned())
}

fn extract_prop_build_app(doc: &Document, dict: &Dictionary) -> Option<String> {
    let pb = doc
        .dereference(dict.get(b"Prop_Build").ok()?)
        .ok()?
        .1
        .as_dict()
        .ok()?;
    let app = doc
        .dereference(pb.get(b"App").ok()?)
        .ok()?
        .1
        .as_dict()
        .ok()?;
    pdf_name_field(doc, app, b"Name").or_else(|| pdf_text_field(doc, app, b"Name"))
}

fn upper_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}

/// Read-only verification of legacy ISO 32000-1 §12.8.3.2 `adbe.x509.rsa_sha1` signatures.
///
/// `/Contents` holds a DER `OCTET STRING` wrapping the raw PKCS#1 v1.5 RSA signature
/// (zero-padded to the `/Contents` reservation), and `/Cert` holds either the signer's
/// X.509 DER certificate string or an array whose first element is the signer certificate.
fn verify_x509_rsa_sha1(
    doc: &Document,
    dict: &Dictionary,
    raw_contents: &[u8],
    slices: &[&[u8]],
) -> Result<SignatureCheck, Integrity> {
    let cert_obj = doc
        .dereference(dict.get(b"Cert").map_err(|_| Integrity::Invalid)?)
        .map_err(|_| Integrity::Invalid)?
        .1;
    let cert_der = match cert_obj {
        Object::String(bytes, _) => bytes.clone(),
        Object::Array(items) => {
            let first = items.first().ok_or(Integrity::Invalid)?;
            doc.dereference(first)
                .map_err(|_| Integrity::Invalid)?
                .1
                .as_str()
                .map_err(|_| Integrity::Invalid)?
                .to_vec()
        }
        _ => return Err(Integrity::Invalid),
    };
    firmica_cades::verify_pdf_x509_rsa_sha1(raw_contents, &cert_der, slices).map_err(|error| {
        match error {
            firmica_cades::VerificationError::Invalid => Integrity::Invalid,
            firmica_cades::VerificationError::Unsupported => Integrity::Unsupported,
        }
    })
}

/// Convert a PDF date string (`D:YYYYMMDDHHmmSS[Z|±HH'mm']`) to ISO-8601.
fn parse_pdf_date(raw: String) -> Option<String> {
    let body = raw.strip_prefix("D:").unwrap_or(&raw);
    let bytes = body.as_bytes();
    if bytes.len() < 14 || !bytes[..14].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year = &body[0..4];
    let month = &body[4..6];
    let day = &body[6..8];
    let hour = &body[8..10];
    let min = &body[10..12];
    let sec = &body[12..14];
    let tz_raw = &body[14..];
    let tz = if tz_raw.is_empty() || tz_raw.starts_with('Z') {
        "Z".to_owned()
    } else if (tz_raw.starts_with('+') || tz_raw.starts_with('-'))
        && tz_raw.len() >= 3
        && tz_raw.as_bytes()[1..3].iter().all(u8::is_ascii_digit)
    {
        let sign = &tz_raw[0..1];
        let hh = &tz_raw[1..3];
        let rest = tz_raw[3..].trim_start_matches('\'');
        let mm = if rest.len() >= 2 && rest.as_bytes()[..2].iter().all(u8::is_ascii_digit) {
            &rest[..2]
        } else {
            "00"
        };
        format!("{sign}{hh}:{mm}")
    } else {
        "Z".to_owned()
    };
    Some(format!("{year}-{month}-{day}T{hour}:{min}:{sec}{tz}"))
}
