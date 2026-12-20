//! PAdES-B-LT / B-LTA Document Security Store (`/DSS`) and Validation-Related
//! Information (`/VRI`) incremental updates per ETSI EN 319 142-1 §5.4 and
//! ISO 32000-2 §12.8.4.3.

use crate::{PadesError, VerificationError, MAX_SIGNATURE_BYTES};
use der::{Any, Decode, Reader, SliceReader, Tag, Tagged};
use firmica_signing::{limits::MAX_CONTENT_BYTES, verification::legacy_sha1_digest};
use lopdf::{
    dictionary, encryption, Dictionary, Document, IncrementalDocument, LoadOptions, Object,
    ObjectId, Stream,
};
use std::collections::BTreeSet;

const MAX_DSS_ITEMS_PER_KIND: usize = 256;
const MAX_DSS_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Validation-related DER artifacts (certificates, CRLs, OCSP responses) to embed in
/// a PDF catalog's Document Security Store (`/DSS`) and per-signature `/VRI` entries.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidationData {
    /// DER-encoded X.509 certificates (e.g. signer chain, TSA chain, OCSP responder certs).
    pub certificates: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 CRLs (`CertificateList`).
    pub crls: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 OCSP responses (`OCSPResponse`).
    pub ocsps: Vec<Vec<u8>>,
}

impl ValidationData {
    /// Returns `true` when no certificates, CRLs, or OCSP responses are supplied.
    pub fn is_empty(&self) -> bool {
        self.certificates.is_empty() && self.crls.is_empty() && self.ocsps.is_empty()
    }

    fn validate(&self) -> Result<(), PadesError> {
        if self.is_empty() {
            return Err(PadesError::Encoding);
        }
        if self.certificates.len() > MAX_DSS_ITEMS_PER_KIND
            || self.crls.len() > MAX_DSS_ITEMS_PER_KIND
            || self.ocsps.len() > MAX_DSS_ITEMS_PER_KIND
        {
            return Err(PadesError::InputTooLarge);
        }
        let mut total = 0usize;
        for der in self
            .certificates
            .iter()
            .chain(&self.crls)
            .chain(&self.ocsps)
        {
            if der.is_empty() {
                return Err(PadesError::Encoding);
            }
            total = total.saturating_add(der.len());
            if total > MAX_DSS_TOTAL_BYTES {
                return Err(PadesError::InputTooLarge);
            }
            validate_der_sequence(der)?;
        }
        Ok(())
    }
}

/// Offline summary of a PDF catalog's Document Security Store (`/DSS`) and `/VRI` entries.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DssSummary {
    /// Number of certificate streams listed in `/DSS /Certs`.
    pub cert_count: usize,
    /// Number of CRL streams listed in `/DSS /CRLs`.
    pub crl_count: usize,
    /// Number of OCSP response streams listed in `/DSS /OCSPs`.
    pub ocsp_count: usize,
    /// Uppercase SHA-1 hex keys present in `/DSS /VRI`.
    pub vri_keys: Vec<String>,
}

/// Append an incremental PAdES-B-LT `/DSS` + `/VRI` update to a signed PDF without
/// modifying any prior signed bytes.
///
/// Embeds deduplicated `/Certs`, `/CRLs`, and `/OCSPs` stream objects into the catalog's
/// `/DSS` dictionary and populates `/DSS /VRI /<UPPERCASE_SHA1_OF_CONTENTS>` for every
/// signature that does not already have a `/VRI` entry (preserving prior signatures' `/VRI`
/// dictionaries across multi-signature and LTA renewal updates per ETSI EN 319 142-1 §5.4.2.2
/// and ISO 32000-2 §12.8.4.3).
/// Composing this with [`crate::timestamp_pdf_with_digest`] produces a PAdES-B-LTA PDF.
pub fn add_dss(pdf: &[u8], validation: &ValidationData) -> Result<Vec<u8>, PadesError> {
    add_dss_inner(pdf, validation, None)
}

/// Append an incremental PAdES-B-LT `/DSS` update targeting explicit uppercase SHA-1 hex
/// `/VRI` keys (or preserving existing `/VRI` entries for untargeted signatures).
pub fn add_dss_for_vri_keys(
    pdf: &[u8],
    validation: &ValidationData,
    target_vri_keys: &[String],
) -> Result<Vec<u8>, PadesError> {
    add_dss_inner(pdf, validation, Some(target_vri_keys))
}

fn add_dss_inner(
    pdf: &[u8],
    validation: &ValidationData,
    explicit_vri_keys: Option<&[String]>,
) -> Result<Vec<u8>, PadesError> {
    validation.validate()?;
    if pdf.len() > MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    if !pdf.starts_with(b"%PDF-") || !pdf.trim_ascii_end().ends_with(b"%%EOF") {
        return Err(PadesError::InvalidPdf);
    }
    let mut doc = Document::load_mem_with_options(
        pdf,
        LoadOptions {
            strict: true,
            max_decompressed_size: Some(MAX_CONTENT_BYTES),
            ..Default::default()
        },
    )
    .map_err(|_| PadesError::InvalidPdf)?;
    if doc.objects.len() > 100_000 || doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(PadesError::UnsupportedPdf);
    }
    if let Some(state) = doc.encryption_state.as_ref() {
        if state.encrypt_object_id().is_none() {
            return Err(PadesError::UnsupportedPdf);
        }
    }

    let root_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| PadesError::InvalidPdf)?;
    let mut catalog = doc.catalog().map_err(|_| PadesError::InvalidPdf)?.clone();

    let vri_keys: Vec<String> = match explicit_vri_keys {
        Some(keys) => keys.to_vec(),
        None => collect_signature_vri_keys(pdf, &doc)?,
    };

    // Inspect any existing /DSS so repeated B-LT updates merge cleanly instead of clobbering.
    let mut existing_dss = match catalog.get(b"DSS") {
        Ok(obj) => doc
            .dereference(obj)
            .and_then(|(_, val)| val.as_dict())
            .map_err(|_| PadesError::InvalidPdf)?
            .clone(),
        Err(_) => Dictionary::new(),
    };
    let mut certs_arr = existing_stream_refs(&doc, &existing_dss, b"Certs")?;
    let mut crls_arr = existing_stream_refs(&doc, &existing_dss, b"CRLs")?;
    let mut ocsps_arr = existing_stream_refs(&doc, &existing_dss, b"OCSPs")?;
    let mut existing_vri = match existing_dss.get(b"VRI") {
        Ok(obj) => doc
            .dereference(obj)
            .and_then(|(_, val)| val.as_dict())
            .map_err(|_| PadesError::InvalidPdf)?
            .clone(),
        Err(_) => Dictionary::new(),
    };

    let encryption_state = doc.encryption_state.take();
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), doc);

    let new_cert_refs =
        append_dedup_streams(&mut update, &mut certs_arr, &validation.certificates)?;
    let new_crl_refs = append_dedup_streams(&mut update, &mut crls_arr, &validation.crls)?;
    let new_ocsp_refs = append_dedup_streams(&mut update, &mut ocsps_arr, &validation.ocsps)?;

    if !certs_arr.is_empty() {
        existing_dss.set("Certs", Object::Array(certs_arr.clone()));
    }
    if !crls_arr.is_empty() {
        existing_dss.set("CRLs", Object::Array(crls_arr.clone()));
    }
    if !ocsps_arr.is_empty() {
        existing_dss.set("OCSPs", Object::Array(ocsps_arr.clone()));
    }

    if !vri_keys.is_empty() {
        let mut modified_vri = false;
        for key_hex in &vri_keys {
            // When updating automatically (`explicit_vri_keys.is_none()`), preserve existing
            // per-signature /VRI dictionaries so earlier signatures' VRI snapshots are not
            // overwritten during multi-signature or LTA renewal updates.
            if explicit_vri_keys.is_none() && existing_vri.has(key_hex.as_bytes()) {
                continue;
            }
            let mut vri_entry = dictionary! { "Type" => "VRI" };
            if !new_cert_refs.is_empty() {
                vri_entry.set("Cert", Object::Array(new_cert_refs.clone()));
            }
            if !new_crl_refs.is_empty() {
                vri_entry.set("CRL", Object::Array(new_crl_refs.clone()));
            }
            if !new_ocsp_refs.is_empty() {
                vri_entry.set("OCSP", Object::Array(new_ocsp_refs.clone()));
            }
            let vri_id = update.new_document.add_object(vri_entry);
            existing_vri.set(key_hex.as_bytes().to_vec(), Object::Reference(vri_id));
            modified_vri = true;
        }
        if modified_vri || existing_dss.has(b"VRI") {
            let vri_dict_id = update.new_document.add_object(existing_vri);
            existing_dss.set("VRI", Object::Reference(vri_dict_id));
        }
    }

    let dss_id = update.new_document.add_object(existing_dss);
    catalog.set("DSS", Object::Reference(dss_id));

    if update.get_prev_documents().version != "2.0" {
        catalog.set("Version", Object::Name(b"1.7".to_vec()));
        let mut extensions = match catalog.get(b"Extensions") {
            Ok(obj) => update
                .get_prev_documents()
                .dereference(obj)
                .and_then(|(_, val)| val.as_dict())
                .cloned()
                .unwrap_or_default(),
            Err(_) => Dictionary::new(),
        };
        let level = extensions
            .get(b"ADBE")
            .ok()
            .and_then(|o| update.get_prev_documents().dereference(o).ok())
            .and_then(|(_, o)| o.as_dict().ok())
            .and_then(|d| d.get(b"ExtensionLevel").ok())
            .and_then(|o| o.as_i64().ok())
            .unwrap_or(0);
        if level < 8 {
            extensions.set(
                "ADBE",
                dictionary! {"BaseVersion" => "1.7", "ExtensionLevel" => 8},
            );
        }
        catalog.set("Extensions", extensions);
    }

    update.new_document.set_object(root_id, catalog);

    if let Some(state) = encryption_state {
        let encrypt_id = state
            .encrypt_object_id()
            .ok_or(PadesError::UnsupportedPdf)?;
        for (&obj_id, obj) in &mut update.new_document.objects {
            encryption::encrypt_object(&state, obj_id, obj).map_err(|_| PadesError::Encoding)?;
        }
        update
            .new_document
            .trailer
            .set(b"Encrypt", Object::Reference(encrypt_id));
    }

    let mut out = Vec::with_capacity(pdf.len() + 4096);
    update.save_to(&mut out).map_err(|_| PadesError::Encoding)?;
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(PadesError::InputTooLarge);
    }
    Ok(out)
}

/// Inspect a PDF's catalog `/DSS` and `/VRI` entries offline.
///
/// Returns `Ok(None)` when the PDF does not contain a `/DSS` dictionary.
pub fn inspect_dss(pdf: &[u8]) -> Result<Option<DssSummary>, VerificationError> {
    if pdf.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    if !pdf.starts_with(b"%PDF-") || !pdf.trim_ascii_end().ends_with(b"%%EOF") {
        return Err(VerificationError::Invalid);
    }
    let doc = Document::load_mem_with_options(
        pdf,
        LoadOptions {
            strict: true,
            max_decompressed_size: Some(MAX_CONTENT_BYTES),
            ..Default::default()
        },
    )
    .map_err(|_| VerificationError::Invalid)?;
    if doc.objects.len() > 100_000 || doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(VerificationError::Unsupported);
    }
    inspect_dss_document(&doc)
}

pub(crate) fn inspect_dss_document(
    doc: &Document,
) -> Result<Option<DssSummary>, VerificationError> {
    let root = doc.catalog().map_err(|_| VerificationError::Invalid)?;
    let Ok(dss_obj) = root.get(b"DSS") else {
        return Ok(None);
    };
    let dss = doc
        .dereference(dss_obj)
        .and_then(|(_, obj)| obj.as_dict())
        .map_err(|_| VerificationError::Invalid)?;

    let count_streams = |key: &[u8]| -> Result<usize, VerificationError> {
        let Ok(arr_obj) = dss.get(key) else {
            return Ok(0);
        };
        let arr = doc
            .dereference(arr_obj)
            .and_then(|(_, obj)| obj.as_array())
            .map_err(|_| VerificationError::Invalid)?;
        for item in arr {
            let (_, resolved) = doc
                .dereference(item)
                .map_err(|_| VerificationError::Invalid)?;
            if resolved.as_stream().is_err() {
                return Err(VerificationError::Invalid);
            }
        }
        Ok(arr.len())
    };

    let cert_count = count_streams(b"Certs")?;
    let crl_count = count_streams(b"CRLs")?;
    let ocsp_count = count_streams(b"OCSPs")?;

    let mut vri_keys = Vec::new();
    if let Ok(vri_obj) = dss.get(b"VRI") {
        let vri = doc
            .dereference(vri_obj)
            .and_then(|(_, obj)| obj.as_dict())
            .map_err(|_| VerificationError::Invalid)?;
        for (key, _) in vri.iter() {
            if let Ok(text) = std::str::from_utf8(key) {
                vri_keys.push(text.to_owned());
            }
        }
        vri_keys.sort();
    }

    Ok(Some(DssSummary {
        cert_count,
        crl_count,
        ocsp_count,
        vri_keys,
    }))
}

/// Extract embedded DER certificates, CRLs, and OCSP responses from a PDF catalog's
/// Document Security Store (`/DSS`) without modifying the document.
///
/// Returns an empty [`ValidationData`] when the PDF has no `/DSS` dictionary.
pub fn extract_dss(pdf: &[u8]) -> Result<ValidationData, VerificationError> {
    if pdf.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    if !pdf.starts_with(b"%PDF-") || !pdf.trim_ascii_end().ends_with(b"%%EOF") {
        return Err(VerificationError::Invalid);
    }
    let doc = Document::load_mem_with_options(
        pdf,
        LoadOptions {
            strict: true,
            max_decompressed_size: Some(MAX_CONTENT_BYTES),
            ..Default::default()
        },
    )
    .map_err(|_| VerificationError::Invalid)?;
    if doc.objects.len() > 100_000 || doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(VerificationError::Unsupported);
    }
    let root = doc.catalog().map_err(|_| VerificationError::Invalid)?;
    let Ok(dss_obj) = root.get(b"DSS") else {
        return Ok(ValidationData::default());
    };
    let dss = doc
        .dereference(dss_obj)
        .and_then(|(_, obj)| obj.as_dict())
        .map_err(|_| VerificationError::Invalid)?;

    let read_streams = |key: &[u8]| -> Result<Vec<Vec<u8>>, VerificationError> {
        let Ok(arr_obj) = dss.get(key) else {
            return Ok(Vec::new());
        };
        let arr = doc
            .dereference(arr_obj)
            .and_then(|(_, obj)| obj.as_array())
            .map_err(|_| VerificationError::Invalid)?;
        let mut out = Vec::new();
        for item in arr.iter().take(MAX_DSS_ITEMS_PER_KIND) {
            let (_, resolved) = doc
                .dereference(item)
                .map_err(|_| VerificationError::Invalid)?;
            let stream = resolved
                .as_stream()
                .map_err(|_| VerificationError::Invalid)?;
            let content = stream
                .decompressed_content()
                .unwrap_or_else(|_| stream.content.clone());
            if !content.is_empty() && !out.contains(&content) {
                out.push(content);
            }
        }
        Ok(out)
    };

    Ok(ValidationData {
        certificates: read_streams(b"Certs")?,
        crls: read_streams(b"CRLs")?,
        ocsps: read_streams(b"OCSPs")?,
    })
}

fn validate_der_sequence(bytes: &[u8]) -> Result<(), PadesError> {
    let mut reader = SliceReader::new(bytes).map_err(|_| PadesError::Encoding)?;
    let any = Any::decode(&mut reader).map_err(|_| PadesError::Encoding)?;
    if any.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(PadesError::Encoding);
    }
    Ok(())
}

fn existing_stream_refs(
    doc: &Document,
    dss: &Dictionary,
    key: &[u8],
) -> Result<Vec<Object>, PadesError> {
    let Ok(arr_obj) = dss.get(key) else {
        return Ok(Vec::new());
    };
    let arr = doc
        .dereference(arr_obj)
        .and_then(|(_, obj)| obj.as_array())
        .map_err(|_| PadesError::InvalidPdf)?;
    Ok(arr.clone())
}

fn append_dedup_streams(
    update: &mut IncrementalDocument,
    existing_refs: &mut Vec<Object>,
    items: &[Vec<u8>],
) -> Result<Vec<Object>, PadesError> {
    let mut existing_blobs: Vec<(ObjectId, Vec<u8>)> = Vec::new();
    for obj in existing_refs.iter() {
        if let Ok(id) = obj.as_reference() {
            if let Ok(stream) = update
                .get_prev_documents()
                .get_object(id)
                .and_then(Object::as_stream)
            {
                let content = stream
                    .decompressed_content()
                    .unwrap_or_else(|_| stream.content.clone());
                existing_blobs.push((id, content));
            }
        }
    }

    let mut out_refs = Vec::with_capacity(items.len());
    for blob in items {
        if let Some((id, _)) = existing_blobs.iter().find(|(_, raw)| raw == blob) {
            let reference = Object::Reference(*id);
            if !out_refs.contains(&reference) {
                out_refs.push(reference);
            }
            continue;
        }
        let stream = Stream::new(dictionary! {}, blob.clone());
        let id = update.new_document.add_object(stream);
        existing_blobs.push((id, blob.clone()));
        let reference = Object::Reference(id);
        existing_refs.push(reference.clone());
        out_refs.push(reference);
    }
    Ok(out_refs)
}

fn collect_signature_vri_keys(pdf: &[u8], doc: &Document) -> Result<Vec<String>, PadesError> {
    let root = doc.catalog().map_err(|_| PadesError::InvalidPdf)?;
    let Ok(form_obj) = root.get(b"AcroForm") else {
        return Ok(Vec::new());
    };
    let form = doc
        .dereference(form_obj)
        .and_then(|(_, obj)| obj.as_dict())
        .map_err(|_| PadesError::InvalidPdf)?;
    let Ok(fields_obj) = form.get(b"Fields") else {
        return Ok(Vec::new());
    };
    let fields = doc
        .dereference(fields_obj)
        .and_then(|(_, obj)| obj.as_array())
        .map_err(|_| PadesError::InvalidPdf)?;

    let mut stack: Vec<(&Object, bool)> = fields.iter().map(|f| (f, false)).collect();
    let mut seen = BTreeSet::new();
    let mut keys = Vec::new();
    while let Some((field, inherited)) = stack.pop() {
        if let Ok(id) = field.as_reference() {
            if !seen.insert(id) {
                return Err(PadesError::InvalidPdf);
            }
        }
        let dict = doc
            .dereference(field)
            .and_then(|(_, obj)| obj.as_dict())
            .map_err(|_| PadesError::InvalidPdf)?;
        let is_sig = dict
            .get(b"FT")
            .and_then(Object::as_name)
            .map_or(inherited, |name| name == b"Sig");
        if is_sig {
            if let Ok(v) = dict.get(b"V") {
                if let Ok((_, Object::Dictionary(sig_dict))) = doc.dereference(v) {
                    // ISO 32000-2 §12.8.4.3: VRI key is uppercase SHA-1 of raw /Contents bytes.
                    // Prefer decoding the raw hex slice from `pdf` via /ByteRange so encrypted
                    // PDFs are unaffected by lopdf's automatic string decryption.
                    let raw_from_br = raw_contents_from_byte_range(pdf, sig_dict);
                    let raw_slice: Option<&[u8]> = raw_from_br
                        .as_deref()
                        .or_else(|| sig_dict.get(b"Contents").and_then(Object::as_str).ok());
                    if let Some(contents) = raw_slice {
                        let digest = legacy_sha1_digest(contents);
                        let key = upper_hex(&digest);
                        if !keys.contains(&key) {
                            keys.push(key);
                        }
                    }
                }
            }
        }
        if let Ok(kids) = dict.get(b"Kids") {
            let kids = doc
                .dereference(kids)
                .and_then(|(_, obj)| obj.as_array())
                .map_err(|_| PadesError::InvalidPdf)?;
            stack.extend(kids.iter().map(|k| (k, is_sig)));
        }
    }
    Ok(keys)
}

fn raw_contents_from_byte_range(pdf: &[u8], sig_dict: &Dictionary) -> Option<Vec<u8>> {
    let br = sig_dict.get(b"ByteRange").and_then(Object::as_array).ok()?;
    if br.len() != 4 {
        return None;
    }
    let a = usize::try_from(br[0].as_i64().ok()?).ok()?;
    let b = usize::try_from(br[1].as_i64().ok()?).ok()?;
    let c = usize::try_from(br[2].as_i64().ok()?).ok()?;
    let start = a.checked_add(b)?;
    let gap = pdf.get(start..c)?;
    let inner = gap.strip_prefix(b"<")?.strip_suffix(b">")?;
    let mut out = Vec::with_capacity(inner.len() / 2);
    let mut hi: Option<u8> = None;
    for &byte in inner {
        if byte.is_ascii_whitespace() {
            continue;
        }
        let nibble = match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => return None,
        };
        if let Some(h) = hi.take() {
            out.push((h << 4) | nibble);
        } else {
            hi = Some(nibble);
        }
    }
    if let Some(h) = hi {
        out.push(h << 4);
    }
    Some(out)
}

fn upper_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02X}");
    }
    out
}
