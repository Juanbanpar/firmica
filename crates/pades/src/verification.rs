use crate::MAX_SIGNATURE_BYTES;
use firmica_signing::{
    limits::MAX_CONTENT_BYTES,
    verification::{Integrity, SignatureCheck},
};
use lopdf::{encryption, xref::XrefEntry, Dictionary, Document, LoadOptions, Object, StringFormat};
use std::collections::BTreeSet;

const MAX_REVISIONS: usize = 32;
const MAX_SIGNATURES: usize = 32;

/// One signature and its relation to the opened PDF.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfSignatureCheck {
    /// Integrity of the signed revision and identity claimed by its signing certificate.
    pub signature: SignatureCheck,
    /// True when bytes other than trailing whitespace follow a verified revision.
    pub later_revision: bool,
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
    if pdf.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let final_document = load(pdf)?;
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
            historical = match load(revision) {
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
            let offset = id.and_then(|id| match document.reference_table.get(id.0)? {
                XrefEntry::Normal { offset, generation } if *generation == id.1 => Some(*offset),
                _ => None,
            });
            if let Some(id) = id {
                if !seen.insert((id, byte_range, offset)) {
                    continue;
                }
            }
            if result.len() >= MAX_SIGNATURES {
                return Err(VerificationError::Unsupported);
            }
            let check = match (id, byte_range) {
                (Some(id), Some([start, end, size])) => check_pdf(
                    pdf,
                    id,
                    signature,
                    document.encryption_state.as_ref(),
                    start,
                    end,
                    size,
                ),
                (Some(_), None) => Err(Integrity::Invalid),
                (None, _) => Err(Integrity::Unsupported),
            };
            let (signature, later_revision) = check.unwrap_or_else(|status| (status.into(), false));
            result.push(PdfSignatureCheck {
                signature,
                later_revision,
            });
        }
    }
    if revisions == 0 {
        return Err(VerificationError::Invalid);
    }
    Ok(result)
}

fn load(pdf: &[u8]) -> Result<Document, VerificationError> {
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
    Ok(doc)
}

fn footer_xref(prefix: &[u8]) -> Option<usize> {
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

fn signature_values(doc: &Document) -> Result<Vec<&Object>, VerificationError> {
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
                if !value.is_null() {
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

fn range(signature: &Dictionary) -> Result<[usize; 3], Integrity> {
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

fn check_pdf(
    pdf: &[u8],
    id: lopdf::ObjectId,
    signature: &Dictionary,
    encryption_state: Option<&encryption::EncryptionState>,
    start: usize,
    end: usize,
    size: usize,
) -> Result<(SignatureCheck, bool), Integrity> {
    let subfilter = signature
        .get(b"SubFilter")
        .and_then(Object::as_name)
        .map_err(|_| Integrity::Unsupported)?;
    if !matches!(subfilter, b"ETSI.CAdES.detached" | b"adbe.pkcs7.detached") {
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
    let doc = load(&proof).map_err(|_| Integrity::Invalid)?;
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
    let checks = firmica_cades::verify_pdf_slices(
        &raw_contents,
        &[&revision[..start], &revision[end..]],
        subfilter == b"ETSI.CAdES.detached",
    )
    .map_err(|error| match error {
        firmica_cades::VerificationError::Invalid => Integrity::Invalid,
        firmica_cades::VerificationError::Unsupported => Integrity::Unsupported,
    })?;
    let signature = checks.into_iter().next().ok_or(Integrity::Invalid)?;
    let later = signature.status == Integrity::Valid && !pdf[size..].trim_ascii().is_empty();
    Ok((signature, later))
}
