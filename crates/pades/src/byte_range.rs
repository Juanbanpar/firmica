use crate::PadesError;
use firmica_cades::{CadesExtendedOptions, CadesPolicyStoreInput};
use firmica_signing::{
    format::{PdfPolicyStore, SignaturePolicy},
    verification::Integrity,
    DigestAlgorithm, SignatureAlgorithm, SigningKey,
};

const RANGE: &[u8] = b"[0 9999999999 9999999999 9999999999]";

#[allow(clippy::too_many_arguments)]
pub(super) fn embed<F>(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    mut output: Vec<u8>,
    previous_length: usize,
    signature_object: u32,
    reserve: usize,
    policy: Option<&SignaturePolicy>,
    claimed_roles: &[String],
    ext: &CadesExtendedOptions,
    policy_store: Option<&PdfPolicyStore>,
    timestamp_fn: Option<F>,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    let (start, end) =
        locate_and_fill_byte_range(&mut output, previous_length, signature_object, reserve)?;
    let digest = algorithm
        .cms_digest()
        .digest_slices(&[&output[..start], &output[end..]]);
    let mut cms = firmica_cades::sign_pdf_digest_extended(
        key,
        &digest,
        algorithm,
        policy,
        claimed_roles,
        ext,
    )?;
    if let Some(store) = policy_store {
        let input = if let Some(doc_bytes) = &store.policy_document {
            CadesPolicyStoreInput::PolicyDocument(doc_bytes.clone())
        } else if let Some(uri) = &store.local_uri {
            CadesPolicyStoreInput::LocalUri(uri.clone())
        } else {
            return Err(PadesError::InvalidAppearance);
        };
        cms =
            firmica_cades::add_signature_policy_store(&cms, &store.sp_doc_spec_oid, &input, None)?;
    }
    if let Some(fetch_timestamp) = timestamp_fn {
        let sig_value = firmica_cades::latest_signature_value(&cms)?;
        let token_der = fetch_timestamp(&sig_value)?;
        cms = firmica_cades::add_timestamp_token(&cms, &token_der)?;
    }
    write_hex_contents(&mut output, start, end, reserve, &cms)?;
    Ok(output)
}

pub(super) fn embed_doc_timestamp<F>(
    mut output: Vec<u8>,
    previous_length: usize,
    signature_object: u32,
    reserve: usize,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
    let (start, end) =
        locate_and_fill_byte_range(&mut output, previous_length, signature_object, reserve)?;
    let slices: [&[u8]; 2] = [&output[..start], &output[end..]];
    let request_der = firmica_cades::build_timestamp_request_slices(digest_alg, &slices, nonce)?;
    let response_der = exchange_tsa(&request_der)?;
    let token_der =
        firmica_cades::extract_verified_timestamp_token_slices(&response_der, &slices, nonce)?;
    if firmica_cades::verify_pdf_timestamp_slices(&token_der, &slices).status != Integrity::Valid {
        return Err(PadesError::Encoding);
    }
    write_hex_contents(&mut output, start, end, reserve, &token_der)?;
    Ok(output)
}

pub(crate) fn locate_and_fill_byte_range(
    output: &mut [u8],
    previous_length: usize,
    signature_object: u32,
    reserve: usize,
) -> Result<(usize, usize), PadesError> {
    // Locate only within our own new signature object, never in untrusted original bytes.
    let object_header = format!("\n{} 0 obj", signature_object);
    let object_start =
        unique(&output[previous_length..], object_header.as_bytes())? + previous_length;
    let object_end = output[object_start..]
        .windows(6)
        .position(|v| v == b"endobj")
        .ok_or(PadesError::Encoding)?
        + object_start;
    let range_start = unique(&output[object_start..object_end], RANGE)? + object_start;
    let contents_key = unique(&output[object_start..object_end], b"/Contents")?
        + object_start
        + b"/Contents".len();
    let start = output[contents_key..object_end]
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .ok_or(PadesError::Encoding)?
        + contents_key;
    let end = start + reserve * 2 + 2;
    if output.get(start) != Some(&b'<')
        || output.get(end - 1) != Some(&b'>')
        || end > object_end
        || !output[start + 1..end - 1].iter().all(|b| *b == b'0')
    {
        return Err(PadesError::Encoding);
    }
    let range = format!("[0 {start} {end} {}]", output.len() - end);
    if range.len() > RANGE.len() {
        return Err(PadesError::Encoding);
    }
    output[range_start..range_start + RANGE.len()].fill(b' ');
    output[range_start..range_start + range.len()].copy_from_slice(range.as_bytes());
    Ok((start, end))
}

pub(crate) fn write_hex_contents(
    output: &mut [u8],
    start: usize,
    end: usize,
    reserve: usize,
    payload: &[u8],
) -> Result<(), PadesError> {
    if payload.len() > reserve {
        return Err(PadesError::Encoding);
    }
    let hex_len = payload.len().checked_mul(2).ok_or(PadesError::Encoding)?;
    if end.checked_sub(start).is_none_or(|n| n <= 2)
        || end > output.len()
        || output[start] != b'<'
        || output[end - 1] != b'>'
    {
        return Err(PadesError::Encoding);
    }
    let slot = &mut output[start + 1..end - 1];
    if slot.len() < hex_len || !slot.len().is_multiple_of(2) {
        return Err(PadesError::Encoding);
    }
    const HEX: &[u8] = b"0123456789ABCDEF";
    for (byte, pair) in payload.iter().zip(slot.as_chunks_mut::<2>().0) {
        pair[0] = HEX[(byte >> 4) as usize];
        pair[1] = HEX[(byte & 15) as usize];
    }
    slot[hex_len..].fill(b'0');
    Ok(())
}

fn unique(haystack: &[u8], needle: &[u8]) -> Result<usize, PadesError> {
    let mut found = haystack
        .windows(needle.len())
        .enumerate()
        .filter_map(|(i, v)| (v == needle).then_some(i));
    let first = found.next().ok_or(PadesError::Encoding)?;
    if found.next().is_some() {
        return Err(PadesError::Encoding);
    }
    Ok(first)
}
