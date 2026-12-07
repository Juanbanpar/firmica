use crate::PadesError;
use firmica_signing::{format::SignaturePolicy, SignatureAlgorithm, SigningKey};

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
    timestamp_fn: Option<F>,
) -> Result<Vec<u8>, PadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, PadesError>,
{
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
    let digest = algorithm
        .digest()
        .digest_slices(&[&output[..start], &output[end..]]);
    let mut cms = firmica_cades::sign_pdf_digest_with_options(
        key,
        &digest,
        algorithm,
        policy,
        claimed_roles,
    )?;
    if let Some(fetch_timestamp) = timestamp_fn {
        let sig_value = firmica_cades::latest_signature_value(&cms)?;
        let token_der = fetch_timestamp(&sig_value)?;
        cms = firmica_cades::add_timestamp_token(&cms, &token_der)?;
    }
    if cms.len() > reserve {
        return Err(PadesError::Encoding);
    }
    const HEX: &[u8] = b"0123456789ABCDEF";
    for (byte, pair) in cms
        .iter()
        .zip(output[start + 1..end - 1].as_chunks_mut::<2>().0)
    {
        pair[0] = HEX[(byte >> 4) as usize];
        pair[1] = HEX[(byte & 15) as usize];
    }
    Ok(output)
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
