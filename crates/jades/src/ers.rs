//! ETSI TS 119 182-3 JAdES embedded Evidence Records (`etsiU` `ers` / `er` components).
//!
//! Supports embedding, extracting, verifying, and renewing RFC 4998 ASN.1 Evidence Records
//! and embedding/extracting RFC 6283 XML Evidence Records inside a JAdES Flattened or General
//! JSON signature's `header.etsiU` array.

use crate::{
    error::{JadesError, VerificationError},
    header::{encode_etsi_u_component, JwsJsonEnvelope},
    jcs::jcs_canonicalize,
    ltv::{ensure_uniform_b64url_strings, parse_envelope, serialize_envelope},
    MAX_SIGNATURE_BYTES,
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use firmica_cades::ers::{self as cades_ers, EvidenceRecordCheck};
use firmica_signing::DigestAlgorithm;
use serde_json::{Map, Value};

const MAX_ETSI_U_ITEMS: usize = 64;
const MAX_ER_BYTES: usize = 4 * 1024 * 1024;

/// One Evidence Record extracted from a JAdES signature's `header.etsiU` array.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EmbeddedJadesEvidenceRecord {
    /// Embedded RFC 4998 ASN.1 `EvidenceRecord`, already hash-tree and RFC 3161 timestamp
    /// verified against the JAdES signature's ETSI TS 119 182-3 data group digest.
    Asn1 {
        /// Zero-based signature index within the JAdES document.
        signature_index: usize,
        /// Verified ASN.1 ERS check result.
        check: EvidenceRecordCheck,
    },
    /// Embedded RFC 6283 XML Evidence Record paired with the ordered ETSI TS 119 182-3
    /// signature component byte chunks needed to verify the digest group.
    Xml {
        /// Zero-based signature index within the JAdES document.
        signature_index: usize,
        /// UTF-8 XML bytes of the embedded `<EvidenceRecord>`.
        er_xml: Vec<u8>,
        /// Ordered component octet streams of the covered JAdES signature.
        signature_components: Vec<Vec<u8>>,
    },
}

/// Compute the ETSI TS 119 182-3 signature data group digest over the target JAdES signature's
/// components (`payload`, `protected`, `signature`, and all preceding `etsiU` entries).
pub fn jades_sealing_evidence_record_digest(
    jades_json: &[u8],
    sig_index: Option<usize>,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, JadesError> {
    let env = parse_envelope(jades_json)?;
    let parts = env.signature_parts_at(sig_index)?;
    let components = collect_jades_ers_components(
        env.payload(),
        parts.protected,
        parts.signature,
        parts.header,
        None,
    )?;
    Ok(compute_jades_digest_group(&components, digest_alg))
}

/// Compute the single sorted-hash data group digest from ordered JAdES signature components
/// per RFC 4998 §4.2 / ETSI TS 119 182-3.
pub fn compute_jades_digest_group(components: &[Vec<u8>], digest_alg: DigestAlgorithm) -> Vec<u8> {
    let mut digests: Vec<Vec<u8>> = components.iter().map(|c| digest_alg.digest(c)).collect();
    if digests.len() == 1 {
        return digests.pop().unwrap_or_default();
    }
    digests.sort();
    let total: usize = digests.iter().map(Vec::len).sum();
    let mut concat = Vec::with_capacity(total);
    for d in digests {
        concat.extend_from_slice(&d);
    }
    digest_alg.digest(&concat)
}

/// Embed a DER-encoded RFC 4998 ASN.1 `EvidenceRecord` inside `header.etsiU` of the target
/// JAdES signature using `{ "ers": { "asn1Er": "<base64>" } }`.
pub fn embed_asn1_evidence_record(
    jades_json: &[u8],
    sig_index: Option<usize>,
    ers_der: &[u8],
) -> Result<Vec<u8>, JadesError> {
    if ers_der.is_empty() || ers_der.len() > MAX_ER_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let mut env = parse_envelope(jades_json)?;
    let header_slot = env.header_mut_at(sig_index)?;
    let mut header = header_slot.take().unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    ensure_uniform_b64url_strings(arr)?;
    arr.push(encode_etsi_u_component(&serde_json::json!({
        "ers": {
            "asn1Er": B64_STD.encode(ers_der)
        }
    }))?);
    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    *header_slot = Some(header);
    serialize_envelope(&env)
}

/// Embed an RFC 6283 XML Evidence Record inside `header.etsiU` of the target JAdES signature
/// using `{ "ers": { "xmlEr": "<base64>" } }`.
pub fn embed_xml_evidence_record(
    jades_json: &[u8],
    sig_index: Option<usize>,
    xml_ers: &[u8],
) -> Result<Vec<u8>, JadesError> {
    if xml_ers.is_empty() || xml_ers.len() > MAX_ER_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(xml_ers).map_err(|_| JadesError::InvalidOptions)?;
    if !text.contains("EvidenceRecord") || text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(JadesError::InvalidOptions);
    }
    let mut env = parse_envelope(jades_json)?;
    let header_slot = env.header_mut_at(sig_index)?;
    let mut header = header_slot.take().unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    ensure_uniform_b64url_strings(arr)?;
    arr.push(encode_etsi_u_component(&serde_json::json!({
        "ers": {
            "xmlEr": B64_STD.encode(xml_ers)
        }
    }))?);
    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    *header_slot = Some(header);
    serialize_envelope(&env)
}

/// Perform an in-place RFC 4998 §5.2 simple timestamp renewal on the last embedded ASN.1 ERS
/// inside the target JAdES signature's `header.etsiU`.
pub fn renew_embedded_asn1_evidence_record_timestamp<F, E>(
    jades_json: &[u8],
    sig_index: Option<usize>,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, JadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let mut env = parse_envelope(jades_json)?;
    let (etsi_u_idx, er_der) = find_last_embedded_asn1_er(&env, sig_index)?;
    let renewed = cades_ers::renew_evidence_record_timestamp(&er_der, nonce, exchange_tsa)
        .map_err(|_| JadesError::InvalidTimestamp)?;
    replace_embedded_asn1_er(&mut env, sig_index, etsi_u_idx, &renewed)?;
    serialize_envelope(&env)
}

/// Perform an in-place RFC 4998 §5.3 hash-tree renewal on the last embedded ASN.1 ERS
/// inside the target JAdES signature's `header.etsiU`, upgrading to `new_digest_alg`.
pub fn renew_embedded_asn1_evidence_record_hash_tree<F, E>(
    jades_json: &[u8],
    sig_index: Option<usize>,
    new_digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, JadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let mut env = parse_envelope(jades_json)?;
    let (etsi_u_idx, er_der) = find_last_embedded_asn1_er(&env, sig_index)?;
    let parts = env.signature_parts_at(sig_index)?;
    let components = collect_jades_ers_components(
        env.payload(),
        parts.protected,
        parts.signature,
        parts.header,
        Some(etsi_u_idx),
    )?;
    let group_digest = compute_jades_digest_group(&components, new_digest_alg);
    let renewed = cades_ers::renew_evidence_record_hash_tree_from_digests(
        &er_der,
        &[group_digest],
        new_digest_alg,
        nonce,
        exchange_tsa,
    )
    .map_err(|_| JadesError::InvalidTimestamp)?;
    replace_embedded_asn1_er(&mut env, sig_index, etsi_u_idx, &renewed)?;
    serialize_envelope(&env)
}

/// Extract and verify all embedded ASN.1 / XML Evidence Records across all signatures in a
/// JAdES Flattened or General JSON document.
pub fn extract_embedded_evidence_records(
    jades_json: &[u8],
) -> Result<Vec<EmbeddedJadesEvidenceRecord>, VerificationError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(jades_json).map_err(|_| VerificationError::Invalid)?;
    let root: Value = serde_json::from_str(text).map_err(|_| VerificationError::Invalid)?;
    let obj = root.as_object().ok_or(VerificationError::Invalid)?;
    let payload_b64 = obj.get("payload").and_then(Value::as_str).unwrap_or("");

    let mut out = Vec::new();
    if let Some(sigs) = obj.get("signatures").and_then(Value::as_array) {
        for (idx, sig) in sigs.iter().enumerate() {
            let sig_obj = sig.as_object().ok_or(VerificationError::Invalid)?;
            extract_ers_from_sig(payload_b64, idx, sig_obj, &mut out)?;
        }
    } else {
        extract_ers_from_sig(payload_b64, 0, obj, &mut out)?;
    }
    Ok(out)
}

fn extract_ers_from_sig(
    payload_b64: &str,
    sig_index: usize,
    sig_obj: &Map<String, Value>,
    out: &mut Vec<EmbeddedJadesEvidenceRecord>,
) -> Result<(), VerificationError> {
    let protected_b64 = sig_obj
        .get("protected")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    let signature_b64 = sig_obj
        .get("signature")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    let header_opt = sig_obj.get("header").and_then(Value::as_object);
    let Some(etsi_u) = header_opt
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };

    for (idx, item) in etsi_u.iter().take(MAX_ETSI_U_ITEMS).enumerate() {
        let map = decode_etsi_u_map(item).ok_or(VerificationError::Invalid)?;
        let Some(er_container) = map
            .get("ers")
            .or_else(|| map.get("er"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        let components = collect_jades_ers_components(
            payload_b64,
            protected_b64,
            signature_b64,
            header_opt,
            Some(idx),
        )
        .map_err(|_| VerificationError::Invalid)?;

        if let Some(b64) = er_container
            .get("asn1Er")
            .or_else(|| er_container.get("er"))
            .and_then(Value::as_str)
        {
            let der = B64_STD
                .decode(b64)
                .map_err(|_| VerificationError::Invalid)?;
            let check = cades_ers::verify_evidence_record_with_digest_fn(&der, |alg| {
                vec![compute_jades_digest_group(&components, alg)]
            })
            .map_err(|_| VerificationError::Invalid)?;
            out.push(EmbeddedJadesEvidenceRecord::Asn1 {
                signature_index: sig_index,
                check,
            });
        }
        if let Some(b64) = er_container.get("xmlEr").and_then(Value::as_str) {
            let xml = B64_STD
                .decode(b64)
                .map_err(|_| VerificationError::Invalid)?;
            if xml.is_empty() {
                return Err(VerificationError::Invalid);
            }
            out.push(EmbeddedJadesEvidenceRecord::Xml {
                signature_index: sig_index,
                er_xml: xml,
                signature_components: components,
            });
        }
    }
    Ok(())
}

fn find_last_embedded_asn1_er(
    env: &JwsJsonEnvelope,
    sig_index: Option<usize>,
) -> Result<(usize, Vec<u8>), JadesError> {
    let parts = env.signature_parts_at(sig_index)?;
    let etsi_u = parts
        .header
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
        .ok_or(JadesError::InvalidExistingSignature)?;
    let mut found = None;
    for (idx, item) in etsi_u.iter().enumerate() {
        let Some(map) = decode_etsi_u_map(item) else {
            continue;
        };
        if let Some(b64) = map
            .get("ers")
            .or_else(|| map.get("er"))
            .and_then(Value::as_object)
            .and_then(|o| o.get("asn1Er").or_else(|| o.get("er")))
            .and_then(Value::as_str)
        {
            let der = B64_STD
                .decode(b64)
                .map_err(|_| JadesError::InvalidExistingSignature)?;
            found = Some((idx, der));
        }
    }
    found.ok_or(JadesError::InvalidExistingSignature)
}

fn replace_embedded_asn1_er(
    env: &mut JwsJsonEnvelope,
    sig_index: Option<usize>,
    etsi_u_idx: usize,
    new_er_der: &[u8],
) -> Result<(), JadesError> {
    let header_slot = env.header_mut_at(sig_index)?;
    let header = header_slot
        .as_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    let arr = header
        .get_mut("etsiU")
        .and_then(Value::as_array_mut)
        .ok_or(JadesError::InvalidExistingSignature)?;
    let slot = arr
        .get_mut(etsi_u_idx)
        .ok_or(JadesError::InvalidExistingSignature)?;
    *slot = encode_etsi_u_component(&serde_json::json!({
        "ers": {
            "asn1Er": B64_STD.encode(new_er_der)
        }
    }))?;
    Ok(())
}

fn collect_jades_ers_components(
    payload_b64: &str,
    protected_b64: &str,
    signature_b64: &str,
    header: Option<&Map<String, Value>>,
    stop_before_idx: Option<usize>,
) -> Result<Vec<Vec<u8>>, JadesError> {
    let mut components = Vec::new();
    if !payload_b64.is_empty() {
        components.push(payload_b64.as_bytes().to_vec());
    }
    components.push(protected_b64.as_bytes().to_vec());
    components.push(signature_b64.as_bytes().to_vec());
    if let Some(arr) = header
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
    {
        let limit = stop_before_idx.unwrap_or(arr.len()).min(arr.len());
        for item in &arr[..limit] {
            match item {
                Value::String(s) => components.push(s.as_bytes().to_vec()),
                Value::Object(_) => {
                    let canon = jcs_canonicalize(item)?;
                    components.push(canon.into_bytes());
                }
                _ => return Err(JadesError::InvalidExistingSignature),
            }
        }
    }
    Ok(components)
}

fn decode_etsi_u_map(item: &Value) -> Option<Map<String, Value>> {
    match item {
        Value::String(s) => {
            let decoded = B64_URL.decode(s).ok()?;
            serde_json::from_slice::<Value>(&decoded)
                .ok()?
                .as_object()
                .cloned()
        }
        Value::Object(m) => Some(m.clone()),
        _ => None,
    }
}
