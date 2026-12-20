//! Offline ETSI TS 119 182-1 JAdES-B-B / JAdES-B-T verification.

use crate::{
    error::VerificationError,
    header::{parse_jws_alg, RFC7515_STANDARD_HEADERS, SUPPORTED_CRIT_HEADERS},
    MAX_SIGNATURE_BYTES,
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use der::Decode;
use firmica_signing::{
    format::SignatureProductionPlace,
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity, SignatureCheck, TimestampCheck},
    DigestAlgorithm,
};
use serde_json::{Map, Value};
use x509_cert::Certificate;

const MAX_SIGNATURES: usize = 32;
const MAX_PROTECTED_HEADER_BYTES: usize = 256 * 1024;
const MAX_ETSI_U_ITEMS: usize = 32;
const MAX_TST_TOKEN_BYTES: usize = 256 * 1024;

/// Verify one or more JAdES signatures in RFC 7515 JWS Compact Serialization,
/// Flattened JSON Serialization, or General JSON Serialization.
///
/// Returns `Err(VerificationError::Unsupported)` when `bytes` is not a JAdES JWS
/// document, and `Err(VerificationError::Invalid)` when a JWS document is malformed.
pub fn verify(bytes: &[u8]) -> Result<Vec<SignatureCheck>, VerificationError> {
    if bytes.is_empty() || bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VerificationError::Unsupported)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(VerificationError::Unsupported);
    }

    if trimmed.starts_with('{') {
        verify_json(trimmed)
    } else {
        verify_compact(trimmed)
    }
}

fn verify_compact(compact: &str) -> Result<Vec<SignatureCheck>, VerificationError> {
    let mut parts = compact.split('.');
    let Some(protected_b64) = parts.next() else {
        return Err(VerificationError::Unsupported);
    };
    let Some(payload_b64) = parts.next() else {
        return Err(VerificationError::Unsupported);
    };
    let Some(signature_b64) = parts.next() else {
        return Err(VerificationError::Unsupported);
    };
    if parts.next().is_some() || protected_b64.is_empty() || signature_b64.is_empty() {
        return Err(VerificationError::Unsupported);
    }
    if !is_base64url(protected_b64) || !is_base64url(payload_b64) || !is_base64url(signature_b64) {
        return Err(VerificationError::Unsupported);
    }
    // Confirm the protected header is JSON with at least an `alg` field before classifying
    // a 3-dot ASCII string as JAdES.
    let protected_raw = decode_protected(protected_b64)?;
    let header_map = parse_jades_header_map(&protected_raw)?;
    if !header_map.contains_key("x5c") && !header_map.contains_key("x5t#S256") {
        return Err(VerificationError::Unsupported);
    }
    let check = verify_single_signature(protected_b64, payload_b64, signature_b64, None);
    Ok(vec![check])
}

fn verify_json(text: &str) -> Result<Vec<SignatureCheck>, VerificationError> {
    let root: Value = serde_json::from_str(text).map_err(|_| VerificationError::Unsupported)?;
    let Some(obj) = root.as_object() else {
        return Err(VerificationError::Unsupported);
    };
    let Some(payload_b64) = obj.get("payload").and_then(Value::as_str) else {
        return Err(VerificationError::Unsupported);
    };
    if !is_base64url(payload_b64) {
        return Err(VerificationError::Invalid);
    }

    // JWS General JSON Serialization: { "payload": "...", "signatures": [ ... ] }
    if let Some(sigs_val) = obj.get("signatures") {
        let Some(sigs) = sigs_val.as_array() else {
            return Err(VerificationError::Invalid);
        };
        if sigs.is_empty() || sigs.len() > MAX_SIGNATURES {
            return Err(VerificationError::Unsupported);
        }
        let mut results = Vec::with_capacity(sigs.len());
        for entry in sigs {
            let Some(sig_obj) = entry.as_object() else {
                return Err(VerificationError::Invalid);
            };
            let Some(protected_b64) = sig_obj.get("protected").and_then(Value::as_str) else {
                return Err(VerificationError::Invalid);
            };
            let Some(signature_b64) = sig_obj.get("signature").and_then(Value::as_str) else {
                return Err(VerificationError::Invalid);
            };
            let unprotected = sig_obj.get("header").and_then(Value::as_object);
            if sig_obj.get("header").is_some() && unprotected.is_none() {
                return Err(VerificationError::Invalid);
            }
            results.push(verify_single_signature(
                protected_b64,
                payload_b64,
                signature_b64,
                unprotected,
            ));
        }
        return Ok(results);
    }

    // JWS Flattened JSON Serialization: { "payload": "...", "protected": "...", "signature": "..." }
    let (Some(protected_b64), Some(signature_b64)) = (
        obj.get("protected").and_then(Value::as_str),
        obj.get("signature").and_then(Value::as_str),
    ) else {
        return Err(VerificationError::Unsupported);
    };
    let unprotected = obj.get("header").and_then(Value::as_object);
    if obj.get("header").is_some() && unprotected.is_none() {
        return Err(VerificationError::Invalid);
    }
    Ok(vec![verify_single_signature(
        protected_b64,
        payload_b64,
        signature_b64,
        unprotected,
    )])
}

fn verify_single_signature(
    protected_b64: &str,
    payload_b64: &str,
    signature_b64: &str,
    unprotected: Option<&Map<String, Value>>,
) -> SignatureCheck {
    match check_single_signature(protected_b64, payload_b64, signature_b64, unprotected) {
        Ok(check) => check,
        Err(status) => status.into(),
    }
}

fn check_single_signature(
    protected_b64: &str,
    payload_b64: &str,
    signature_b64: &str,
    unprotected: Option<&Map<String, Value>>,
) -> Result<SignatureCheck, Integrity> {
    if protected_b64.is_empty()
        || signature_b64.is_empty()
        || !is_base64url(protected_b64)
        || !is_base64url(payload_b64)
        || !is_base64url(signature_b64)
    {
        return Err(Integrity::Invalid);
    }
    // Validate payload is valid Base64URL (strict RFC 7515).
    B64_URL
        .decode(payload_b64)
        .map_err(|_| Integrity::Invalid)?;
    let sig_bytes = B64_URL
        .decode(signature_b64)
        .map_err(|_| Integrity::Invalid)?;

    let protected_raw = decode_protected(protected_b64).map_err(|e| match e {
        VerificationError::Invalid => Integrity::Invalid,
        VerificationError::Unsupported => Integrity::Unsupported,
    })?;
    let header = parse_jades_header_map(&protected_raw).map_err(|_| Integrity::Invalid)?;

    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(Integrity::Invalid)?;
    let algorithm = parse_jws_alg(alg_str).ok_or(Integrity::Unsupported)?;

    // Validate `crit` (RFC 7515 §4.1.11): non-empty array of strings, no standard RFC 7515 names,
    // every listed extension must be understood and present in the protected header.
    if let Some(crit_val) = header.get("crit") {
        let crit_arr = crit_val.as_array().ok_or(Integrity::Invalid)?;
        if crit_arr.is_empty() {
            return Err(Integrity::Invalid);
        }
        for item in crit_arr {
            let name = item.as_str().ok_or(Integrity::Invalid)?;
            if RFC7515_STANDARD_HEADERS.contains(&name) || !header.contains_key(name) {
                return Err(Integrity::Invalid);
            }
            if !SUPPORTED_CRIT_HEADERS.contains(&name) {
                return Err(Integrity::Unsupported);
            }
        }
    }

    // JAdES-B-B requires signing certificate binding (`x5t#S256`) and embedded leaf cert (`x5c[0]`).
    let x5c_arr = header
        .get("x5c")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or(Integrity::Unsupported)?;
    let leaf_b64 = x5c_arr[0].as_str().ok_or(Integrity::Invalid)?;
    let leaf_der = B64_STD.decode(leaf_b64).map_err(|_| Integrity::Invalid)?;
    if leaf_der.len() > MAX_CERTIFICATE_BYTES {
        return Err(Integrity::Unsupported);
    }

    let x5t_s256_b64 = header
        .get("x5t#S256")
        .and_then(Value::as_str)
        .ok_or(Integrity::Unsupported)?;
    let claimed_thumbprint = B64_URL
        .decode(x5t_s256_b64)
        .map_err(|_| Integrity::Invalid)?;
    if claimed_thumbprint != DigestAlgorithm::Sha256.digest(&leaf_der) {
        return Err(Integrity::Invalid);
    }

    let certificate = Certificate::from_der(&leaf_der).map_err(|_| Integrity::Invalid)?;

    let signing_input = format!("{protected_b64}.{payload_b64}");
    let mut check = check_signature(
        &certificate,
        algorithm,
        signing_input.as_bytes(),
        &sig_bytes,
        true,
    );

    if check.status == Integrity::Valid {
        if header.contains_key("iat") && header.contains_key("sigT") {
            return Err(Integrity::Invalid);
        }
        check.claimed_signing_time = extract_signing_time(&header)?;
        check.policy = extract_sig_pid(&header)?;
        check.production_place = extract_sig_pl(&header);
        if let Some(unprot) = unprotected {
            check.timestamp = extract_and_verify_sig_tst(unprot, signature_b64.as_bytes());
        }
    }

    Ok(check)
}

fn decode_protected(protected_b64: &str) -> Result<Vec<u8>, VerificationError> {
    if protected_b64.len() > MAX_PROTECTED_HEADER_BYTES * 2 {
        return Err(VerificationError::Unsupported);
    }
    let bytes = B64_URL
        .decode(protected_b64)
        .map_err(|_| VerificationError::Invalid)?;
    if bytes.len() > MAX_PROTECTED_HEADER_BYTES {
        return Err(VerificationError::Unsupported);
    }
    Ok(bytes)
}

fn parse_jades_header_map(bytes: &[u8]) -> Result<Map<String, Value>, VerificationError> {
    let value: Value = serde_json::from_slice(bytes).map_err(|_| VerificationError::Invalid)?;
    value.as_object().cloned().ok_or(VerificationError::Invalid)
}

fn extract_signing_time(header: &Map<String, Value>) -> Result<Option<String>, Integrity> {
    if let Some(iat_val) = header.get("iat") {
        let secs = iat_val.as_u64().ok_or(Integrity::Invalid)?;
        let st = std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(secs))
            .ok_or(Integrity::Invalid)?;
        let dt = der::DateTime::from_system_time(st).map_err(|_| Integrity::Invalid)?;
        return Ok(Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.year(),
            dt.month(),
            dt.day(),
            dt.hour(),
            dt.minutes(),
            dt.seconds()
        )));
    }
    Ok(header
        .get("sigT")
        .and_then(Value::as_str)
        .and_then(|s| clean_text(s, 64)))
}

fn extract_sig_pid(header: &Map<String, Value>) -> Result<Option<String>, Integrity> {
    let Some(sig_pid) = header.get("sigPId") else {
        return Ok(None);
    };
    let obj = sig_pid.as_object().ok_or(Integrity::Invalid)?;
    let id = obj
        .get("id")
        .and_then(Value::as_str)
        .and_then(|s| clean_text(s, 256))
        .ok_or(Integrity::Invalid)?;
    // If `hashAV` is present, verify digest length matches declared algorithm.
    if let Some(hash_av) = obj.get("hashAV") {
        let hash_obj = hash_av.as_object().ok_or(Integrity::Invalid)?;
        let dig_alg = hash_obj
            .get("digAlg")
            .and_then(Value::as_str)
            .ok_or(Integrity::Invalid)?;
        let dig_val = hash_obj
            .get("digVal")
            .and_then(Value::as_str)
            .ok_or(Integrity::Invalid)?;
        let raw_hash = B64_URL
            .decode(dig_val)
            .or_else(|_| B64_STD.decode(dig_val))
            .map_err(|_| Integrity::Invalid)?;
        let expected_len = match dig_alg {
            "S1" => 20,
            "S256" => 32,
            "S384" => 48,
            "S512" => 64,
            _ => return Err(Integrity::Unsupported),
        };
        if raw_hash.len() != expected_len {
            return Err(Integrity::Invalid);
        }
    }
    Ok(Some(id))
}

fn extract_sig_pl(header: &Map<String, Value>) -> Option<SignatureProductionPlace> {
    let obj = header.get("sigPl")?.as_object()?;
    let place = SignatureProductionPlace {
        city: obj
            .get("addressLocality")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 128)),
        state_or_province: obj
            .get("addressRegion")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 128)),
        postal_code: obj
            .get("postalCode")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 64)),
        country_name: obj
            .get("addressCountry")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 128)),
    };
    if place.city.is_some()
        || place.state_or_province.is_some()
        || place.postal_code.is_some()
        || place.country_name.is_some()
    {
        Some(place)
    } else {
        None
    }
}

fn extract_and_verify_sig_tst(
    unprotected: &Map<String, Value>,
    signature_b64_bytes: &[u8],
) -> Option<TimestampCheck> {
    let etsi_u = unprotected.get("etsiU")?.as_array()?;
    for item in etsi_u.iter().take(MAX_ETSI_U_ITEMS) {
        let component_obj = match item {
            Value::Object(map) => Some(map.clone()),
            // ETSI TS 119 182-1 §5.1.12 also permits base64url-encoded JSON component strings.
            Value::String(b64) => B64_URL
                .decode(b64)
                .ok()
                .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
                .and_then(|v| v.as_object().cloned()),
            _ => None,
        };
        let Some(map) = component_obj else {
            continue;
        };
        let Some(sig_tst) = map.get("sigTst").and_then(Value::as_object) else {
            continue;
        };
        let Some(tokens) = sig_tst.get("tstTokens").and_then(Value::as_array) else {
            return Some(Integrity::Invalid.into());
        };
        let Some(first_val) = tokens
            .first()
            .and_then(Value::as_object)
            .and_then(|t| t.get("val"))
            .and_then(Value::as_str)
        else {
            return Some(Integrity::Invalid.into());
        };
        let Ok(token_der) = B64_STD.decode(first_val) else {
            return Some(Integrity::Invalid.into());
        };
        if token_der.is_empty() || token_der.len() > MAX_TST_TOKEN_BYTES {
            return Some(Integrity::Invalid.into());
        }
        return Some(firmica_cades::verify_timestamp_token(
            &token_der,
            &[signature_b64_bytes],
        ));
    }
    None
}

fn is_base64url(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn clean_text(raw: &str, max_chars: usize) -> Option<String> {
    let clean: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_chars)
        .collect();
    (!clean.is_empty()).then_some(clean)
}
