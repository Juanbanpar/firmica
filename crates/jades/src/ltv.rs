//! JAdES-B-LT (`xVals`, `rVals`) and JAdES-B-LTA (`arcTst`) Long-Term Validation
//! per ETSI TS 119 182-1 §5.2.7–§5.2.8 and §5.3.4–§5.3.6.
//!
//! Uses Base64URL-encoded JSON string `etsiU` components (`r` form, ETSI TS 119 182-1
//! §5.1.12) so `arcTst` message-imprint computation over `<payload>.<protected>.<signature>.<etsiU...>`
//! is byte-for-byte deterministic without JSON canonicalization ambiguity.

use crate::{
    error::{JadesError, VerificationError},
    header::{encode_etsi_u_component, JwsJsonEnvelope},
    MAX_SIGNATURE_BYTES,
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use der::{Any, Decode, Reader, SliceReader, Tag, Tagged};
use firmica_signing::verification::{Integrity, TimestampCheck};
use serde_json::{Map, Value};

const MAX_LTV_ITEMS: usize = 32;
const MAX_LTV_BYTES: usize = 8 * 1024 * 1024;
const MAX_ETSI_U_ITEMS: usize = 64;
const MAX_TST_TOKEN_BYTES: usize = 256 * 1024;

/// Validation-related DER material to embed in a JAdES Flattened JSON signature's
/// `header.etsiU` array (`xVals` and `rVals`) to upgrade JAdES-B-T to **JAdES-B-LT**.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesValidationData {
    /// DER-encoded X.509 certificates for `xVals`.
    pub certificates: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 CRLs (`CertificateList`) for `rVals.crlVals`.
    pub crls: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 `OCSPResponse` blobs for `rVals.ocspVals`.
    pub ocsps: Vec<Vec<u8>>,
}

/// Offline summary of embedded JAdES-B-LT / B-LTA validation data and archive timestamps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesLtvSummary {
    /// Number of X.509 certificates embedded in `xVals` / `tstVD` / `anyValData`.
    pub certificate_value_count: usize,
    /// Number of CRLs embedded in `rVals.crlVals` / `tstVD` / `anyValData`.
    pub crl_value_count: usize,
    /// Number of OCSP responses embedded in `rVals.ocspVals` / `tstVD` / `anyValData`.
    pub ocsp_value_count: usize,
    /// Offline cryptographic checks of any `arcTst` archive timestamps in `header.etsiU`.
    pub archive_timestamps: Vec<TimestampCheck>,
}

/// Upgrade a JAdES Flattened JSON Serialization document to **JAdES-B-LT** by
/// appending Base64URL-encoded `xVals` and/or `rVals` entries to `header.etsiU`
/// (ETSI TS 119 182-1 §5.3.4 / §6.3).
pub fn add_validation_data(
    jades_json: &[u8],
    data: &JadesValidationData,
) -> Result<Vec<u8>, JadesError> {
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(JadesError::InvalidOptions);
    }
    if data.certificates.len() > MAX_LTV_ITEMS
        || data.crls.len() > MAX_LTV_ITEMS
        || data.ocsps.len() > MAX_LTV_ITEMS
    {
        return Err(JadesError::InputTooLarge);
    }
    let mut total = 0usize;
    for blob in data
        .certificates
        .iter()
        .chain(&data.crls)
        .chain(&data.ocsps)
    {
        total = total.saturating_add(blob.len());
        if blob.is_empty() || total > MAX_LTV_BYTES {
            return Err(JadesError::InputTooLarge);
        }
        validate_der_sequence(blob)?;
    }

    let mut env = parse_envelope(jades_json)?;
    let header_slot = env.latest_header_mut()?;
    let mut header = header_slot.take().unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    ensure_uniform_b64url_strings(arr)?;

    if !data.certificates.is_empty() {
        let items: Vec<Value> = data
            .certificates
            .iter()
            .map(|c| {
                serde_json::json!({
                    "x509Cert": {
                        "val": B64_STD.encode(c)
                    }
                })
            })
            .collect();
        arr.push(encode_etsi_u_component(&serde_json::json!({
            "xVals": items
        }))?);
    }

    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        let mut r_vals = Map::new();
        if !data.crls.is_empty() {
            let crl_vals: Vec<Value> = data
                .crls
                .iter()
                .map(|crl| serde_json::json!({ "val": B64_STD.encode(crl) }))
                .collect();
            r_vals.insert("crlVals".into(), Value::Array(crl_vals));
        }
        if !data.ocsps.is_empty() {
            let ocsp_vals: Vec<Value> = data
                .ocsps
                .iter()
                .map(|ocsp| serde_json::json!({ "val": B64_STD.encode(ocsp) }))
                .collect();
            r_vals.insert("ocspVals".into(), Value::Array(ocsp_vals));
        }
        arr.push(encode_etsi_u_component(&serde_json::json!({
            "rVals": Value::Object(r_vals)
        }))?);
    }

    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    *header_slot = Some(header);
    serialize_envelope(&env)
}

/// Compute the deterministic ETSI TS 119 182-1 §5.3.6.3.1 `arcTst` archive timestamp
/// message-imprint input over a JAdES Flattened or General JSON Serialization document whose
/// `header.etsiU` array contains Base64URL-encoded JSON strings:
/// `<payload>.<protected>.<signature>.<etsiU_0><etsiU_1>...`
pub fn archive_timestamp_input(jades_json: &[u8]) -> Result<Vec<u8>, JadesError> {
    let env = parse_envelope(jades_json)?;
    let parts = env.latest_signature_parts()?;
    let etsi_u_strings = match parts.header.and_then(|h| h.get("etsiU")) {
        Some(val) => {
            let arr = val.as_array().ok_or(JadesError::InvalidExistingSignature)?;
            ensure_uniform_b64url_strings(arr)?;
            arr.iter()
                .map(|v| v.as_str().ok_or(JadesError::InvalidExistingSignature))
                .collect::<Result<Vec<_>, _>>()?
        }
        None => Vec::new(),
    };
    Ok(build_arc_tst_imprint(
        env.payload(),
        parts.protected,
        parts.signature,
        &etsi_u_strings,
    ))
}

/// Upgrade a JAdES-B-LT Flattened or General JSON Serialization document to **JAdES-B-LTA**
/// by verifying an RFC 3161 `TimeStampToken` against [`archive_timestamp_input`]
/// and appending a Base64URL-encoded `arcTst` component to the latest signature's `header.etsiU`
/// (ETSI TS 119 182-1 §5.3.6).
pub fn add_archive_timestamp(jades_json: &[u8], token_der: &[u8]) -> Result<Vec<u8>, JadesError> {
    if token_der.is_empty() || token_der.len() > MAX_TST_TOKEN_BYTES {
        return Err(JadesError::InvalidTimestamp);
    }
    let expected_input = archive_timestamp_input(jades_json)?;
    if firmica_cades::verify_timestamp_token(token_der, &[&expected_input]).status
        != Integrity::Valid
    {
        return Err(JadesError::InvalidTimestamp);
    }

    let mut env = parse_envelope(jades_json)?;
    let header_slot = env.latest_header_mut()?;
    let mut header = header_slot.take().unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    ensure_uniform_b64url_strings(arr)?;
    arr.push(encode_etsi_u_component(&serde_json::json!({
        "arcTst": {
            "tstTokens": [
                {
                    "val": B64_STD.encode(token_der)
                }
            ]
        }
    }))?);
    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    *header_slot = Some(header);
    serialize_envelope(&env)
}

/// Inspect a JAdES Flattened or General JSON Serialization document offline for
/// embedded validation data (`xVals`, `rVals`, `tstVD`, `anyValData`) and verify
/// any `arcTst` RFC 3161 archive timestamps per ETSI TS 119 182-1 §5.3.6.
pub fn inspect_ltv(jades_json: &[u8]) -> Result<JadesLtvSummary, VerificationError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(jades_json).map_err(|_| VerificationError::Invalid)?;
    let root: Value = serde_json::from_str(text).map_err(|_| VerificationError::Invalid)?;
    let obj = root.as_object().ok_or(VerificationError::Invalid)?;
    let payload_b64 = obj
        .get("payload")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;

    let mut summary = JadesLtvSummary::default();
    if let Some(sigs) = obj.get("signatures").and_then(Value::as_array) {
        for sig in sigs {
            let sig_obj = sig.as_object().ok_or(VerificationError::Invalid)?;
            inspect_one_signature(payload_b64, sig_obj, &mut summary)?;
        }
    } else {
        inspect_one_signature(payload_b64, obj, &mut summary)?;
    }
    Ok(summary)
}

/// Extract embedded DER certificates (from protected `x5c` and `etsiU` `xVals`/`tstVD`/`anyValData`),
/// CRLs, OCSP responses, and verified `arcTst` archive timestamp checks from a JAdES document.
pub fn extract_validation_data(
    jades_json: &[u8],
) -> Result<(JadesValidationData, Vec<TimestampCheck>), VerificationError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(jades_json).map_err(|_| VerificationError::Invalid)?;
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        // Compact JWS carries only protected header `x5c` and no unsigned `etsiU`.
        let mut data = JadesValidationData::default();
        if let Some(first_seg) = trimmed.split('.').next() {
            extract_x5c_from_protected(first_seg, &mut data);
        }
        return Ok((data, Vec::new()));
    }
    let root: Value = serde_json::from_str(trimmed).map_err(|_| VerificationError::Invalid)?;
    let obj = root.as_object().ok_or(VerificationError::Invalid)?;
    let payload_b64 = obj
        .get("payload")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;

    let mut data = JadesValidationData::default();
    let mut archive_timestamps = Vec::new();
    if let Some(sigs) = obj.get("signatures").and_then(Value::as_array) {
        for sig in sigs {
            let sig_obj = sig.as_object().ok_or(VerificationError::Invalid)?;
            extract_one_signature(payload_b64, sig_obj, &mut data, &mut archive_timestamps)?;
        }
    } else {
        extract_one_signature(payload_b64, obj, &mut data, &mut archive_timestamps)?;
    }
    Ok((data, archive_timestamps))
}

fn extract_x5c_from_protected(protected_b64: &str, data: &mut JadesValidationData) {
    let Ok(raw) = B64_URL.decode(protected_b64) else {
        return;
    };
    let Ok(val) = serde_json::from_slice::<Value>(&raw) else {
        return;
    };
    if let Some(x5c) = val.get("x5c").and_then(Value::as_array) {
        for item in x5c {
            if let Some(b64) = item.as_str() {
                if let Ok(der) = B64_STD.decode(b64) {
                    if !der.is_empty() && !data.certificates.contains(&der) {
                        data.certificates.push(der);
                    }
                }
            }
        }
    }
}

fn extract_one_signature(
    payload_b64: &str,
    sig_obj: &Map<String, Value>,
    data: &mut JadesValidationData,
    archive_timestamps: &mut Vec<TimestampCheck>,
) -> Result<(), VerificationError> {
    let protected_b64 = sig_obj
        .get("protected")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    let signature_b64 = sig_obj
        .get("signature")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    extract_x5c_from_protected(protected_b64, data);

    let Some(etsi_u) = sig_obj
        .get("header")
        .and_then(Value::as_object)
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };

    let mut preceding_b64_strings: Vec<&str> = Vec::new();
    let mut all_strings = true;

    for item in etsi_u.iter().take(MAX_ETSI_U_ITEMS) {
        let (raw_str, parsed_map) = match item {
            Value::String(s) => {
                let decoded = B64_URL.decode(s).map_err(|_| VerificationError::Invalid)?;
                let val: Value =
                    serde_json::from_slice(&decoded).map_err(|_| VerificationError::Invalid)?;
                let map = val.as_object().cloned().ok_or(VerificationError::Invalid)?;
                (Some(s.as_str()), map)
            }
            Value::Object(map) => {
                all_strings = false;
                (None, map.clone())
            }
            _ => return Err(VerificationError::Invalid),
        };

        extract_validation_data_from_map(&parsed_map, data);

        if let Some(arc_tst) = parsed_map.get("arcTst").and_then(Value::as_object) {
            let check = if !all_strings {
                Integrity::Unsupported.into()
            } else {
                verify_arc_tst_object(
                    arc_tst,
                    payload_b64,
                    protected_b64,
                    signature_b64,
                    &preceding_b64_strings,
                )
            };
            archive_timestamps.push(check);
        }

        if let Some(s) = raw_str {
            preceding_b64_strings.push(s);
        }
    }
    Ok(())
}

fn extract_validation_data_from_map(map: &Map<String, Value>, data: &mut JadesValidationData) {
    if let Some(x_vals) = map.get("xVals").and_then(Value::as_array) {
        for entry in x_vals {
            if let Some(b64) = entry
                .get("x509Cert")
                .and_then(|c| c.get("val"))
                .and_then(Value::as_str)
            {
                if let Ok(der) = B64_STD.decode(b64) {
                    if !der.is_empty() && !data.certificates.contains(&der) {
                        data.certificates.push(der);
                    }
                }
            }
        }
    }
    if let Some(r_vals) = map.get("rVals").and_then(Value::as_object) {
        if let Some(crls) = r_vals.get("crlVals").and_then(Value::as_array) {
            for entry in crls {
                if let Some(b64) = entry.get("val").and_then(Value::as_str) {
                    if let Ok(der) = B64_STD.decode(b64) {
                        if !der.is_empty() && !data.crls.contains(&der) {
                            data.crls.push(der);
                        }
                    }
                }
            }
        }
        if let Some(ocsps) = r_vals.get("ocspVals").and_then(Value::as_array) {
            for entry in ocsps {
                if let Some(b64) = entry.get("val").and_then(Value::as_str) {
                    if let Ok(der) = B64_STD.decode(b64) {
                        if !der.is_empty() && !data.ocsps.contains(&der) {
                            data.ocsps.push(der);
                        }
                    }
                }
            }
        }
    }
    for container_key in ["tstVD", "anyValData"] {
        if let Some(container) = map.get(container_key).and_then(Value::as_object) {
            extract_validation_data_from_map(container, data);
        }
    }
}

fn inspect_one_signature(
    payload_b64: &str,
    sig_obj: &Map<String, Value>,
    summary: &mut JadesLtvSummary,
) -> Result<(), VerificationError> {
    let protected_b64 = sig_obj
        .get("protected")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    let signature_b64 = sig_obj
        .get("signature")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    let Some(etsi_u) = sig_obj
        .get("header")
        .and_then(Value::as_object)
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };

    let mut preceding_b64_strings: Vec<&str> = Vec::new();
    let mut all_strings = true;

    for item in etsi_u.iter().take(MAX_ETSI_U_ITEMS) {
        let (raw_str, parsed_map) = match item {
            Value::String(s) => {
                let decoded = B64_URL.decode(s).map_err(|_| VerificationError::Invalid)?;
                let val: Value =
                    serde_json::from_slice(&decoded).map_err(|_| VerificationError::Invalid)?;
                let map = val.as_object().cloned().ok_or(VerificationError::Invalid)?;
                (Some(s.as_str()), map)
            }
            Value::Object(map) => {
                all_strings = false;
                (None, map.clone())
            }
            _ => return Err(VerificationError::Invalid),
        };

        count_validation_data_in_map(&parsed_map, summary);

        if let Some(arc_tst) = parsed_map.get("arcTst").and_then(Value::as_object) {
            let check = if !all_strings {
                Integrity::Unsupported.into()
            } else {
                verify_arc_tst_object(
                    arc_tst,
                    payload_b64,
                    protected_b64,
                    signature_b64,
                    &preceding_b64_strings,
                )
            };
            summary.archive_timestamps.push(check);
        }

        if let Some(s) = raw_str {
            preceding_b64_strings.push(s);
        }
    }
    Ok(())
}

fn count_validation_data_in_map(map: &Map<String, Value>, summary: &mut JadesLtvSummary) {
    if let Some(x_vals) = map.get("xVals").and_then(Value::as_array) {
        summary.certificate_value_count += x_vals.len();
    }
    if let Some(r_vals) = map.get("rVals").and_then(Value::as_object) {
        if let Some(crls) = r_vals.get("crlVals").and_then(Value::as_array) {
            summary.crl_value_count += crls.len();
        }
        if let Some(ocsps) = r_vals.get("ocspVals").and_then(Value::as_array) {
            summary.ocsp_value_count += ocsps.len();
        }
    }
    for container_key in ["tstVD", "anyValData"] {
        if let Some(container) = map.get(container_key).and_then(Value::as_object) {
            count_validation_data_in_map(container, summary);
        }
    }
}

fn verify_arc_tst_object(
    arc_tst: &Map<String, Value>,
    payload_b64: &str,
    protected_b64: &str,
    signature_b64: &str,
    preceding_etsi_u: &[&str],
) -> TimestampCheck {
    let Some(tokens) = arc_tst.get("tstTokens").and_then(Value::as_array) else {
        return Integrity::Invalid.into();
    };
    let Some(first_val) = tokens
        .first()
        .and_then(Value::as_object)
        .and_then(|t| t.get("val"))
        .and_then(Value::as_str)
    else {
        return Integrity::Invalid.into();
    };
    let Ok(token_der) = B64_STD.decode(first_val) else {
        return Integrity::Invalid.into();
    };
    if token_der.is_empty() || token_der.len() > MAX_TST_TOKEN_BYTES {
        return Integrity::Invalid.into();
    }
    let imprint =
        build_arc_tst_imprint(payload_b64, protected_b64, signature_b64, preceding_etsi_u);
    firmica_cades::verify_timestamp_token(&token_der, &[&imprint])
}

fn build_arc_tst_imprint(
    payload_b64: &str,
    protected_b64: &str,
    signature_b64: &str,
    preceding_etsi_u: &[&str],
) -> Vec<u8> {
    let extra_len: usize = preceding_etsi_u.iter().map(|s| s.len()).sum();
    let mut out = Vec::with_capacity(
        payload_b64.len() + protected_b64.len() + signature_b64.len() + 3 + extra_len,
    );
    out.extend_from_slice(payload_b64.as_bytes());
    out.push(b'.');
    out.extend_from_slice(protected_b64.as_bytes());
    out.push(b'.');
    out.extend_from_slice(signature_b64.as_bytes());
    out.push(b'.');
    for entry in preceding_etsi_u {
        out.extend_from_slice(entry.as_bytes());
    }
    out
}

fn parse_envelope(jades_json: &[u8]) -> Result<JwsJsonEnvelope, JadesError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(jades_json).map_err(|_| JadesError::InvalidExistingSignature)?;
    JwsJsonEnvelope::parse_str(text)
}

fn serialize_envelope(env: &JwsJsonEnvelope) -> Result<Vec<u8>, JadesError> {
    let out = env.to_json_vec()?;
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(out)
}

fn ensure_uniform_b64url_strings(arr: &[Value]) -> Result<(), JadesError> {
    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err(JadesError::InvalidExistingSignature);
        };
        B64_URL
            .decode(s)
            .map_err(|_| JadesError::InvalidExistingSignature)?;
    }
    Ok(())
}

fn validate_der_sequence(bytes: &[u8]) -> Result<(), JadesError> {
    let mut reader = SliceReader::new(bytes).map_err(|_| JadesError::InvalidCertificate)?;
    let any = Any::decode(&mut reader).map_err(|_| JadesError::InvalidCertificate)?;
    if any.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(JadesError::InvalidCertificate);
    }
    Ok(())
}
