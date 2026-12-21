//! JAdES-B-LT (`xVals`, `rVals`, `tstVD`, `anyValData`), `sigPSt` (`SignaturePolicyStore`),
//! and JAdES-B-LTA (`arcTst`, supporting both Base64URL `etsiU` strings and clear-JSON RFC 8785
//! JCS `canonAlg` components) per ETSI TS 119 182-1 §5.3.3–§5.3.6.

use crate::{
    encoding::JadesDetachedInput,
    error::{JadesError, VerificationError},
    header::{
        build_http_headers_payload, build_object_id_by_uri_payload, encode_etsi_u_component,
        JwsJsonEnvelope,
    },
    jcs::{is_jcs_canon_alg, jcs_canonicalize, CANON_ALG_JCS},
    legacy::inspect_legacy_jades,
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

/// Validation-related DER material to embed in a JAdES JSON signature's `header.etsiU` array
/// (`xVals`/`rVals`, `tstVD`, or `anyValData`) to upgrade JAdES-B-T to **JAdES-B-LT** or
/// perform multi-LTA renewals.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesValidationData {
    /// DER-encoded X.509 certificates for `xVals`.
    pub certificates: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 CRLs (`CertificateList`) for `rVals.crlVals`.
    pub crls: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 `OCSPResponse` blobs for `rVals.ocspVals`.
    pub ocsps: Vec<Vec<u8>>,
}

/// Content embedded inside ETSI TS 119 182-1 §5.3.3 `sigPSt` (`SignaturePolicyStore`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JadesPolicyStoreInput {
    /// Raw policy document bytes (`sigPolDoc` Base64).
    PolicyDocument(Vec<u8>),
    /// Local reference URI (`sigPolLocalURI`).
    LocalUri(String),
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

/// Upgrade the latest signature of a JAdES Flattened or General JSON document to **JAdES-B-LT**
/// by appending Base64URL-encoded `xVals`/`rVals` entries to `header.etsiU`.
///
/// When the target signature ALREADY carries `xVals` or `rVals` (e.g. during 2nd/3rd LTA
/// archive-timestamp renewals), automatically wraps the new validation data inside `tstVD`
/// (`TimeStampValidationData`, ETSI TS 119 182-1 §5.3.5.1) instead of duplicating `xVals`/`rVals`.
pub fn add_validation_data(
    jades_json: &[u8],
    data: &JadesValidationData,
) -> Result<Vec<u8>, JadesError> {
    add_validation_data_for_signature(jades_json, None, data)
}

/// Per-signature variant of [`add_validation_data`] targeting signature `sig_index`
/// (or the latest signature when `None`).
pub fn add_validation_data_for_signature(
    jades_json: &[u8],
    sig_index: Option<usize>,
    data: &JadesValidationData,
) -> Result<Vec<u8>, JadesError> {
    validate_ltv_data(data)?;
    let env = parse_envelope(jades_json)?;
    let parts = env.signature_parts_at(sig_index)?;
    let already_has_lt = parts
        .header
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
        .is_some_and(|arr| {
            arr.iter().any(|item| {
                decode_etsi_u_map(item)
                    .is_some_and(|m| m.contains_key("xVals") || m.contains_key("rVals"))
            })
        });
    if already_has_lt {
        add_timestamp_validation_data(jades_json, sig_index, data)
    } else {
        let mut env = env;
        let header_slot = env.header_mut_at(sig_index)?;
        let mut header = header_slot.take().unwrap_or_default();
        let etsi_u = header
            .entry("etsiU")
            .or_insert_with(|| Value::Array(Vec::new()));
        let arr = etsi_u
            .as_array_mut()
            .ok_or(JadesError::InvalidExistingSignature)?;
        let use_clear = arr.iter().any(Value::is_object);
        if !use_clear {
            ensure_uniform_b64url_strings(arr)?;
        }

        if let Some(x_vals) = build_x_vals_value(data) {
            let obj = serde_json::json!({ "xVals": x_vals });
            arr.push(if use_clear {
                obj
            } else {
                encode_etsi_u_component(&obj)?
            });
        }
        if let Some(r_vals) = build_r_vals_value(data) {
            let obj = serde_json::json!({ "rVals": r_vals });
            arr.push(if use_clear {
                obj
            } else {
                encode_etsi_u_component(&obj)?
            });
        }

        if arr.len() > MAX_ETSI_U_ITEMS {
            return Err(JadesError::InputTooLarge);
        }
        *header_slot = Some(header);
        serialize_envelope(&env)
    }
}

/// Explicitly embed validation data inside ETSI TS 119 182-1 §5.3.5.1 `tstVD`
/// (`TimeStampValidationData`, used on 2nd/3rd LTA renewals).
pub fn add_timestamp_validation_data(
    jades_json: &[u8],
    sig_index: Option<usize>,
    data: &JadesValidationData,
) -> Result<Vec<u8>, JadesError> {
    add_wrapped_validation_data(jades_json, sig_index, "tstVD", data)
}

/// Explicitly embed validation data inside ETSI TS 119 182-1 §5.3.5.2 `anyValData`
/// (`AnyValidationData`).
pub fn add_any_validation_data(
    jades_json: &[u8],
    sig_index: Option<usize>,
    data: &JadesValidationData,
) -> Result<Vec<u8>, JadesError> {
    add_wrapped_validation_data(jades_json, sig_index, "anyValData", data)
}

fn add_wrapped_validation_data(
    jades_json: &[u8],
    sig_index: Option<usize>,
    wrapper_key: &str,
    data: &JadesValidationData,
) -> Result<Vec<u8>, JadesError> {
    validate_ltv_data(data)?;
    let mut env = parse_envelope(jades_json)?;
    let header_slot = env.header_mut_at(sig_index)?;
    let mut header = header_slot.take().unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    let use_clear = arr.iter().any(Value::is_object);
    if !use_clear {
        ensure_uniform_b64url_strings(arr)?;
    }

    let mut inner = Map::new();
    if let Some(x_vals) = build_x_vals_value(data) {
        inner.insert("xVals".into(), x_vals);
    }
    if let Some(r_vals) = build_r_vals_value(data) {
        inner.insert("rVals".into(), r_vals);
    }
    let mut outer = Map::new();
    outer.insert(wrapper_key.into(), Value::Object(inner));
    let val = Value::Object(outer);
    arr.push(if use_clear {
        val
    } else {
        encode_etsi_u_component(&val)?
    });
    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    *header_slot = Some(header);
    serialize_envelope(&env)
}

/// Embed an ETSI TS 119 182-1 §5.3.3 `sigPSt` (`SignaturePolicyStore`) unsigned property
/// into the target signature's `header.etsiU`.
pub fn add_signature_policy_store(
    jades_json: &[u8],
    sig_index: Option<usize>,
    sp_doc_spec_id: &str,
    input: &JadesPolicyStoreInput,
) -> Result<Vec<u8>, JadesError> {
    let spec_id = sp_doc_spec_id.trim();
    if spec_id.is_empty() || spec_id.len() > 512 || spec_id.chars().any(char::is_control) {
        return Err(JadesError::InvalidOptions);
    }
    let mut sig_pst = Map::new();
    sig_pst.insert("spDSpec".into(), serde_json::json!({ "id": spec_id }));
    match input {
        JadesPolicyStoreInput::PolicyDocument(bytes) => {
            if bytes.is_empty() || bytes.len() > 4 * 1024 * 1024 {
                return Err(JadesError::InputTooLarge);
            }
            sig_pst.insert("sigPolDoc".into(), Value::String(B64_STD.encode(bytes)));
        }
        JadesPolicyStoreInput::LocalUri(uri) => {
            let trimmed = uri.trim();
            if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
                return Err(JadesError::InvalidOptions);
            }
            sig_pst.insert("sigPolLocalURI".into(), Value::String(trimmed.to_owned()));
        }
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
    let use_clear = arr.iter().any(Value::is_object);
    if !use_clear {
        ensure_uniform_b64url_strings(arr)?;
    }
    let obj = serde_json::json!({ "sigPSt": Value::Object(sig_pst) });
    arr.push(if use_clear {
        obj
    } else {
        encode_etsi_u_component(&obj)?
    });
    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    *header_slot = Some(header);
    serialize_envelope(&env)
}

/// Compute the deterministic ETSI TS 119 182-1 §5.3.6.3.1 `arcTst` archive timestamp
/// message-imprint input over the latest signature of a JAdES Flattened or General JSON
/// document (supporting both Base64URL `etsiU` strings and clear-JSON RFC 8785 JCS entries).
pub fn archive_timestamp_input(jades_json: &[u8]) -> Result<Vec<u8>, JadesError> {
    archive_timestamp_input_for_signature(jades_json, None)
}

/// Per-signature variant of [`archive_timestamp_input`] targeting signature `sig_index`
/// (or the latest signature when `None`).
pub fn archive_timestamp_input_for_signature(
    jades_json: &[u8],
    sig_index: Option<usize>,
) -> Result<Vec<u8>, JadesError> {
    archive_timestamp_input_detached(jades_json, sig_index, None)
}

/// Compute the `arcTst` archive timestamp message-imprint input for either an attached JAdES
/// signature (`detached = None`) or a detached JAdES signature (`detached = Some(...)`) per
/// ETSI TS 119 182-1 §5.3.6.3.1.
pub fn archive_timestamp_input_detached(
    jades_json: &[u8],
    sig_index: Option<usize>,
    detached: Option<JadesDetachedInput<'_>>,
) -> Result<Vec<u8>, JadesError> {
    let env = parse_envelope(jades_json)?;
    let parts = env.signature_parts_at(sig_index)?;
    let payload_segment = resolve_arc_tst_payload_segment(env.payload(), detached)?;
    let etsi_u_arr = parts
        .header
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array);
    build_arc_tst_imprint_from_values(
        &payload_segment,
        parts.protected,
        parts.signature,
        etsi_u_arr.map(Vec::as_slice).unwrap_or(&[]),
        Some(CANON_ALG_JCS),
    )
}

/// Upgrade the latest signature of a JAdES-B-LT Flattened or General JSON document to
/// **JAdES-B-LTA** by verifying an RFC 3161 `TimeStampToken` against [`archive_timestamp_input`]
/// and appending an `arcTst` component to `header.etsiU`.
pub fn add_archive_timestamp(jades_json: &[u8], token_der: &[u8]) -> Result<Vec<u8>, JadesError> {
    add_archive_timestamp_for_signature(jades_json, None, token_der)
}

/// Per-signature variant of [`add_archive_timestamp`] targeting signature `sig_index`
/// (or the latest signature when `None`).
pub fn add_archive_timestamp_for_signature(
    jades_json: &[u8],
    sig_index: Option<usize>,
    token_der: &[u8],
) -> Result<Vec<u8>, JadesError> {
    add_archive_timestamp_detached(jades_json, sig_index, None, token_der)
}

/// Detached-capable variant of [`add_archive_timestamp_for_signature`].
pub fn add_archive_timestamp_detached(
    jades_json: &[u8],
    sig_index: Option<usize>,
    detached: Option<JadesDetachedInput<'_>>,
    token_der: &[u8],
) -> Result<Vec<u8>, JadesError> {
    if token_der.is_empty() || token_der.len() > MAX_TST_TOKEN_BYTES {
        return Err(JadesError::InvalidTimestamp);
    }
    let expected_input = archive_timestamp_input_detached(jades_json, sig_index, detached)?;
    if firmica_cades::verify_timestamp_token(token_der, &[&expected_input]).status
        != Integrity::Valid
    {
        return Err(JadesError::InvalidTimestamp);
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
    let use_clear = arr.iter().any(Value::is_object);
    if !use_clear {
        ensure_uniform_b64url_strings(arr)?;
    }

    let arc_tst_val = if use_clear {
        serde_json::json!({
            "arcTst": {
                "canonAlg": CANON_ALG_JCS,
                "tstTokens": [
                    {
                        "val": B64_STD.encode(token_der)
                    }
                ]
            }
        })
    } else {
        encode_etsi_u_component(&serde_json::json!({
            "arcTst": {
                "tstTokens": [
                    {
                        "val": B64_STD.encode(token_der)
                    }
                ]
            }
        }))?
    };
    arr.push(arc_tst_val);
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
    inspect_ltv_detached(jades_json, None)
}

/// Detached-capable variant of [`inspect_ltv`] for verifying `arcTst` over detached JAdES.
pub fn inspect_ltv_detached(
    jades_json: &[u8],
    detached: Option<JadesDetachedInput<'_>>,
) -> Result<JadesLtvSummary, VerificationError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(jades_json).map_err(|_| VerificationError::Invalid)?;
    let root: Value = serde_json::from_str(text).map_err(|_| VerificationError::Invalid)?;
    let obj = root.as_object().ok_or(VerificationError::Invalid)?;
    let payload_b64 = obj.get("payload").and_then(Value::as_str).unwrap_or("");
    let payload_segment = resolve_arc_tst_payload_segment(payload_b64, detached)
        .map_err(|_| VerificationError::Invalid)?;

    let mut summary = JadesLtvSummary::default();
    if let Some(sigs) = obj.get("signatures").and_then(Value::as_array) {
        for sig in sigs {
            let sig_obj = sig.as_object().ok_or(VerificationError::Invalid)?;
            inspect_one_signature(&payload_segment, sig_obj, &mut summary)?;
        }
    } else {
        inspect_one_signature(&payload_segment, obj, &mut summary)?;
    }
    Ok(summary)
}

/// Extract embedded DER certificates (from protected `x5c` and `etsiU` `xVals`/`tstVD`/`anyValData`/`axVals`),
/// CRLs, OCSP responses, and verified `arcTst` archive timestamp checks from a JAdES document.
pub fn extract_validation_data(
    jades_json: &[u8],
) -> Result<(JadesValidationData, Vec<TimestampCheck>), VerificationError> {
    extract_validation_data_detached(jades_json, None)
}

/// Detached-capable variant of [`extract_validation_data`].
pub fn extract_validation_data_detached(
    jades_json: &[u8],
    detached: Option<JadesDetachedInput<'_>>,
) -> Result<(JadesValidationData, Vec<TimestampCheck>), VerificationError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(jades_json).map_err(|_| VerificationError::Invalid)?;
    let trimmed = text.trim();
    if !trimmed.starts_with('{') {
        let mut data = JadesValidationData::default();
        if let Some(first_seg) = trimmed.split('.').next() {
            extract_x5c_from_protected(first_seg, &mut data);
        }
        return Ok((data, Vec::new()));
    }
    let root: Value = serde_json::from_str(trimmed).map_err(|_| VerificationError::Invalid)?;
    let obj = root.as_object().ok_or(VerificationError::Invalid)?;
    let payload_b64 = obj.get("payload").and_then(Value::as_str).unwrap_or("");
    let payload_segment = resolve_arc_tst_payload_segment(payload_b64, detached)
        .map_err(|_| VerificationError::Invalid)?;

    let mut data = JadesValidationData::default();
    let mut archive_timestamps = Vec::new();
    if let Some(sigs) = obj.get("signatures").and_then(Value::as_array) {
        for sig in sigs {
            let sig_obj = sig.as_object().ok_or(VerificationError::Invalid)?;
            extract_one_signature(
                &payload_segment,
                sig_obj,
                &mut data,
                &mut archive_timestamps,
            )?;
        }
    } else {
        extract_one_signature(&payload_segment, obj, &mut data, &mut archive_timestamps)?;
    }
    Ok((data, archive_timestamps))
}

fn resolve_arc_tst_payload_segment(
    payload_b64: &str,
    detached: Option<JadesDetachedInput<'_>>,
) -> Result<Vec<u8>, JadesError> {
    if !payload_b64.is_empty() {
        return Ok(payload_b64.as_bytes().to_vec());
    }
    match detached {
        None | Some(JadesDetachedInput::ObjectIdByUriHash { .. }) => Ok(Vec::new()),
        Some(JadesDetachedInput::RawPayload {
            payload,
            b64_encode,
        }) => {
            if b64_encode {
                Ok(B64_URL.encode(payload).into_bytes())
            } else {
                Ok(payload.to_vec())
            }
        }
        Some(JadesDetachedInput::ObjectIdByUri {
            documents,
            b64_encode,
        }) => {
            let built = build_object_id_by_uri_payload(documents, b64_encode)?;
            Ok(built.payload)
        }
        Some(JadesDetachedInput::HttpHeaders(headers)) => {
            let (_, payload_bytes) = build_http_headers_payload(headers)?;
            Ok(payload_bytes)
        }
    }
}

fn validate_ltv_data(data: &JadesValidationData) -> Result<(), JadesError> {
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
    Ok(())
}

fn build_x_vals_value(data: &JadesValidationData) -> Option<Value> {
    if data.certificates.is_empty() {
        return None;
    }
    let items: Vec<Value> = data
        .certificates
        .iter()
        .map(|c| serde_json::json!({ "x509Cert": { "val": B64_STD.encode(c) } }))
        .collect();
    Some(Value::Array(items))
}

fn build_r_vals_value(data: &JadesValidationData) -> Option<Value> {
    if data.crls.is_empty() && data.ocsps.is_empty() {
        return None;
    }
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
    Some(Value::Object(r_vals))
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
    payload_segment: &[u8],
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
    // Also extract legacy axVals/arVals if present.
    let _ = inspect_legacy_jades(sig_obj, data);

    let Some(etsi_u) = sig_obj
        .get("header")
        .and_then(Value::as_object)
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
    else {
        return Ok(());
    };

    for (idx, item) in etsi_u.iter().take(MAX_ETSI_U_ITEMS).enumerate() {
        let parsed_map = decode_etsi_u_map(item).ok_or(VerificationError::Invalid)?;
        extract_validation_data_from_map(&parsed_map, data);

        if let Some(arc_tst) = parsed_map.get("arcTst").and_then(Value::as_object) {
            let checks = verify_arc_tst_object(
                arc_tst,
                payload_segment,
                protected_b64,
                signature_b64,
                &etsi_u[..idx],
            );
            archive_timestamps.extend(checks);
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
    payload_segment: &[u8],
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

    for (idx, item) in etsi_u.iter().take(MAX_ETSI_U_ITEMS).enumerate() {
        let parsed_map = decode_etsi_u_map(item).ok_or(VerificationError::Invalid)?;
        count_validation_data_in_map(&parsed_map, summary);

        if let Some(arc_tst) = parsed_map.get("arcTst").and_then(Value::as_object) {
            let checks = verify_arc_tst_object(
                arc_tst,
                payload_segment,
                protected_b64,
                signature_b64,
                &etsi_u[..idx],
            );
            summary.archive_timestamps.extend(checks);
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
    payload_segment: &[u8],
    protected_b64: &str,
    signature_b64: &str,
    preceding_etsi_u: &[Value],
) -> Vec<TimestampCheck> {
    let canon_alg = arc_tst.get("canonAlg").and_then(Value::as_str);
    let Some(tokens) = arc_tst.get("tstTokens").and_then(Value::as_array) else {
        return vec![Integrity::Invalid.into()];
    };
    if tokens.is_empty() {
        return vec![Integrity::Invalid.into()];
    }
    let Ok(imprint) = build_arc_tst_imprint_from_values(
        payload_segment,
        protected_b64,
        signature_b64,
        preceding_etsi_u,
        canon_alg,
    ) else {
        return vec![Integrity::Unsupported.into()];
    };
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        let Some(b64) = tok
            .as_object()
            .and_then(|t| t.get("val"))
            .and_then(Value::as_str)
        else {
            out.push(Integrity::Invalid.into());
            continue;
        };
        let Ok(token_der) = B64_STD.decode(b64) else {
            out.push(Integrity::Invalid.into());
            continue;
        };
        if token_der.is_empty() || token_der.len() > MAX_TST_TOKEN_BYTES {
            out.push(Integrity::Invalid.into());
            continue;
        }
        out.push(firmica_cades::verify_timestamp_token(
            &token_der,
            &[&imprint],
        ));
    }
    out
}

fn build_arc_tst_imprint_from_values(
    payload_segment: &[u8],
    protected_b64: &str,
    signature_b64: &str,
    preceding_etsi_u: &[Value],
    canon_alg: Option<&str>,
) -> Result<Vec<u8>, JadesError> {
    let mut out =
        Vec::with_capacity(payload_segment.len() + protected_b64.len() + signature_b64.len() + 64);
    out.extend_from_slice(payload_segment);
    out.push(b'.');
    out.extend_from_slice(protected_b64.as_bytes());
    out.push(b'.');
    out.extend_from_slice(signature_b64.as_bytes());
    out.push(b'.');
    for item in preceding_etsi_u {
        match item {
            Value::String(s) => out.extend_from_slice(s.as_bytes()),
            Value::Object(_) => {
                if !is_jcs_canon_alg(canon_alg) {
                    return Err(JadesError::InvalidExistingSignature);
                }
                let canon = jcs_canonicalize(item)?;
                out.extend_from_slice(canon.as_bytes());
            }
            _ => return Err(JadesError::InvalidExistingSignature),
        }
    }
    Ok(out)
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

pub(crate) fn parse_envelope(jades_json: &[u8]) -> Result<JwsJsonEnvelope, JadesError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(jades_json).map_err(|_| JadesError::InvalidExistingSignature)?;
    JwsJsonEnvelope::parse_str(text)
}

pub(crate) fn serialize_envelope(env: &JwsJsonEnvelope) -> Result<Vec<u8>, JadesError> {
    let out = env.to_json_vec()?;
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(out)
}

pub(crate) fn ensure_uniform_b64url_strings(arr: &[Value]) -> Result<(), JadesError> {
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
