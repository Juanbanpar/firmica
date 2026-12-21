//! Extended / legacy JAdES `-C` / `-X` / `-XL` `etsiU` properties (`xRefs`, `rRefs`,
//! `axRefs`, `arRefs`, `sigRTst`, `rfsTst`, `axVals`, `arVals`) verification and strictly
//! opt-in creation per ETSI TS 119 182-1 §5.3.7–§5.3.12.
//!
//! Modern signatures MUST use JAdES Baseline Profiles (B-B, B-T, B-LT, B-LTA).

use crate::{
    error::JadesError,
    header::{encode_etsi_u_component, JwsJsonEnvelope},
    jcs::{is_jcs_canon_alg, jcs_canonicalize},
    ltv::{ensure_uniform_b64url_strings, parse_envelope, serialize_envelope, JadesValidationData},
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use firmica_signing::{
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use serde_json::{Map, Value};

const MAX_ETSI_U_ITEMS: usize = 64;
const MAX_TST_TOKEN_BYTES: usize = 256 * 1024;

/// Summary of extended/legacy JAdES `-C`/`-X`/`-XL` `etsiU` components extracted from one signature.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LegacyJadesInfo {
    /// Count of certificate reference entries in `xRefs`.
    pub x_refs_count: usize,
    /// Count of CRL/OCSP reference entries in `rRefs`.
    pub r_refs_count: usize,
    /// Count of attribute-authority certificate references in `axRefs`.
    pub ax_refs_count: usize,
    /// Count of attribute revocation references in `arRefs`.
    pub ar_refs_count: usize,
    /// Verified `sigRTst` (Type 1) and `rfsTst` (Type 2) timestamps.
    pub x_timestamps: Vec<TimestampCheck>,
}

/// Inspect one signature's `header.etsiU` array for legacy `-C`/`-X`/`-XL` components,
/// also populating `out_data` with any `axVals` certificates or `arVals` CRLs/OCSPs.
pub(crate) fn inspect_legacy_jades(
    sig_obj: &Map<String, Value>,
    out_data: &mut JadesValidationData,
) -> LegacyJadesInfo {
    let mut info = LegacyJadesInfo::default();
    let Some(signature_b64) = sig_obj.get("signature").and_then(Value::as_str) else {
        return info;
    };
    let Some(etsi_u) = sig_obj
        .get("header")
        .and_then(Value::as_object)
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
    else {
        return info;
    };

    let mut preceding: Vec<(Option<&str>, Map<String, Value>)> = Vec::new();
    for item in etsi_u.iter().take(MAX_ETSI_U_ITEMS) {
        let (raw_str, map) = match item {
            Value::String(s) => {
                let Ok(decoded) = B64_URL.decode(s) else {
                    continue;
                };
                let Ok(val) = serde_json::from_slice::<Value>(&decoded) else {
                    continue;
                };
                let Some(m) = val.as_object().cloned() else {
                    continue;
                };
                (Some(s.as_str()), m)
            }
            Value::Object(m) => (None, m.clone()),
            _ => continue,
        };

        if let Some(arr) = map.get("xRefs").and_then(Value::as_array) {
            info.x_refs_count += arr.len();
        }
        if let Some(obj) = map.get("rRefs").and_then(Value::as_object) {
            if let Some(crls) = obj.get("crlRefs").and_then(Value::as_array) {
                info.r_refs_count += crls.len();
            }
            if let Some(ocsps) = obj.get("ocspRefs").and_then(Value::as_array) {
                info.r_refs_count += ocsps.len();
            }
        }
        if let Some(arr) = map.get("axRefs").and_then(Value::as_array) {
            info.ax_refs_count += arr.len();
        }
        if let Some(obj) = map.get("arRefs").and_then(Value::as_object) {
            if let Some(crls) = obj.get("crlRefs").and_then(Value::as_array) {
                info.ar_refs_count += crls.len();
            }
            if let Some(ocsps) = obj.get("ocspRefs").and_then(Value::as_array) {
                info.ar_refs_count += ocsps.len();
            }
        }
        if let Some(arr) = map.get("axVals").and_then(Value::as_array) {
            for entry in arr {
                if let Some(b64) = entry
                    .get("x509Cert")
                    .and_then(|c| c.get("val"))
                    .and_then(Value::as_str)
                {
                    if let Ok(der) = B64_STD.decode(b64) {
                        if !der.is_empty() && !out_data.certificates.contains(&der) {
                            out_data.certificates.push(der);
                        }
                    }
                }
            }
        }
        if let Some(obj) = map.get("arVals").and_then(Value::as_object) {
            if let Some(crls) = obj.get("crlVals").and_then(Value::as_array) {
                for entry in crls {
                    if let Some(b64) = entry.get("val").and_then(Value::as_str) {
                        if let Ok(der) = B64_STD.decode(b64) {
                            if !der.is_empty() && !out_data.crls.contains(&der) {
                                out_data.crls.push(der);
                            }
                        }
                    }
                }
            }
            if let Some(ocsps) = obj.get("ocspVals").and_then(Value::as_array) {
                for entry in ocsps {
                    if let Some(b64) = entry.get("val").and_then(Value::as_str) {
                        if let Ok(der) = B64_STD.decode(b64) {
                            if !der.is_empty() && !out_data.ocsps.contains(&der) {
                                out_data.ocsps.push(der);
                            }
                        }
                    }
                }
            }
        }

        if let Some(tst_obj) = map.get("sigRTst").and_then(Value::as_object) {
            verify_x_tst_container(tst_obj, signature_b64, &preceding, true, &mut info);
        }
        if let Some(tst_obj) = map.get("rfsTst").and_then(Value::as_object) {
            verify_x_tst_container(tst_obj, signature_b64, &preceding, false, &mut info);
        }

        preceding.push((raw_str, map));
    }

    info
}

fn verify_x_tst_container(
    tst_obj: &Map<String, Value>,
    signature_b64: &str,
    preceding: &[(Option<&str>, Map<String, Value>)],
    include_sig_and_sig_tst: bool,
    info: &mut LegacyJadesInfo,
) {
    let canon_alg = tst_obj.get("canonAlg").and_then(Value::as_str);
    let Some(tokens) = tst_obj.get("tstTokens").and_then(Value::as_array) else {
        info.x_timestamps.push(Integrity::Invalid.into());
        return;
    };
    let Ok(imprint) =
        compute_jades_x_imprint(signature_b64, preceding, include_sig_and_sig_tst, canon_alg)
    else {
        info.x_timestamps.push(Integrity::Unsupported.into());
        return;
    };
    for tok in tokens {
        let Some(b64) = tok.get("val").and_then(Value::as_str) else {
            info.x_timestamps.push(Integrity::Invalid.into());
            continue;
        };
        let Ok(der) = B64_STD.decode(b64) else {
            info.x_timestamps.push(Integrity::Invalid.into());
            continue;
        };
        if der.is_empty() || der.len() > MAX_TST_TOKEN_BYTES {
            info.x_timestamps.push(Integrity::Invalid.into());
            continue;
        }
        info.x_timestamps
            .push(firmica_cades::verify_timestamp_token(&der, &[&imprint]));
    }
}

fn compute_jades_x_imprint(
    signature_b64: &str,
    preceding: &[(Option<&str>, Map<String, Value>)],
    include_sig_and_sig_tst: bool,
    canon_alg: Option<&str>,
) -> Result<Vec<u8>, JadesError> {
    let mut out = Vec::new();
    if include_sig_and_sig_tst {
        out.extend_from_slice(signature_b64.as_bytes());
    }
    let mut saw_ref = false;
    for (raw_str, map) in preceding {
        let is_ref = map.contains_key("xRefs")
            || map.contains_key("rRefs")
            || map.contains_key("axRefs")
            || map.contains_key("arRefs");
        let include = is_ref || (include_sig_and_sig_tst && map.contains_key("sigTst"));
        if !include {
            continue;
        }
        if is_ref {
            saw_ref = true;
        }
        if let Some(raw) = raw_str {
            if !out.is_empty() {
                out.push(b'.');
            }
            out.extend_from_slice(raw.as_bytes());
        } else {
            if !is_jcs_canon_alg(canon_alg) {
                return Err(JadesError::InvalidExistingSignature);
            }
            let canon = jcs_canonicalize(&Value::Object(map.clone()))?;
            if !out.is_empty() {
                out.push(b'.');
            }
            out.extend_from_slice(canon.as_bytes());
        }
    }
    if !saw_ref {
        return Err(JadesError::InvalidExistingSignature);
    }
    Ok(out)
}

fn digest_jades_id(alg: DigestAlgorithm) -> Result<&'static str, JadesError> {
    match alg {
        DigestAlgorithm::Sha1 => Ok("S1"),
        DigestAlgorithm::Sha224 => Ok("S224"),
        DigestAlgorithm::Sha256 => Ok("S256"),
        DigestAlgorithm::Sha384 => Ok("S384"),
        DigestAlgorithm::Sha512 => Ok("S512"),
        DigestAlgorithm::Sha3_224 => Ok("SHA3-224"),
        DigestAlgorithm::Sha3_256 => Ok("SHA3-256"),
        DigestAlgorithm::Sha3_384 => Ok("SHA3-384"),
        DigestAlgorithm::Sha3_512 => Ok("SHA3-512"),
        DigestAlgorithm::Shake256 | DigestAlgorithm::Ripemd160 => Err(JadesError::InvalidOptions),
    }
}

/// **Strictly opt-in extended/legacy JAdES-C**: embed `xRefs` and `rRefs` into the target
/// signature's `header.etsiU` array (latest signature when `sig_index` is `None`).
pub fn add_legacy_jades_c_refs(
    jades_json: &[u8],
    sig_index: Option<usize>,
    data: &JadesValidationData,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, JadesError> {
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(JadesError::InvalidOptions);
    }
    let dig_alg = digest_jades_id(digest_alg)?;
    let mut env: JwsJsonEnvelope = parse_envelope(jades_json)?;
    let header_slot = env.header_mut_at(sig_index)?;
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
                    "certDig": {
                        "digAlg": dig_alg,
                        "digVal": B64_URL.encode(digest_alg.digest(c))
                    }
                })
            })
            .collect();
        arr.push(encode_etsi_u_component(&serde_json::json!({
            "xRefs": items
        }))?);
    }
    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        let mut r_refs = Map::new();
        if !data.crls.is_empty() {
            let crl_refs: Vec<Value> = data
                .crls
                .iter()
                .map(|crl| {
                    serde_json::json!({
                        "crlDig": {
                            "digAlg": dig_alg,
                            "digVal": B64_URL.encode(digest_alg.digest(crl))
                        }
                    })
                })
                .collect();
            r_refs.insert("crlRefs".into(), Value::Array(crl_refs));
        }
        if !data.ocsps.is_empty() {
            let ocsp_refs: Vec<Value> = data
                .ocsps
                .iter()
                .map(|ocsp| {
                    serde_json::json!({
                        "ocspDig": {
                            "digAlg": dig_alg,
                            "digVal": B64_URL.encode(digest_alg.digest(ocsp))
                        }
                    })
                })
                .collect();
            r_refs.insert("ocspRefs".into(), Value::Array(ocsp_refs));
        }
        arr.push(encode_etsi_u_component(&serde_json::json!({
            "rRefs": Value::Object(r_refs)
        }))?);
    }
    if arr.len() > MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    *header_slot = Some(header);
    serialize_envelope(&env)
}

/// **Strictly opt-in extended/legacy JAdES-X**: compute the message-imprint input bytes
/// for `sigRTst` (`type1 = true`) or `rfsTst` (`type1 = false`).
pub fn legacy_jades_x_timestamp_input(
    jades_json: &[u8],
    sig_index: Option<usize>,
    type1: bool,
) -> Result<Vec<u8>, JadesError> {
    let env = parse_envelope(jades_json)?;
    let parts = env.signature_parts_at(sig_index)?;
    let etsi_u = parts
        .header
        .and_then(|h| h.get("etsiU"))
        .and_then(Value::as_array)
        .ok_or(JadesError::InvalidExistingSignature)?;
    let mut preceding = Vec::new();
    for item in etsi_u {
        let s = item.as_str().ok_or(JadesError::InvalidExistingSignature)?;
        let decoded = B64_URL
            .decode(s)
            .map_err(|_| JadesError::InvalidExistingSignature)?;
        let val: Value =
            serde_json::from_slice(&decoded).map_err(|_| JadesError::InvalidExistingSignature)?;
        let map = val
            .as_object()
            .cloned()
            .ok_or(JadesError::InvalidExistingSignature)?;
        preceding.push((Some(s), map));
    }
    compute_jades_x_imprint(parts.signature, &preceding, type1, None)
}

/// **Strictly opt-in extended/legacy JAdES-X**: embed a verified RFC 3161 `TimeStampToken`
/// as `sigRTst` (`type1 = true`) or `rfsTst` (`type1 = false`) in `header.etsiU`.
pub fn add_legacy_jades_x_timestamp(
    jades_json: &[u8],
    sig_index: Option<usize>,
    token_der: &[u8],
    type1: bool,
) -> Result<Vec<u8>, JadesError> {
    if token_der.is_empty() || token_der.len() > MAX_TST_TOKEN_BYTES {
        return Err(JadesError::InvalidTimestamp);
    }
    let expected_input = legacy_jades_x_timestamp_input(jades_json, sig_index, type1)?;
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
    ensure_uniform_b64url_strings(arr)?;
    let key = if type1 { "sigRTst" } else { "rfsTst" };
    arr.push(encode_etsi_u_component(&serde_json::json!({
        key: {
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
