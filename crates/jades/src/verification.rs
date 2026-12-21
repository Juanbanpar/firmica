//! Offline ETSI TS 119 182-1 JAdES-B-B / B-T / detached / counter-signature verification
//! and extended metadata extraction.

use crate::{
    error::VerificationError,
    header::{
        build_http_headers_payload, build_object_id_by_uri_payload, parse_jades_digest_name,
        parse_jws_alg, JadesDetachedDocument, JadesHttpHeader, RFC7515_STANDARD_HEADERS,
        SIG_D_HTTP_HEADERS, SIG_D_OBJECT_ID_BY_URI, SIG_D_OBJECT_ID_BY_URI_HASH,
        SUPPORTED_CRIT_HEADERS,
    },
    legacy::{inspect_legacy_jades, LegacyJadesInfo},
    ltv::JadesValidationData,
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
const MAX_COUNTERSIGN_DEPTH: usize = 8;
const MAX_PROTECTED_HEADER_BYTES: usize = 256 * 1024;
const MAX_ETSI_U_ITEMS: usize = 64;
const MAX_TST_TOKEN_BYTES: usize = 256 * 1024;

#[derive(Clone, Copy)]
enum DetachedVerificationInput<'a> {
    None,
    RawPayload(&'a [u8]),
    Uri(&'a [JadesDetachedDocument<'a>]),
    UriHash(&'a [JadesDetachedDocument<'a>]),
    HttpHeaders(&'a [JadesHttpHeader<'a>]),
}

/// Extended ETSI TS 119 182-1 metadata extracted from one JAdES signature.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesSignatureDetails {
    /// RFC 7515 `typ` protected header value, if present.
    pub typ: Option<String>,
    /// RFC 7515 `kid` protected header value, if present.
    pub kid: Option<String>,
    /// Commitment type identifiers from `srCms`.
    pub commitment_type_ids: Vec<String>,
    /// Claimed roles from `srA.claimed`.
    pub claimed_roles: Vec<String>,
    /// Count of certified attribute entries in `srA.certified`.
    pub certified_attributes_count: usize,
    /// Count of signed assertions in `srA.signedAssertions`.
    pub signed_assertions_count: usize,
    /// `sigPl.streetAddress`, if present.
    pub street_address: Option<String>,
    /// `sigPl.postOfficeBoxNumber`, if present.
    pub post_office_box_number: Option<String>,
    /// `sigPId.spDSpec.id`, if present.
    pub policy_doc_spec: Option<String>,
    /// `sigPId.spUserNotice.explText`, if present.
    pub policy_user_notice_text: Option<String>,
    /// Present when `sigPSt` is embedded in `etsiU`: `Some(true)` if `sigPolDoc` hashes to
    /// `sigPId.hashAV` (or uses `sigPolLocalURI`), `Some(false)` on hash mismatch.
    pub policy_store_hash_valid: Option<bool>,
    /// All verified `sigTst` tokens (across all `sigTst` entries and all `tstTokens`).
    pub signature_timestamps: Vec<TimestampCheck>,
    /// All verified `adoTst` (`AllDataObjectsTimeStamp`) tokens.
    pub all_data_objects_timestamps: Vec<TimestampCheck>,
    /// Extended/legacy `-C`/`-X`/`-XL` `etsiU` summary (`xRefs`, `rRefs`, `sigRTst`, `rfsTst`).
    pub legacy: LegacyJadesInfo,
}

/// Verify one or more attached JAdES signatures in RFC 7515 JWS Compact Serialization,
/// Flattened JSON Serialization, or General JSON Serialization (including `b64: false`
/// unencoded attached payloads and recursive `cSig` counter-signatures).
pub fn verify(bytes: &[u8]) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached_and_certs(bytes, DetachedVerificationInput::None, &[])
}

/// Verify attached JAdES signatures while supplying external candidate X.509 certificates
/// (DER) to resolve signing certificates bound via `x5t#S256`, `x5t`, `x5t#o`, `sigX5ts`,
/// or `kid` when `x5c` is omitted.
pub fn verify_with_certificates(
    bytes: &[u8],
    extra_certs_der: &[&[u8]],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached_and_certs(bytes, DetachedVerificationInput::None, extra_certs_der)
}

/// Verify an RFC 7515 Appendix F detached JAdES signature (without `sigD`) against the
/// exact detached `payload` bytes (supporting both `b64: true`/omitted and `b64: false`,
/// across Compact, Flattened JSON, and General JSON serializations).
pub fn verify_detached_payload(
    bytes: &[u8],
    payload: &[u8],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached_and_certs(bytes, DetachedVerificationInput::RawPayload(payload), &[])
}

/// Verify a detached JAdES `sigD` (`ObjectIdByURI`, ETSI TS 119 182-1 §5.2.8.3.1)
/// signature against the exact detached `documents`.
pub fn verify_detached_uri(
    bytes: &[u8],
    documents: &[JadesDetachedDocument<'_>],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached_and_certs(bytes, DetachedVerificationInput::Uri(documents), &[])
}

/// Verify a detached JAdES `sigD` (`ObjectIdByURIHash`, ETSI TS 119 182-1 §5.2.8.3.2)
/// signature against the exact detached `documents` (supporting both `b64: true` and `b64: false`,
/// across Compact, Flattened JSON, and General JSON).
pub fn verify_detached_uri_hash(
    bytes: &[u8],
    documents: &[JadesDetachedDocument<'_>],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached_and_certs(bytes, DetachedVerificationInput::UriHash(documents), &[])
}

/// Verify a detached JAdES `sigD` (`HttpHeaders`, ETSI TS 119 182-1 §5.2.8.3.3, `b64: false`)
/// JSON signature against the exact HTTP `headers`.
pub fn verify_detached_http_headers(
    bytes: &[u8],
    headers: &[JadesHttpHeader<'_>],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached_and_certs(bytes, DetachedVerificationInput::HttpHeaders(headers), &[])
}

/// Extract extended ETSI TS 119 182-1 metadata (all `sigTst` tokens, `adoTst`, `sigPSt` hash
/// validation, `srCms`, `srA`, `sigPl` extras, and legacy `-C`/`-X` info) for every top-level
/// signature in a JAdES Compact, Flattened JSON, or General JSON document.
pub fn extract_signature_details(
    bytes: &[u8],
) -> Result<Vec<JadesSignatureDetails>, VerificationError> {
    if bytes.is_empty() || bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VerificationError::Unsupported)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(VerificationError::Unsupported);
    }
    if trimmed.starts_with('{') {
        let root: Value = serde_json::from_str(trimmed).map_err(|_| VerificationError::Invalid)?;
        let obj = root.as_object().ok_or(VerificationError::Invalid)?;
        let payload_str = obj.get("payload").and_then(Value::as_str);
        let mut out = Vec::new();
        if let Some(sigs) = obj.get("signatures").and_then(Value::as_array) {
            for sig in sigs {
                let sig_obj = sig.as_object().ok_or(VerificationError::Invalid)?;
                out.push(extract_details_for_sig(payload_str, sig_obj)?);
            }
        } else {
            out.push(extract_details_for_sig(payload_str, obj)?);
        }
        Ok(out)
    } else {
        let mut parts = trimmed.split('.');
        let protected_b64 = parts.next().ok_or(VerificationError::Unsupported)?;
        let payload_str = parts.next().ok_or(VerificationError::Unsupported)?;
        let signature_b64 = parts.next().ok_or(VerificationError::Unsupported)?;
        if parts.next().is_some() {
            return Err(VerificationError::Unsupported);
        }
        let mut synth = Map::new();
        synth.insert("protected".into(), Value::String(protected_b64.into()));
        synth.insert("signature".into(), Value::String(signature_b64.into()));
        Ok(vec![extract_details_for_sig(Some(payload_str), &synth)?])
    }
}

fn extract_details_for_sig(
    payload_str: Option<&str>,
    sig_obj: &Map<String, Value>,
) -> Result<JadesSignatureDetails, VerificationError> {
    let protected_b64 = sig_obj
        .get("protected")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    let signature_b64 = sig_obj
        .get("signature")
        .and_then(Value::as_str)
        .ok_or(VerificationError::Invalid)?;
    let protected_raw = decode_protected(protected_b64)?;
    let header = parse_jades_header_map(&protected_raw)?;
    let mut details = JadesSignatureDetails {
        typ: header
            .get("typ")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 128)),
        kid: header
            .get("kid")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 256)),
        ..Default::default()
    };

    if let Some(sr_cms) = header.get("srCms").and_then(Value::as_array) {
        for item in sr_cms {
            if let Some(id) = item
                .get("commId")
                .and_then(|c| c.get("id"))
                .and_then(Value::as_str)
                .and_then(|s| clean_text(s, 256))
            {
                details.commitment_type_ids.push(id);
            }
        }
    }

    if let Some(sr_a) = header.get("srA").and_then(Value::as_object) {
        if let Some(claimed) = sr_a.get("claimed").and_then(Value::as_array) {
            for entry in claimed {
                if let Some(role) = entry
                    .get("claimedRole")
                    .and_then(Value::as_str)
                    .or_else(|| entry.as_str())
                    .and_then(|s| clean_text(s, 128))
                {
                    details.claimed_roles.push(role);
                }
            }
        }
        if let Some(cert_arr) = sr_a.get("certified").and_then(Value::as_array) {
            details.certified_attributes_count = cert_arr.len();
        }
        if let Some(sa_arr) = sr_a.get("signedAssertions").and_then(Value::as_array) {
            details.signed_assertions_count = sa_arr.len();
        }
    }

    if let Some(sig_pl) = header.get("sigPl").and_then(Value::as_object) {
        details.street_address = sig_pl
            .get("streetAddress")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 256));
        details.post_office_box_number = sig_pl
            .get("postOfficeBoxNumber")
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 128));
    }

    if let Some(sig_pid) = header.get("sigPId").and_then(Value::as_object) {
        details.policy_doc_spec = sig_pid
            .get("spDSpec")
            .and_then(|s| s.get("id"))
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 512));
        details.policy_user_notice_text = sig_pid
            .get("spUserNotice")
            .and_then(|u| u.get("explText"))
            .and_then(Value::as_str)
            .and_then(|s| clean_text(s, 512));
    }

    // Verify `adoTst` against attached payload if present.
    if let Some(ado_tst) = header.get("adoTst").and_then(Value::as_object) {
        if let Some(tokens) = ado_tst.get("tstTokens").and_then(Value::as_array) {
            let target = payload_str.unwrap_or("").as_bytes();
            for tok in tokens {
                let check = tok
                    .get("val")
                    .and_then(Value::as_str)
                    .and_then(|b64| B64_STD.decode(b64).ok())
                    .filter(|d| !d.is_empty() && d.len() <= MAX_TST_TOKEN_BYTES)
                    .map(|der| firmica_cades::verify_timestamp_token(&der, &[target]))
                    .unwrap_or_else(|| Integrity::Invalid.into());
                details.all_data_objects_timestamps.push(check);
            }
        }
    }

    if let Some(unprot) = sig_obj.get("header").and_then(Value::as_object) {
        details.signature_timestamps = extract_all_sig_tst(unprot, signature_b64.as_bytes());
        details.policy_store_hash_valid = verify_sig_pst(unprot, &header);
    }

    let mut scratch_data = JadesValidationData::default();
    details.legacy = inspect_legacy_jades(sig_obj, &mut scratch_data);

    Ok(details)
}

fn verify_sig_pst(unprot: &Map<String, Value>, header: &Map<String, Value>) -> Option<bool> {
    let etsi_u = unprot.get("etsiU")?.as_array()?;
    for item in etsi_u.iter().take(MAX_ETSI_U_ITEMS) {
        let Some(map) = decode_etsi_u_map(item) else {
            continue;
        };
        let Some(sig_pst) = map.get("sigPSt").and_then(Value::as_object) else {
            continue;
        };
        if sig_pst
            .get("sigPolLocalURI")
            .and_then(Value::as_str)
            .is_some()
        {
            return Some(true);
        }
        let doc_b64 = sig_pst.get("sigPolDoc").and_then(Value::as_str)?;
        let doc_bytes = B64_STD.decode(doc_b64).ok()?;
        let hash_av = header
            .get("sigPId")
            .and_then(|p| p.get("hashAV"))
            .and_then(Value::as_object)?;
        let dig_alg = hash_av
            .get("digAlg")
            .and_then(Value::as_str)
            .and_then(parse_jades_digest_name)?;
        let dig_val = hash_av.get("digVal").and_then(Value::as_str)?;
        let expected = B64_URL
            .decode(dig_val)
            .or_else(|_| B64_STD.decode(dig_val))
            .ok()?;
        return Some(dig_alg.digest(&doc_bytes) == expected);
    }
    None
}

fn verify_with_detached_and_certs(
    bytes: &[u8],
    detached: DetachedVerificationInput<'_>,
    extra_certs_der: &[&[u8]],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    if bytes.is_empty() || bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| VerificationError::Unsupported)?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(VerificationError::Unsupported);
    }

    if trimmed.starts_with('{') {
        verify_json(trimmed, detached, extra_certs_der)
    } else {
        verify_compact(trimmed, detached, extra_certs_der)
    }
}

fn verify_compact(
    compact: &str,
    detached: DetachedVerificationInput<'_>,
    extra_certs_der: &[&[u8]],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    let mut parts = compact.split('.');
    let Some(protected_b64) = parts.next() else {
        return Err(VerificationError::Unsupported);
    };
    let Some(payload_seg) = parts.next() else {
        return Err(VerificationError::Unsupported);
    };
    let Some(signature_b64) = parts.next() else {
        return Err(VerificationError::Unsupported);
    };
    if parts.next().is_some() || protected_b64.is_empty() || signature_b64.is_empty() {
        return Err(VerificationError::Unsupported);
    }
    if !is_base64url(protected_b64) || !is_base64url(signature_b64) {
        return Err(VerificationError::Unsupported);
    }
    let protected_raw = decode_protected(protected_b64)?;
    let header_map = parse_jades_header_map(&protected_raw)?;
    if !has_jades_cert_indicator(&header_map) {
        return Err(VerificationError::Unsupported);
    }
    let payload_opt = if payload_seg.is_empty() {
        None
    } else {
        Some(payload_seg)
    };
    let check = verify_single_signature(
        protected_b64,
        payload_opt,
        signature_b64,
        None,
        detached,
        extra_certs_der,
        false,
    );
    Ok(vec![check])
}

fn verify_json(
    text: &str,
    detached: DetachedVerificationInput<'_>,
    extra_certs_der: &[&[u8]],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    let root: Value = serde_json::from_str(text).map_err(|_| VerificationError::Unsupported)?;
    let Some(obj) = root.as_object() else {
        return Err(VerificationError::Unsupported);
    };
    let payload_str = match obj.get("payload") {
        Some(v) => {
            let s = v.as_str().ok_or(VerificationError::Invalid)?;
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }
        None => {
            if matches!(detached, DetachedVerificationInput::None)
                && obj.get("protected").is_none()
                && obj.get("signatures").is_none()
            {
                return Err(VerificationError::Unsupported);
            }
            None
        }
    };

    let mut results = Vec::new();
    // JWS General JSON Serialization: { "payload"?: "...", "signatures": [ ... ] }
    if let Some(sigs_val) = obj.get("signatures") {
        let Some(sigs) = sigs_val.as_array() else {
            return Err(VerificationError::Invalid);
        };
        if sigs.is_empty() || sigs.len() > MAX_SIGNATURES {
            return Err(VerificationError::Unsupported);
        }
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
                payload_str,
                signature_b64,
                unprotected,
                detached,
                extra_certs_der,
                false,
            ));
            if let Some(unprot) = unprotected {
                collect_countersignatures(unprot, signature_b64, extra_certs_der, 1, &mut results)?;
            }
        }
        return Ok(results);
    }

    // JWS Flattened JSON Serialization: { "payload"?: "...", "protected": "...", "signature": "..." }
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
    results.push(verify_single_signature(
        protected_b64,
        payload_str,
        signature_b64,
        unprotected,
        detached,
        extra_certs_der,
        false,
    ));
    if let Some(unprot) = unprotected {
        collect_countersignatures(unprot, signature_b64, extra_certs_der, 1, &mut results)?;
    }
    Ok(results)
}

fn collect_countersignatures(
    unprotected: &Map<String, Value>,
    target_signature_b64: &str,
    extra_certs_der: &[&[u8]],
    depth: usize,
    out: &mut Vec<SignatureCheck>,
) -> Result<(), VerificationError> {
    let Some(etsi_u) = unprotected.get("etsiU").and_then(Value::as_array) else {
        return Ok(());
    };
    let Ok(target_sig_raw) = B64_URL.decode(target_signature_b64) else {
        return Ok(());
    };
    for item in etsi_u.iter().take(MAX_ETSI_U_ITEMS) {
        let Some(map) = decode_etsi_u_map(item) else {
            continue;
        };
        let Some(c_sig) = map.get("cSig") else {
            continue;
        };
        if depth > MAX_COUNTERSIGN_DEPTH || out.len() >= MAX_SIGNATURES {
            return Err(VerificationError::Unsupported);
        }
        match c_sig {
            Value::Object(cs_obj) => {
                let Some(cs_prot) = cs_obj.get("protected").and_then(Value::as_str) else {
                    out.push(countersig_status(Integrity::Invalid));
                    continue;
                };
                let Some(cs_sig) = cs_obj.get("signature").and_then(Value::as_str) else {
                    out.push(countersig_status(Integrity::Invalid));
                    continue;
                };
                let cs_unprot = cs_obj.get("header").and_then(Value::as_object);
                let cs_check = verify_single_signature(
                    cs_prot,
                    None,
                    cs_sig,
                    cs_unprot,
                    DetachedVerificationInput::RawPayload(&target_sig_raw),
                    extra_certs_der,
                    true,
                );
                out.push(cs_check);
                if let Some(nested_unprot) = cs_unprot {
                    collect_countersignatures(
                        nested_unprot,
                        cs_sig,
                        extra_certs_der,
                        depth + 1,
                        out,
                    )?;
                }
            }
            Value::String(compact_cs) => {
                let mut parts = compact_cs.split('.');
                let (Some(cs_prot), Some(cs_pay), Some(cs_sig), None) =
                    (parts.next(), parts.next(), parts.next(), parts.next())
                else {
                    out.push(countersig_status(Integrity::Invalid));
                    continue;
                };
                if !cs_pay.is_empty() {
                    out.push(countersig_status(Integrity::Invalid));
                    continue;
                }
                let cs_check = verify_single_signature(
                    cs_prot,
                    None,
                    cs_sig,
                    None,
                    DetachedVerificationInput::RawPayload(&target_sig_raw),
                    extra_certs_der,
                    true,
                );
                out.push(cs_check);
            }
            _ => out.push(countersig_status(Integrity::Invalid)),
        }
    }
    Ok(())
}

fn countersig_status(status: Integrity) -> SignatureCheck {
    let mut check: SignatureCheck = status.into();
    check.is_countersignature = true;
    check
}

#[allow(clippy::too_many_arguments)]
fn verify_single_signature(
    protected_b64: &str,
    payload_str: Option<&str>,
    signature_b64: &str,
    unprotected: Option<&Map<String, Value>>,
    detached: DetachedVerificationInput<'_>,
    extra_certs_der: &[&[u8]],
    is_countersignature: bool,
) -> SignatureCheck {
    let mut check = match check_single_signature(
        protected_b64,
        payload_str,
        signature_b64,
        unprotected,
        detached,
        extra_certs_der,
    ) {
        Ok(c) => c,
        Err(status) => status.into(),
    };
    check.is_countersignature = is_countersignature;
    check
}

fn check_single_signature(
    protected_b64: &str,
    payload_str: Option<&str>,
    signature_b64: &str,
    unprotected: Option<&Map<String, Value>>,
    detached: DetachedVerificationInput<'_>,
    extra_certs_der: &[&[u8]],
) -> Result<SignatureCheck, Integrity> {
    if protected_b64.is_empty()
        || signature_b64.is_empty()
        || !is_base64url(protected_b64)
        || !is_base64url(signature_b64)
    {
        return Err(Integrity::Invalid);
    }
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

    // Validate `crit` (RFC 7515 §4.1.11).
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

    let b64_flag = match header.get("b64") {
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(Integrity::Invalid),
        None => true,
    };

    // Determine signing input and verify any ETSI TS 119 182-1 §5.2.8 `sigD` detached bindings.
    let signing_input: Vec<u8> = if let Some(sig_d_val) = header.get("sigD") {
        if payload_str.is_some_and(|p| !p.is_empty()) {
            return Err(Integrity::Invalid);
        }
        let sig_d = sig_d_val.as_object().ok_or(Integrity::Invalid)?;
        let m_id = sig_d
            .get("mId")
            .and_then(Value::as_str)
            .ok_or(Integrity::Invalid)?;
        match (m_id, detached) {
            (SIG_D_OBJECT_ID_BY_URI, DetachedVerificationInput::Uri(docs)) => {
                let raw_payload = verify_sig_d_uri(sig_d, docs, b64_flag)?;
                let mut buf = Vec::with_capacity(protected_b64.len() + 1 + raw_payload.len());
                buf.extend_from_slice(protected_b64.as_bytes());
                buf.push(b'.');
                buf.extend_from_slice(&raw_payload);
                buf
            }
            (SIG_D_OBJECT_ID_BY_URI_HASH, DetachedVerificationInput::UriHash(docs)) => {
                verify_sig_d_uri_hash(sig_d, docs, b64_flag)?;
                let mut buf = Vec::with_capacity(protected_b64.len() + 1);
                buf.extend_from_slice(protected_b64.as_bytes());
                buf.push(b'.');
                buf
            }
            (SIG_D_HTTP_HEADERS, DetachedVerificationInput::HttpHeaders(headers)) => {
                if b64_flag {
                    return Err(Integrity::Invalid);
                }
                let raw_payload = verify_sig_d_http_headers(sig_d, headers)?;
                let mut buf = Vec::with_capacity(protected_b64.len() + 1 + raw_payload.len());
                buf.extend_from_slice(protected_b64.as_bytes());
                buf.push(b'.');
                buf.extend_from_slice(&raw_payload);
                buf
            }
            (SIG_D_OBJECT_ID_BY_URI | SIG_D_OBJECT_ID_BY_URI_HASH | SIG_D_HTTP_HEADERS, _) => {
                return Err(Integrity::Unsupported)
            }
            _ => return Err(Integrity::Unsupported),
        }
    } else {
        match detached {
            DetachedVerificationInput::None => {
                let p = payload_str.ok_or(Integrity::Invalid)?;
                if b64_flag {
                    if !is_base64url(p) {
                        return Err(Integrity::Invalid);
                    }
                    B64_URL.decode(p).map_err(|_| Integrity::Invalid)?;
                }
                format!("{protected_b64}.{p}").into_bytes()
            }
            DetachedVerificationInput::RawPayload(raw) => {
                if payload_str.is_some_and(|p| !p.is_empty()) {
                    return Err(Integrity::Invalid);
                }
                let payload_part = if b64_flag {
                    B64_URL.encode(raw).into_bytes()
                } else {
                    raw.to_vec()
                };
                let mut buf = Vec::with_capacity(protected_b64.len() + 1 + payload_part.len());
                buf.extend_from_slice(protected_b64.as_bytes());
                buf.push(b'.');
                buf.extend_from_slice(&payload_part);
                buf
            }
            _ => return Err(Integrity::Unsupported),
        }
    };

    // Resolve signing certificate from `x5c[0]` or external certificates bound by `x5t#S256`/`x5t#o`/`x5t`/`sigX5ts`/`kid`.
    let leaf_der = resolve_and_bind_signing_cert(&header, extra_certs_der)?;
    let certificate = Certificate::from_der(&leaf_der).map_err(|_| Integrity::Invalid)?;
    let algorithm = resolve_jws_algorithm_for_cert(algorithm, &certificate);

    let mut check = check_signature(&certificate, algorithm, &signing_input, &sig_bytes, true);

    if check.status == Integrity::Valid {
        if header.contains_key("iat") && header.contains_key("sigT") {
            return Err(Integrity::Invalid);
        }
        check.claimed_signing_time = extract_signing_time(&header)?;
        check.policy = extract_sig_pid(&header)?;
        check.production_place = extract_sig_pl(&header);
        if let Some(sr_a) = header.get("srA").and_then(Value::as_object) {
            if let Some(claimed) = sr_a.get("claimed").and_then(Value::as_array) {
                for entry in claimed {
                    if let Some(role) = entry
                        .get("claimedRole")
                        .and_then(Value::as_str)
                        .or_else(|| entry.as_str())
                        .and_then(|s| clean_text(s, 128))
                    {
                        check.claimed_roles.push(role);
                    }
                }
            }
        }
        if let Some(unprot) = unprotected {
            check.timestamp = extract_all_sig_tst(unprot, signature_b64.as_bytes())
                .into_iter()
                .next();
        }
    }

    Ok(check)
}

fn has_jades_cert_indicator(header: &Map<String, Value>) -> bool {
    header.contains_key("x5c")
        || header.contains_key("x5t#S256")
        || header.contains_key("x5t#o")
        || header.contains_key("sigX5ts")
        || header.contains_key("x5t")
        || header.contains_key("kid")
}

/// Resolve the signing certificate DER and enforce thumbprint binding (`x5t#S256`, `x5t#o`,
/// `x5t`, `sigX5ts`) per ETSI TS 119 182-1 §5.2.2.
fn resolve_and_bind_signing_cert(
    header: &Map<String, Value>,
    extra_certs_der: &[&[u8]],
) -> Result<Vec<u8>, Integrity> {
    let mut candidates: Vec<Vec<u8>> = Vec::new();
    let has_x5c = if let Some(x5c_arr) = header.get("x5c").and_then(Value::as_array) {
        if x5c_arr.is_empty() {
            return Err(Integrity::Invalid);
        }
        let leaf_b64 = x5c_arr[0].as_str().ok_or(Integrity::Invalid)?;
        let leaf_der = B64_STD.decode(leaf_b64).map_err(|_| Integrity::Invalid)?;
        if leaf_der.len() > MAX_CERTIFICATE_BYTES {
            return Err(Integrity::Unsupported);
        }
        candidates.push(leaf_der);
        true
    } else {
        for c in extra_certs_der {
            if c.len() <= MAX_CERTIFICATE_BYTES {
                candidates.push((*c).to_vec());
            }
        }
        false
    };

    if candidates.is_empty() {
        return Err(Integrity::Unsupported);
    }

    // Collect every declared signing-certificate digest constraint.
    let mut constraints: Vec<(DigestAlgorithm, Vec<u8>)> = Vec::new();
    if let Some(s256_b64) = header.get("x5t#S256").and_then(Value::as_str) {
        let digest = B64_URL.decode(s256_b64).map_err(|_| Integrity::Invalid)?;
        constraints.push((DigestAlgorithm::Sha256, digest));
    }
    if let Some(s1_b64) = header.get("x5t").and_then(Value::as_str) {
        let digest = B64_URL.decode(s1_b64).map_err(|_| Integrity::Invalid)?;
        constraints.push((DigestAlgorithm::Sha1, digest));
    }
    if let Some(x5t_o) = header.get("x5t#o") {
        let obj = x5t_o.as_object().ok_or(Integrity::Invalid)?;
        let alg = obj
            .get("digAlg")
            .and_then(Value::as_str)
            .and_then(parse_jades_digest_name)
            .ok_or(Integrity::Unsupported)?;
        let val_b64 = obj
            .get("digVal")
            .and_then(Value::as_str)
            .ok_or(Integrity::Invalid)?;
        let digest = B64_URL
            .decode(val_b64)
            .or_else(|_| B64_STD.decode(val_b64))
            .map_err(|_| Integrity::Invalid)?;
        constraints.push((alg, digest));
    }
    if let Some(sig_x5ts) = header.get("sigX5ts") {
        let arr = sig_x5ts.as_array().ok_or(Integrity::Invalid)?;
        let first = arr
            .first()
            .and_then(Value::as_object)
            .ok_or(Integrity::Invalid)?;
        let alg = first
            .get("digAlg")
            .and_then(Value::as_str)
            .and_then(parse_jades_digest_name)
            .ok_or(Integrity::Unsupported)?;
        let val_b64 = first
            .get("digVal")
            .and_then(Value::as_str)
            .ok_or(Integrity::Invalid)?;
        let digest = B64_URL
            .decode(val_b64)
            .or_else(|_| B64_STD.decode(val_b64))
            .map_err(|_| Integrity::Invalid)?;
        constraints.push((alg, digest));
    }

    if constraints.is_empty() {
        // Allow `kid`-based external cert resolution when caller supplied a single candidate
        // and no thumbprint header was set; otherwise fail closed.
        if !has_x5c && header.contains_key("kid") && candidates.len() == 1 {
            return Ok(candidates.remove(0));
        }
        return Err(Integrity::Unsupported);
    }

    let matched: Vec<Vec<u8>> = candidates
        .into_iter()
        .filter(|cert| {
            constraints
                .iter()
                .all(|(alg, expected)| alg.digest(cert) == *expected)
        })
        .collect();
    match matched.len() {
        1 => Ok(matched.into_iter().next().unwrap()),
        0 => Err(Integrity::Invalid),
        _ => Err(Integrity::Invalid),
    }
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
    if let Some(hash_av) = obj.get("hashAV") {
        let hash_obj = hash_av.as_object().ok_or(Integrity::Invalid)?;
        let dig_alg = hash_obj
            .get("digAlg")
            .and_then(Value::as_str)
            .and_then(parse_jades_digest_name)
            .ok_or(Integrity::Unsupported)?;
        let dig_val = hash_obj
            .get("digVal")
            .and_then(Value::as_str)
            .ok_or(Integrity::Invalid)?;
        let raw_hash = B64_URL
            .decode(dig_val)
            .or_else(|_| B64_STD.decode(dig_val))
            .map_err(|_| Integrity::Invalid)?;
        if raw_hash.len() != dig_alg.digest_len() {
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

fn extract_all_sig_tst(
    unprotected: &Map<String, Value>,
    signature_b64_bytes: &[u8],
) -> Vec<TimestampCheck> {
    let mut out = Vec::new();
    let Some(etsi_u) = unprotected.get("etsiU").and_then(Value::as_array) else {
        return out;
    };
    for item in etsi_u.iter().take(MAX_ETSI_U_ITEMS) {
        let Some(map) = decode_etsi_u_map(item) else {
            continue;
        };
        let Some(sig_tst) = map.get("sigTst").and_then(Value::as_object) else {
            continue;
        };
        let Some(tokens) = sig_tst.get("tstTokens").and_then(Value::as_array) else {
            out.push(Integrity::Invalid.into());
            continue;
        };
        if tokens.is_empty() {
            out.push(Integrity::Invalid.into());
            continue;
        }
        for tok in tokens {
            let Some(val_b64) = tok
                .as_object()
                .and_then(|t| t.get("val"))
                .and_then(Value::as_str)
            else {
                out.push(Integrity::Invalid.into());
                continue;
            };
            let Ok(token_der) = B64_STD.decode(val_b64) else {
                out.push(Integrity::Invalid.into());
                continue;
            };
            if token_der.is_empty() || token_der.len() > MAX_TST_TOKEN_BYTES {
                out.push(Integrity::Invalid.into());
                continue;
            }
            out.push(firmica_cades::verify_timestamp_token(
                &token_der,
                &[signature_b64_bytes],
            ));
        }
    }
    out
}

fn verify_sig_d_uri(
    sig_d: &Map<String, Value>,
    docs: &[JadesDetachedDocument<'_>],
    b64_flag: bool,
) -> Result<Vec<u8>, Integrity> {
    let pars = sig_d
        .get("pars")
        .and_then(Value::as_array)
        .ok_or(Integrity::Invalid)?;
    if pars.is_empty() || pars.len() != docs.len() {
        return Err(Integrity::Invalid);
    }
    let mut ordered = Vec::with_capacity(pars.len());
    for par_val in pars {
        let uri = par_val.as_str().ok_or(Integrity::Invalid)?;
        let matched = docs
            .iter()
            .find(|d| d.uri == uri)
            .or(match docs {
                [only] if only.uri.is_empty() => Some(only),
                _ => None,
            })
            .ok_or(Integrity::Invalid)?;
        ordered.push(*matched);
    }
    let built =
        build_object_id_by_uri_payload(&ordered, b64_flag).map_err(|_| Integrity::Invalid)?;
    Ok(built.payload)
}

fn verify_sig_d_uri_hash(
    sig_d: &Map<String, Value>,
    docs: &[JadesDetachedDocument<'_>],
    b64_flag: bool,
) -> Result<(), Integrity> {
    let pars = sig_d
        .get("pars")
        .and_then(Value::as_array)
        .ok_or(Integrity::Invalid)?;
    let hash_v = sig_d
        .get("hashV")
        .and_then(Value::as_array)
        .ok_or(Integrity::Invalid)?;
    let hash_m = sig_d
        .get("hashM")
        .and_then(Value::as_str)
        .ok_or(Integrity::Invalid)?;
    let digest_alg = parse_jades_digest_name(hash_m).ok_or(Integrity::Unsupported)?;
    if pars.is_empty() || pars.len() != hash_v.len() || pars.len() != docs.len() {
        return Err(Integrity::Invalid);
    }
    for (par_val, hv_val) in pars.iter().zip(hash_v.iter()) {
        let uri = par_val.as_str().ok_or(Integrity::Invalid)?;
        let expected_b64 = hv_val.as_str().ok_or(Integrity::Invalid)?;
        let expected = B64_URL
            .decode(expected_b64)
            .map_err(|_| Integrity::Invalid)?;
        let matched_doc = docs
            .iter()
            .find(|d| d.uri == uri)
            .or(match docs {
                [only] if only.uri.is_empty() => Some(only),
                _ => None,
            })
            .ok_or(Integrity::Invalid)?;
        let actual = if b64_flag {
            let b64_doc = B64_URL.encode(matched_doc.bytes);
            digest_alg.digest(b64_doc.as_bytes())
        } else {
            digest_alg.digest(matched_doc.bytes)
        };
        if actual != expected {
            return Err(Integrity::Invalid);
        }
    }
    Ok(())
}

fn verify_sig_d_http_headers(
    sig_d: &Map<String, Value>,
    headers: &[JadesHttpHeader<'_>],
) -> Result<Vec<u8>, Integrity> {
    let pars = sig_d
        .get("pars")
        .and_then(Value::as_array)
        .ok_or(Integrity::Invalid)?;
    if pars.is_empty() || pars.len() > 64 {
        return Err(Integrity::Invalid);
    }
    let expected_names: Vec<String> = pars
        .iter()
        .map(|v| {
            v.as_str()
                .map(|s| s.trim().to_ascii_lowercase())
                .ok_or(Integrity::Invalid)
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut ordered_headers = Vec::new();
    for name in &expected_names {
        let mut found = false;
        for h in headers {
            if h.name.trim().eq_ignore_ascii_case(name) {
                ordered_headers.push(*h);
                found = true;
            }
        }
        if !found {
            return Err(Integrity::Invalid);
        }
    }
    let (actual_pars, payload) =
        build_http_headers_payload(&ordered_headers).map_err(|_| Integrity::Invalid)?;
    if actual_pars != expected_names {
        return Err(Integrity::Invalid);
    }
    Ok(payload)
}

fn decode_etsi_u_map(item: &Value) -> Option<Map<String, Value>> {
    match item {
        Value::Object(map) => Some(map.clone()),
        Value::String(b64) => B64_URL
            .decode(b64)
            .ok()
            .and_then(|raw| serde_json::from_slice::<Value>(&raw).ok())
            .and_then(|v| v.as_object().cloned()),
        _ => None,
    }
}

fn resolve_jws_algorithm_for_cert(
    algorithm: firmica_signing::SignatureAlgorithm,
    cert: &Certificate,
) -> firmica_signing::SignatureAlgorithm {
    use der::asn1::ObjectIdentifier;
    use firmica_signing::SignatureAlgorithm;

    const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
    const OID_BRAINPOOL_P256R1: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
    const OID_BRAINPOOL_P384R1: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
    const OID_BRAINPOOL_P512R1: ObjectIdentifier =
        ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");

    let spki = &cert.tbs_certificate.subject_public_key_info;
    if algorithm == SignatureAlgorithm::Ed25519 && spki.algorithm.oid == OID_ED448 {
        return SignatureAlgorithm::Ed448;
    }
    if let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
    {
        return match (algorithm, curve) {
            (SignatureAlgorithm::EcdsaP256Sha256, OID_BRAINPOOL_P256R1) => {
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
            }
            (SignatureAlgorithm::EcdsaP384Sha384, OID_BRAINPOOL_P384R1) => {
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
            }
            (SignatureAlgorithm::EcdsaP521Sha512, OID_BRAINPOOL_P512R1) => {
                SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
            }
            _ => algorithm,
        };
    }
    algorithm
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
