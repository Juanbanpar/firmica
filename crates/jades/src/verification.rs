//! Offline ETSI TS 119 182-1 JAdES-B-B / JAdES-B-T verification.

use crate::{
    error::VerificationError,
    header::{
        build_http_headers_payload, parse_jws_alg, JadesDetachedDocument, JadesHttpHeader,
        RFC7515_STANDARD_HEADERS, SIG_D_HTTP_HEADERS, SIG_D_OBJECT_ID_BY_URI_HASH,
        SUPPORTED_CRIT_HEADERS,
    },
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
const MAX_ETSI_U_ITEMS: usize = 64;
const MAX_TST_TOKEN_BYTES: usize = 256 * 1024;

enum DetachedVerificationInput<'a> {
    None,
    UriHash(&'a [JadesDetachedDocument<'a>]),
    HttpHeaders(&'a [JadesHttpHeader<'a>]),
}

/// Verify one or more attached JAdES signatures in RFC 7515 JWS Compact Serialization,
/// Flattened JSON Serialization, or General JSON Serialization.
///
/// Returns `Err(VerificationError::Unsupported)` when `bytes` is not a JAdES JWS
/// document, and `Err(VerificationError::Invalid)` when a JWS document is malformed.
pub fn verify(bytes: &[u8]) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached(bytes, DetachedVerificationInput::None)
}

/// Verify a detached JAdES `sigD` (`ObjectIdByURIHash`, ETSI TS 119 182-1 §5.2.8.3.2)
/// JSON signature against the exact detached `documents`.
pub fn verify_detached_uri_hash(
    bytes: &[u8],
    documents: &[JadesDetachedDocument<'_>],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached(bytes, DetachedVerificationInput::UriHash(documents))
}

/// Verify a detached JAdES `sigD` (`HttpHeaders`, ETSI TS 119 182-1 §5.2.8.3.3, `b64: false`)
/// JSON signature against the exact HTTP `headers`.
pub fn verify_detached_http_headers(
    bytes: &[u8],
    headers: &[JadesHttpHeader<'_>],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_with_detached(bytes, DetachedVerificationInput::HttpHeaders(headers))
}

fn verify_with_detached(
    bytes: &[u8],
    detached: DetachedVerificationInput<'_>,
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
        verify_json(trimmed, detached)
    } else if matches!(detached, DetachedVerificationInput::None) {
        verify_compact(trimmed)
    } else {
        Err(VerificationError::Unsupported)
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
    let check = verify_single_signature(
        protected_b64,
        Some(payload_b64),
        signature_b64,
        None,
        DetachedVerificationInput::None,
    );
    Ok(vec![check])
}

fn verify_json(
    text: &str,
    detached: DetachedVerificationInput<'_>,
) -> Result<Vec<SignatureCheck>, VerificationError> {
    let root: Value = serde_json::from_str(text).map_err(|_| VerificationError::Unsupported)?;
    let Some(obj) = root.as_object() else {
        return Err(VerificationError::Unsupported);
    };
    let payload_b64 = match obj.get("payload") {
        Some(v) => {
            let s = v.as_str().ok_or(VerificationError::Invalid)?;
            if !is_base64url(s) {
                return Err(VerificationError::Invalid);
            }
            Some(s)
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

    // JWS General JSON Serialization: { "payload"?: "...", "signatures": [ ... ] }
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
                match detached {
                    DetachedVerificationInput::None => DetachedVerificationInput::None,
                    DetachedVerificationInput::UriHash(d) => DetachedVerificationInput::UriHash(d),
                    DetachedVerificationInput::HttpHeaders(h) => {
                        DetachedVerificationInput::HttpHeaders(h)
                    }
                },
            ));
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
    Ok(vec![verify_single_signature(
        protected_b64,
        payload_b64,
        signature_b64,
        unprotected,
        detached,
    )])
}

fn verify_single_signature(
    protected_b64: &str,
    payload_b64: Option<&str>,
    signature_b64: &str,
    unprotected: Option<&Map<String, Value>>,
    detached: DetachedVerificationInput<'_>,
) -> SignatureCheck {
    match check_single_signature(
        protected_b64,
        payload_b64,
        signature_b64,
        unprotected,
        detached,
    ) {
        Ok(check) => check,
        Err(status) => status.into(),
    }
}

fn check_single_signature(
    protected_b64: &str,
    payload_b64: Option<&str>,
    signature_b64: &str,
    unprotected: Option<&Map<String, Value>>,
    detached: DetachedVerificationInput<'_>,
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

    let b64_flag = match header.get("b64") {
        Some(Value::Bool(b)) => *b,
        Some(_) => return Err(Integrity::Invalid),
        None => true,
    };

    // Determine signing input and verify any ETSI TS 119 182-1 §5.2.8 `sigD` detached bindings.
    let signing_input: Vec<u8> = if let Some(sig_d_val) = header.get("sigD") {
        if payload_b64.is_some_and(|p| !p.is_empty()) {
            // ETSI TS 119 182-1 §5.2.8: `sigD` is only valid for detached signatures.
            return Err(Integrity::Invalid);
        }
        let sig_d = sig_d_val.as_object().ok_or(Integrity::Invalid)?;
        let m_id = sig_d
            .get("mId")
            .and_then(Value::as_str)
            .ok_or(Integrity::Invalid)?;
        match (m_id, detached) {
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
            (SIG_D_OBJECT_ID_BY_URI_HASH | SIG_D_HTTP_HEADERS, _) => {
                // Fail closed when detached evidence was not supplied.
                return Err(Integrity::Unsupported);
            }
            _ => return Err(Integrity::Unsupported),
        }
    } else {
        if !b64_flag || !matches!(detached, DetachedVerificationInput::None) {
            return Err(Integrity::Unsupported);
        }
        let p = payload_b64.ok_or(Integrity::Invalid)?;
        if !is_base64url(p) {
            return Err(Integrity::Invalid);
        }
        B64_URL.decode(p).map_err(|_| Integrity::Invalid)?;
        format!("{protected_b64}.{p}").into_bytes()
    };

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
    let algorithm = resolve_jws_algorithm_for_cert(algorithm, &certificate);

    let mut check = check_signature(&certificate, algorithm, &signing_input, &sig_bytes, true);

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
    let digest_alg = match hash_m {
        "S1" | "SHA1" => DigestAlgorithm::Sha1,
        "S224" | "SHA224" => DigestAlgorithm::Sha224,
        "S256" => DigestAlgorithm::Sha256,
        "S384" => DigestAlgorithm::Sha384,
        "S512" => DigestAlgorithm::Sha512,
        "SHA3-224" => DigestAlgorithm::Sha3_224,
        "SHA3-256" => DigestAlgorithm::Sha3_256,
        "SHA3-384" => DigestAlgorithm::Sha3_384,
        "SHA3-512" => DigestAlgorithm::Sha3_512,
        _ => return Err(Integrity::Unsupported),
    };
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
            .ok_or(Integrity::Invalid)?;
        let actual = if b64_flag {
            // ETSI TS 119 182-1 §5.2.8.3.2: hash Base64URL-encoded octets when `b64` is true/omitted.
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

    // Filter and order caller-supplied HTTP headers strictly according to `sigD.pars`.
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
