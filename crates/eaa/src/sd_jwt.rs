//! **RFC 9901 SD-JWT** & `draft-ietf-oauth-sd-jwt-vc` (`dc+sd-jwt` / `vc+sd-jwt`)
//! verification, recursive selective-disclosure reconstruction, Holder Key Binding JWT
//! (`kb+jwt`) verification, and opt-in issuance/presentation.

use crate::{
    status_list::{
        extract_jws_cert, jws_alg_str, parse_jws_alg_str, resolve_alg_for_cert, sign_jws_bytes,
    },
    EaaError, MAX_EAA_INPUT_BYTES,
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use der::Decode;
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    DigestAlgorithm, SignatureAlgorithm, SigningKey,
};
use serde_json::{json, Map, Value};
use signature::Verifier;
use std::{
    collections::{BTreeMap, HashSet},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use x509_cert::Certificate;

/// Canonical IETF SD-JWT VC media type (`draft-ietf-oauth-sd-jwt-vc`).
pub const SD_JWT_VC_TYP: &str = "dc+sd-jwt";
/// Legacy SD-JWT VC media type accepted during transition.
pub const SD_JWT_VC_LEGACY_TYP: &str = "vc+sd-jwt";
/// Holder Key Binding JWT `typ` value (RFC 9901 §4.3).
pub const KB_JWT_TYP: &str = "kb+jwt";

const MAX_DISCLOSURES: usize = 256;
const MAX_JSON_DEPTH: usize = 16;

/// One decoded RFC 9901 selective disclosure (`[salt, name, value]` or `[salt, value]`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdJwtDisclosure {
    /// Base64URL-encoded disclosure string as carried in the SD-JWT.
    pub encoded: String,
    /// Per-claim random salt.
    pub salt: String,
    /// Claim name (`Some` for object property disclosures, `None` for array elements).
    pub claim_name: Option<String>,
    /// Claim value.
    pub claim_value: Value,
}

/// Token Status List reference carried inside `status.status_list`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SdJwtStatusReference {
    /// HTTPS URI of the IETF Token Status List.
    pub uri: String,
    /// Zero-based index inside the Token Status List bitstring.
    pub index: usize,
}

/// Verified Holder Key Binding JWT (`kb+jwt`, RFC 9901 §4.3).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedKeyBinding {
    /// Target audience (`aud`).
    pub audience: String,
    /// Verifier challenge (`nonce`).
    pub nonce: String,
    /// Key-binding issuance time (`iat`).
    pub issued_at: SystemTime,
    /// Whether `sd_hash` matched the exact presented SD-JWT prefix.
    pub sd_hash_matched: bool,
    /// JWS `alg` verified against `cnf.jwk`.
    pub algorithm: String,
}

/// Cryptographically verified RFC 9901 SD-JWT VC and its reconstructed disclosed claims.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedSdJwt {
    /// JWS `typ` header (e.g. `"dc+sd-jwt"`).
    pub typ: Option<String>,
    /// Verifiable Credential Type URI (`vct`).
    pub vct: Option<String>,
    /// Issuer identifier (`iss`).
    pub issuer: Option<String>,
    /// Subject identifier (`sub`).
    pub subject: Option<String>,
    /// Issuance time (`iat`).
    pub issued_at: Option<SystemTime>,
    /// Not-before time (`nbf`).
    pub not_before: Option<SystemTime>,
    /// Expiration time (`exp`).
    pub expires_at: Option<SystemTime>,
    /// Digest algorithm (`_sd_alg`, default SHA-256).
    pub sd_alg: DigestAlgorithm,
    /// Verified issuer signature algorithm.
    pub algorithm: SignatureAlgorithm,
    /// DER-encoded issuer certificate that verified the issuer JWT.
    pub issuer_cert_der: Vec<u8>,
    /// Additional DER certificates carried in `x5c[1..]`.
    pub issuer_chain_der: Vec<Vec<u8>>,
    /// Reconstructed JSON claims with all disclosed selective claims merged in and `_sd` stripped.
    pub disclosed_claims: Map<String, Value>,
    /// Optional Token Status List reference (`status.status_list`).
    pub status_reference: Option<SdJwtStatusReference>,
    /// Holder confirmation public JWK (`cnf.jwk`), if present.
    pub holder_jwk: Option<Value>,
    /// Verified Holder Key Binding JWT (`kb+jwt`), when present in the presentation.
    pub key_binding: Option<VerifiedKeyBinding>,
    /// Number of valid disclosures presented.
    pub disclosure_count: usize,
}

/// Options for opt-in SD-JWT VC issuance ([`issue_sd_jwt`]).
#[derive(Clone, Debug)]
pub struct SdJwtIssueOptions {
    /// JWT `typ` header (default: `"dc+sd-jwt"`).
    pub typ: String,
    /// Verifiable Credential Type URI (`vct`).
    pub vct: String,
    /// Issuer URI (`iss`).
    pub issuer: String,
    /// Optional subject (`sub`).
    pub subject: Option<String>,
    /// Issuance timestamp (`iat`).
    pub issued_at: SystemTime,
    /// Optional expiration timestamp (`exp`).
    pub expires_at: Option<SystemTime>,
    /// Digest algorithm for `_sd` disclosure digests (default: SHA-256).
    pub sd_alg: DigestAlgorithm,
    /// Always-visible top-level claims.
    pub plain_claims: Map<String, Value>,
    /// Selectively disclosable top-level claims `(claim_name, value, salt)`.
    pub selective_claims: Vec<(String, Value, String)>,
    /// Optional holder public JWK placed into `cnf.jwk` for Key Binding JWTs.
    pub holder_jwk: Option<Value>,
    /// Optional Token Status List reference placed into `status.status_list`.
    pub status_reference: Option<SdJwtStatusReference>,
    /// Number of decoy `_sd` digests to mix in (RFC 9901 §4.2.5).
    pub decoy_count: usize,
}

/// Issue a signed **RFC 9901 SD-JWT VC** (`<issuer-jwt>~<d1>~...~<dn>~`) with selectively
/// disclosable claims, optional decoy digests, `cnf.jwk`, and `status.status_list`.
pub fn issue_sd_jwt(
    issuer_key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &SdJwtIssueOptions,
) -> Result<String, EaaError> {
    let sd_alg_name = sd_alg_to_str(options.sd_alg)?;
    let mut payload = options.plain_claims.clone();
    payload.insert("vct".into(), Value::String(options.vct.clone()));
    payload.insert("iss".into(), Value::String(options.issuer.clone()));
    if let Some(ref sub) = options.subject {
        payload.insert("sub".into(), Value::String(sub.clone()));
    }
    let iat_s = options
        .issued_at
        .duration_since(UNIX_EPOCH)
        .map_err(|_| EaaError::InvalidOptions)?
        .as_secs();
    payload.insert("iat".into(), json!(iat_s));
    if let Some(exp) = options.expires_at {
        let exp_s = exp
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EaaError::InvalidOptions)?
            .as_secs();
        payload.insert("exp".into(), json!(exp_s));
    }
    if let Some(ref jwk) = options.holder_jwk {
        payload.insert("cnf".into(), json!({ "jwk": jwk }));
    }
    if let Some(ref st) = options.status_reference {
        payload.insert(
            "status".into(),
            json!({ "status_list": { "uri": st.uri, "idx": st.index } }),
        );
    }

    let mut sd_digests = Vec::new();
    let mut encoded_disclosures = Vec::new();
    for (name, val, salt) in &options.selective_claims {
        if matches!(name.as_str(), "_sd" | "..." | "_sd_alg") {
            return Err(EaaError::InvalidOptions);
        }
        let disc_json =
            serde_json::to_vec(&json!([salt, name, val])).map_err(|_| EaaError::InvalidOptions)?;
        let disc_b64 = B64_URL.encode(disc_json);
        let digest = B64_URL.encode(options.sd_alg.digest(disc_b64.as_bytes()));
        sd_digests.push(Value::String(digest));
        encoded_disclosures.push(disc_b64);
    }
    for i in 0..options.decoy_count {
        let decoy_input = format!("firmica-decoy-{iat_s}-{i}");
        let digest = B64_URL.encode(options.sd_alg.digest(decoy_input.as_bytes()));
        sd_digests.push(Value::String(digest));
    }
    if !sd_digests.is_empty() {
        payload.insert("_sd_alg".into(), Value::String(sd_alg_name.into()));
        payload.insert("_sd".into(), Value::Array(sd_digests));
    }

    let id = issuer_key.identity();
    let mut x5c = vec![B64_STD.encode(&id.certificate_der)];
    for extra in &id.additional_certificates {
        x5c.push(B64_STD.encode(extra));
    }
    let header = json!({
        "alg": jws_alg_str(algorithm)?,
        "typ": options.typ,
        "x5c": x5c,
        "x5t#S256": B64_URL.encode(firmica_signing::certificate_fingerprint(&id.certificate_der)),
    });

    let prot_b64 =
        B64_URL.encode(serde_json::to_vec(&header).map_err(|_| EaaError::InvalidOptions)?);
    let pay_b64 =
        B64_URL.encode(serde_json::to_vec(&payload).map_err(|_| EaaError::InvalidOptions)?);
    let signing_input = format!("{prot_b64}.{pay_b64}");
    let sig_bytes = sign_jws_bytes(issuer_key, algorithm, signing_input.as_bytes())?;
    let issuer_jwt = format!("{signing_input}.{}", B64_URL.encode(sig_bytes));

    let mut compact = issuer_jwt;
    compact.push('~');
    for d in encoded_disclosures {
        compact.push_str(&d);
        compact.push('~');
    }
    Ok(compact)
}

/// Build an SD-JWT selective-disclosure presentation keeping only disclosures whose claim
/// name is listed in `disclose_claims`, and optionally appending a holder-signed `kb+jwt`.
pub fn present_sd_jwt(
    sd_jwt: &str,
    disclose_claims: &[&str],
    holder_kb: Option<(
        &mut dyn SigningKey,
        SignatureAlgorithm,
        &str,
        &str,
        SystemTime,
    )>,
) -> Result<String, EaaError> {
    let trimmed = sd_jwt.trim();
    let mut parts = trimmed.split('~');
    let issuer_jwt = parts.next().ok_or(EaaError::InvalidFormat)?;
    let jwt_parts: Vec<&str> = issuer_jwt.split('.').collect();
    if jwt_parts.len() != 3 {
        return Err(EaaError::InvalidFormat);
    }
    let payload_bytes = B64_URL
        .decode(jwt_parts[1])
        .map_err(|_| EaaError::InvalidFormat)?;
    let payload: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let sd_alg = payload
        .get("_sd_alg")
        .and_then(Value::as_str)
        .map(parse_sd_alg)
        .transpose()?
        .unwrap_or(DigestAlgorithm::Sha256);

    let mut kept = Vec::new();
    for raw_disc in parts {
        if raw_disc.is_empty() || raw_disc.contains('.') {
            continue;
        }
        let disc = decode_disclosure(raw_disc)?;
        if let Some(ref name) = disc.claim_name {
            if disclose_claims.iter().any(|c| c == name) {
                kept.push(raw_disc.to_string());
            }
        }
    }

    let mut prefix = String::from(issuer_jwt);
    prefix.push('~');
    for d in kept {
        prefix.push_str(&d);
        prefix.push('~');
    }

    if let Some((holder_key, alg, aud, nonce, iat)) = holder_kb {
        let iat_s = iat
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EaaError::InvalidOptions)?
            .as_secs();
        let sd_hash = B64_URL.encode(sd_alg.digest(prefix.as_bytes()));
        let kb_header = json!({
            "alg": jws_alg_str(alg)?,
            "typ": KB_JWT_TYP,
        });
        let kb_payload = json!({
            "iat": iat_s,
            "aud": aud,
            "nonce": nonce,
            "sd_hash": sd_hash,
        });
        let h_b64 =
            B64_URL.encode(serde_json::to_vec(&kb_header).map_err(|_| EaaError::InvalidOptions)?);
        let p_b64 =
            B64_URL.encode(serde_json::to_vec(&kb_payload).map_err(|_| EaaError::InvalidOptions)?);
        let signing_input = format!("{h_b64}.{p_b64}");
        let sig_bytes = sign_jws_bytes(holder_key, alg, signing_input.as_bytes())?;
        prefix.push_str(&format!("{signing_input}.{}", B64_URL.encode(sig_bytes)));
    }

    Ok(prefix)
}

/// Verify an **RFC 9901 SD-JWT VC** presentation (and optional Holder Key Binding `kb+jwt`)
/// offline, reconstructing all selectively disclosed claims and verifying disclosure digests.
pub fn verify_sd_jwt(
    compact: &str,
    expected_kb_aud: Option<&str>,
    expected_kb_nonce: Option<&str>,
    fallback_issuer_cert_der: Option<&[u8]>,
) -> Result<VerifiedSdJwt, EaaError> {
    let trimmed = compact.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EAA_INPUT_BYTES {
        return Err(EaaError::InputTooLarge);
    }
    let segments: Vec<&str> = trimmed.split('~').collect();
    if segments.len() < 2 {
        return Err(EaaError::InvalidFormat);
    }
    let issuer_jwt = segments[0];
    let last_seg = *segments.last().unwrap_or(&"");
    let (disclosure_segs, kb_jwt_opt) = if last_seg.is_empty() {
        (&segments[1..segments.len() - 1], None)
    } else {
        (&segments[1..segments.len() - 1], Some(last_seg))
    };
    if disclosure_segs.len() > MAX_DISCLOSURES {
        return Err(EaaError::InputTooLarge);
    }

    // 1. Verify issuer JWS
    let jwt_parts: Vec<&str> = issuer_jwt.split('.').collect();
    if jwt_parts.len() != 3 || jwt_parts.iter().any(|p| p.is_empty()) {
        return Err(EaaError::InvalidFormat);
    }
    let header_bytes = B64_URL
        .decode(jwt_parts[0])
        .map_err(|_| EaaError::InvalidFormat)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidFormat)?;
    let base_alg = parse_jws_alg_str(alg_str).ok_or(EaaError::UnsupportedAlgorithm)?;

    let issuer_cert_der = extract_jws_cert(&header, fallback_issuer_cert_der)?;
    let mut issuer_chain_der = Vec::new();
    if let Some(arr) = header.get("x5c").and_then(Value::as_array) {
        for item in arr.iter().skip(1) {
            if let Some(b64) = item.as_str() {
                let der = B64_STD.decode(b64).map_err(|_| EaaError::InvalidFormat)?;
                if der.len() <= MAX_CERTIFICATE_BYTES {
                    issuer_chain_der.push(der);
                }
            }
        }
    }

    let issuer_cert =
        Certificate::from_der(&issuer_cert_der).map_err(|_| EaaError::InvalidFormat)?;
    let resolved_alg = resolve_alg_for_cert(base_alg, &issuer_cert);
    let sig_bytes = B64_URL
        .decode(jwt_parts[2])
        .map_err(|_| EaaError::InvalidSignature)?;
    let signing_input = format!("{}.{}", jwt_parts[0], jwt_parts[1]);
    let check = check_signature(
        &issuer_cert,
        resolved_alg,
        signing_input.as_bytes(),
        &sig_bytes,
        resolved_alg.ecdsa_coord_len().is_some(),
    );
    if check.status != Integrity::Valid {
        return Err(EaaError::InvalidSignature);
    }

    // 2. Decode issuer payload & compute disclosure digest table
    let payload_bytes = B64_URL
        .decode(jwt_parts[1])
        .map_err(|_| EaaError::InvalidFormat)?;
    let payload_val: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let payload_obj = payload_val
        .as_object()
        .ok_or(EaaError::InvalidFormat)?
        .clone();

    let sd_alg = payload_obj
        .get("_sd_alg")
        .and_then(Value::as_str)
        .map(parse_sd_alg)
        .transpose()?
        .unwrap_or(DigestAlgorithm::Sha256);

    let mut disc_map: BTreeMap<String, SdJwtDisclosure> = BTreeMap::new();
    for raw_disc in disclosure_segs {
        if raw_disc.is_empty() {
            return Err(EaaError::InvalidDisclosure);
        }
        let disc = decode_disclosure(raw_disc)?;
        let digest = B64_URL.encode(sd_alg.digest(raw_disc.as_bytes()));
        if disc_map.insert(digest, disc).is_some() {
            // RFC 9901 §7.1: duplicate disclosure MUST be rejected.
            return Err(EaaError::InvalidDisclosure);
        }
    }

    // 3. Recursively reconstruct disclosed claims and ensure every presented disclosure matched once
    let mut used_digests: HashSet<String> = HashSet::new();
    let reconstructed = reconstruct_value(
        &Value::Object(payload_obj.clone()),
        &disc_map,
        &mut used_digests,
        0,
    )?;
    if used_digests.len() != disc_map.len() {
        // RFC 9901 §7.1: unmatched / extraneous disclosure MUST be rejected.
        return Err(EaaError::InvalidDisclosure);
    }
    let mut disclosed_claims = reconstructed
        .as_object()
        .cloned()
        .ok_or(EaaError::InvalidFormat)?;
    disclosed_claims.remove("_sd_alg");

    // 4. Extract standard metadata, status reference, and holder `cnf.jwk`
    let vct = disclosed_claims
        .get("vct")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let issuer = disclosed_claims
        .get("iss")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let subject = disclosed_claims
        .get("sub")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let issued_at = disclosed_claims
        .get("iat")
        .and_then(Value::as_u64)
        .map(|s| UNIX_EPOCH + Duration::from_secs(s));
    let not_before = disclosed_claims
        .get("nbf")
        .and_then(Value::as_u64)
        .map(|s| UNIX_EPOCH + Duration::from_secs(s));
    let expires_at = disclosed_claims
        .get("exp")
        .and_then(Value::as_u64)
        .map(|s| UNIX_EPOCH + Duration::from_secs(s));
    let status_reference = disclosed_claims
        .get("status")
        .and_then(|s| s.get("status_list"))
        .and_then(Value::as_object)
        .and_then(|sl| {
            let uri = sl.get("uri")?.as_str()?.to_string();
            let index = usize::try_from(sl.get("idx")?.as_u64()?).ok()?;
            Some(SdJwtStatusReference { uri, index })
        });
    let holder_jwk = disclosed_claims
        .get("cnf")
        .and_then(|c| c.get("jwk"))
        .cloned();

    // 5. Verify Holder Key Binding JWT (`kb+jwt`), if present
    let key_binding = if let Some(kb_jwt) = kb_jwt_opt {
        let jwk = holder_jwk.as_ref().ok_or(EaaError::InvalidKeyBinding)?;
        let prefix_len = trimmed.len() - kb_jwt.len();
        let sd_jwt_prefix = &trimmed[..prefix_len];
        Some(verify_kb_jwt(
            kb_jwt,
            sd_jwt_prefix,
            sd_alg,
            jwk,
            expected_kb_aud,
            expected_kb_nonce,
        )?)
    } else {
        None
    };

    Ok(VerifiedSdJwt {
        typ,
        vct,
        issuer,
        subject,
        issued_at,
        not_before,
        expires_at,
        sd_alg,
        algorithm: resolved_alg,
        issuer_cert_der,
        issuer_chain_der,
        disclosed_claims,
        status_reference,
        holder_jwk,
        key_binding,
        disclosure_count: disc_map.len(),
    })
}

fn decode_disclosure(encoded: &str) -> Result<SdJwtDisclosure, EaaError> {
    let raw = B64_URL
        .decode(encoded)
        .map_err(|_| EaaError::InvalidDisclosure)?;
    let arr: Vec<Value> = serde_json::from_slice(&raw).map_err(|_| EaaError::InvalidDisclosure)?;
    match arr.as_slice() {
        [Value::String(salt), Value::String(name), val] => {
            if matches!(name.as_str(), "_sd" | "...") {
                return Err(EaaError::InvalidDisclosure);
            }
            Ok(SdJwtDisclosure {
                encoded: encoded.to_string(),
                salt: salt.clone(),
                claim_name: Some(name.clone()),
                claim_value: val.clone(),
            })
        }
        [Value::String(salt), val] => Ok(SdJwtDisclosure {
            encoded: encoded.to_string(),
            salt: salt.clone(),
            claim_name: None,
            claim_value: val.clone(),
        }),
        _ => Err(EaaError::InvalidDisclosure),
    }
}

fn reconstruct_value(
    val: &Value,
    disc_map: &BTreeMap<String, SdJwtDisclosure>,
    used: &mut HashSet<String>,
    depth: usize,
) -> Result<Value, EaaError> {
    if depth > MAX_JSON_DEPTH {
        return Err(EaaError::InvalidFormat);
    }
    match val {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                if k == "_sd" {
                    continue;
                }
                out.insert(k.clone(), reconstruct_value(v, disc_map, used, depth + 1)?);
            }
            if let Some(sd_val) = map.get("_sd") {
                let sd_arr = sd_val.as_array().ok_or(EaaError::InvalidDisclosure)?;
                let mut seen_in_obj = HashSet::new();
                for item in sd_arr {
                    let digest = item.as_str().ok_or(EaaError::InvalidDisclosure)?;
                    if !seen_in_obj.insert(digest) {
                        return Err(EaaError::InvalidDisclosure);
                    }
                    if let Some(disc) = disc_map.get(digest) {
                        if !used.insert(digest.to_string()) {
                            return Err(EaaError::InvalidDisclosure);
                        }
                        let Some(ref name) = disc.claim_name else {
                            // Object `_sd` cannot reference a 2-element array disclosure.
                            return Err(EaaError::InvalidDisclosure);
                        };
                        if out.contains_key(name) {
                            // RFC 9901 §7.1: claim collision MUST be rejected.
                            return Err(EaaError::InvalidDisclosure);
                        }
                        let expanded =
                            reconstruct_value(&disc.claim_value, disc_map, used, depth + 1)?;
                        out.insert(name.clone(), expanded);
                    }
                }
            }
            Ok(Value::Object(out))
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                if let Some(obj) = item.as_object() {
                    if obj.len() == 1 {
                        if let Some(digest) = obj.get("...").and_then(Value::as_str) {
                            if let Some(disc) = disc_map.get(digest) {
                                if !used.insert(digest.to_string()) {
                                    return Err(EaaError::InvalidDisclosure);
                                }
                                if disc.claim_name.is_some() {
                                    return Err(EaaError::InvalidDisclosure);
                                }
                                out.push(reconstruct_value(
                                    &disc.claim_value,
                                    disc_map,
                                    used,
                                    depth + 1,
                                )?);
                            }
                            continue;
                        }
                    }
                }
                out.push(reconstruct_value(item, disc_map, used, depth + 1)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

fn verify_kb_jwt(
    kb_jwt: &str,
    sd_jwt_prefix: &str,
    sd_alg: DigestAlgorithm,
    holder_jwk: &Value,
    expected_aud: Option<&str>,
    expected_nonce: Option<&str>,
) -> Result<VerifiedKeyBinding, EaaError> {
    let parts: Vec<&str> = kb_jwt.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(EaaError::InvalidKeyBinding);
    }
    let header_bytes = B64_URL
        .decode(parts[0])
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| EaaError::InvalidKeyBinding)?;
    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;
    if typ != KB_JWT_TYP {
        return Err(EaaError::InvalidKeyBinding);
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;

    let payload_bytes = B64_URL
        .decode(parts[1])
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    let payload: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| EaaError::InvalidKeyBinding)?;
    let iat_s = payload
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or(EaaError::InvalidKeyBinding)?;
    let aud = payload
        .get("aud")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?
        .to_string();
    let nonce = payload
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?
        .to_string();
    let sd_hash = payload
        .get("sd_hash")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;

    let expected_sd_hash = B64_URL.encode(sd_alg.digest(sd_jwt_prefix.as_bytes()));
    if sd_hash != expected_sd_hash {
        return Err(EaaError::InvalidKeyBinding);
    }
    if let Some(req_aud) = expected_aud {
        if aud != req_aud {
            return Err(EaaError::InvalidKeyBinding);
        }
    }
    if let Some(req_nonce) = expected_nonce {
        if nonce != req_nonce {
            return Err(EaaError::InvalidKeyBinding);
        }
    }

    let sig_bytes = B64_URL
        .decode(parts[2])
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    verify_jwk_ecdsa_signature(holder_jwk, alg, signing_input.as_bytes(), &sig_bytes)?;

    Ok(VerifiedKeyBinding {
        audience: aud,
        nonce,
        issued_at: UNIX_EPOCH + Duration::from_secs(iat_s),
        sd_hash_matched: true,
        algorithm: alg.to_string(),
    })
}

pub(crate) fn verify_jwk_ecdsa_signature(
    jwk: &Value,
    alg: &str,
    message: &[u8],
    raw_rs_sig: &[u8],
) -> Result<(), EaaError> {
    let kty = jwk
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;
    if kty != "EC" {
        return Err(EaaError::UnsupportedAlgorithm);
    }
    let crv = jwk
        .get("crv")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;
    let x = B64_URL
        .decode(
            jwk.get("x")
                .and_then(Value::as_str)
                .ok_or(EaaError::InvalidKeyBinding)?,
        )
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    let y = B64_URL
        .decode(
            jwk.get("y")
                .and_then(Value::as_str)
                .ok_or(EaaError::InvalidKeyBinding)?,
        )
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    verify_ec_xy_signature(crv, alg, &x, &y, message, raw_rs_sig)
}

pub(crate) fn verify_ec_xy_signature(
    crv: &str,
    alg: &str,
    x: &[u8],
    y: &[u8],
    message: &[u8],
    raw_rs_sig: &[u8],
) -> Result<(), EaaError> {
    match (crv, alg) {
        ("P-256", "ES256") => {
            if x.len() != 32 || y.len() != 32 || raw_rs_sig.len() != 64 {
                return Err(EaaError::InvalidKeyBinding);
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            let sig = p256::ecdsa::Signature::from_slice(raw_rs_sig)
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            vk.verify(message, &sig)
                .map_err(|_| EaaError::InvalidKeyBinding)
        }
        ("P-384", "ES384") => {
            if x.len() != 48 || y.len() != 48 || raw_rs_sig.len() != 96 {
                return Err(EaaError::InvalidKeyBinding);
            }
            let mut sec1 = Vec::with_capacity(97);
            sec1.push(0x04);
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            let sig = p384::ecdsa::Signature::from_slice(raw_rs_sig)
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            vk.verify(message, &sig)
                .map_err(|_| EaaError::InvalidKeyBinding)
        }
        ("P-521", "ES512") => {
            if x.len() != 66 || y.len() != 66 || raw_rs_sig.len() != 132 {
                return Err(EaaError::InvalidKeyBinding);
            }
            let mut sec1 = Vec::with_capacity(133);
            sec1.push(0x04);
            sec1.extend_from_slice(x);
            sec1.extend_from_slice(y);
            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            let sig = p521::ecdsa::Signature::from_slice(raw_rs_sig)
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            vk.verify(message, &sig)
                .map_err(|_| EaaError::InvalidKeyBinding)
        }
        _ => Err(EaaError::UnsupportedAlgorithm),
    }
}

fn sd_alg_to_str(alg: DigestAlgorithm) -> Result<&'static str, EaaError> {
    match alg {
        DigestAlgorithm::Sha256 => Ok("sha-256"),
        DigestAlgorithm::Sha384 => Ok("sha-384"),
        DigestAlgorithm::Sha512 => Ok("sha-512"),
        _ => Err(EaaError::UnsupportedAlgorithm),
    }
}

fn parse_sd_alg(s: &str) -> Result<DigestAlgorithm, EaaError> {
    match s.trim().to_ascii_lowercase().as_str() {
        "sha-256" => Ok(DigestAlgorithm::Sha256),
        "sha-384" => Ok(DigestAlgorithm::Sha384),
        "sha-512" => Ok(DigestAlgorithm::Sha512),
        _ => Err(EaaError::UnsupportedAlgorithm),
    }
}
