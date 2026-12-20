//! ETSI TS 119 182-1 JAdES protected and unprotected (`etsiU`) header types.

use crate::error::JadesError;
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use firmica_signing::{
    format::{PolicyDigestAlgorithm, SignaturePolicy, SignatureProductionPlace},
    DigestAlgorithm, SignatureAlgorithm,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::time::SystemTime;

/// Standard RFC 7515 JWS header names that MUST NOT appear in `crit` (RFC 7515 §4.1.11).
pub(crate) const RFC7515_STANDARD_HEADERS: &[&str] = &[
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit",
];

/// Supported JAdES protected extension header names allowed in `crit`.
pub(crate) const SUPPORTED_CRIT_HEADERS: &[&str] = &["iat", "sigT", "sigPId", "sigPl"];

/// Optional metadata embedded into a JAdES-B-B / JAdES-B-T protected header.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JadesOptions {
    /// Optional JWS `cty` content type (e.g. `"application/json"`).
    pub content_type: Option<String>,
    /// Optional ETSI signature policy (`sigPId`).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signing production place (`sigPl`).
    pub production_place: Option<SignatureProductionPlace>,
}

/// Map a Firmica [`SignatureAlgorithm`] to its RFC 7518 / RFC 8037 JWS `alg` identifier.
pub(crate) const fn jws_alg(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => "RS256",
        SignatureAlgorithm::RsaPkcs1v15Sha384 => "RS384",
        SignatureAlgorithm::RsaPkcs1v15Sha512 => "RS512",
        SignatureAlgorithm::RsaPssSha256 => "PS256",
        SignatureAlgorithm::RsaPssSha384 => "PS384",
        SignatureAlgorithm::RsaPssSha512 => "PS512",
        SignatureAlgorithm::EcdsaP256Sha256 => "ES256",
        SignatureAlgorithm::EcdsaP384Sha384 => "ES384",
        SignatureAlgorithm::EcdsaP521Sha512 => "ES512",
        SignatureAlgorithm::Ed25519 => "EdDSA",
    }
}

/// Parse an RFC 7518 / RFC 8037 JWS `alg` identifier.
pub(crate) fn parse_jws_alg(alg: &str) -> Option<SignatureAlgorithm> {
    match alg {
        "RS256" => Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        "RS384" => Some(SignatureAlgorithm::RsaPkcs1v15Sha384),
        "RS512" => Some(SignatureAlgorithm::RsaPkcs1v15Sha512),
        "PS256" => Some(SignatureAlgorithm::RsaPssSha256),
        "PS384" => Some(SignatureAlgorithm::RsaPssSha384),
        "PS512" => Some(SignatureAlgorithm::RsaPssSha512),
        "ES256" => Some(SignatureAlgorithm::EcdsaP256Sha256),
        "ES384" => Some(SignatureAlgorithm::EcdsaP384Sha384),
        "ES512" => Some(SignatureAlgorithm::EcdsaP521Sha512),
        "EdDSA" => Some(SignatureAlgorithm::Ed25519),
        _ => None,
    }
}

/// Build the Base64URL-encoded JAdES-B-B protected header JSON.
pub(crate) fn build_protected_header_b64(
    algorithm: SignatureAlgorithm,
    leaf_cert_der: &[u8],
    chain_der: &[Vec<u8>],
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    let iat_secs = signing_time
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| JadesError::InvalidTime)?
        .as_secs();

    let x5t_s256 = B64_URL.encode(DigestAlgorithm::Sha256.digest(leaf_cert_der));
    let mut x5c = Vec::with_capacity(1 + chain_der.len());
    x5c.push(Value::String(B64_STD.encode(leaf_cert_der)));
    for extra in chain_der {
        x5c.push(Value::String(B64_STD.encode(extra)));
    }

    let mut header = Map::new();
    header.insert("alg".into(), Value::String(jws_alg(algorithm).into()));
    if let Some(cty) = options.content_type.as_deref() {
        let trimmed = cty.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        header.insert("cty".into(), Value::String(trimmed.into()));
    }
    header.insert("x5t#S256".into(), Value::String(x5t_s256));
    header.insert("x5c".into(), Value::Array(x5c));
    // ETSI TS 119 182-1 V1.2.1 §5.2.1: `iat` (NumericDate) is mandatory for JAdES
    // signatures produced on or after 2025-07-15T00:00:00Z (`sigT` is deprecated).
    header.insert("iat".into(), Value::Number(iat_secs.into()));

    let mut crit = vec![Value::String("iat".into())];

    if let Some(policy) = &options.policy {
        let id = policy.identifier.trim();
        if id.is_empty()
            || id.len() > 256
            || id.chars().any(char::is_control)
            || policy.hash.len() != policy.hash_algorithm.digest_len()
        {
            return Err(JadesError::InvalidOptions);
        }
        let dig_alg = match policy.hash_algorithm {
            PolicyDigestAlgorithm::Sha1 => "S1",
            PolicyDigestAlgorithm::Sha256 => "S256",
            PolicyDigestAlgorithm::Sha384 => "S384",
            PolicyDigestAlgorithm::Sha512 => "S512",
        };
        let mut hash_av = Map::new();
        hash_av.insert("digAlg".into(), Value::String(dig_alg.into()));
        hash_av.insert("digVal".into(), Value::String(B64_URL.encode(&policy.hash)));

        let mut sig_pid = Map::new();
        sig_pid.insert("id".into(), Value::String(id.into()));
        sig_pid.insert("hashAV".into(), Value::Object(hash_av));
        if let Some(spuri) = policy.qualifier.as_deref() {
            let trimmed = spuri.trim();
            if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
                return Err(JadesError::InvalidOptions);
            }
            sig_pid.insert("spuri".into(), Value::String(trimmed.into()));
        }
        header.insert("sigPId".into(), Value::Object(sig_pid));
        crit.push(Value::String("sigPId".into()));
    }

    if let Some(place) = &options.production_place {
        let mut sig_pl = Map::new();
        insert_opt_clean(&mut sig_pl, "addressLocality", place.city.as_deref())?;
        insert_opt_clean(
            &mut sig_pl,
            "addressRegion",
            place.state_or_province.as_deref(),
        )?;
        insert_opt_clean(&mut sig_pl, "postalCode", place.postal_code.as_deref())?;
        insert_opt_clean(&mut sig_pl, "addressCountry", place.country_name.as_deref())?;
        if !sig_pl.is_empty() {
            header.insert("sigPl".into(), Value::Object(sig_pl));
            crit.push(Value::String("sigPl".into()));
        }
    }

    header.insert("crit".into(), Value::Array(crit));

    let json = serde_json::to_vec(&Value::Object(header)).map_err(|_| JadesError::Encoding)?;
    Ok(B64_URL.encode(json))
}

fn insert_opt_clean(
    map: &mut Map<String, Value>,
    key: &str,
    value: Option<&str>,
) -> Result<(), JadesError> {
    if let Some(raw) = value {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(());
        }
        if trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        map.insert(key.into(), Value::String(trimmed.into()));
    }
    Ok(())
}

/// Encode an `etsiU` component object as a Base64URL-encoded JSON string per
/// ETSI TS 119 182-1 §5.1.12 (uniform string representation enables deterministic
/// JAdES-B-LTA `arcTst` hashing without JSON canonicalization ambiguity).
pub(crate) fn encode_etsi_u_component(value: &Value) -> Result<Value, JadesError> {
    let json = serde_json::to_vec(value).map_err(|_| JadesError::Encoding)?;
    Ok(Value::String(B64_URL.encode(json)))
}

/// Build an ETSI TS 119 182-1 §5.3.1 `sigTst` Base64URL-encoded string entry for `header.etsiU`.
pub(crate) fn build_sig_tst_entry(token_der: &[u8]) -> Result<Value, JadesError> {
    encode_etsi_u_component(&serde_json::json!({
        "sigTst": {
            "tstTokens": [
                {
                    "val": B64_STD.encode(token_der)
                }
            ]
        }
    }))
}

/// JWS Flattened JSON Serialization envelope (RFC 7515 §7.2.2).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct FlattenedJws {
    pub payload: String,
    pub protected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<Map<String, Value>>,
    pub signature: String,
}
