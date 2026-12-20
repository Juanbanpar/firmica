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
pub(crate) const SUPPORTED_CRIT_HEADERS: &[&str] =
    &["iat", "sigT", "sigPId", "sigPl", "sigD", "b64"];

/// ETSI TS 119 182-1 §5.2.8.3.2 `sigD` mechanism URI (`ObjectIdByURIHash`).
pub const SIG_D_OBJECT_ID_BY_URI_HASH: &str = "http://uri.etsi.org/19182/ObjectIdByURIHash";

/// ETSI TS 119 182-1 §5.2.8.3.3 `sigD` mechanism URI (`HttpHeaders`).
pub const SIG_D_HTTP_HEADERS: &str = "http://uri.etsi.org/19182/HttpHeaders";

/// One detached document signed via JAdES `sigD` (`ObjectIdByURIHash`, ETSI TS 119 182-1 §5.2.8.3.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JadesDetachedDocument<'a> {
    /// Document identifier or URI placed into `sigD.pars`.
    pub uri: &'a str,
    /// Exact detached document bytes hashed into `sigD.hashV`.
    pub bytes: &'a [u8],
    /// Optional MIME content type placed into `sigD.ctys`.
    pub content_type: Option<&'a str>,
}

/// One HTTP header signed via JAdES `sigD` (`HttpHeaders`, ETSI TS 119 182-1 §5.2.8.3.3).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JadesHttpHeader<'a> {
    /// HTTP header name (normalized to lowercase in `sigD.pars` and the signing input).
    pub name: &'a str,
    /// HTTP header value (leading/trailing whitespace trimmed).
    pub value: &'a str,
}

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
pub(crate) fn jws_alg(algorithm: SignatureAlgorithm) -> Result<&'static str, JadesError> {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => Ok("RS256"),
        SignatureAlgorithm::RsaPkcs1v15Sha384 => Ok("RS384"),
        SignatureAlgorithm::RsaPkcs1v15Sha512 => Ok("RS512"),
        SignatureAlgorithm::RsaPssSha256 => Ok("PS256"),
        SignatureAlgorithm::RsaPssSha384 => Ok("PS384"),
        SignatureAlgorithm::RsaPssSha512 => Ok("PS512"),
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => {
            Ok("ES256")
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => {
            Ok("ES384")
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => {
            Ok("ES512")
        }
        SignatureAlgorithm::Ed25519 | SignatureAlgorithm::Ed448 => Ok("EdDSA"),
        SignatureAlgorithm::RsaPkcs1v15Sha1
        | SignatureAlgorithm::RsaPkcs1v15Sha3_256
        | SignatureAlgorithm::RsaPkcs1v15Sha3_384
        | SignatureAlgorithm::RsaPkcs1v15Sha3_512
        | SignatureAlgorithm::RsaPssSha3_256
        | SignatureAlgorithm::RsaPssSha3_384
        | SignatureAlgorithm::RsaPssSha3_512
        | SignatureAlgorithm::EcdsaP256Sha1
        | SignatureAlgorithm::EcdsaP256Sha3_256
        | SignatureAlgorithm::EcdsaP384Sha3_384
        | SignatureAlgorithm::EcdsaP521Sha3_512
        | SignatureAlgorithm::DsaSha1
        | SignatureAlgorithm::DsaSha256 => Err(JadesError::Signing(
            firmica_signing::SigningError::UnsupportedOperation,
        )),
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

/// Build the Base64URL-encoded JAdES-B-B protected header JSON, optionally embedding
/// an ETSI TS 119 182-1 §5.2.8 `sigD` object and RFC 7797 `b64: false`.
pub(crate) fn build_protected_header_b64_with_sig_d(
    algorithm: SignatureAlgorithm,
    leaf_cert_der: &[u8],
    chain_der: &[Vec<u8>],
    options: &JadesOptions,
    signing_time: SystemTime,
    sig_d: Option<Map<String, Value>>,
    unencoded_payload: bool,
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
    header.insert("alg".into(), Value::String(jws_alg(algorithm)?.into()));
    if let Some(cty) = options.content_type.as_deref() {
        let trimmed = cty.trim();
        if trimmed.is_empty() || trimmed.len() > 128 || trimmed.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        header.insert("cty".into(), Value::String(trimmed.into()));
    }
    header.insert("x5t#S256".into(), Value::String(x5t_s256));
    header.insert("x5c".into(), Value::Array(x5c));
    header.insert("iat".into(), Value::Number(iat_secs.into()));

    let mut crit = vec![Value::String("iat".into())];

    if unencoded_payload {
        header.insert("b64".into(), Value::Bool(false));
        crit.push(Value::String("b64".into()));
    }

    if let Some(sig_d_obj) = sig_d {
        header.insert("sigD".into(), Value::Object(sig_d_obj));
        crit.push(Value::String("sigD".into()));
    }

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

/// Build the Base64URL-encoded JAdES-B-B protected header JSON.
pub(crate) fn build_protected_header_b64(
    algorithm: SignatureAlgorithm,
    leaf_cert_der: &[u8],
    chain_der: &[Vec<u8>],
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    build_protected_header_b64_with_sig_d(
        algorithm,
        leaf_cert_der,
        chain_der,
        options,
        signing_time,
        None,
        false,
    )
}

/// Build the ETSI TS 119 182-1 §5.2.8.3.3 `HttpHeaders` signing payload and header name list.
pub(crate) fn build_http_headers_payload(
    headers: &[JadesHttpHeader<'_>],
) -> Result<(Vec<String>, Vec<u8>), JadesError> {
    if headers.is_empty() || headers.len() > 64 {
        return Err(JadesError::InvalidOptions);
    }
    let mut merged: Vec<(String, String)> = Vec::new();
    for h in headers {
        let name = h.name.trim().to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 128
            || name
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || c == ':')
        {
            return Err(JadesError::InvalidOptions);
        }
        let value = h.value.trim();
        if value.len() > 4096 || value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
            return Err(JadesError::InvalidOptions);
        }
        if let Some((_, existing)) = merged.iter_mut().find(|(n, _)| *n == name) {
            if name == "digest" {
                return Err(JadesError::InvalidOptions);
            }
            existing.push_str(", ");
            existing.push_str(value);
        } else {
            merged.push((name, value.to_owned()));
        }
    }

    let mut pars = Vec::with_capacity(merged.len());
    let mut payload = Vec::new();
    for (idx, (name, val)) in merged.into_iter().enumerate() {
        if idx > 0 {
            payload.push(b'\n');
        }
        payload.extend_from_slice(name.as_bytes());
        payload.extend_from_slice(b": ");
        payload.extend_from_slice(val.as_bytes());
        pars.push(name);
    }
    Ok((pars, payload))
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload: String,
    pub protected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<Map<String, Value>>,
    pub signature: String,
}

/// One signature entry inside a JWS General JSON Serialization `"signatures"` array (RFC 7515 §7.2.1).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct GeneralJwsSignature {
    pub protected: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header: Option<Map<String, Value>>,
    pub signature: String,
}

/// JWS General JSON Serialization envelope (RFC 7515 §7.2.1).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub(crate) struct GeneralJws {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload: String,
    pub signatures: Vec<GeneralJwsSignature>,
}

/// Parsed JWS JSON envelope supporting both Flattened (§7.2.2) and General (§7.2.1) serializations.
#[derive(Clone, Debug)]
pub(crate) enum JwsJsonEnvelope {
    Flattened(FlattenedJws),
    General(GeneralJws),
}

pub(crate) struct JwsSignatureRef<'a> {
    pub protected: &'a str,
    pub signature: &'a str,
    pub header: Option<&'a Map<String, Value>>,
}

impl JwsJsonEnvelope {
    pub(crate) fn parse_str(text: &str) -> Result<Self, JadesError> {
        let root: Value =
            serde_json::from_str(text).map_err(|_| JadesError::InvalidExistingSignature)?;
        let obj = root
            .as_object()
            .ok_or(JadesError::InvalidExistingSignature)?;
        if obj.contains_key("signatures") {
            let general: GeneralJws =
                serde_json::from_value(root).map_err(|_| JadesError::InvalidExistingSignature)?;
            if general.signatures.is_empty() || general.signatures.len() > 32 {
                return Err(JadesError::InvalidExistingSignature);
            }
            Ok(Self::General(general))
        } else {
            let flat: FlattenedJws =
                serde_json::from_value(root).map_err(|_| JadesError::InvalidExistingSignature)?;
            Ok(Self::Flattened(flat))
        }
    }

    pub(crate) fn payload(&self) -> &str {
        match self {
            Self::Flattened(f) => &f.payload,
            Self::General(g) => &g.payload,
        }
    }

    pub(crate) fn latest_signature_parts(&self) -> Result<JwsSignatureRef<'_>, JadesError> {
        match self {
            Self::Flattened(f) => Ok(JwsSignatureRef {
                protected: &f.protected,
                signature: &f.signature,
                header: f.header.as_ref(),
            }),
            Self::General(g) => {
                let last = g
                    .signatures
                    .last()
                    .ok_or(JadesError::InvalidExistingSignature)?;
                Ok(JwsSignatureRef {
                    protected: &last.protected,
                    signature: &last.signature,
                    header: last.header.as_ref(),
                })
            }
        }
    }

    pub(crate) fn latest_header_mut(
        &mut self,
    ) -> Result<&mut Option<Map<String, Value>>, JadesError> {
        match self {
            Self::Flattened(f) => Ok(&mut f.header),
            Self::General(g) => Ok(&mut g
                .signatures
                .last_mut()
                .ok_or(JadesError::InvalidExistingSignature)?
                .header),
        }
    }

    pub(crate) fn to_json_string(&self) -> Result<String, JadesError> {
        match self {
            Self::Flattened(f) => serde_json::to_string(f).map_err(|_| JadesError::Encoding),
            Self::General(g) => serde_json::to_string(g).map_err(|_| JadesError::Encoding),
        }
    }

    pub(crate) fn to_json_vec(&self) -> Result<Vec<u8>, JadesError> {
        match self {
            Self::Flattened(f) => serde_json::to_vec(f).map_err(|_| JadesError::Encoding),
            Self::General(g) => serde_json::to_vec(g).map_err(|_| JadesError::Encoding),
        }
    }
}
