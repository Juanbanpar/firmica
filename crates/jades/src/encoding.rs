//! ETSI TS 119 182-1 JAdES-B-B and JAdES-B-T signing and timestamp upgrade.

use crate::{
    error::JadesError,
    header::{
        build_http_headers_payload, build_protected_header_b64,
        build_protected_header_b64_with_sig_d, build_sig_tst_entry, FlattenedJws,
        JadesDetachedDocument, JadesHttpHeader, JadesOptions, SIG_D_HTTP_HEADERS,
        SIG_D_OBJECT_ID_BY_URI_HASH,
    },
    MAX_SIGNATURE_BYTES,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use der::{asn1::UintRef, Decode, Reader, Sequence, SliceReader};
use firmica_signing::{
    limits::{MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES},
    verification::Integrity,
    DigestAlgorithm, SignatureAlgorithm, SignatureEncoding, SigningCapability, SigningError,
    SigningKey,
};
use serde_json::{Map, Value};
use std::time::SystemTime;
use x509_cert::Certificate;

const MAX_CHAIN_CERTS: usize = 16;
const MAX_TIMESTAMP_TOKEN_BYTES: usize = 256 * 1024;

/// Sign `payload` as a **JAdES-B-B** JWS Compact Serialization (`<protected>.<payload>.<signature>`).
pub fn sign_compact(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    let (protected_b64, payload_b64, signature_b64) =
        sign_parts(key, payload, algorithm, options, signing_time)?;
    let compact = format!("{protected_b64}.{payload_b64}.{signature_b64}");
    if compact.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(compact)
}

/// Sign `payload` as a **JAdES-B-B** JWS Flattened JSON Serialization document.
pub fn sign_json(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    let (protected_b64, payload_b64, signature_b64) =
        sign_parts(key, payload, algorithm, options, signing_time)?;
    let jws = FlattenedJws {
        payload: payload_b64,
        protected: protected_b64,
        header: None,
        signature: signature_b64,
    };
    let json = serde_json::to_string(&jws).map_err(|_| JadesError::Encoding)?;
    if json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(json)
}

/// Sign `payload` as a **JAdES-B-T** JWS Flattened JSON Serialization document by requesting
/// an RFC 3161 `TimeStampToken` over the ASCII bytes of the Base64URL JWS `signature`
/// (ETSI TS 119 182-1 §5.3.1), verifying it offline before embedding in `header.etsiU`.
pub fn sign_json_with_timestamp<F, E>(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
    timestamp_fn: F,
) -> Result<String, JadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let (protected_b64, payload_b64, signature_b64) =
        sign_parts(key, payload, algorithm, options, signing_time)?;
    let token_der =
        timestamp_fn(signature_b64.as_bytes()).map_err(|_| JadesError::InvalidTimestamp)?;
    verify_sig_timestamp(&token_der, signature_b64.as_bytes())?;

    let mut header = Map::new();
    header.insert(
        "etsiU".into(),
        Value::Array(vec![build_sig_tst_entry(&token_der)?]),
    );

    let jws = FlattenedJws {
        payload: payload_b64,
        protected: protected_b64,
        header: Some(header),
        signature: signature_b64,
    };
    let json = serde_json::to_string(&jws).map_err(|_| JadesError::Encoding)?;
    if json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(json)
}

/// Upgrade an existing JAdES-B-B Flattened JSON Serialization document to **JAdES-B-T**
/// by appending a verified RFC 3161 `TimeStampToken` as a `sigTst` component in `header.etsiU`.
pub fn add_signature_timestamp(jades_json: &str, token_der: &[u8]) -> Result<String, JadesError> {
    if jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let mut jws: FlattenedJws =
        serde_json::from_str(jades_json).map_err(|_| JadesError::InvalidExistingSignature)?;
    verify_sig_timestamp(token_der, jws.signature.as_bytes())?;

    let mut header = jws.header.unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    arr.push(build_sig_tst_entry(token_der)?);
    jws.header = Some(header);

    let out = serde_json::to_string(&jws).map_err(|_| JadesError::Encoding)?;
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(out)
}

/// Sign one or more detached documents as a **JAdES-B-B** Flattened JSON Serialization
/// using ETSI TS 119 182-1 §5.2.8.3.2 `sigD` (`ObjectIdByURIHash`).
///
/// The detached document digests are committed inside `sigD.hashV` in the protected header,
/// and the JWS `payload` member is omitted (`<protected>.` signing input).
pub fn sign_detached_uri_hash_json(
    key: &mut dyn SigningKey,
    documents: &[JadesDetachedDocument<'_>],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    if documents.is_empty() || documents.len() > 64 {
        return Err(JadesError::InvalidOptions);
    }
    let digest_alg = algorithm.digest();
    let hash_m = match digest_alg {
        DigestAlgorithm::Sha256 => "S256",
        DigestAlgorithm::Sha384 => "S384",
        DigestAlgorithm::Sha512 => "S512",
    };

    let mut pars = Vec::with_capacity(documents.len());
    let mut hash_v = Vec::with_capacity(documents.len());
    let mut has_any_cty = false;
    let mut total_bytes = 0usize;
    for doc in documents {
        let uri = doc.uri.trim();
        if uri.is_empty() || uri.len() > 512 || uri.chars().any(char::is_control) {
            return Err(JadesError::InvalidOptions);
        }
        total_bytes = total_bytes.saturating_add(doc.bytes.len());
        if total_bytes > MAX_CONTENT_BYTES {
            return Err(JadesError::InputTooLarge);
        }
        if doc.content_type.is_some() {
            has_any_cty = true;
        }
        pars.push(Value::String(uri.to_owned()));
        // ETSI TS 119 182-1 §5.2.8.3.2: when `b64` is omitted / `true`, each `hashV` entry
        // is the Base64URL digest of the Base64URL-encoded detached document octets.
        let b64_doc = B64_URL.encode(doc.bytes);
        hash_v.push(Value::String(
            B64_URL.encode(digest_alg.digest(b64_doc.as_bytes())),
        ));
    }

    let mut sig_d = Map::new();
    sig_d.insert(
        "mId".into(),
        Value::String(SIG_D_OBJECT_ID_BY_URI_HASH.into()),
    );
    sig_d.insert("pars".into(), Value::Array(pars));
    sig_d.insert("hashM".into(), Value::String(hash_m.into()));
    sig_d.insert("hashV".into(), Value::Array(hash_v));
    if has_any_cty {
        let mut ctys = Vec::with_capacity(documents.len());
        for doc in documents {
            let ct = doc
                .content_type
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("application/octet-stream");
            if ct.len() > 128 || ct.chars().any(char::is_control) {
                return Err(JadesError::InvalidOptions);
            }
            ctys.push(Value::String(ct.to_owned()));
        }
        sig_d.insert("ctys".into(), Value::Array(ctys));
    }

    let (protected_b64, signature_b64) =
        sign_detached_parts(key, &[], algorithm, options, signing_time, sig_d, false)?;
    let jws = FlattenedJws {
        payload: String::new(),
        protected: protected_b64,
        header: None,
        signature: signature_b64,
    };
    let json = serde_json::to_string(&jws).map_err(|_| JadesError::Encoding)?;
    if json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(json)
}

/// Sign one or more HTTP headers as a **JAdES-B-B** Flattened JSON Serialization
/// using ETSI TS 119 182-1 §5.2.8.3.3 `sigD` (`HttpHeaders`) and RFC 7797 `b64: false`
/// unencoded detached payload.
pub fn sign_detached_http_headers_json(
    key: &mut dyn SigningKey,
    headers: &[JadesHttpHeader<'_>],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    let (pars, unencoded_payload) = build_http_headers_payload(headers)?;
    let mut sig_d = Map::new();
    sig_d.insert("mId".into(), Value::String(SIG_D_HTTP_HEADERS.into()));
    sig_d.insert(
        "pars".into(),
        Value::Array(pars.into_iter().map(Value::String).collect()),
    );

    let (protected_b64, signature_b64) = sign_detached_parts(
        key,
        &unencoded_payload,
        algorithm,
        options,
        signing_time,
        sig_d,
        true,
    )?;
    let jws = FlattenedJws {
        payload: String::new(),
        protected: protected_b64,
        header: None,
        signature: signature_b64,
    };
    let json = serde_json::to_string(&jws).map_err(|_| JadesError::Encoding)?;
    if json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(json)
}

fn sign_detached_parts(
    key: &mut dyn SigningKey,
    raw_detached_payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
    sig_d: Map<String, Value>,
    unencoded_payload: bool,
) -> Result<(String, String), JadesError> {
    let identity = key.identity().clone();
    if identity.certificate_der.len() > MAX_CERTIFICATE_BYTES
        || identity.additional_certificates.len() > MAX_CHAIN_CERTS
        || identity
            .additional_certificates
            .iter()
            .any(|c| c.len() > MAX_CERTIFICATE_BYTES)
    {
        return Err(JadesError::InputTooLarge);
    }
    Certificate::from_der(&identity.certificate_der).map_err(|_| JadesError::InvalidCertificate)?;
    for cert in &identity.additional_certificates {
        Certificate::from_der(cert).map_err(|_| JadesError::InvalidCertificate)?;
    }

    let protected_b64 = build_protected_header_b64_with_sig_d(
        algorithm,
        &identity.certificate_der,
        &identity.additional_certificates,
        options,
        signing_time,
        Some(sig_d),
        unencoded_payload,
    )?;

    let mut signing_input =
        Vec::with_capacity(protected_b64.len() + 1 + raw_detached_payload.len());
    signing_input.extend_from_slice(protected_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(raw_detached_payload);

    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let signature = input_kind.sign_message(key, algorithm, &signing_input)?;
    let jws_sig_bytes = encode_jws_signature(algorithm, &signature.value)?;
    Ok((protected_b64, B64_URL.encode(jws_sig_bytes)))
}

fn verify_sig_timestamp(token_der: &[u8], signature_b64_bytes: &[u8]) -> Result<(), JadesError> {
    if token_der.is_empty() || token_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(JadesError::InvalidTimestamp);
    }
    let check = firmica_cades::verify_timestamp_token(token_der, &[signature_b64_bytes]);
    if check.status != Integrity::Valid {
        return Err(JadesError::InvalidTimestamp);
    }
    Ok(())
}

fn sign_parts(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<(String, String, String), JadesError> {
    if payload.len() > MAX_CONTENT_BYTES {
        return Err(JadesError::InputTooLarge);
    }

    let identity = key.identity().clone();
    if identity.certificate_der.len() > MAX_CERTIFICATE_BYTES
        || identity.additional_certificates.len() > MAX_CHAIN_CERTS
        || identity
            .additional_certificates
            .iter()
            .any(|c| c.len() > MAX_CERTIFICATE_BYTES)
    {
        return Err(JadesError::InputTooLarge);
    }
    Certificate::from_der(&identity.certificate_der).map_err(|_| JadesError::InvalidCertificate)?;
    for cert in &identity.additional_certificates {
        Certificate::from_der(cert).map_err(|_| JadesError::InvalidCertificate)?;
    }

    let protected_b64 = build_protected_header_b64(
        algorithm,
        &identity.certificate_der,
        &identity.additional_certificates,
        options,
        signing_time,
    )?;
    let payload_b64 = B64_URL.encode(payload);
    let signing_input = format!("{protected_b64}.{payload_b64}");

    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let signature = input_kind.sign_message(key, algorithm, signing_input.as_bytes())?;
    let jws_sig_bytes = encode_jws_signature(algorithm, &signature.value)?;
    let signature_b64 = B64_URL.encode(jws_sig_bytes);
    Ok((protected_b64, payload_b64, signature_b64))
}

#[derive(Sequence)]
struct EcdsaSigValue<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// Convert a Firmica provider signature into RFC 7518 / RFC 8037 JWS signature bytes
/// (IEEE P1363 fixed-width `r || s` for ECDSA, raw big-endian for RSA, raw 64-byte for Ed25519).
fn encode_jws_signature(algorithm: SignatureAlgorithm, raw: &[u8]) -> Result<Vec<u8>, JadesError> {
    match algorithm.encoding() {
        SignatureEncoding::RsaBigEndian => {
            if raw.is_empty() {
                return Err(JadesError::InvalidSignatureEncoding);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::Ed25519Raw => {
            if raw.len() != 64 {
                return Err(JadesError::InvalidSignatureEncoding);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::EcdsaDer => {
            let coord_len = match algorithm {
                SignatureAlgorithm::EcdsaP256Sha256 => 32,
                SignatureAlgorithm::EcdsaP384Sha384 => 48,
                SignatureAlgorithm::EcdsaP521Sha512 => 66,
                _ => return Err(JadesError::InvalidSignatureEncoding),
            };
            let mut reader =
                SliceReader::new(raw).map_err(|_| JadesError::InvalidSignatureEncoding)?;
            let sig = EcdsaSigValue::decode(&mut reader)
                .map_err(|_| JadesError::InvalidSignatureEncoding)?;
            if !reader.is_finished() {
                return Err(JadesError::InvalidSignatureEncoding);
            }
            let r = sig.r.as_bytes();
            let s = sig.s.as_bytes();
            if r.len() > coord_len || s.len() > coord_len {
                return Err(JadesError::InvalidSignatureEncoding);
            }
            let mut out = vec![0u8; coord_len * 2];
            out[coord_len - r.len()..coord_len].copy_from_slice(r);
            out[coord_len * 2 - s.len()..].copy_from_slice(s);
            Ok(out)
        }
    }
}
