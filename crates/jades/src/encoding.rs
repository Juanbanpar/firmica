//! ETSI TS 119 182-1 JAdES-B-B, JAdES-B-T, detached, co-sign, and counter-sign encoding.

use crate::{
    error::JadesError,
    header::{
        build_http_headers_payload, build_object_id_by_uri_payload, build_protected_header_b64,
        build_protected_header_b64_extended, build_sig_tst_entry, encode_etsi_u_component,
        jades_digest_name, FlattenedJws, GeneralJws, GeneralJwsSignature, JadesDetachedDocument,
        JadesExtendedOptions, JadesHttpHeader, JadesOptions, JadesSerializationKind,
        JwsJsonEnvelope, SIG_D_HTTP_HEADERS, SIG_D_OBJECT_ID_BY_URI, SIG_D_OBJECT_ID_BY_URI_HASH,
    },
    MAX_SIGNATURE_BYTES,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use der::{asn1::UintRef, Decode, Reader, Sequence, SliceReader};
use firmica_signing::{
    limits::{MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES},
    verification::Integrity,
    SignatureAlgorithm, SignatureEncoding, SigningCapability, SigningError, SigningKey,
};
use serde_json::{Map, Value};
use std::time::SystemTime;
use x509_cert::Certificate;

const MAX_CHAIN_CERTS: usize = 16;
const MAX_TIMESTAMP_TOKEN_BYTES: usize = 256 * 1024;
const MAX_ETSI_U_ITEMS: usize = 64;

/// Detached input descriptor for [`cosign_detached_general_json`] and detached LTA archive timestamps.
#[derive(Clone, Copy, Debug)]
pub enum JadesDetachedInput<'a> {
    /// RFC 7515 Appendix F detached JWS without `sigD`.
    RawPayload {
        /// Detached payload bytes.
        payload: &'a [u8],
        /// Whether the detached payload is Base64URL-encoded (`b64: true`/omitted) or unencoded (`b64: false`).
        b64_encode: bool,
    },
    /// ETSI TS 119 182-1 §5.2.8.3.1 `sigD` `ObjectIdByURI`.
    ObjectIdByUri {
        /// Detached documents concatenated in order.
        documents: &'a [JadesDetachedDocument<'a>],
        /// Whether each document is Base64URL-encoded before concatenation.
        b64_encode: bool,
    },
    /// ETSI TS 119 182-1 §5.2.8.3.2 `sigD` `ObjectIdByURIHash`.
    ObjectIdByUriHash {
        /// Detached documents hashed into `sigD.hashV`.
        documents: &'a [JadesDetachedDocument<'a>],
        /// Whether each document is Base64URL-encoded before hashing (`b64: true`/omitted) or raw (`b64: false`).
        b64_encode: bool,
    },
    /// ETSI TS 119 182-1 §5.2.8.3.3 `sigD` `HttpHeaders` (`b64: false`).
    HttpHeaders(&'a [JadesHttpHeader<'a>]),
}

/// Compute the deterministic input bytes for an ETSI TS 119 182-1 §5.2.4 `adoTst`
/// (`AllDataObjectsTimeStamp`) content timestamp over an attached payload.
pub fn all_data_objects_timestamp_input(payload: &[u8], b64_encode: bool) -> Vec<u8> {
    if b64_encode {
        B64_URL.encode(payload).into_bytes()
    } else {
        payload.to_vec()
    }
}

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

/// Sign `payload` as a **JAdES-B-B** JWS Compact Serialization, returning UTF-8 bytes
/// (`Vec<u8>`) for uniform byte-oriented handling alongside CAdES/PAdES/XAdES/CB-AdES.
pub fn sign_compact_bytes(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, JadesError> {
    sign_compact(key, payload, algorithm, options, signing_time).map(String::into_bytes)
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

/// Sign `payload` as a **JAdES-B-B** JWS Flattened JSON Serialization document, returning
/// UTF-8 bytes (`Vec<u8>`) for uniform byte-oriented handling alongside CAdES/PAdES/XAdES/CB-AdES.
pub fn sign_json_bytes(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<Vec<u8>, JadesError> {
    sign_json(key, payload, algorithm, options, signing_time).map(String::into_bytes)
}

/// Sign `payload` with full ETSI TS 119 182-1 §5.2 [`JadesExtendedOptions`] in Compact,
/// Flattened JSON, or General JSON serialization.
pub fn sign_with_extended_options(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
    serialization: JadesSerializationKind,
) -> Result<String, JadesError> {
    if payload.len() > MAX_CONTENT_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let protected_b64 = build_protected_header_b64_extended(
        algorithm,
        &leaf_der,
        &chain_der,
        options,
        ext,
        signing_time,
        None,
        false,
    )?;
    let payload_b64 = B64_URL.encode(payload);
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let signature_b64 = sign_jws_input(key, algorithm, signing_input.as_bytes())?;
    serialize_jws(
        protected_b64,
        payload_b64,
        None,
        signature_b64,
        serialization,
    )
}

/// Sign an attached UTF-8 payload using RFC 7797 unencoded payload (`b64: false`) in
/// JWS Flattened JSON Serialization.
pub fn sign_attached_unencoded_json(
    key: &mut dyn SigningKey,
    payload_utf8: &str,
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    if payload_utf8.len() > MAX_CONTENT_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let protected_b64 = build_protected_header_b64_extended(
        algorithm,
        &leaf_der,
        &chain_der,
        options,
        ext,
        signing_time,
        None,
        true,
    )?;
    let signing_input = format!("{protected_b64}.{payload_utf8}");
    let signature_b64 = sign_jws_input(key, algorithm, signing_input.as_bytes())?;
    let jws = FlattenedJws {
        payload: payload_utf8.to_owned(),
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

/// Sign `payload` as a **JAdES-B-B** JWS General JSON Serialization document
/// (`{ "payload": "...", "signatures": [ ... ] }`, RFC 7515 §7.2.1).
pub fn sign_general_json(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    let (protected_b64, payload_b64, signature_b64) =
        sign_parts(key, payload, algorithm, options, signing_time)?;
    let jws = GeneralJws {
        payload: payload_b64,
        signatures: vec![GeneralJwsSignature {
            protected: protected_b64,
            header: None,
            signature: signature_b64,
        }],
    };
    let json = serde_json::to_string(&jws).map_err(|_| JadesError::Encoding)?;
    if json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(json)
}

/// Sign `payload` as a **JAdES-B-T** JWS General JSON Serialization document (RFC 7515 §7.2.1).
pub fn sign_general_json_with_timestamp<F, E>(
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

    let jws = GeneralJws {
        payload: payload_b64,
        signatures: vec![GeneralJwsSignature {
            protected: protected_b64,
            header: Some(header),
            signature: signature_b64,
        }],
    };
    let json = serde_json::to_string(&jws).map_err(|_| JadesError::Encoding)?;
    if json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(json)
}

/// Co-sign an existing attached JAdES Flattened JSON or General JSON document, appending a new
/// parallel signature entry to a **JWS General JSON Serialization** (`"signatures"` array).
pub fn cosign_general_json(
    existing_json: &str,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    if existing_json.is_empty() || existing_json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let env = JwsJsonEnvelope::parse_str(existing_json)?;
    let payload_b64 = env.payload().to_owned();
    if payload_b64.is_empty() {
        return Err(JadesError::InvalidExistingSignature);
    }
    let payload_bytes = B64_URL
        .decode(&payload_b64)
        .map_err(|_| JadesError::InvalidExistingSignature)?;
    let (protected_b64, new_payload_b64, signature_b64) =
        sign_parts(key, &payload_bytes, algorithm, options, signing_time)?;
    if new_payload_b64 != payload_b64 {
        return Err(JadesError::InvalidExistingSignature);
    }

    append_cosig(env, payload_b64, protected_b64, signature_b64)
}

/// Co-sign an existing detached JAdES Flattened or General JSON document (RFC 7515 detached,
/// `sigD` `ObjectIdByURI`, `ObjectIdByURIHash`, or `HttpHeaders`), appending a parallel
/// signature entry into a JWS General JSON Serialization document.
pub fn cosign_detached_general_json(
    existing_json: &str,
    detached: JadesDetachedInput<'_>,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    if existing_json.is_empty() || existing_json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let env = JwsJsonEnvelope::parse_str(existing_json)?;
    if !env.payload().is_empty() {
        return Err(JadesError::InvalidExistingSignature);
    }
    let (protected_b64, signature_b64) =
        sign_detached_input_parts(key, detached, algorithm, options, ext, signing_time)?;
    append_cosig(env, String::new(), protected_b64, signature_b64)
}

fn append_cosig(
    env: JwsJsonEnvelope,
    payload_b64: String,
    protected_b64: String,
    signature_b64: String,
) -> Result<String, JadesError> {
    let mut signatures = match env {
        JwsJsonEnvelope::Flattened(f) => vec![GeneralJwsSignature {
            protected: f.protected,
            header: f.header,
            signature: f.signature,
        }],
        JwsJsonEnvelope::General(g) => g.signatures,
    };
    if signatures.len() >= 32 {
        return Err(JadesError::InputTooLarge);
    }
    signatures.push(GeneralJwsSignature {
        protected: protected_b64,
        header: None,
        signature: signature_b64,
    });
    let out = serde_json::to_string(&GeneralJws {
        payload: payload_b64,
        signatures,
    })
    .map_err(|_| JadesError::Encoding)?;
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(out)
}

/// Add an ETSI TS 119 182-1 §5.3.2 `cSig` counter-signature over the latest signature in a
/// JAdES Flattened or General JSON document (encoded as a Base64URL `etsiU` string).
pub fn countersign_json(
    jades_json: &str,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    countersign_signature_at(
        jades_json,
        None,
        key,
        algorithm,
        options,
        &JadesExtendedOptions::default(),
        signing_time,
        false,
    )
}

/// Add an ETSI TS 119 182-1 §5.3.2 `cSig` counter-signature targeting signature index
/// `sig_index` (or the latest signature when `None`).
///
/// When `clear_json` is `false` (default), appends a Base64URL-encoded `etsiU` component string
/// (`r` form) suitable for deterministic JAdES-B-LTA `arcTst`. When `clear_json` is `true`,
/// appends a clear JSON object `{ "cSig": { ... } }` (canonicalizable via RFC 8785 JCS).
#[allow(clippy::too_many_arguments)]
pub fn countersign_signature_at(
    jades_json: &str,
    sig_index: Option<usize>,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
    clear_json: bool,
) -> Result<String, JadesError> {
    if jades_json.is_empty() || jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let mut env = JwsJsonEnvelope::parse_str(jades_json)?;
    let target_sig_b64 = env.signature_parts_at(sig_index)?.signature.to_owned();
    if target_sig_b64.is_empty() {
        return Err(JadesError::InvalidExistingSignature);
    }
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    // Counter-signature signs the target signature's raw signature bytes as a detached
    // RFC 7515 payload per ETSI TS 119 182-1 §5.3.2 (`<cs_protected>.<b64url(raw_sig)>` ==
    // `<cs_protected>.<target_sig_b64>` when `b64` is true).
    let target_sig_raw = B64_URL
        .decode(&target_sig_b64)
        .map_err(|_| JadesError::InvalidExistingSignature)?;
    let mut cs_ext = ext.clone();
    if cs_ext.typ.is_none() {
        cs_ext.typ = Some("jose+json".into());
    }
    let cs_protected = build_protected_header_b64_extended(
        algorithm,
        &leaf_der,
        &chain_der,
        options,
        &cs_ext,
        signing_time,
        None,
        false,
    )?;
    let cs_payload_b64 = B64_URL.encode(&target_sig_raw);
    let cs_input = format!("{cs_protected}.{cs_payload_b64}");
    let cs_sig_b64 = sign_jws_input(key, algorithm, cs_input.as_bytes())?;

    let c_sig_val = serde_json::json!({
        "cSig": {
            "protected": cs_protected,
            "signature": cs_sig_b64
        }
    });
    let entry = if clear_json {
        c_sig_val
    } else {
        encode_etsi_u_component(&c_sig_val)?
    };

    let header_slot = env.header_mut_at(sig_index)?;
    let mut header = header_slot.take().unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    if arr.len() >= MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    arr.push(entry);
    *header_slot = Some(header);

    let out = env.to_json_string()?;
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(out)
}

/// Upgrade an existing JAdES-B-B Flattened or General JSON Serialization document to
/// **JAdES-B-T** by appending a verified RFC 3161 `TimeStampToken` as a `sigTst`
/// component in the latest signature's `header.etsiU`.
pub fn add_signature_timestamp(jades_json: &str, token_der: &[u8]) -> Result<String, JadesError> {
    add_signature_timestamp_for_signature(jades_json, None, token_der)
}

/// Per-signature variant of [`add_signature_timestamp`] targeting signature `sig_index`
/// (or the latest signature when `None`).
pub fn add_signature_timestamp_for_signature(
    jades_json: &str,
    sig_index: Option<usize>,
    token_der: &[u8],
) -> Result<String, JadesError> {
    if jades_json.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    let mut env = JwsJsonEnvelope::parse_str(jades_json)?;
    let sig_b64 = env.signature_parts_at(sig_index)?.signature;
    verify_sig_timestamp(token_der, sig_b64.as_bytes())?;

    let header_slot = env.header_mut_at(sig_index)?;
    let mut header = header_slot.take().unwrap_or_default();
    let etsi_u = header
        .entry("etsiU")
        .or_insert_with(|| Value::Array(Vec::new()));
    let arr = etsi_u
        .as_array_mut()
        .ok_or(JadesError::InvalidExistingSignature)?;
    if arr.len() >= MAX_ETSI_U_ITEMS {
        return Err(JadesError::InputTooLarge);
    }
    arr.push(build_sig_tst_entry(token_der)?);
    *header_slot = Some(header);

    let out = env.to_json_string()?;
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(out)
}

/// Sign one or more detached documents as a **JAdES-B-B** Flattened JSON Serialization
/// using ETSI TS 119 182-1 §5.2.8.3.2 `sigD` (`ObjectIdByURIHash`).
pub fn sign_detached_uri_hash_json(
    key: &mut dyn SigningKey,
    documents: &[JadesDetachedDocument<'_>],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    signing_time: SystemTime,
) -> Result<String, JadesError> {
    sign_detached_uri_hash_with_options(
        key,
        documents,
        algorithm,
        options,
        &JadesExtendedOptions::default(),
        signing_time,
        true,
        JadesSerializationKind::FlattenedJson,
    )
}

/// Sign one or more detached documents using ETSI TS 119 182-1 §5.2.8.3.2 `sigD`
/// (`ObjectIdByURIHash`) with configurable `b64_encode` (`true` = hash Base64URL octets,
/// `false` = RFC 7797 `b64: false` hashing raw octets) and Compact / Flattened / General JSON.
#[allow(clippy::too_many_arguments)]
pub fn sign_detached_uri_hash_with_options(
    key: &mut dyn SigningKey,
    documents: &[JadesDetachedDocument<'_>],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
    b64_encode: bool,
    serialization: JadesSerializationKind,
) -> Result<String, JadesError> {
    let (protected_b64, signature_b64) = sign_detached_input_parts(
        key,
        JadesDetachedInput::ObjectIdByUriHash {
            documents,
            b64_encode,
        },
        algorithm,
        options,
        ext,
        signing_time,
    )?;
    serialize_jws(
        protected_b64,
        String::new(),
        None,
        signature_b64,
        serialization,
    )
}

/// Sign one or more detached documents using ETSI TS 119 182-1 §5.2.8.3.1 `sigD`
/// (`ObjectIdByURI`), concatenating detached document octets (Base64URL-encoded when
/// `b64_encode` is `true`, raw when `false`) as the detached JWS signing payload.
#[allow(clippy::too_many_arguments)]
pub fn sign_detached_uri(
    key: &mut dyn SigningKey,
    documents: &[JadesDetachedDocument<'_>],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
    b64_encode: bool,
    serialization: JadesSerializationKind,
) -> Result<String, JadesError> {
    let (protected_b64, signature_b64) = sign_detached_input_parts(
        key,
        JadesDetachedInput::ObjectIdByUri {
            documents,
            b64_encode,
        },
        algorithm,
        options,
        ext,
        signing_time,
    )?;
    serialize_jws(
        protected_b64,
        String::new(),
        None,
        signature_b64,
        serialization,
    )
}

/// Sign a detached payload per RFC 7515 Appendix F (no `sigD`), emitting Compact
/// (`<protected>..<signature>`), Flattened JSON, or General JSON with omitted `payload`.
#[allow(clippy::too_many_arguments)]
pub fn sign_detached_rfc7515(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
    b64_encode: bool,
    serialization: JadesSerializationKind,
) -> Result<String, JadesError> {
    let (protected_b64, signature_b64) = sign_detached_input_parts(
        key,
        JadesDetachedInput::RawPayload {
            payload,
            b64_encode,
        },
        algorithm,
        options,
        ext,
        signing_time,
    )?;
    serialize_jws(
        protected_b64,
        String::new(),
        None,
        signature_b64,
        serialization,
    )
}

/// Sign a detached payload per RFC 7515 Appendix F as **JAdES-B-T** (Flattened or General
/// JSON Serialization with omitted `payload`), embedding a verified RFC 3161 `TimeStampToken`
/// as a `sigTst` component in `header.etsiU`.
#[allow(clippy::too_many_arguments)]
pub fn sign_detached_rfc7515_with_timestamp<F, E>(
    key: &mut dyn SigningKey,
    payload: &[u8],
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
    b64_encode: bool,
    serialization: JadesSerializationKind,
    timestamp_fn: F,
) -> Result<String, JadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    if serialization == JadesSerializationKind::Compact {
        return Err(JadesError::InvalidOptions);
    }
    let (protected_b64, signature_b64) = sign_detached_input_parts(
        key,
        JadesDetachedInput::RawPayload {
            payload,
            b64_encode,
        },
        algorithm,
        options,
        ext,
        signing_time,
    )?;
    let token_der =
        timestamp_fn(signature_b64.as_bytes()).map_err(|_| JadesError::InvalidTimestamp)?;
    verify_sig_timestamp(&token_der, signature_b64.as_bytes())?;

    let mut header = Map::new();
    header.insert(
        "etsiU".into(),
        Value::Array(vec![build_sig_tst_entry(&token_der)?]),
    );
    serialize_jws(
        protected_b64,
        String::new(),
        Some(header),
        signature_b64,
        serialization,
    )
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
    let (protected_b64, signature_b64) = sign_detached_input_parts(
        key,
        JadesDetachedInput::HttpHeaders(headers),
        algorithm,
        options,
        &JadesExtendedOptions::default(),
        signing_time,
    )?;
    serialize_jws(
        protected_b64,
        String::new(),
        None,
        signature_b64,
        JadesSerializationKind::FlattenedJson,
    )
}

fn sign_detached_input_parts(
    key: &mut dyn SigningKey,
    detached: JadesDetachedInput<'_>,
    algorithm: SignatureAlgorithm,
    options: &JadesOptions,
    ext: &JadesExtendedOptions,
    signing_time: SystemTime,
) -> Result<(String, String), JadesError> {
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let (sig_d, payload_bytes, unencoded) = match detached {
        JadesDetachedInput::RawPayload {
            payload,
            b64_encode,
        } => {
            if payload.len() > MAX_CONTENT_BYTES {
                return Err(JadesError::InputTooLarge);
            }
            let bytes = if b64_encode {
                B64_URL.encode(payload).into_bytes()
            } else {
                payload.to_vec()
            };
            (None, bytes, !b64_encode)
        }
        JadesDetachedInput::ObjectIdByUri {
            documents,
            b64_encode,
        } => {
            let built = build_object_id_by_uri_payload(documents, b64_encode)?;
            let mut sig_d = Map::new();
            sig_d.insert("mId".into(), Value::String(SIG_D_OBJECT_ID_BY_URI.into()));
            sig_d.insert(
                "pars".into(),
                Value::Array(built.pars.into_iter().map(Value::String).collect()),
            );
            if let Some(c) = built.ctys {
                sig_d.insert(
                    "ctys".into(),
                    Value::Array(c.into_iter().map(Value::String).collect()),
                );
            }
            (Some(sig_d), built.payload, !b64_encode)
        }
        JadesDetachedInput::ObjectIdByUriHash {
            documents,
            b64_encode,
        } => {
            if documents.is_empty() || documents.len() > 64 {
                return Err(JadesError::InvalidOptions);
            }
            let digest_alg = algorithm.digest();
            let hash_m = jades_digest_name(digest_alg)?;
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
                let digest = if b64_encode {
                    let b64_doc = B64_URL.encode(doc.bytes);
                    digest_alg.digest(b64_doc.as_bytes())
                } else {
                    digest_alg.digest(doc.bytes)
                };
                hash_v.push(Value::String(B64_URL.encode(digest)));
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
            (Some(sig_d), Vec::new(), !b64_encode)
        }
        JadesDetachedInput::HttpHeaders(headers) => {
            let (pars, unencoded_payload) = build_http_headers_payload(headers)?;
            let mut sig_d = Map::new();
            sig_d.insert("mId".into(), Value::String(SIG_D_HTTP_HEADERS.into()));
            sig_d.insert(
                "pars".into(),
                Value::Array(pars.into_iter().map(Value::String).collect()),
            );
            (Some(sig_d), unencoded_payload, true)
        }
    };

    let protected_b64 = build_protected_header_b64_extended(
        algorithm,
        &leaf_der,
        &chain_der,
        options,
        ext,
        signing_time,
        sig_d,
        unencoded,
    )?;

    let mut signing_input = Vec::with_capacity(protected_b64.len() + 1 + payload_bytes.len());
    signing_input.extend_from_slice(protected_b64.as_bytes());
    signing_input.push(b'.');
    signing_input.extend_from_slice(&payload_bytes);

    let signature_b64 = sign_jws_input(key, algorithm, &signing_input)?;
    Ok((protected_b64, signature_b64))
}

fn serialize_jws(
    protected_b64: String,
    payload: String,
    header: Option<Map<String, Value>>,
    signature_b64: String,
    serialization: JadesSerializationKind,
) -> Result<String, JadesError> {
    let out = match serialization {
        JadesSerializationKind::Compact => format!("{protected_b64}.{payload}.{signature_b64}"),
        JadesSerializationKind::FlattenedJson => serde_json::to_string(&FlattenedJws {
            payload,
            protected: protected_b64,
            header,
            signature: signature_b64,
        })
        .map_err(|_| JadesError::Encoding)?,
        JadesSerializationKind::GeneralJson => serde_json::to_string(&GeneralJws {
            payload,
            signatures: vec![GeneralJwsSignature {
                protected: protected_b64,
                header,
                signature: signature_b64,
            }],
        })
        .map_err(|_| JadesError::Encoding)?,
    };
    if out.len() > MAX_SIGNATURE_BYTES {
        return Err(JadesError::InputTooLarge);
    }
    Ok(out)
}

pub(crate) fn validate_key_certs(
    key: &dyn SigningKey,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), JadesError> {
    let identity = key.identity();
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
    Ok((
        identity.certificate_der.clone(),
        identity.additional_certificates.clone(),
    ))
}

pub(crate) fn sign_jws_input(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    signing_input: &[u8],
) -> Result<String, JadesError> {
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let signature = input_kind.sign_message(key, algorithm, signing_input)?;
    let jws_sig_bytes = encode_jws_signature(algorithm, &signature.value)?;
    Ok(B64_URL.encode(jws_sig_bytes))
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
    let (leaf_der, chain_der) = validate_key_certs(key)?;
    let protected_b64 =
        build_protected_header_b64(algorithm, &leaf_der, &chain_der, options, signing_time)?;
    let payload_b64 = B64_URL.encode(payload);
    let signing_input = format!("{protected_b64}.{payload_b64}");
    let signature_b64 = sign_jws_input(key, algorithm, signing_input.as_bytes())?;
    Ok((protected_b64, payload_b64, signature_b64))
}

#[derive(Sequence)]
struct EcdsaSigValue<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// Convert a Firmica provider signature into RFC 7518 / RFC 8037 JWS signature bytes
/// (IEEE P1363 fixed-width `r || s` for ECDSA, raw big-endian for RSA, raw 64/114-byte for EdDSA).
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
        SignatureEncoding::Ed448Raw => {
            if raw.len() != 114 {
                return Err(JadesError::InvalidSignatureEncoding);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::PqcRaw => {
            if algorithm.pqc_signature_len() != Some(raw.len()) {
                return Err(JadesError::InvalidSignatureEncoding);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::DsaDer => Err(JadesError::InvalidSignatureEncoding),
        SignatureEncoding::EcdsaDer => {
            let coord_len = algorithm
                .ecdsa_coord_len()
                .ok_or(JadesError::InvalidSignatureEncoding)?;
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
        _ => Err(JadesError::InvalidSignatureEncoding),
    }
}
