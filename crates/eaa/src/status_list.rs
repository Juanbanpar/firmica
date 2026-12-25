//! IETF Token Status List (`draft-ietf-oauth-status-list`) JWT (`statuslist+jwt`) and
//! CWT (`application/statuslist+cwt`) verification and opt-in creation.
//!
//! Uses bounded pure-Rust zlib decompression (`flate2` + `zlib-rs`) to prevent zip-bomb DoS.

use crate::{EaaError, MAX_EAA_INPUT_BYTES};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use ciborium::Value as CborValue;
use der::{asn1::ObjectIdentifier, Decode};
use firmica_cbades::cose::{
    as_i128, cbor_int, decode_cbor_bounded, encode_cbor, encode_x5chain, map_get_int, map_get_text,
    sign_raw_cose_sign1, verify_raw_cose_sign1, HDR_CONTENT_TYPE, HDR_X5CHAIN,
};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    SignatureAlgorithm, SigningCapability, SigningKey,
};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use serde_json::{json, Value as JsonValue};
use std::{
    io::{Read, Write},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use x509_cert::Certificate;

/// Maximum allowed decompressed Token Status List bitstring size (16 MiB).
pub const MAX_STATUS_LIST_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// JWT `typ` value for IETF Token Status List tokens.
pub const JWT_STATUS_LIST_TYP: &str = "statuslist+jwt";
/// CWT COSE `content type` value for IETF Token Status List tokens.
pub const CWT_STATUS_LIST_CTY: &str = "application/statuslist+cwt";

// CWT claim integer keys (RFC 8392 + draft-ietf-oauth-status-list §5.2).
const CWT_CLAIM_SUB: i128 = 2;
const CWT_CLAIM_EXP: i128 = 4;
const CWT_CLAIM_IAT: i128 = 6;
const CWT_CLAIM_STATUS_LIST: i128 = 65533;
const CWT_CLAIM_TTL: i128 = 65534;

/// Wire serialization format of an IETF Token Status List.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenStatusListFormat {
    /// Compact JWS JWT (`typ: "statuslist+jwt"`).
    Jwt,
    /// CBOR Web Token `COSE_Sign1` (`cty: "application/statuslist+cwt"`).
    Cwt,
}

/// Decoded per-credential status code from an IETF Token Status List bitstring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenStatusValue {
    /// `0x00`: Credential is valid (not revoked or suspended).
    Valid,
    /// `0x01`: Credential is permanently invalid / revoked.
    Invalid,
    /// `0x02`: Credential is temporarily suspended.
    Suspended,
    /// Any other application-specific status code (`0x03..=0xFF`).
    ApplicationSpecific(u8),
}

impl TokenStatusValue {
    /// Construct from a raw bitstring status code.
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0x00 => Self::Valid,
            0x01 => Self::Invalid,
            0x02 => Self::Suspended,
            other => Self::ApplicationSpecific(other),
        }
    }

    /// Raw numeric status code.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Valid => 0x00,
            Self::Invalid => 0x01,
            Self::Suspended => 0x02,
            Self::ApplicationSpecific(v) => v,
        }
    }
}

/// Verified IETF Token Status List with decompressed bitstring lookup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TokenStatusList {
    /// Wire format (`Jwt` or `Cwt`).
    pub format: TokenStatusListFormat,
    /// Status list URI (`sub` claim).
    pub subject_uri: String,
    /// Issuance timestamp (`iat`).
    pub issued_at: SystemTime,
    /// Optional expiration timestamp (`exp`).
    pub expires_at: Option<SystemTime>,
    /// Optional cache TTL in seconds (`ttl`).
    pub ttl_secs: Option<u64>,
    /// Bit width per entry (`1`, `2`, `4`, or `8`).
    pub bits: u8,
    /// Signing algorithm verified on the token.
    pub algorithm: SignatureAlgorithm,
    /// DER-encoded issuer certificate that verified the status list token.
    pub issuer_cert_der: Vec<u8>,
    /// Decompressed status bitstring bytes.
    raw_bitstring: Vec<u8>,
}

impl TokenStatusList {
    /// Look up the [`TokenStatusValue`] at zero-based credential `index` per
    /// `draft-ietf-oauth-status-list` §4.1 (least-significant bits first within each byte).
    pub fn status_at(&self, index: usize) -> Option<TokenStatusValue> {
        let bits = usize::from(self.bits);
        if !matches!(bits, 1 | 2 | 4 | 8) {
            return None;
        }
        let entries_per_byte = 8 / bits;
        let byte_idx = index / entries_per_byte;
        let bit_offset = (index % entries_per_byte) * bits;
        let byte = *self.raw_bitstring.get(byte_idx)?;
        let mask: u8 = if bits == 8 { 0xFF } else { (1u8 << bits) - 1 };
        Some(TokenStatusValue::from_u8((byte >> bit_offset) & mask))
    }

    /// Total number of status slots encoded in the decompressed bitstring.
    pub fn capacity(&self) -> usize {
        self.raw_bitstring
            .len()
            .saturating_mul(8 / usize::from(self.bits.max(1)))
    }

    /// Returns `true` when `at_time` is not past `expires_at` (if declared).
    pub fn is_valid_at(&self, at_time: SystemTime) -> bool {
        self.expires_at.is_none_or(|exp| at_time <= exp)
    }
}

/// Pack a slice of [`TokenStatusValue`]s into a raw LSB-first bitstring using `bits` ∈ `{1, 2, 4, 8}`.
pub fn pack_status_bitstring(statuses: &[TokenStatusValue], bits: u8) -> Result<Vec<u8>, EaaError> {
    if !matches!(bits, 1 | 2 | 4 | 8) {
        return Err(EaaError::InvalidOptions);
    }
    let max_val: u8 = if bits == 8 { 0xFF } else { (1u8 << bits) - 1 };
    let entries_per_byte = 8 / usize::from(bits);
    let byte_len = statuses.len().div_ceil(entries_per_byte);
    let mut raw = vec![0u8; byte_len];
    for (idx, st) in statuses.iter().enumerate() {
        let v = st.as_u8();
        if v > max_val {
            return Err(EaaError::InvalidOptions);
        }
        let byte_idx = idx / entries_per_byte;
        let bit_offset = (idx % entries_per_byte) * usize::from(bits);
        raw[byte_idx] |= v << bit_offset;
    }
    Ok(raw)
}

/// Create a signed **JWT Token Status List** (`typ: "statuslist+jwt"`).
#[allow(clippy::too_many_arguments)]
pub fn create_jwt_status_list(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    subject_uri: &str,
    statuses: &[TokenStatusValue],
    bits: u8,
    issued_at: SystemTime,
    expires_at: Option<SystemTime>,
    ttl_secs: Option<u64>,
) -> Result<String, EaaError> {
    let raw = pack_status_bitstring(statuses, bits)?;
    let compressed = zlib_compress(&raw)?;
    let lst_b64 = B64_URL.encode(&compressed);

    let iat = issued_at
        .duration_since(UNIX_EPOCH)
        .map_err(|_| EaaError::InvalidOptions)?
        .as_secs();
    let mut payload = json!({
        "sub": subject_uri,
        "iat": iat,
        "status_list": {
            "bits": bits,
            "lst": lst_b64,
        }
    });
    if let Some(exp) = expires_at {
        let exp_s = exp
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EaaError::InvalidOptions)?
            .as_secs();
        payload["exp"] = json!(exp_s);
    }
    if let Some(ttl) = ttl_secs {
        payload["ttl"] = json!(ttl);
    }

    let id = key.identity();
    let mut x5c = vec![B64_STD.encode(&id.certificate_der)];
    for extra in &id.additional_certificates {
        x5c.push(B64_STD.encode(extra));
    }
    let header = json!({
        "alg": jws_alg_str(algorithm)?,
        "typ": JWT_STATUS_LIST_TYP,
        "x5c": x5c,
        "x5t#S256": B64_URL.encode(firmica_signing::certificate_fingerprint(&id.certificate_der)),
    });

    let prot_b64 =
        B64_URL.encode(serde_json::to_vec(&header).map_err(|_| EaaError::InvalidOptions)?);
    let pay_b64 =
        B64_URL.encode(serde_json::to_vec(&payload).map_err(|_| EaaError::InvalidOptions)?);
    let signing_input = format!("{prot_b64}.{pay_b64}");
    let sig_bytes = sign_jws_bytes(key, algorithm, signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", B64_URL.encode(sig_bytes)))
}

/// Create a signed **CWT Token Status List** (`COSE_Sign1`, `cty: "application/statuslist+cwt"`).
#[allow(clippy::too_many_arguments)]
pub fn create_cwt_status_list(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    subject_uri: &str,
    statuses: &[TokenStatusValue],
    bits: u8,
    issued_at: SystemTime,
    expires_at: Option<SystemTime>,
    ttl_secs: Option<u64>,
) -> Result<Vec<u8>, EaaError> {
    let raw = pack_status_bitstring(statuses, bits)?;
    let compressed = zlib_compress(&raw)?;
    let iat = issued_at
        .duration_since(UNIX_EPOCH)
        .map_err(|_| EaaError::InvalidOptions)?
        .as_secs();

    let status_list_map = CborValue::Map(vec![
        (CborValue::Text("bits".into()), cbor_int(i128::from(bits))),
        (CborValue::Text("lst".into()), CborValue::Bytes(compressed)),
    ]);
    let mut claims = vec![
        (cbor_int(CWT_CLAIM_SUB), CborValue::Text(subject_uri.into())),
        (cbor_int(CWT_CLAIM_IAT), cbor_int(i128::from(iat))),
        (cbor_int(CWT_CLAIM_STATUS_LIST), status_list_map),
    ];
    if let Some(exp) = expires_at {
        let exp_s = exp
            .duration_since(UNIX_EPOCH)
            .map_err(|_| EaaError::InvalidOptions)?
            .as_secs();
        claims.push((cbor_int(CWT_CLAIM_EXP), cbor_int(i128::from(exp_s))));
    }
    if let Some(ttl) = ttl_secs {
        claims.push((cbor_int(CWT_CLAIM_TTL), cbor_int(i128::from(ttl))));
    }
    let payload_cbor = encode_cbor(&CborValue::Map(claims)).map_err(|_| EaaError::InvalidFormat)?;

    let id = key.identity();
    let mut all_certs = vec![id.certificate_der.clone()];
    all_certs.extend_from_slice(&id.additional_certificates);

    let protected = vec![(
        cbor_int(HDR_CONTENT_TYPE),
        CborValue::Text(CWT_STATUS_LIST_CTY.into()),
    )];
    let unprotected = vec![(cbor_int(HDR_X5CHAIN), encode_x5chain(&all_certs))];

    sign_raw_cose_sign1(
        key,
        algorithm,
        protected,
        unprotected,
        &payload_cbor,
        false,
        &[],
    )
    .map_err(|_| EaaError::InvalidSignature)
}

/// Auto-detect and cryptographically verify an IETF Token Status List in either **JWT**
/// (`statuslist+jwt`) or **CWT** (`COSE_Sign1` `application/statuslist+cwt`) encoding.
pub fn verify_status_list(
    bytes: &[u8],
    fallback_issuer_cert_der: Option<&[u8]>,
) -> Result<TokenStatusList, EaaError> {
    if bytes.is_empty() || bytes.len() > MAX_EAA_INPUT_BYTES {
        return Err(EaaError::InputTooLarge);
    }
    // CBOR Tag 18 (0xD2) or CBOR array -> CWT COSE_Sign1; ASCII JWS -> JWT.
    if bytes[0] == 0xD2 || (bytes[0] & 0xE0) == 0x80 {
        verify_cwt_status_list(bytes, fallback_issuer_cert_der)
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| EaaError::InvalidFormat)?;
        verify_jwt_status_list(text.trim(), fallback_issuer_cert_der)
    }
}

fn verify_jwt_status_list(
    jwt: &str,
    fallback_issuer_cert_der: Option<&[u8]>,
) -> Result<TokenStatusList, EaaError> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(EaaError::InvalidFormat);
    }
    let header_bytes = B64_URL
        .decode(parts[0])
        .map_err(|_| EaaError::InvalidFormat)?;
    let header: JsonValue =
        serde_json::from_slice(&header_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let typ = header
        .get("typ")
        .and_then(JsonValue::as_str)
        .ok_or(EaaError::InvalidStatusList)?;
    if !typ.eq_ignore_ascii_case(JWT_STATUS_LIST_TYP)
        && !typ.eq_ignore_ascii_case("application/statuslist+jwt")
    {
        return Err(EaaError::InvalidStatusList);
    }
    let alg_str = header
        .get("alg")
        .and_then(JsonValue::as_str)
        .ok_or(EaaError::InvalidStatusList)?;
    let base_alg = parse_jws_alg_str(alg_str).ok_or(EaaError::UnsupportedAlgorithm)?;

    let issuer_cert_der = extract_jws_cert(&header, fallback_issuer_cert_der)?;
    let cert = Certificate::from_der(&issuer_cert_der).map_err(|_| EaaError::InvalidFormat)?;
    let resolved_alg = resolve_alg_for_cert(base_alg, &cert);
    let sig_bytes = B64_URL
        .decode(parts[2])
        .map_err(|_| EaaError::InvalidSignature)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let check = check_signature(
        &cert,
        resolved_alg,
        signing_input.as_bytes(),
        &sig_bytes,
        resolved_alg.ecdsa_coord_len().is_some(),
    );
    if check.status != Integrity::Valid {
        return Err(EaaError::InvalidSignature);
    }

    let payload_bytes = B64_URL
        .decode(parts[1])
        .map_err(|_| EaaError::InvalidFormat)?;
    let payload: JsonValue =
        serde_json::from_slice(&payload_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let subject_uri = payload
        .get("sub")
        .and_then(JsonValue::as_str)
        .ok_or(EaaError::InvalidStatusList)?
        .to_string();
    let iat_s = payload
        .get("iat")
        .and_then(JsonValue::as_u64)
        .ok_or(EaaError::InvalidStatusList)?;
    let expires_at = payload
        .get("exp")
        .and_then(JsonValue::as_u64)
        .map(|s| UNIX_EPOCH + Duration::from_secs(s));
    let ttl_secs = payload.get("ttl").and_then(JsonValue::as_u64);

    let sl = payload
        .get("status_list")
        .and_then(JsonValue::as_object)
        .ok_or(EaaError::InvalidStatusList)?;
    let bits = sl
        .get("bits")
        .and_then(JsonValue::as_u64)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|b| matches!(b, 1 | 2 | 4 | 8))
        .ok_or(EaaError::InvalidStatusList)?;
    let lst_b64 = sl
        .get("lst")
        .and_then(JsonValue::as_str)
        .ok_or(EaaError::InvalidStatusList)?;
    let compressed = B64_URL
        .decode(lst_b64)
        .map_err(|_| EaaError::InvalidStatusList)?;
    let raw_bitstring = zlib_decompress_bounded(&compressed)?;

    Ok(TokenStatusList {
        format: TokenStatusListFormat::Jwt,
        subject_uri,
        issued_at: UNIX_EPOCH + Duration::from_secs(iat_s),
        expires_at,
        ttl_secs,
        bits,
        algorithm: resolved_alg,
        issuer_cert_der,
        raw_bitstring,
    })
}

fn verify_cwt_status_list(
    cbor: &[u8],
    fallback_issuer_cert_der: Option<&[u8]>,
) -> Result<TokenStatusList, EaaError> {
    let verified = verify_raw_cose_sign1(cbor, None, &[], fallback_issuer_cert_der)
        .map_err(|_| EaaError::InvalidSignature)?;
    let payload_bytes = verified.payload.ok_or(EaaError::InvalidStatusList)?;
    let claims_val = decode_cbor_bounded(&payload_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let claims = claims_val.as_map().ok_or(EaaError::InvalidStatusList)?;

    let subject_uri = map_get_int(claims, CWT_CLAIM_SUB)
        .and_then(CborValue::as_text)
        .ok_or(EaaError::InvalidStatusList)?
        .to_string();
    let iat_s = map_get_int(claims, CWT_CLAIM_IAT)
        .and_then(as_i128)
        .and_then(|v| u64::try_from(v).ok())
        .ok_or(EaaError::InvalidStatusList)?;
    let expires_at = map_get_int(claims, CWT_CLAIM_EXP)
        .and_then(as_i128)
        .and_then(|v| u64::try_from(v).ok())
        .map(|s| UNIX_EPOCH + Duration::from_secs(s));
    let ttl_secs = map_get_int(claims, CWT_CLAIM_TTL)
        .and_then(as_i128)
        .and_then(|v| u64::try_from(v).ok());

    let sl = map_get_int(claims, CWT_CLAIM_STATUS_LIST)
        .and_then(CborValue::as_map)
        .ok_or(EaaError::InvalidStatusList)?;
    let bits = map_get_text(sl, "bits")
        .and_then(as_i128)
        .and_then(|v| u8::try_from(v).ok())
        .filter(|b| matches!(b, 1 | 2 | 4 | 8))
        .ok_or(EaaError::InvalidStatusList)?;
    let compressed = map_get_text(sl, "lst")
        .and_then(CborValue::as_bytes)
        .ok_or(EaaError::InvalidStatusList)?;
    let raw_bitstring = zlib_decompress_bounded(compressed)?;

    Ok(TokenStatusList {
        format: TokenStatusListFormat::Cwt,
        subject_uri,
        issued_at: UNIX_EPOCH + Duration::from_secs(iat_s),
        expires_at,
        ttl_secs,
        bits,
        algorithm: verified.algorithm,
        issuer_cert_der: verified.leaf_certificate_der,
        raw_bitstring,
    })
}

fn zlib_compress(raw: &[u8]) -> Result<Vec<u8>, EaaError> {
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(raw)
        .map_err(|_| EaaError::InvalidStatusList)?;
    enc.finish().map_err(|_| EaaError::InvalidStatusList)
}

fn zlib_decompress_bounded(compressed: &[u8]) -> Result<Vec<u8>, EaaError> {
    let decoder = ZlibDecoder::new(compressed);
    let mut limited = decoder.take((MAX_STATUS_LIST_DECOMPRESSED_BYTES as u64) + 1);
    let mut out = Vec::new();
    limited
        .read_to_end(&mut out)
        .map_err(|_| EaaError::InvalidStatusList)?;
    if out.len() > MAX_STATUS_LIST_DECOMPRESSED_BYTES {
        return Err(EaaError::ZipBomb);
    }
    Ok(out)
}

pub(crate) fn extract_jws_cert(
    header: &JsonValue,
    fallback: Option<&[u8]>,
) -> Result<Vec<u8>, EaaError> {
    if let Some(arr) = header.get("x5c").and_then(JsonValue::as_array) {
        if let Some(first) = arr.first().and_then(JsonValue::as_str) {
            let der = B64_STD.decode(first).map_err(|_| EaaError::InvalidFormat)?;
            if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
                return Err(EaaError::InvalidFormat);
            }
            if let Some(x5t) = header.get("x5t#S256").and_then(JsonValue::as_str) {
                let actual = B64_URL.encode(firmica_signing::certificate_fingerprint(&der));
                if actual != x5t {
                    return Err(EaaError::InvalidSignature);
                }
            }
            return Ok(der);
        }
    }
    fallback
        .map(ToOwned::to_owned)
        .ok_or(EaaError::InvalidFormat)
}

pub(crate) fn jws_alg_str(algorithm: SignatureAlgorithm) -> Result<&'static str, EaaError> {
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
        SignatureAlgorithm::MlDsa44 => Ok("ML-DSA-44"),
        SignatureAlgorithm::MlDsa65 => Ok("ML-DSA-65"),
        SignatureAlgorithm::MlDsa87 => Ok("ML-DSA-87"),
        _ => Err(EaaError::UnsupportedAlgorithm),
    }
}

pub(crate) fn parse_jws_alg_str(alg: &str) -> Option<SignatureAlgorithm> {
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
        "ML-DSA-44" => Some(SignatureAlgorithm::MlDsa44),
        "ML-DSA-65" => Some(SignatureAlgorithm::MlDsa65),
        "ML-DSA-87" => Some(SignatureAlgorithm::MlDsa87),
        _ => None,
    }
}

pub(crate) fn resolve_alg_for_cert(
    alg: SignatureAlgorithm,
    cert: &Certificate,
) -> SignatureAlgorithm {
    const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
    const OID_BP256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
    const OID_BP384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
    const OID_BP512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");
    let spki = &cert.tbs_certificate.subject_public_key_info;
    if alg == SignatureAlgorithm::Ed25519 && spki.algorithm.oid == OID_ED448 {
        return SignatureAlgorithm::Ed448;
    }
    if let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
    {
        return match (alg, curve) {
            (SignatureAlgorithm::EcdsaP256Sha256, OID_BP256) => {
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
            }
            (SignatureAlgorithm::EcdsaP384Sha384, OID_BP384) => {
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
            }
            (SignatureAlgorithm::EcdsaP521Sha512, OID_BP512) => {
                SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
            }
            _ => alg,
        };
    }
    alg
}

pub(crate) fn sign_jws_bytes(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    signing_input: &[u8],
) -> Result<Vec<u8>, EaaError> {
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(firmica_signing::SigningError::UnsupportedOperation)?;
    let sig = input_kind.sign_message(key, algorithm, signing_input)?;
    firmica_cbades::cose::encode_cose_signature(algorithm, &sig.value)
        .map_err(|_| EaaError::InvalidSignature)
}
