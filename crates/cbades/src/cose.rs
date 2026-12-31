//! Low-level RFC 9052 (COSE), RFC 9360 (`x5chain`/`x5t`), RFC 9964 (ML-DSA in COSE),
//! and ETSI TS 119 152-1 CBOR/COSE header parameter primitives.
//!
//! Shared by CB-AdES signatures (`firmica-cbades`) and eIDAS 2.0 CBOR credentials
//! (ISO/IEC 18013-5 mdoc `IssuerAuth` / `DeviceAuth` and CWT Token Status Lists).

use crate::error::CbadesError;
use ciborium::Value;
use der::{
    asn1::{ObjectIdentifier, UintRef},
    Decode, Reader, Sequence, SliceReader,
};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    DigestAlgorithm, SignatureAlgorithm, SignatureEncoding, SigningCapability, SigningKey,
};
use x509_cert::Certificate;

/// CBOR tag for `COSE_Sign1` (RFC 9052 §4.2).
pub const TAG_COSE_SIGN1: u64 = 18;
/// CBOR tag for `COSE_Sign` (RFC 9052 §4.1).
pub const TAG_COSE_SIGN: u64 = 98;
/// CBOR tag for RFC 3339 date/time string (`tdate`).
pub const TAG_RFC3339_TDATE: u64 = 0;
/// CBOR tag for Unix epoch seconds (`time`).
pub const TAG_EPOCH_TIME: u64 = 1;

// Standard RFC 9052 & RFC 9360 COSE header parameter integer labels.
/// COSE header label `alg` (1).
pub const HDR_ALG: i128 = 1;
/// COSE header label `crit` (2).
pub const HDR_CRIT: i128 = 2;
/// COSE header label `content type` / `cty` (3).
pub const HDR_CONTENT_TYPE: i128 = 3;
/// COSE header label `kid` (4).
pub const HDR_KID: i128 = 4;
/// COSE counter-signature header label (RFC 8152, 7).
pub const HDR_COUNTER_SIGNATURE_RFC8152: i128 = 7;
/// COSE counter-signature header label (RFC 9338, 11).
pub const HDR_COUNTER_SIGNATURE_RFC9338: i128 = 11;
/// COSE CWT Claims protected header label (RFC 9597, 15).
pub const HDR_CWT_CLAIMS: i128 = 15;
/// COSE signature type header label (ETSI TS 119 152-1, 16).
pub const HDR_SIGNATURE_TYPE: i128 = 16;
/// COSE header label `x5bag` (32, RFC 9360).
pub const HDR_X5BAG: i128 = 32;
/// COSE header label `x5chain` (33, RFC 9360).
pub const HDR_X5CHAIN: i128 = 33;
/// COSE header label `x5t` (34, RFC 9360).
pub const HDR_X5T: i128 = 34;

/// CWT claim key `iat` (issued at / claimed signing time, RFC 8392 §3.1.6, 6).
pub const CWT_CLAIM_IAT: i128 = 6;

// ETSI TS 119 152-1 CB-AdES header parameter labels.
/// Legacy CB-AdES protected header label `sigT` (260; ETSI TS 119 152-1 V1.1.1 uses `CWT_CLAIMS` `15: { 6: iat }`).
pub const HDR_CBADES_SIG_T: i128 = 260;
/// CB-AdES protected header label `x5ts` (chain cert digests, 261).
pub const HDR_CBADES_X5TS: i128 = 261;
/// CB-AdES protected header label `srCms` (commitment types, 262).
pub const HDR_CBADES_SR_CMS: i128 = 262;
/// CB-AdES protected header label `sigPl` (signature production place, 263).
pub const HDR_CBADES_SIG_PL: i128 = 263;
/// CB-AdES protected header label `srAts` (signer attributes, 264).
pub const HDR_CBADES_SR_ATS: i128 = 264;
/// CB-AdES protected header label `adoTst` (all data objects timestamp, 265).
pub const HDR_CBADES_ADO_TST: i128 = 265;
/// CB-AdES protected header label `sigPId` (signature policy identifier, 266).
pub const HDR_CBADES_SIG_PID: i128 = 266;
/// CB-AdES protected header label `sigD` (detached content reference, 267).
pub const HDR_CBADES_SIG_D: i128 = 267;
/// CB-AdES unprotected ordered container `uHeaders` (268).
pub const HDR_CBADES_U_HEADERS: i128 = 268;

// ETSI TS 119 152-1 V1.1.1 `uHeaders` element keys.
/// `uHeaders` key `sigTst` (1): signature RFC 3161 timestamp container.
pub const UHDR_SIG_TST: i128 = 1;
/// `uHeaders` key `valData` (2): validation data (`xVals` + `rVals`).
pub const UHDR_VAL_DATA: i128 = 2;
/// `uHeaders` key `arcTst` (3): archive RFC 3161 timestamp container.
pub const UHDR_ARC_TST: i128 = 3;
/// `uHeaders` key `refs` (4): validation data references.
pub const UHDR_REFS: i128 = 4;
/// `uHeaders` key `sigRTst` (5): signature and references timestamp container.
pub const UHDR_SIG_R_TST: i128 = 5;
/// `uHeaders` key `rfsTst` (6): references timestamp container (also legacy `cSig`).
pub const UHDR_C_SIG: i128 = 6;
/// `uHeaders` key `sigPSt` (7): signature policy store.
pub const UHDR_SIG_PST: i128 = 7;

// ETSI TS 119 152-1 V1.1.1 integer map sub-keys.
/// `TSTContainer.tstTokens` (1).
pub const TST_CONTAINER_TST_TOKENS: i128 = 1;
/// `TSTToken.val` (1).
pub const TST_TOKEN_VAL: i128 = 1;
/// `ValidationData.xVals` (1).
pub const VAL_DATA_X_VALS: i128 = 1;
/// `ValidationData.rVals` (2).
pub const VAL_DATA_R_VALS: i128 = 2;
/// `X509OrOther.x509Cert` (1).
pub const X509_OR_OTHER_X509_CERT: i128 = 1;
/// `PKIOb.val` (1).
pub const PKI_OB_VAL: i128 = 1;
/// `RevocationValues.crlVals` (1).
pub const R_VALS_CRL_VALS: i128 = 1;
/// `RevocationValues.ocspVals` (2).
pub const R_VALS_OCSP_VALS: i128 = 2;
/// `CommitmentTypeIndication.commId` (1).
pub const SR_CM_COMM_ID: i128 = 1;
/// `ObjectIdentifier.id` (1).
pub const OID_ID: i128 = 1;
/// `SignatureProductionPlace.addressCountry` (1).
pub const SIG_PL_ADDRESS_COUNTRY: i128 = 1;
/// `SignatureProductionPlace.addressLocality` (2).
pub const SIG_PL_ADDRESS_LOCALITY: i128 = 2;
/// `SignatureProductionPlace.addressRegion` (3).
pub const SIG_PL_ADDRESS_REGION: i128 = 3;
/// `SignatureProductionPlace.postalCode` (5).
pub const SIG_PL_POSTAL_CODE: i128 = 5;
/// `SignaturePolicyIdentifier.id` (1).
pub const SIG_P_ID_ID: i128 = 1;
/// `SignaturePolicyIdentifier.digAlgVal` (2).
pub const SIG_P_ID_DIG_ALG_VAL: i128 = 2;
/// `SignaturePolicyIdentifier.sigPQuals` (4).
pub const SIG_P_ID_SIG_P_QUALS: i128 = 4;
/// `SigPolicyQualifier.spUri` (1).
pub const SIG_P_QUAL_SP_URI: i128 = 1;

// COSE algorithm identifiers (IANA COSE Algorithms Registry + RFC 9964).
/// ES256 (`-7`).
pub const ALG_ES256: i128 = -7;
/// EdDSA (`-8`).
pub const ALG_EDDSA: i128 = -8;
/// ES384 (`-35`).
pub const ALG_ES384: i128 = -35;
/// ES512 (`-36`).
pub const ALG_ES512: i128 = -36;
/// PS256 (`-37`).
pub const ALG_PS256: i128 = -37;
/// PS384 (`-38`).
pub const ALG_PS384: i128 = -38;
/// PS512 (`-39`).
pub const ALG_PS512: i128 = -39;
/// ML-DSA-44 (`-48`, RFC 9964).
pub const ALG_ML_DSA_44: i128 = -48;
/// ML-DSA-65 (`-49`, RFC 9964).
pub const ALG_ML_DSA_65: i128 = -49;
/// ML-DSA-87 (`-50`, RFC 9964).
pub const ALG_ML_DSA_87: i128 = -50;
/// RS256 (`-257`).
pub const ALG_RS256: i128 = -257;
/// RS384 (`-258`).
pub const ALG_RS384: i128 = -258;
/// RS512 (`-259`).
pub const ALG_RS512: i128 = -259;

// COSE hash algorithm identifiers (RFC 9054).
/// SHA-256 (`-16`).
pub const HASH_SHA256: i128 = -16;
/// SHA-384 (`-43`).
pub const HASH_SHA384: i128 = -43;
/// SHA-512 (`-44`).
pub const HASH_SHA512: i128 = -44;

const MAX_CBOR_DEPTH: usize = 32;

/// Map a Firmica [`SignatureAlgorithm`] to its IANA COSE algorithm integer identifier.
pub fn cose_alg_id(algorithm: SignatureAlgorithm) -> Result<i128, CbadesError> {
    match algorithm {
        SignatureAlgorithm::EcdsaP256Sha256 | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => {
            Ok(ALG_ES256)
        }
        SignatureAlgorithm::EcdsaP384Sha384 | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => {
            Ok(ALG_ES384)
        }
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => {
            Ok(ALG_ES512)
        }
        SignatureAlgorithm::RsaPssSha256 => Ok(ALG_PS256),
        SignatureAlgorithm::RsaPssSha384 => Ok(ALG_PS384),
        SignatureAlgorithm::RsaPssSha512 => Ok(ALG_PS512),
        SignatureAlgorithm::RsaPkcs1v15Sha256 => Ok(ALG_RS256),
        SignatureAlgorithm::RsaPkcs1v15Sha384 => Ok(ALG_RS384),
        SignatureAlgorithm::RsaPkcs1v15Sha512 => Ok(ALG_RS512),
        SignatureAlgorithm::Ed25519 | SignatureAlgorithm::Ed448 => Ok(ALG_EDDSA),
        SignatureAlgorithm::MlDsa44 => Ok(ALG_ML_DSA_44),
        SignatureAlgorithm::MlDsa65 => Ok(ALG_ML_DSA_65),
        SignatureAlgorithm::MlDsa87 => Ok(ALG_ML_DSA_87),
        _ => Err(CbadesError::UnsupportedAlgorithm),
    }
}

/// Map an IANA COSE algorithm integer identifier to a base Firmica [`SignatureAlgorithm`].
pub fn parse_cose_alg_id(alg: i128) -> Option<SignatureAlgorithm> {
    match alg {
        ALG_ES256 => Some(SignatureAlgorithm::EcdsaP256Sha256),
        ALG_ES384 => Some(SignatureAlgorithm::EcdsaP384Sha384),
        ALG_ES512 => Some(SignatureAlgorithm::EcdsaP521Sha512),
        ALG_PS256 => Some(SignatureAlgorithm::RsaPssSha256),
        ALG_PS384 => Some(SignatureAlgorithm::RsaPssSha384),
        ALG_PS512 => Some(SignatureAlgorithm::RsaPssSha512),
        ALG_RS256 => Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        ALG_RS384 => Some(SignatureAlgorithm::RsaPkcs1v15Sha384),
        ALG_RS512 => Some(SignatureAlgorithm::RsaPkcs1v15Sha512),
        ALG_EDDSA => Some(SignatureAlgorithm::Ed25519),
        ALG_ML_DSA_44 => Some(SignatureAlgorithm::MlDsa44),
        ALG_ML_DSA_65 => Some(SignatureAlgorithm::MlDsa65),
        ALG_ML_DSA_87 => Some(SignatureAlgorithm::MlDsa87),
        _ => None,
    }
}

/// Map a [`DigestAlgorithm`] to its IANA COSE hash algorithm integer identifier.
pub fn cose_hash_alg_id(digest: DigestAlgorithm) -> Result<i128, CbadesError> {
    match digest {
        DigestAlgorithm::Sha256 => Ok(HASH_SHA256),
        DigestAlgorithm::Sha384 => Ok(HASH_SHA384),
        DigestAlgorithm::Sha512 => Ok(HASH_SHA512),
        _ => Err(CbadesError::UnsupportedAlgorithm),
    }
}

/// Map an IANA COSE hash algorithm integer identifier to [`DigestAlgorithm`].
pub fn parse_cose_hash_alg_id(id: i128) -> Option<DigestAlgorithm> {
    match id {
        HASH_SHA256 => Some(DigestAlgorithm::Sha256),
        HASH_SHA384 => Some(DigestAlgorithm::Sha384),
        HASH_SHA512 => Some(DigestAlgorithm::Sha512),
        _ => None,
    }
}

/// Refine a COSE base algorithm using the actual X.509 certificate public key curve/OID
/// (e.g. distinguishing `Ed448` from `Ed25519` or Brainpool curves from NIST curves).
pub fn resolve_cose_alg_for_cert(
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

/// Encode a `ciborium::Value` into CBOR bytes.
pub fn encode_cbor(value: &Value) -> Result<Vec<u8>, CbadesError> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).map_err(|_| CbadesError::InvalidCbor)?;
    Ok(out)
}

/// Decode CBOR bytes into a `ciborium::Value`, rejecting trailing data and excessive depth.
pub fn decode_cbor_bounded(bytes: &[u8]) -> Result<Value, CbadesError> {
    if bytes.is_empty() || bytes.len() > crate::MAX_SIGNATURE_BYTES {
        return Err(CbadesError::InputTooLarge);
    }
    let mut cursor = std::io::Cursor::new(bytes);
    let value: Value = ciborium::from_reader(&mut cursor).map_err(|_| CbadesError::InvalidCbor)?;
    if cursor.position() as usize != bytes.len() {
        return Err(CbadesError::InvalidCbor);
    }
    check_cbor_depth(&value, 0)?;
    Ok(value)
}

fn check_cbor_depth(value: &Value, depth: usize) -> Result<(), CbadesError> {
    if depth > MAX_CBOR_DEPTH {
        return Err(CbadesError::InvalidCbor);
    }
    match value {
        Value::Array(arr) => {
            for v in arr {
                check_cbor_depth(v, depth + 1)?;
            }
        }
        Value::Map(entries) => {
            for (k, v) in entries {
                check_cbor_depth(k, depth + 1)?;
                check_cbor_depth(v, depth + 1)?;
            }
        }
        Value::Tag(_, inner) => check_cbor_depth(inner, depth + 1)?,
        _ => {}
    }
    Ok(())
}

/// Construct a CBOR integer value from `i128`.
pub fn cbor_int(n: i128) -> Value {
    Value::Integer(ciborium::value::Integer::try_from(n).expect("valid CBOR integer"))
}

/// Extract an integer from a CBOR `Value::Integer`.
pub fn as_i128(val: &Value) -> Option<i128> {
    match val {
        Value::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

/// Look up an integer-keyed entry in a CBOR map.
pub fn map_get_int(entries: &[(Value, Value)], key: i128) -> Option<&Value> {
    entries
        .iter()
        .find(|(k, _)| as_i128(k) == Some(key))
        .map(|(_, v)| v)
}

/// Look up a text-keyed entry in a CBOR map.
pub fn map_get_text<'a>(entries: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    entries
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

/// Construct RFC 9052 §4.4 `Sig_structure` CBOR bytes for `COSE_Sign1`:
/// `["Signature1", body_protected, external_aad, payload]`.
pub fn build_sig_structure_sign1(
    body_protected: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CbadesError> {
    let arr = Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(body_protected.to_vec()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]);
    encode_cbor(&arr)
}

/// Construct RFC 9052 §4.4 `Sig_structure` CBOR bytes for `COSE_Sign`:
/// `["Signature", body_protected, sign_protected, external_aad, payload]`.
pub fn build_sig_structure_sign(
    body_protected: &[u8],
    sign_protected: &[u8],
    external_aad: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, CbadesError> {
    let arr = Value::Array(vec![
        Value::Text("Signature".into()),
        Value::Bytes(body_protected.to_vec()),
        Value::Bytes(sign_protected.to_vec()),
        Value::Bytes(external_aad.to_vec()),
        Value::Bytes(payload.to_vec()),
    ]);
    encode_cbor(&arr)
}

#[derive(Sequence)]
struct EcdsaSigValue<'a> {
    r: UintRef<'a>,
    s: UintRef<'a>,
}

/// Convert a Firmica provider signature into RFC 9053 COSE wire bytes
/// (IEEE P1363 fixed-width `r || s` for ECDSA, raw big-endian for RSA, raw bytes for EdDSA/PQC).
pub fn encode_cose_signature(
    algorithm: SignatureAlgorithm,
    raw: &[u8],
) -> Result<Vec<u8>, CbadesError> {
    match algorithm.encoding() {
        SignatureEncoding::RsaBigEndian => {
            if raw.is_empty() {
                return Err(CbadesError::InvalidSignature);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::Ed25519Raw => {
            if raw.len() != 64 {
                return Err(CbadesError::InvalidSignature);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::Ed448Raw => {
            if raw.len() != 114 {
                return Err(CbadesError::InvalidSignature);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::PqcRaw => {
            if algorithm.pqc_signature_len() != Some(raw.len()) {
                return Err(CbadesError::InvalidSignature);
            }
            Ok(raw.to_vec())
        }
        SignatureEncoding::DsaDer => Err(CbadesError::UnsupportedAlgorithm),
        SignatureEncoding::EcdsaDer => {
            let coord_len = algorithm
                .ecdsa_coord_len()
                .ok_or(CbadesError::InvalidSignature)?;
            let mut reader = SliceReader::new(raw).map_err(|_| CbadesError::InvalidSignature)?;
            let sig =
                EcdsaSigValue::decode(&mut reader).map_err(|_| CbadesError::InvalidSignature)?;
            if !reader.is_finished() {
                return Err(CbadesError::InvalidSignature);
            }
            let r = sig.r.as_bytes();
            let s = sig.s.as_bytes();
            if r.len() > coord_len || s.len() > coord_len {
                return Err(CbadesError::InvalidSignature);
            }
            let mut out = vec![0u8; coord_len * 2];
            out[coord_len - r.len()..coord_len].copy_from_slice(r);
            out[coord_len * 2 - s.len()..].copy_from_slice(s);
            Ok(out)
        }
        _ => Err(CbadesError::UnsupportedAlgorithm),
    }
}

/// Sign `sig_structure` bytes with `key` and convert to RFC 9053 COSE wire bytes.
pub fn sign_cose_input(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    sig_structure: &[u8],
) -> Result<Vec<u8>, CbadesError> {
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(firmica_signing::SigningError::UnsupportedOperation)?;
    let sig = input_kind.sign_message(key, algorithm, sig_structure)?;
    encode_cose_signature(algorithm, &sig.value)
}

/// Extract DER-encoded X.509 certificates from an RFC 9360 `x5chain` CBOR value
/// (either a single `bstr` for a 1-cert chain or an array of `bstr`s).
pub fn extract_x5chain(val: &Value) -> Result<Vec<Vec<u8>>, CbadesError> {
    match val {
        Value::Bytes(der) => {
            if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
                return Err(CbadesError::InvalidCertificate);
            }
            Ok(vec![der.clone()])
        }
        Value::Array(items) => {
            if items.is_empty() || items.len() > 32 {
                return Err(CbadesError::InvalidCertificate);
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let der = item.as_bytes().ok_or(CbadesError::InvalidCertificate)?;
                if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
                    return Err(CbadesError::InvalidCertificate);
                }
                out.push(der.clone());
            }
            Ok(out)
        }
        _ => Err(CbadesError::InvalidCertificate),
    }
}

/// Encode a slice of DER X.509 certificates into RFC 9360 `COSE_X509` (`x5chain`) form:
/// a bare `bstr` when there is 1 certificate, or an array of `bstr`s when multiple.
pub fn encode_x5chain(certs_der: &[Vec<u8>]) -> Value {
    if certs_der.len() == 1 {
        Value::Bytes(certs_der[0].clone())
    } else {
        Value::Array(certs_der.iter().map(|c| Value::Bytes(c.clone())).collect())
    }
}

/// Verify an RFC 9360 `x5t` (`[hash_alg_int, digest_bstr]`) against `cert_der`.
pub fn verify_x5t(val: &Value, cert_der: &[u8]) -> bool {
    let Some(arr) = val.as_array() else {
        return false;
    };
    if arr.len() != 2 {
        return false;
    }
    let Some(hash_alg) = as_i128(&arr[0]).and_then(parse_cose_hash_alg_id) else {
        return false;
    };
    let Some(expected) = arr[1].as_bytes() else {
        return false;
    };
    hash_alg.digest(cert_der) == expected.as_slice()
}

/// Parsed and cryptographically verified raw `COSE_Sign1` object (reused by ISO 18013-5 mdoc
/// `IssuerAuth` / `DeviceAuth` and CWT Token Status Lists).
#[derive(Clone, Debug)]
pub struct VerifiedCoseSign1 {
    /// Raw protected header CBOR bytes.
    pub protected_bytes: Vec<u8>,
    /// Decoded protected header CBOR map entries.
    pub protected_map: Vec<(Value, Value)>,
    /// Decoded unprotected header CBOR map entries.
    pub unprotected_map: Vec<(Value, Value)>,
    /// Payload bytes (`None` if detached).
    pub payload: Option<Vec<u8>>,
    /// Raw COSE signature bytes.
    pub signature: Vec<u8>,
    /// Resolved signature algorithm.
    pub algorithm: SignatureAlgorithm,
    /// Verified leaf X.509 certificate DER (`x5chain[0]` or caller-supplied cert).
    pub leaf_certificate_der: Vec<u8>,
    /// Full `x5chain` certificates extracted from headers (if present).
    pub certificate_chain_der: Vec<Vec<u8>>,
}

/// Verify a raw RFC 9052 `COSE_Sign1` (tagged Tag 18 or untagged 4-element array) using
/// `x5chain` from protected/unprotected headers or `fallback_cert_der` when `x5chain` is absent.
pub fn verify_raw_cose_sign1(
    cose_bytes: &[u8],
    detached_payload: Option<&[u8]>,
    external_aad: &[u8],
    fallback_cert_der: Option<&[u8]>,
) -> Result<VerifiedCoseSign1, CbadesError> {
    let val = decode_cbor_bounded(cose_bytes)?;
    verify_cose_sign1_value(&val, detached_payload, external_aad, fallback_cert_der)
}

/// Verify an already-decoded `ciborium::Value` representing a `COSE_Sign1` (tagged 18 or untagged).
pub fn verify_cose_sign1_value(
    val: &Value,
    detached_payload: Option<&[u8]>,
    external_aad: &[u8],
    fallback_cert_der: Option<&[u8]>,
) -> Result<VerifiedCoseSign1, CbadesError> {
    let arr = match val {
        Value::Tag(TAG_COSE_SIGN1, inner) => {
            inner.as_array().ok_or(CbadesError::InvalidStructure)?
        }
        Value::Array(arr) => arr,
        _ => return Err(CbadesError::InvalidStructure),
    };
    if arr.len() != 4 {
        return Err(CbadesError::InvalidStructure);
    }
    let protected_bytes = arr[0]
        .as_bytes()
        .ok_or(CbadesError::InvalidStructure)?
        .clone();
    let protected_map = if protected_bytes.is_empty() {
        Vec::new()
    } else {
        decode_cbor_bounded(&protected_bytes)?
            .into_map()
            .map_err(|_| CbadesError::InvalidStructure)?
    };
    let unprotected_map = arr[1]
        .as_map()
        .ok_or(CbadesError::InvalidStructure)?
        .clone();
    let embedded_payload = match &arr[2] {
        Value::Bytes(b) => Some(b.clone()),
        Value::Null => None,
        _ => return Err(CbadesError::InvalidStructure),
    };
    let signature = arr[3]
        .as_bytes()
        .ok_or(CbadesError::InvalidStructure)?
        .clone();

    let effective_payload: &[u8] = match (&embedded_payload, detached_payload) {
        (Some(p), None) => p.as_slice(),
        (None, Some(d)) => d,
        (Some(_), Some(_)) | (None, None) => return Err(CbadesError::InvalidOptions),
    };

    let alg_val = map_get_int(&protected_map, HDR_ALG)
        .or_else(|| map_get_int(&unprotected_map, HDR_ALG))
        .and_then(as_i128)
        .ok_or(CbadesError::InvalidStructure)?;
    let base_alg = parse_cose_alg_id(alg_val).ok_or(CbadesError::UnsupportedAlgorithm)?;

    // Resolve certificate chain from protected `x5chain`, unprotected `x5chain`, or fallback.
    let chain = if let Some(x5c) = map_get_int(&protected_map, HDR_X5CHAIN)
        .or_else(|| map_get_int(&unprotected_map, HDR_X5CHAIN))
    {
        extract_x5chain(x5c)?
    } else if let Some(fb) = fallback_cert_der {
        vec![fb.to_vec()]
    } else {
        return Err(CbadesError::InvalidCertificate);
    };

    let leaf_der = chain[0].clone();
    let leaf_cert =
        Certificate::from_der(&leaf_der).map_err(|_| CbadesError::InvalidCertificate)?;

    // Enforce `x5t` thumbprint binding when present in protected header.
    if let Some(x5t) = map_get_int(&protected_map, HDR_X5T) {
        if !verify_x5t(x5t, &leaf_der) {
            return Err(CbadesError::InvalidSignature);
        }
    }

    let resolved_alg = resolve_cose_alg_for_cert(base_alg, &leaf_cert);
    let fixed_ecdsa = resolved_alg.ecdsa_coord_len().is_some();
    let sig_structure =
        build_sig_structure_sign1(&protected_bytes, external_aad, effective_payload)?;
    let check = check_signature(
        &leaf_cert,
        resolved_alg,
        &sig_structure,
        &signature,
        fixed_ecdsa,
    );
    if check.status != Integrity::Valid {
        return Err(CbadesError::InvalidSignature);
    }

    Ok(VerifiedCoseSign1 {
        protected_bytes,
        protected_map,
        unprotected_map,
        payload: embedded_payload,
        signature,
        algorithm: resolved_alg,
        leaf_certificate_der: leaf_der,
        certificate_chain_der: chain,
    })
}

/// Sign a raw RFC 9052 `COSE_Sign1` (CBOR Tag 18) with caller-supplied protected & unprotected
/// header maps (reused by ISO 18013-5 mdoc `IssuerAuth` / `DeviceAuth` and CWT Status Lists).
pub fn sign_raw_cose_sign1(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    mut protected_map: Vec<(Value, Value)>,
    unprotected_map: Vec<(Value, Value)>,
    payload: &[u8],
    detached: bool,
    external_aad: &[u8],
) -> Result<Vec<u8>, CbadesError> {
    let alg_id = cose_alg_id(algorithm)?;
    if map_get_int(&protected_map, HDR_ALG).is_none() {
        protected_map.insert(0, (cbor_int(HDR_ALG), cbor_int(alg_id)));
    }
    let protected_bytes = encode_cbor(&Value::Map(protected_map))?;
    let sig_structure = build_sig_structure_sign1(&protected_bytes, external_aad, payload)?;
    let sig_bytes = sign_cose_input(key, algorithm, &sig_structure)?;
    let payload_val = if detached {
        Value::Null
    } else {
        Value::Bytes(payload.to_vec())
    };
    let cose_sign1 = Value::Tag(
        TAG_COSE_SIGN1,
        Box::new(Value::Array(vec![
            Value::Bytes(protected_bytes),
            Value::Map(unprotected_map),
            payload_val,
            Value::Bytes(sig_bytes),
        ])),
    );
    encode_cbor(&cose_sign1)
}
