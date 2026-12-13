use crate::{format::SignatureProductionPlace, DigestAlgorithm, SignatureAlgorithm};
use der::{asn1::ObjectIdentifier, Encode};
use ring::{digest, signature};
use x509_cert::Certificate;

/// Compute a legacy SHA-1 digest exclusively for verifying existing v1
/// `SigningCertificate` (RFC 2634 / RFC 3161 §2.4.2 / XAdES 1.3.2) certificate bindings.
///
/// Never used for signing or creating new signatures.
pub fn legacy_sha1_digest(data: &[u8]) -> [u8; 20] {
    let out = digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut bytes = [0u8; 20];
    bytes.copy_from_slice(out.as_ref());
    bytes
}

/// Offline cryptographic check of an embedded RFC 3161 `TimeStampToken`.
///
/// Verifies the TSA CMS signature over `TSTInfo` and that `TSTInfo.messageImprint`
/// matches the timestamped signature or document bytes. Does not verify TSA
/// certificate-chain trust, revocation, or legal qualification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimestampCheck {
    /// Cryptographic integrity of the token and its message-imprint binding.
    pub status: Integrity,
    /// Generation time (`TSTInfo.genTime`) in ISO-8601 UTC, when verified.
    pub gen_time: Option<String>,
    /// Subject claimed by the TSA certificate whose public key verified the token.
    pub tsa_subject: Option<String>,
    /// Issuer claimed by that TSA certificate.
    pub tsa_issuer: Option<String>,
    /// Policy OID declared in `TSTInfo.policy`, when verified.
    pub policy_oid: Option<String>,
    /// Digest algorithm used in `TSTInfo.messageImprint`, when verified.
    pub hash_algorithm: Option<DigestAlgorithm>,
    /// DER-encoded TSA signing certificate, when verified.
    pub certificate_der: Option<Vec<u8>>,
}

impl From<Integrity> for TimestampCheck {
    fn from(status: Integrity) -> Self {
        Self {
            status,
            gen_time: None,
            tsa_subject: None,
            tsa_issuer: None,
            policy_oid: None,
            hash_algorithm: None,
            certificate_der: None,
        }
    }
}

/// A cryptographic check of one signature, independent of certificate trust.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureCheck {
    /// Subject claimed by the certificate whose public key verified the signature.
    pub subject: Option<String>,
    /// Issuer claimed by that certificate.
    pub issuer: Option<String>,
    /// Result of checking signed bytes and the signature value.
    pub status: Integrity,
    /// Signature algorithm used by this signature, when recognized.
    pub algorithm: Option<SignatureAlgorithm>,
    /// Unauthenticated signing time claimed by the signer (not a trusted timestamp).
    pub claimed_signing_time: Option<String>,
    /// Signature policy identifier (OID or URI) declared in signed attributes, if present.
    pub policy: Option<String>,
    /// Claimed signer roles declared in signed attributes, if present.
    pub claimed_roles: Vec<String>,
    /// Claimed signing production place (`<xades:SignatureProductionPlace>`), if present.
    pub production_place: Option<SignatureProductionPlace>,
    /// True when this record is an RFC 5652 or XAdES countersignature over another signature.
    pub is_countersignature: bool,
    /// True when this record is a PDF `/SubFilter /ETSI.RFC3161` document timestamp.
    pub is_document_timestamp: bool,
    /// Embedded RFC 3161 signature or document timestamp check, when present.
    pub timestamp: Option<TimestampCheck>,
    /// DER-encoded signing certificate matched to this signature, when verified.
    pub certificate_der: Option<Vec<u8>>,
}

/// The outcome of checking a signature's cryptographic integrity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Integrity {
    /// The signed bytes and public-key signature match.
    Valid,
    /// The signed bytes, signature or required bindings are inconsistent.
    Invalid,
    /// The signature uses an unsupported construction or lacks a usable certificate.
    Unsupported,
}

impl From<Integrity> for SignatureCheck {
    fn from(status: Integrity) -> Self {
        Self {
            subject: None,
            issuer: None,
            status,
            algorithm: None,
            claimed_signing_time: None,
            policy: None,
            claimed_roles: Vec::new(),
            production_place: None,
            is_countersignature: false,
            is_document_timestamp: false,
            timestamp: None,
            certificate_der: None,
        }
    }
}

/// Check the signature against the embedded certificate's public key.
/// This performs no certificate-chain, revocation or timestamp checks.
pub fn check_signature(
    certificate: &Certificate,
    algorithm: SignatureAlgorithm,
    message: &[u8],
    value: &[u8],
    fixed_ecdsa: bool,
) -> SignatureCheck {
    let tbs = &certificate.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let Some(key) = spki.subject_public_key.as_bytes() else {
        return Integrity::Invalid.into();
    };
    const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
    const RSA_PSS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
    const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    const P521_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
    const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
    let curve_oid = || {
        spki.algorithm
            .parameters
            .as_ref()
            .and_then(|value| value.decode_as::<ObjectIdentifier>().ok())
    };
    let is_rsa_key = spki.algorithm.oid == RSA_OID || spki.algorithm.oid == RSA_PSS_OID;
    if spki.algorithm.oid == RSA_PSS_OID {
        if let Some(params) = spki.algorithm.parameters.as_ref() {
            if !pss_spki_params_permit(params, algorithm) {
                return Integrity::Invalid.into();
            }
        }
    }
    if algorithm == SignatureAlgorithm::EcdsaP521Sha512 {
        if spki.algorithm.oid != EC_OID || curve_oid() != Some(P521_OID) {
            return Integrity::Unsupported.into();
        }
        if !verify_p521_sha512(key, message, value, fixed_ecdsa) {
            return Integrity::Invalid.into();
        }
        return valid_check(tbs, Some(algorithm), certificate);
    }
    let verifier: &dyn signature::VerificationAlgorithm = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 if spki.algorithm.oid == RSA_OID => {
            &signature::RSA_PKCS1_2048_8192_SHA256
        }
        SignatureAlgorithm::RsaPkcs1v15Sha384 if spki.algorithm.oid == RSA_OID => {
            &signature::RSA_PKCS1_2048_8192_SHA384
        }
        SignatureAlgorithm::RsaPkcs1v15Sha512 if spki.algorithm.oid == RSA_OID => {
            &signature::RSA_PKCS1_2048_8192_SHA512
        }
        SignatureAlgorithm::RsaPssSha256 if is_rsa_key => &signature::RSA_PSS_2048_8192_SHA256,
        SignatureAlgorithm::RsaPssSha384 if is_rsa_key => &signature::RSA_PSS_2048_8192_SHA384,
        SignatureAlgorithm::RsaPssSha512 if is_rsa_key => &signature::RSA_PSS_2048_8192_SHA512,
        SignatureAlgorithm::EcdsaP256Sha256
            if spki.algorithm.oid == EC_OID && curve_oid() == Some(P256_OID) =>
        {
            if fixed_ecdsa {
                &signature::ECDSA_P256_SHA256_FIXED
            } else {
                &signature::ECDSA_P256_SHA256_ASN1
            }
        }
        SignatureAlgorithm::EcdsaP384Sha384
            if spki.algorithm.oid == EC_OID && curve_oid() == Some(P384_OID) =>
        {
            if fixed_ecdsa {
                &signature::ECDSA_P384_SHA384_FIXED
            } else {
                &signature::ECDSA_P384_SHA384_ASN1
            }
        }
        SignatureAlgorithm::Ed25519
            if spki.algorithm.oid == ED25519_OID && spki.algorithm.parameters.is_none() =>
        {
            &signature::ED25519
        }
        _ => return Integrity::Unsupported.into(),
    };
    if signature::UnparsedPublicKey::new(verifier, key)
        .verify(message, value)
        .is_err()
    {
        return Integrity::Invalid.into();
    }
    valid_check(tbs, Some(algorithm), certificate)
}

/// Check an ECDSA signature against `certificate`'s public key using any RFC 5753 /
/// XMLDSig curve-and-digest pairing supported by the verifier (including decoupled
/// pairs such as P-256 with SHA-384 and P-384 with SHA-256).
///
/// Sets `SignatureCheck.algorithm` when the pairing maps to a standard
/// [`SignatureAlgorithm`] variant and `None` for decoupled curve/digest pairings.
pub fn check_ecdsa_with_digest(
    certificate: &Certificate,
    digest: DigestAlgorithm,
    message: &[u8],
    value: &[u8],
    fixed_ecdsa: bool,
) -> SignatureCheck {
    const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    const P521_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

    let tbs = &certificate.tbs_certificate;
    let spki = &tbs.subject_public_key_info;
    let Some(key) = spki.subject_public_key.as_bytes() else {
        return Integrity::Invalid.into();
    };
    if spki.algorithm.oid != EC_OID {
        return Integrity::Unsupported.into();
    }
    let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|v| v.decode_as::<ObjectIdentifier>().ok())
    else {
        return Integrity::Unsupported.into();
    };
    if curve == P521_OID && digest == DigestAlgorithm::Sha512 {
        if !verify_p521_sha512(key, message, value, fixed_ecdsa) {
            return Integrity::Invalid.into();
        }
        return valid_check(tbs, Some(SignatureAlgorithm::EcdsaP521Sha512), certificate);
    }
    let mut converted_der = None;
    let (verifier, matched_alg): (
        &dyn signature::VerificationAlgorithm,
        Option<SignatureAlgorithm>,
    ) = match (curve, digest) {
        (c, DigestAlgorithm::Sha256) if c == P256_OID => (
            if fixed_ecdsa {
                &signature::ECDSA_P256_SHA256_FIXED
            } else {
                &signature::ECDSA_P256_SHA256_ASN1
            },
            Some(SignatureAlgorithm::EcdsaP256Sha256),
        ),
        (c, DigestAlgorithm::Sha384) if c == P256_OID => {
            if fixed_ecdsa {
                let Some(der_sig) = fixed_ecdsa_to_der(value, 32) else {
                    return Integrity::Invalid.into();
                };
                converted_der = Some(der_sig);
            }
            (&signature::ECDSA_P256_SHA384_ASN1, None)
        }
        (c, DigestAlgorithm::Sha256) if c == P384_OID => {
            if fixed_ecdsa {
                let Some(der_sig) = fixed_ecdsa_to_der(value, 48) else {
                    return Integrity::Invalid.into();
                };
                converted_der = Some(der_sig);
            }
            (&signature::ECDSA_P384_SHA256_ASN1, None)
        }
        (c, DigestAlgorithm::Sha384) if c == P384_OID => (
            if fixed_ecdsa {
                &signature::ECDSA_P384_SHA384_FIXED
            } else {
                &signature::ECDSA_P384_SHA384_ASN1
            },
            Some(SignatureAlgorithm::EcdsaP384Sha384),
        ),
        _ => return Integrity::Unsupported.into(),
    };
    let verify_bytes = converted_der.as_deref().unwrap_or(value);
    if signature::UnparsedPublicKey::new(verifier, key)
        .verify(message, verify_bytes)
        .is_err()
    {
        return Integrity::Invalid.into();
    }
    valid_check(tbs, matched_alg, certificate)
}

fn fixed_ecdsa_to_der(raw: &[u8], coord_len: usize) -> Option<Vec<u8>> {
    use der::asn1::UintRef;

    if raw.len() != coord_len * 2 {
        return None;
    }
    fn trim(slice: &[u8]) -> &[u8] {
        let first_nz = slice
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(slice.len() - 1);
        &slice[first_nz..]
    }
    let r = UintRef::new(trim(&raw[..coord_len])).ok()?;
    let s = UintRef::new(trim(&raw[coord_len..])).ok()?;
    let r_der = r.to_der().ok()?;
    let s_der = s.to_der().ok()?;
    let body_len = r_der.len() + s_der.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.push(0x30);
    if body_len < 128 {
        out.push(body_len as u8);
    } else if body_len < 256 {
        out.push(0x81);
        out.push(body_len as u8);
    } else {
        return None;
    }
    out.extend_from_slice(&r_der);
    out.extend_from_slice(&s_der);
    Some(out)
}

/// Verify RFC 4055 §3.1/§3.3 `RSASSA-PSS-params` present on an `id-RSASSA-PSS` SPKI.
fn pss_spki_params_permit(params: &der::Any, algorithm: SignatureAlgorithm) -> bool {
    use der::{Decode, Reader, SliceReader, Tag, Tagged};
    use x509_cert::spki::AlgorithmIdentifierOwned;

    const SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    const SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
    const SHA512_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
    const MGF1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");

    let (expected_hash, expected_salt_len) = match algorithm {
        SignatureAlgorithm::RsaPssSha256 => (SHA256_OID, 32u32),
        SignatureAlgorithm::RsaPssSha384 => (SHA384_OID, 48u32),
        SignatureAlgorithm::RsaPssSha512 => (SHA512_OID, 64u32),
        _ => return false,
    };
    if params.tag() != Tag::Sequence {
        return false;
    }
    let Ok(mut reader) = SliceReader::new(params.value()) else {
        return false;
    };
    let mut hash_oid: Option<ObjectIdentifier> = None;
    let mut mgf1_hash_oid: Option<ObjectIdentifier> = None;
    let mut salt_len: u32 = 20; // RFC 4055 §3.1 default when omitted
    let mut trailer: u8 = 1;
    while !reader.is_finished() {
        let Ok(field) = der::Any::decode(&mut reader) else {
            return false;
        };
        match field.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                let Ok(alg) = AlgorithmIdentifierOwned::from_der(field.value()) else {
                    return false;
                };
                if alg.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                    return false;
                }
                hash_oid = Some(alg.oid);
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {
                let Ok(mgf) = AlgorithmIdentifierOwned::from_der(field.value()) else {
                    return false;
                };
                if mgf.oid != MGF1_OID {
                    return false;
                }
                let Some(mgf_param) = mgf.parameters.as_ref() else {
                    return false;
                };
                let Ok(inner) = mgf_param.decode_as::<AlgorithmIdentifierOwned>() else {
                    return false;
                };
                if inner.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                    return false;
                }
                mgf1_hash_oid = Some(inner.oid);
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 2 => {
                let Ok(val) = u32::from_der(field.value()) else {
                    return false;
                };
                salt_len = val;
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 3 => {
                let Ok(val) = u8::from_der(field.value()) else {
                    return false;
                };
                trailer = val;
            }
            _ => return false,
        }
    }
    hash_oid == Some(expected_hash)
        && mgf1_hash_oid == Some(expected_hash)
        && salt_len <= expected_salt_len
        && trailer == 1
}

fn verify_p521_sha512(key_bytes: &[u8], message: &[u8], value: &[u8], fixed_ecdsa: bool) -> bool {
    use p521::ecdsa::{signature::Verifier, Signature, VerifyingKey};

    let Ok(verifying_key) = VerifyingKey::from_sec1_bytes(key_bytes) else {
        return false;
    };
    let sig = if fixed_ecdsa {
        Signature::from_slice(value)
    } else {
        Signature::from_der(value)
    };
    let Ok(sig) = sig else {
        return false;
    };
    verifying_key.verify(message, &sig).is_ok()
}

fn valid_check(
    tbs: &x509_cert::TbsCertificate,
    algorithm: Option<SignatureAlgorithm>,
    certificate: &Certificate,
) -> SignatureCheck {
    SignatureCheck {
        subject: Some(tbs.subject.to_string()),
        issuer: Some(tbs.issuer.to_string()),
        status: Integrity::Valid,
        algorithm,
        claimed_signing_time: None,
        policy: None,
        claimed_roles: Vec::new(),
        production_place: None,
        is_countersignature: false,
        is_document_timestamp: false,
        timestamp: None,
        certificate_der: certificate.to_der().ok(),
    }
}
