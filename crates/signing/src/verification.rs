use crate::SignatureAlgorithm;
use der::{asn1::ObjectIdentifier, Encode};
use ring::signature;
use x509_cert::Certificate;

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
    /// True when this record is an RFC 5652 countersignature over another signature.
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
    const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
    const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
    const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
    let curve_oid = || {
        spki.algorithm
            .parameters
            .as_ref()
            .and_then(|value| value.decode_as::<ObjectIdentifier>().ok())
    };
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
        _ => return Integrity::Unsupported.into(),
    };
    if signature::UnparsedPublicKey::new(verifier, key)
        .verify(message, value)
        .is_err()
    {
        return Integrity::Invalid.into();
    }
    SignatureCheck {
        subject: Some(tbs.subject.to_string()),
        issuer: Some(tbs.issuer.to_string()),
        status: Integrity::Valid,
        algorithm: Some(algorithm),
        claimed_signing_time: None,
        policy: None,
        claimed_roles: Vec::new(),
        is_countersignature: false,
        is_document_timestamp: false,
        timestamp: None,
        certificate_der: certificate.to_der().ok(),
    }
}
