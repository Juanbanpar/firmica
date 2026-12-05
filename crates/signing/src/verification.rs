use crate::SignatureAlgorithm;
use der::asn1::ObjectIdentifier;
use ring::signature;
use x509_cert::Certificate;

/// A cryptographic check of one signature, independent of certificate trust.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureCheck {
    /// Subject claimed by the certificate whose public key verified the signature.
    pub subject: Option<String>,
    /// Issuer claimed by that certificate.
    pub issuer: Option<String>,
    /// Result of checking signed bytes and the signature value.
    pub status: Integrity,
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
    }
}
