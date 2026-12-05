//! Public certificate-file inspection and OpenSSL-backed software signing.
//!
//! Callers provide unlocked software keys and bound and validate their inputs.
//! Certificate trust, validity, key usage, revocation and user authorization
//! are evaluated separately.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod public_file;
mod software;

pub use software::SoftwareKey;

use firmica_signing::{SignatureAlgorithm, SigningError};
use openssl::{
    bn::BigNum,
    ecdsa::EcdsaSig,
    md::Md,
    nid::Nid,
    pkey::{Id, PKeyRef, Public},
    pkey_ctx::PkeyCtx,
    rsa::Padding,
    x509::X509,
};

/// Certificate parsing and software-key association failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CertificateError {
    /// Input is empty, oversized, malformed or not a canonical complete DER object.
    #[error("invalid certificate or private-key encoding")]
    InvalidEncoding,
    /// The container contains no public certificates.
    #[error("the container contains no certificates")]
    EmptyCertificateSet,
    /// The certificate public key does not match the private key.
    #[error("the certificate and signing key do not match")]
    KeyMismatch,
    /// Unsupported algorithm, curve, key size or token authentication requirement.
    #[error("the signing key is unsupported")]
    UnsupportedKey,
    /// A native metadata/query operation failed.
    #[error("the certificate backend failed")]
    BackendFailure,
}

/// Classify a public key under the supported document-signing profiles.
///
/// # Errors
/// Returns [`CertificateError::UnsupportedKey`] for other key types, sizes or curves.
pub fn signature_algorithm(key: &PKeyRef<Public>) -> Result<SignatureAlgorithm, CertificateError> {
    match key.id() {
        Id::RSA if key.bits() >= 2048 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha256),
        Id::EC
            if key
                .ec_key()
                .map_err(|_| CertificateError::UnsupportedKey)?
                .group()
                .curve_name()
                == Some(Nid::X9_62_PRIME256V1) =>
        {
            Ok(SignatureAlgorithm::EcdsaP256Sha256)
        }
        _ => Err(CertificateError::UnsupportedKey),
    }
}

/// Convert a 64-byte raw P-256 `r || s` ECDSA signature to ASN.1 DER.
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] if `bytes` is not 64 bytes or cannot be DER-encoded.
pub fn ecdsa_p256_fixed_to_der(bytes: &[u8]) -> Result<Vec<u8>, SigningError> {
    let fixed: &[u8; 64] = bytes
        .try_into()
        .map_err(|_| SigningError::InvalidSignature)?;
    let (r, s) = fixed.split_at(32);
    (|| EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?.to_der())()
        .map_err(|_| SigningError::InvalidSignature)
}

/// Verify a provider's normalized signature over a SHA-256 digest using the
/// certificate's public key. This verifies the signature, without evaluating trust.
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] when verification fails.
pub fn verify_sha256_signature(
    certificate: &X509,
    algorithm: SignatureAlgorithm,
    digest: &[u8; 32],
    signature: &[u8],
) -> Result<(), SigningError> {
    let check = || {
        let key = certificate.public_key()?;
        let mut context = PkeyCtx::new(&key)?;
        context.verify_init()?;
        context.set_signature_md(Md::sha256())?;
        if algorithm == SignatureAlgorithm::RsaPkcs1v15Sha256 {
            context.set_rsa_padding(Padding::PKCS1)?;
        }
        context.verify(digest, signature)
    };
    match check() {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(SigningError::InvalidSignature),
    }
}
