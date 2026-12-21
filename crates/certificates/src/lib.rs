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

use firmica_signing::{DigestAlgorithm, SignatureAlgorithm, SigningError};
use openssl::{
    bn::BigNum,
    ecdsa::EcdsaSig,
    md::{Md, MdRef},
    nid::Nid,
    pkey::{Id, PKeyRef, Public},
    pkey_ctx::PkeyCtx,
    rsa::Padding,
    sign::{RsaPssSaltlen, Verifier},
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

/// Classify a public key under its default supported document-signing profile.
///
/// RSA keys (2048..=8192 bits, matching the verifier bound) return
/// [`SignatureAlgorithm::RsaPkcs1v15Sha256`] for `rsaEncryption` or
/// [`SignatureAlgorithm::RsaPssSha256`] for `id-RSASSA-PSS` keys.
///
/// # Errors
/// Returns [`CertificateError::UnsupportedKey`] for other key types, sizes or curves.
pub fn signature_algorithm(key: &PKeyRef<Public>) -> Result<SignatureAlgorithm, CertificateError> {
    match key.id() {
        Id::RSA if (2048..=8192).contains(&key.bits()) => Ok(SignatureAlgorithm::RsaPkcs1v15Sha256),
        Id::RSA_PSS if (2048..=8192).contains(&key.bits()) => Ok(SignatureAlgorithm::RsaPssSha256),
        Id::EC => match key
            .ec_key()
            .map_err(|_| CertificateError::UnsupportedKey)?
            .group()
            .curve_name()
        {
            Some(Nid::X9_62_PRIME256V1) => Ok(SignatureAlgorithm::EcdsaP256Sha256),
            Some(Nid::SECP384R1) => Ok(SignatureAlgorithm::EcdsaP384Sha384),
            Some(Nid::SECP521R1) => Ok(SignatureAlgorithm::EcdsaP521Sha512),
            Some(Nid::BRAINPOOL_P256R1) => Ok(SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256),
            Some(Nid::BRAINPOOL_P384R1) => Ok(SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384),
            Some(Nid::BRAINPOOL_P512R1) => Ok(SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512),
            _ => Err(CertificateError::UnsupportedKey),
        },
        Id::ED25519 => Ok(SignatureAlgorithm::Ed25519),
        Id::ED448 => Ok(SignatureAlgorithm::Ed448),
        Id::DSA => Ok(SignatureAlgorithm::DsaSha256),
        _ => Err(CertificateError::UnsupportedKey),
    }
}

/// Convert a raw fixed-width ECDSA `r || s` signature (`2 * coord_len` bytes) to ASN.1 DER.
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] if `bytes` has the wrong length or cannot be DER-encoded.
pub fn ecdsa_fixed_to_der(bytes: &[u8], coord_len: usize) -> Result<Vec<u8>, SigningError> {
    if bytes.len() != coord_len * 2 {
        return Err(SigningError::InvalidSignature);
    }
    let (r, s) = bytes.split_at(coord_len);
    (|| EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?.to_der())()
        .map_err(|_| SigningError::InvalidSignature)
}

pub(crate) fn openssl_md(digest: DigestAlgorithm) -> &'static MdRef {
    match digest {
        DigestAlgorithm::Sha1 => Md::sha1(),
        DigestAlgorithm::Sha224 => Md::sha224(),
        DigestAlgorithm::Sha256 => Md::sha256(),
        DigestAlgorithm::Sha384 => Md::sha384(),
        DigestAlgorithm::Sha512 => Md::sha512(),
        DigestAlgorithm::Sha3_224 => Md::sha3_224(),
        DigestAlgorithm::Sha3_256 => Md::sha3_256(),
        DigestAlgorithm::Sha3_384 => Md::sha3_384(),
        DigestAlgorithm::Sha3_512 => Md::sha3_512(),
        DigestAlgorithm::Shake256 => Md::shake256(),
        DigestAlgorithm::Ripemd160 => Md::ripemd160(),
    }
}

/// Verify a provider's normalized signature over a precomputed digest using the
/// certificate's public key. This verifies the signature, without evaluating trust.
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] when digest length or verification fails.
pub fn verify_digest_signature(
    certificate: &X509,
    algorithm: SignatureAlgorithm,
    digest: &[u8],
    signature: &[u8],
) -> Result<(), SigningError> {
    if algorithm.is_eddsa() || digest.len() != algorithm.digest().digest_len() {
        return Err(SigningError::InvalidSignature);
    }
    let check = || {
        let key = certificate.public_key()?;
        let mut context = PkeyCtx::new(&key)?;
        context.verify_init()?;
        let md = openssl_md(algorithm.digest());
        context.set_signature_md(md)?;
        if algorithm.is_rsa_pss() {
            context.set_rsa_padding(Padding::PKCS1_PSS)?;
            context.set_rsa_mgf1_md(md)?;
            context.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
        } else if algorithm.is_rsa() {
            context.set_rsa_padding(Padding::PKCS1)?;
        }
        context.verify(digest, signature)
    };
    match check() {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(SigningError::InvalidSignature),
    }
}

/// Verify a PureEdDSA (Ed25519 or Ed448) signature directly over raw `message` bytes against `certificate`.
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] when verification fails or `algorithm` is not Ed25519/Ed448.
pub fn verify_ed25519_signature(
    certificate: &X509,
    algorithm: SignatureAlgorithm,
    message: &[u8],
    signature: &[u8],
) -> Result<(), SigningError> {
    let expected_len = match algorithm {
        SignatureAlgorithm::Ed25519 => 64,
        SignatureAlgorithm::Ed448 => 114,
        _ => return Err(SigningError::InvalidSignature),
    };
    if signature.len() != expected_len {
        return Err(SigningError::InvalidSignature);
    }
    let check = || {
        let key = certificate.public_key()?;
        let mut verifier = Verifier::new_without_digest(&key)?;
        verifier.verify_oneshot(signature, message)
    };
    match check() {
        Ok(true) => Ok(()),
        Ok(false) | Err(_) => Err(SigningError::InvalidSignature),
    }
}
