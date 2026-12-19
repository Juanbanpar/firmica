//! Pure-Rust in-memory PKCS#8 [`SigningKey`] implementation without OpenSSL.
//!
//! Intended for library consumers, server backends, and automated tests that
//! hold an unencrypted PKCS#8 private key alongside an X.509 certificate chain.
//! Desktop interactive applications should prefer hardware tokens or isolated
//! key workers so private keys remain outside the UI process.

use crate::{
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES},
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use der::{asn1::ObjectIdentifier, Decode};
use ed25519_dalek::SigningKey as Ed25519Key;
use p256::ecdsa::{DerSignature as P256DerSignature, SigningKey as P256Key};
use p384::ecdsa::{DerSignature as P384DerSignature, SigningKey as P384Key};
use p521::ecdsa::{DerSignature as P521DerSignature, SigningKey as P521Key};
use pkcs8::{DecodePrivateKey, EncodePublicKey, PrivateKeyInfoRef};
use rsa::{pkcs1v15, pss, traits::PublicKeyParts, PrivateKey as RsaPrivateKey};
use signature::{
    hazmat::{PrehashSigner, RandomizedPrehashSigner},
    RandomizedSigner, SignatureEncoding, Signer,
};
use x509_cert::Certificate;
use zeroize::Zeroizing;

const MAX_PKCS8_BYTES: usize = 16 * 1024;
const MAX_PEM_BYTES: usize = 512 * 1024;

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Failure loading or associating a pure-Rust PKCS#8 software signing key.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SoftwareKeyError {
    /// Private key or certificate encoding is empty, oversized, or malformed.
    #[error("invalid PKCS#8 private key or X.509 certificate encoding")]
    InvalidEncoding,
    /// Key algorithm, RSA modulus size (must be 2048..=8192 bits), or curve is unsupported.
    #[error("unsupported private key algorithm, curve, or key size")]
    UnsupportedKey,
    /// Leaf certificate public key does not match the provided private key.
    #[error("private key does not match the leaf certificate public key")]
    KeyMismatch,
}

enum KeyMaterial {
    Rsa { key: RsaPrivateKey, pss_only: bool },
    P256(P256Key),
    P384(P384Key),
    P521(P521Key),
    Ed25519(Ed25519Key),
}

/// Pure-Rust in-memory [`SigningKey`] backed by an unencrypted PKCS#8 private key
/// and a verified matching X.509 certificate chain.
///
/// Supports RSA (2048–8192 bits, PKCS#1 v1.5 and RSASSA-PSS with SHA-256/384/512),
/// ECDSA (P-256/SHA-256, P-384/SHA-384, P-521/SHA-512), and PureEdDSA Ed25519.
/// Private key material is zeroized on drop.
pub struct SoftwareKey {
    key: KeyMaterial,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
}

impl SoftwareKey {
    /// Construct a [`SoftwareKey`] from DER-encoded unencrypted PKCS#8 `PrivateKeyInfo`
    /// bytes and an explicit [`CertificateIdentity`].
    ///
    /// Verifies that the leaf certificate and all additional certificates parse as
    /// valid X.509 DER within configured limits, and that the private key matches
    /// the leaf certificate's `SubjectPublicKeyInfo`.
    pub fn from_pkcs8_der(
        pkcs8_der: &[u8],
        identity: CertificateIdentity,
    ) -> Result<Self, SoftwareKeyError> {
        if pkcs8_der.is_empty() || pkcs8_der.len() > MAX_PKCS8_BYTES {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        let leaf = validate_identity(&identity)?;
        let spki = &leaf.tbs_certificate.subject_public_key_info;
        let cert_spki_oid = spki.algorithm.oid;
        let cert_pubkey_bytes = spki
            .subject_public_key
            .as_bytes()
            .ok_or(SoftwareKeyError::InvalidEncoding)?;

        let pki = PrivateKeyInfoRef::try_from(pkcs8_der)
            .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
        let key_oid = pki.algorithm.oid.to_string();

        let (key, capabilities) = if key_oid == OID_RSA_ENCRYPTION.to_string()
            || key_oid == OID_RSASSA_PSS.to_string()
        {
            let pss_only = key_oid == OID_RSASSA_PSS.to_string() || cert_spki_oid == OID_RSASSA_PSS;
            if cert_spki_oid != OID_RSA_ENCRYPTION && cert_spki_oid != OID_RSASSA_PSS {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            let rsa_key = RsaPrivateKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
            let bits = rsa_key.size() * 8;
            if !(2048..=8192).contains(&bits) {
                return Err(SoftwareKeyError::UnsupportedKey);
            }
            // Compare raw RSAPublicKey DER inside SubjectPublicKeyInfo.
            let derived_spki = rsa_key
                .to_public_key()
                .to_public_key_der()
                .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
            let derived_spki_parsed =
                x509_cert::spki::SubjectPublicKeyInfoRef::from_der(derived_spki.as_bytes())
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
            if derived_spki_parsed.subject_public_key.as_bytes() != Some(cert_pubkey_bytes) {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            let mut caps = Vec::new();
            if !pss_only {
                caps.extend(cap_pair(
                    SignatureAlgorithm::RsaPkcs1v15Sha256,
                    InputKind::Sha256Digest,
                ));
                caps.extend(cap_pair(
                    SignatureAlgorithm::RsaPkcs1v15Sha384,
                    InputKind::Sha384Digest,
                ));
                caps.extend(cap_pair(
                    SignatureAlgorithm::RsaPkcs1v15Sha512,
                    InputKind::Sha512Digest,
                ));
            }
            caps.extend(cap_pair(
                SignatureAlgorithm::RsaPssSha256,
                InputKind::Sha256Digest,
            ));
            caps.extend(cap_pair(
                SignatureAlgorithm::RsaPssSha384,
                InputKind::Sha384Digest,
            ));
            caps.extend(cap_pair(
                SignatureAlgorithm::RsaPssSha512,
                InputKind::Sha512Digest,
            ));
            (
                KeyMaterial::Rsa {
                    key: rsa_key,
                    pss_only,
                },
                caps,
            )
        } else if key_oid == OID_EC_PUBLIC_KEY.to_string() {
            if cert_spki_oid != OID_EC_PUBLIC_KEY {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
                .ok_or(SoftwareKeyError::UnsupportedKey)?;
            if curve_oid == OID_SECP256R1 {
                let ec_key = P256Key::from_pkcs8_der(pkcs8_der)
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                let derived = ec_key.verifying_key().to_sec1_point(false);
                if derived.as_bytes() != cert_pubkey_bytes {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                (
                    KeyMaterial::P256(ec_key),
                    cap_pair(SignatureAlgorithm::EcdsaP256Sha256, InputKind::Sha256Digest).to_vec(),
                )
            } else if curve_oid == OID_SECP384R1 {
                let ec_key = P384Key::from_pkcs8_der(pkcs8_der)
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                let derived = ec_key.verifying_key().to_sec1_point(false);
                if derived.as_bytes() != cert_pubkey_bytes {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                (
                    KeyMaterial::P384(ec_key),
                    cap_pair(SignatureAlgorithm::EcdsaP384Sha384, InputKind::Sha384Digest).to_vec(),
                )
            } else if curve_oid == OID_SECP521R1 {
                let ec_key = P521Key::from_pkcs8_der(pkcs8_der)
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                let derived = ec_key.verifying_key().to_sec1_point(false);
                if derived.as_bytes() != cert_pubkey_bytes {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                (
                    KeyMaterial::P521(ec_key),
                    cap_pair(SignatureAlgorithm::EcdsaP521Sha512, InputKind::Sha512Digest).to_vec(),
                )
            } else {
                return Err(SoftwareKeyError::UnsupportedKey);
            }
        } else if key_oid == OID_ED25519.to_string() {
            if cert_spki_oid != OID_ED25519 {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            let ed_key = Ed25519Key::from_pkcs8_der(pkcs8_der)
                .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
            if ed_key.verifying_key().as_bytes() != cert_pubkey_bytes {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            (
                KeyMaterial::Ed25519(ed_key),
                vec![cap(SignatureAlgorithm::Ed25519)],
            )
        } else {
            return Err(SoftwareKeyError::UnsupportedKey);
        };

        Ok(Self {
            key,
            identity,
            capabilities,
        })
    }

    /// Construct a [`SoftwareKey`] from a PEM-encoded unencrypted PKCS#8 private key
    /// (`-----BEGIN PRIVATE KEY-----`) and a PEM-encoded X.509 certificate chain
    /// (leaf certificate first, followed by optional intermediate CA certificates).
    pub fn from_pkcs8_pem(pkcs8_pem: &str, cert_chain_pem: &str) -> Result<Self, SoftwareKeyError> {
        if pkcs8_pem.len() > MAX_PEM_BYTES || cert_chain_pem.len() > MAX_PEM_BYTES {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        let (label, der_bytes) = pem_rfc7468::decode_vec(pkcs8_pem.as_bytes())
            .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
        let der_bytes = Zeroizing::new(der_bytes);
        if label != "PRIVATE KEY" {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        let certs = decode_pem_certificates(cert_chain_pem)?;
        let mut iter = certs.into_iter();
        let leaf = iter.next().ok_or(SoftwareKeyError::InvalidEncoding)?;
        let identity = CertificateIdentity {
            certificate_der: leaf,
            additional_certificates: iter.collect(),
        };
        Self::from_pkcs8_der(&der_bytes, identity)
    }
}

impl SigningKey for SoftwareKey {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }

    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        let input_kind = input.kind();
        if !self
            .capabilities
            .iter()
            .any(|c| c.algorithm == algorithm && c.input == input_kind)
        {
            return Err(SigningError::UnsupportedOperation);
        }

        let value = match (&self.key, algorithm, input) {
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                SigningInput::Message(message),
            ) => pkcs1v15::SigningKey::<sha2_11::Sha256>::new(key.clone())
                .sign(message)
                .to_bytes()
                .to_vec(),
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                SigningInput::Sha256Digest(digest),
            ) => pkcs1v15::SigningKey::<sha2_11::Sha256>::new(key.clone())
                .sign_prehash(digest)
                .map_err(|_| SigningError::BackendFailure)?
                .to_bytes()
                .to_vec(),
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha384,
                SigningInput::Message(message),
            ) => pkcs1v15::SigningKey::<sha2_11::Sha384>::new(key.clone())
                .sign(message)
                .to_bytes()
                .to_vec(),
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha384,
                SigningInput::Sha384Digest(digest),
            ) => pkcs1v15::SigningKey::<sha2_11::Sha384>::new(key.clone())
                .sign_prehash(digest)
                .map_err(|_| SigningError::BackendFailure)?
                .to_bytes()
                .to_vec(),
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha512,
                SigningInput::Message(message),
            ) => pkcs1v15::SigningKey::<sha2_11::Sha512>::new(key.clone())
                .sign(message)
                .to_bytes()
                .to_vec(),
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha512,
                SigningInput::Sha512Digest(digest),
            ) => pkcs1v15::SigningKey::<sha2_11::Sha512>::new(key.clone())
                .sign_prehash(digest)
                .map_err(|_| SigningError::BackendFailure)?
                .to_bytes()
                .to_vec(),
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha256,
                SigningInput::Message(message),
            ) => {
                let signer = pss::SigningKey::<sha2_11::Sha256>::new(key.clone());
                let mut rng = SysRngAdapter;
                signer
                    .try_sign_with_rng(&mut rng, message)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_bytes()
                    .to_vec()
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha256,
                SigningInput::Sha256Digest(digest),
            ) => {
                let signer = pss::SigningKey::<sha2_11::Sha256>::new(key.clone());
                let mut rng = SysRngAdapter;
                signer
                    .sign_prehash_with_rng(&mut rng, digest)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_bytes()
                    .to_vec()
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha384,
                SigningInput::Message(message),
            ) => {
                let signer = pss::SigningKey::<sha2_11::Sha384>::new(key.clone());
                let mut rng = SysRngAdapter;
                signer
                    .try_sign_with_rng(&mut rng, message)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_bytes()
                    .to_vec()
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha384,
                SigningInput::Sha384Digest(digest),
            ) => {
                let signer = pss::SigningKey::<sha2_11::Sha384>::new(key.clone());
                let mut rng = SysRngAdapter;
                signer
                    .sign_prehash_with_rng(&mut rng, digest)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_bytes()
                    .to_vec()
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha512,
                SigningInput::Message(message),
            ) => {
                let signer = pss::SigningKey::<sha2_11::Sha512>::new(key.clone());
                let mut rng = SysRngAdapter;
                signer
                    .try_sign_with_rng(&mut rng, message)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_bytes()
                    .to_vec()
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha512,
                SigningInput::Sha512Digest(digest),
            ) => {
                let signer = pss::SigningKey::<sha2_11::Sha512>::new(key.clone());
                let mut rng = SysRngAdapter;
                signer
                    .sign_prehash_with_rng(&mut rng, digest)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_bytes()
                    .to_vec()
            }
            (
                KeyMaterial::P256(key),
                SignatureAlgorithm::EcdsaP256Sha256,
                SigningInput::Message(message),
            ) => {
                let sig: P256DerSignature = key.sign(message);
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P256(key),
                SignatureAlgorithm::EcdsaP256Sha256,
                SigningInput::Sha256Digest(digest),
            ) => {
                let sig: P256DerSignature = key
                    .sign_prehash(digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P384(key),
                SignatureAlgorithm::EcdsaP384Sha384,
                SigningInput::Message(message),
            ) => {
                let sig: P384DerSignature = key.sign(message);
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P384(key),
                SignatureAlgorithm::EcdsaP384Sha384,
                SigningInput::Sha384Digest(digest),
            ) => {
                let sig: P384DerSignature = key
                    .sign_prehash(digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P521(key),
                SignatureAlgorithm::EcdsaP521Sha512,
                SigningInput::Message(message),
            ) => {
                let sig: P521DerSignature = key.sign(message);
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P521(key),
                SignatureAlgorithm::EcdsaP521Sha512,
                SigningInput::Sha512Digest(digest),
            ) => {
                let sig: P521DerSignature = key
                    .sign_prehash(digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::Ed25519(key),
                SignatureAlgorithm::Ed25519,
                SigningInput::Message(message),
            ) => key.sign(message).to_bytes().to_vec(),
            _ => return Err(SigningError::UnsupportedOperation),
        };
        Ok(Signature { algorithm, value })
    }
}

struct SysRngAdapter;

impl rand_core::TryRng for SysRngAdapter {
    type Error = getrandom::Error;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        getrandom::fill(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        getrandom::fill(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        getrandom::fill(dst)
    }
}

impl rand_core::TryCryptoRng for SysRngAdapter {}

fn cap(algorithm: SignatureAlgorithm) -> SigningCapability {
    SigningCapability {
        algorithm,
        input: InputKind::Message,
    }
}

fn cap_pair(algorithm: SignatureAlgorithm, digest_input: InputKind) -> [SigningCapability; 2] {
    [
        SigningCapability {
            algorithm,
            input: InputKind::Message,
        },
        SigningCapability {
            algorithm,
            input: digest_input,
        },
    ]
}

fn validate_identity(identity: &CertificateIdentity) -> Result<Certificate, SoftwareKeyError> {
    if identity.certificate_der.is_empty()
        || identity.certificate_der.len() > MAX_CERTIFICATE_BYTES
        || identity.additional_certificates.len() >= MAX_CERTIFICATES
    {
        return Err(SoftwareKeyError::InvalidEncoding);
    }
    let leaf = Certificate::from_der(&identity.certificate_der)
        .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
    for extra in &identity.additional_certificates {
        if extra.is_empty() || extra.len() > MAX_CERTIFICATE_BYTES {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        Certificate::from_der(extra).map_err(|_| SoftwareKeyError::InvalidEncoding)?;
    }
    Ok(leaf)
}

fn decode_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, SoftwareKeyError> {
    let mut certs = Vec::new();
    let mut rest = pem.as_bytes();
    while let Some(pos) = find_begin_marker(rest) {
        rest = &rest[pos..];
        let Some(end_pos) = find_end_marker(rest) else {
            return Err(SoftwareKeyError::InvalidEncoding);
        };
        let block = &rest[..end_pos];
        let (label, der) =
            pem_rfc7468::decode_vec(block).map_err(|_| SoftwareKeyError::InvalidEncoding)?;
        if label != "CERTIFICATE" {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        if certs.len() >= MAX_CERTIFICATES || der.len() > MAX_CERTIFICATE_BYTES {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        certs.push(der);
        rest = &rest[end_pos..];
    }
    if certs.is_empty() {
        return Err(SoftwareKeyError::InvalidEncoding);
    }
    Ok(certs)
}

fn find_begin_marker(bytes: &[u8]) -> Option<usize> {
    const MARKER: &[u8] = b"-----BEGIN CERTIFICATE-----";
    bytes.windows(MARKER.len()).position(|w| w == MARKER)
}

fn find_end_marker(bytes: &[u8]) -> Option<usize> {
    const MARKER: &[u8] = b"-----END CERTIFICATE-----";
    bytes
        .windows(MARKER.len())
        .position(|w| w == MARKER)
        .map(|i| i + MARKER.len())
}
