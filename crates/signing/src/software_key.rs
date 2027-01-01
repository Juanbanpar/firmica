//! Pure-Rust in-memory PKCS#8 [`SigningKey`] implementation without OpenSSL.
//!
//! Intended for library consumers, server backends, and automated tests that
//! hold an unencrypted PKCS#8 private key alongside an X.509 certificate chain.
//! Desktop interactive applications should prefer hardware tokens or isolated
//! key workers so private keys remain outside the UI process.

use crate::{
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES},
    CertificateIdentity, DigestAlgorithm, InputKind, Signature, SignatureAlgorithm,
    SigningCapability, SigningError, SigningInput, SigningKey,
};
#[cfg(feature = "brainpool")]
use bp256::r1::{ecdsa::DerSignature as Bp256DerSignature, BrainpoolP256r1};
#[cfg(feature = "brainpool")]
use bp384::r1::{ecdsa::DerSignature as Bp384DerSignature, BrainpoolP384r1};
#[cfg(feature = "brainpool")]
type Bp256Key = ecdsa::SigningKey<BrainpoolP256r1>;
#[cfg(feature = "brainpool")]
type Bp384Key = ecdsa::SigningKey<BrainpoolP384r1>;
#[cfg(feature = "legacy-crypto")]
use der::Encode;
use der::{asn1::ObjectIdentifier, Decode};
use ed25519_dalek::SigningKey as Ed25519Key;
use p256::ecdsa::{DerSignature as P256DerSignature, SigningKey as P256Key};
use p384::ecdsa::{DerSignature as P384DerSignature, SigningKey as P384Key};
use p521::ecdsa::{DerSignature as P521DerSignature, SigningKey as P521Key};
use pkcs8::{DecodePrivateKey, EncodePublicKey, PrivateKeyInfoRef};
use rsa::{traits::PublicKeyParts, Pkcs1v15Sign, PrivateKey as RsaPrivateKey, Pss};
#[cfg(any(feature = "ed448", feature = "pqc", feature = "legacy-crypto"))]
use signature::SignatureEncoding;
use signature::{hazmat::PrehashSigner, Signer};
use x509_cert::Certificate;
use zeroize::Zeroizing;

const MAX_PKCS8_BYTES: usize = 16 * 1024;
const MAX_PEM_BYTES: usize = 512 * 1024;

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_DSA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_BRAINPOOL_P256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
const OID_BRAINPOOL_P384R1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");

/// Failure loading or associating a pure-Rust PKCS#8 software signing key.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SoftwareKeyError {
    /// Private key or certificate encoding is empty, oversized, or malformed.
    #[error("invalid PKCS#8 private key or X.509 certificate encoding")]
    InvalidEncoding,
    /// Key algorithm, RSA modulus size, or curve is unsupported.
    #[error("unsupported private key algorithm, curve, or key size")]
    UnsupportedKey,
    /// Leaf certificate public key does not match the provided private key.
    #[error("private key does not match the leaf certificate public key")]
    KeyMismatch,
}

#[allow(clippy::large_enum_variant)]
enum KeyMaterial {
    Rsa {
        key: RsaPrivateKey,
        pss_only: bool,
    },
    P256(P256Key),
    P384(P384Key),
    P521(P521Key),
    #[cfg(feature = "brainpool")]
    Bp256(Bp256Key),
    #[cfg(feature = "brainpool")]
    Bp384(Bp384Key),
    Ed25519(Ed25519Key),
    #[cfg(feature = "ed448")]
    Ed448(ed448_goldilocks_plus::SigningKey),
    #[cfg(feature = "legacy-crypto")]
    Dsa(dsa::SigningKey),
    #[cfg(feature = "pqc")]
    Pqc(crate::pqc::PqcKeyMaterial),
}

/// Pure-Rust in-memory [`SigningKey`] backed by an unencrypted PKCS#8 private key
/// and a verified matching X.509 certificate chain.
///
/// Supports RSA (2048–8192 bits, PKCS#1 v1.5 and RSASSA-PSS with SHA-256/384/512 &
/// SHA3-256/384/512), ECDSA (NIST P-256/P-384/P-521 with SHA-2 & SHA-3, Brainpool
/// P-256r1 & P-384r1), and PureEdDSA (`Ed25519` & `Ed448`). Explicit opt-in legacy
/// mode via [`Self::from_pkcs8_der_with_legacy`] additionally permits RSA 1024+ bits,
/// SHA-1 signing, and FIPS 186-4 DSA. Private key material is zeroized on drop.
pub struct SoftwareKey {
    key: KeyMaterial,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
}

impl SoftwareKey {
    /// Construct a [`SoftwareKey`] from DER-encoded unencrypted PKCS#8 `PrivateKeyInfo`
    /// bytes and an explicit [`CertificateIdentity`].
    ///
    /// Rejects legacy keys (RSA `< 2048` bits, DSA) and does not advertise SHA-1
    /// capabilities unless loaded via [`Self::from_pkcs8_der_with_legacy`].
    pub fn from_pkcs8_der(
        pkcs8_der: &[u8],
        identity: CertificateIdentity,
    ) -> Result<Self, SoftwareKeyError> {
        Self::load_inner(pkcs8_der, identity, false)
    }

    /// Explicit opt-in constructor enabling legacy key sizes (`RSA >= 1024` bits),
    /// FIPS 186-4 `DSA`, and legacy `SHA-1` signature capabilities alongside modern
    /// algorithms.
    pub fn from_pkcs8_der_with_legacy(
        pkcs8_der: &[u8],
        identity: CertificateIdentity,
    ) -> Result<Self, SoftwareKeyError> {
        Self::load_inner(pkcs8_der, identity, true)
    }

    fn load_inner(
        pkcs8_der: &[u8],
        identity: CertificateIdentity,
        allow_legacy: bool,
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
        let key_oid = ObjectIdentifier::from_bytes(pki.algorithm.oid.as_bytes())
            .map_err(|_| SoftwareKeyError::UnsupportedKey)?;

        let (key, capabilities) = if key_oid == OID_RSA_ENCRYPTION || key_oid == OID_RSASSA_PSS {
            let pss_only = key_oid == OID_RSASSA_PSS || cert_spki_oid == OID_RSASSA_PSS;
            if cert_spki_oid != OID_RSA_ENCRYPTION && cert_spki_oid != OID_RSASSA_PSS {
                return Err(SoftwareKeyError::KeyMismatch);
            }
            let rsa_key = RsaPrivateKey::from_pkcs8_der(pkcs8_der)
                .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
            let bits = rsa_key.size() * 8;
            let min_bits = if allow_legacy { 1024 } else { 2048 };
            if !(min_bits..=8192).contains(&bits) {
                return Err(SoftwareKeyError::UnsupportedKey);
            }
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
                caps.extend(cap_pair(
                    SignatureAlgorithm::RsaPkcs1v15Sha3_256,
                    InputKind::Sha3_256Digest,
                ));
                caps.extend(cap_pair(
                    SignatureAlgorithm::RsaPkcs1v15Sha3_384,
                    InputKind::Sha3_384Digest,
                ));
                caps.extend(cap_pair(
                    SignatureAlgorithm::RsaPkcs1v15Sha3_512,
                    InputKind::Sha3_512Digest,
                ));
                if allow_legacy {
                    caps.extend(cap_pair(
                        SignatureAlgorithm::RsaPkcs1v15Sha1,
                        InputKind::Sha1Digest,
                    ));
                }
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
            caps.extend(cap_pair(
                SignatureAlgorithm::RsaPssSha3_256,
                InputKind::Sha3_256Digest,
            ));
            caps.extend(cap_pair(
                SignatureAlgorithm::RsaPssSha3_384,
                InputKind::Sha3_384Digest,
            ));
            caps.extend(cap_pair(
                SignatureAlgorithm::RsaPssSha3_512,
                InputKind::Sha3_512Digest,
            ));
            (
                KeyMaterial::Rsa {
                    key: rsa_key,
                    pss_only,
                },
                caps,
            )
        } else if key_oid == OID_EC_PUBLIC_KEY {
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
                let mut caps =
                    cap_pair(SignatureAlgorithm::EcdsaP256Sha256, InputKind::Sha256Digest).to_vec();
                caps.extend(cap_pair(
                    SignatureAlgorithm::EcdsaP256Sha3_256,
                    InputKind::Sha3_256Digest,
                ));
                if allow_legacy {
                    caps.extend(cap_pair(
                        SignatureAlgorithm::EcdsaP256Sha1,
                        InputKind::Sha1Digest,
                    ));
                }
                (KeyMaterial::P256(ec_key), caps)
            } else if curve_oid == OID_SECP384R1 {
                let ec_key = P384Key::from_pkcs8_der(pkcs8_der)
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                let derived = ec_key.verifying_key().to_sec1_point(false);
                if derived.as_bytes() != cert_pubkey_bytes {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                let mut caps =
                    cap_pair(SignatureAlgorithm::EcdsaP384Sha384, InputKind::Sha384Digest).to_vec();
                caps.extend(cap_pair(
                    SignatureAlgorithm::EcdsaP384Sha3_384,
                    InputKind::Sha3_384Digest,
                ));
                (KeyMaterial::P384(ec_key), caps)
            } else if curve_oid == OID_SECP521R1 {
                let ec_key = P521Key::from_pkcs8_der(pkcs8_der)
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                let derived = ec_key.verifying_key().to_sec1_point(false);
                if derived.as_bytes() != cert_pubkey_bytes {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                let mut caps =
                    cap_pair(SignatureAlgorithm::EcdsaP521Sha512, InputKind::Sha512Digest).to_vec();
                caps.extend(cap_pair(
                    SignatureAlgorithm::EcdsaP521Sha3_512,
                    InputKind::Sha3_512Digest,
                ));
                (KeyMaterial::P521(ec_key), caps)
            } else if curve_oid == OID_BRAINPOOL_P256R1 {
                #[cfg(feature = "brainpool")]
                {
                    let ec_key = Bp256Key::from_pkcs8_der(pkcs8_der)
                        .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                    let derived = ec_key.verifying_key().to_sec1_point(false);
                    if derived.as_bytes() != cert_pubkey_bytes {
                        return Err(SoftwareKeyError::KeyMismatch);
                    }
                    (
                        KeyMaterial::Bp256(ec_key),
                        cap_pair(
                            SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
                            InputKind::Sha256Digest,
                        )
                        .to_vec(),
                    )
                }
                #[cfg(not(feature = "brainpool"))]
                {
                    return Err(SoftwareKeyError::UnsupportedKey);
                }
            } else if curve_oid == OID_BRAINPOOL_P384R1 {
                #[cfg(feature = "brainpool")]
                {
                    let ec_key = Bp384Key::from_pkcs8_der(pkcs8_der)
                        .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                    let derived = ec_key.verifying_key().to_sec1_point(false);
                    if derived.as_bytes() != cert_pubkey_bytes {
                        return Err(SoftwareKeyError::KeyMismatch);
                    }
                    (
                        KeyMaterial::Bp384(ec_key),
                        cap_pair(
                            SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384,
                            InputKind::Sha384Digest,
                        )
                        .to_vec(),
                    )
                }
                #[cfg(not(feature = "brainpool"))]
                {
                    return Err(SoftwareKeyError::UnsupportedKey);
                }
            } else {
                return Err(SoftwareKeyError::UnsupportedKey);
            }
        } else if key_oid == OID_ED25519 {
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
        } else if key_oid == OID_ED448 {
            #[cfg(feature = "ed448")]
            {
                if cert_spki_oid != OID_ED448 {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                let ed_key = ed448_goldilocks_plus::SigningKey::from_pkcs8_der(pkcs8_der)
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                if ed_key.verifying_key().to_bytes().as_slice() != cert_pubkey_bytes {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                (
                    KeyMaterial::Ed448(ed_key),
                    vec![cap(SignatureAlgorithm::Ed448)],
                )
            }
            #[cfg(not(feature = "ed448"))]
            {
                return Err(SoftwareKeyError::UnsupportedKey);
            }
        } else if key_oid == OID_DSA {
            #[cfg(feature = "legacy-crypto")]
            {
                if !allow_legacy {
                    return Err(SoftwareKeyError::UnsupportedKey);
                }
                if cert_spki_oid != OID_DSA {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                let dsa_key = dsa::SigningKey::from_pkcs8_der(pkcs8_der)
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                let derived_spki = dsa_key
                    .verifying_key()
                    .to_public_key_der()
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                let cert_spki_der = spki
                    .to_der()
                    .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
                if derived_spki.as_bytes() != cert_spki_der.as_slice() {
                    return Err(SoftwareKeyError::KeyMismatch);
                }
                let mut caps =
                    cap_pair(SignatureAlgorithm::DsaSha256, InputKind::Sha256Digest).to_vec();
                caps.extend(cap_pair(SignatureAlgorithm::DsaSha1, InputKind::Sha1Digest));
                (KeyMaterial::Dsa(dsa_key), caps)
            }
            #[cfg(not(feature = "legacy-crypto"))]
            {
                return Err(SoftwareKeyError::UnsupportedKey);
            }
        } else if let Some(pqc_alg) = crate::pqc::pqc_algorithm_from_oid(key_oid) {
            #[cfg(feature = "pqc")]
            {
                let pqc_key = crate::pqc::PqcKeyMaterial::from_pkcs8(
                    pqc_alg,
                    pkcs8_der,
                    cert_spki_oid,
                    cert_pubkey_bytes,
                )?;
                (KeyMaterial::Pqc(pqc_key), vec![cap(pqc_alg)])
            }
            #[cfg(not(feature = "pqc"))]
            {
                let _ = pqc_alg;
                return Err(SoftwareKeyError::UnsupportedKey);
            }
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
        Self::load_pem_inner(pkcs8_pem, cert_chain_pem, false)
    }

    /// Explicit opt-in PEM constructor enabling legacy key sizes, DSA, and SHA-1.
    pub fn from_pkcs8_pem_with_legacy(
        pkcs8_pem: &str,
        cert_chain_pem: &str,
    ) -> Result<Self, SoftwareKeyError> {
        Self::load_pem_inner(pkcs8_pem, cert_chain_pem, true)
    }

    /// Unlock a PKCS#12 (`.p12` / `.pfx`) container strictly in memory and return its
    /// first usable [`SoftwareKey`] with its matched leaf certificate and CA chain.
    ///
    /// For containers holding multiple signing identities or to inspect bag aliases,
    /// call [`crate::pkcs12::parse_pkcs12`] directly.
    #[cfg(feature = "pkcs12")]
    pub fn from_pkcs12(bytes: &[u8], password: &str) -> Result<Self, crate::pkcs12::Pkcs12Error> {
        crate::pkcs12::parse_pkcs12(bytes, password)?
            .into_iter()
            .next()
            .map(|entry| entry.key)
            .ok_or(crate::pkcs12::Pkcs12Error::NoSigningIdentity)
    }

    /// Explicit opt-in PKCS#12 constructor enabling legacy key sizes (`RSA >= 1024`),
    /// DSA, and SHA-1 capabilities.
    #[cfg(feature = "pkcs12")]
    pub fn from_pkcs12_with_legacy(
        bytes: &[u8],
        password: &str,
    ) -> Result<Self, crate::pkcs12::Pkcs12Error> {
        crate::pkcs12::parse_pkcs12_with_legacy(bytes, password)?
            .into_iter()
            .next()
            .map(|entry| entry.key)
            .ok_or(crate::pkcs12::Pkcs12Error::NoSigningIdentity)
    }

    fn load_pem_inner(
        pkcs8_pem: &str,
        cert_chain_pem: &str,
        allow_legacy: bool,
    ) -> Result<Self, SoftwareKeyError> {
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
        Self::load_inner(&der_bytes, identity, allow_legacy)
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
                SignatureAlgorithm::RsaPkcs1v15Sha1,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha1.digest(message);
                key.sign(Pkcs1v15Sign::new::<sha1::Sha1>(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha1,
                SigningInput::Sha1Digest(digest),
            ) => key
                .sign(Pkcs1v15Sign::new::<sha1::Sha1>(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha256.digest(message);
                key.sign(Pkcs1v15Sign::new::<sha2::Sha256>(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                SigningInput::Sha256Digest(digest),
            ) => key
                .sign(Pkcs1v15Sign::new::<sha2::Sha256>(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha384,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha384.digest(message);
                key.sign(Pkcs1v15Sign::new::<sha2::Sha384>(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha384,
                SigningInput::Sha384Digest(digest),
            ) => key
                .sign(Pkcs1v15Sign::new::<sha2::Sha384>(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha512,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha512.digest(message);
                key.sign(Pkcs1v15Sign::new::<sha2::Sha512>(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha512,
                SigningInput::Sha512Digest(digest),
            ) => key
                .sign(Pkcs1v15Sign::new::<sha2::Sha512>(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha3_256,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_256.digest(message);
                key.sign(Pkcs1v15Sign::new::<sha3::Sha3_256>(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha3_256,
                SigningInput::Sha3_256Digest(digest),
            ) => key
                .sign(Pkcs1v15Sign::new::<sha3::Sha3_256>(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha3_384,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_384.digest(message);
                key.sign(Pkcs1v15Sign::new::<sha3::Sha3_384>(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha3_384,
                SigningInput::Sha3_384Digest(digest),
            ) => key
                .sign(Pkcs1v15Sign::new::<sha3::Sha3_384>(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha3_512,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_512.digest(message);
                key.sign(Pkcs1v15Sign::new::<sha3::Sha3_512>(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa {
                    key,
                    pss_only: false,
                },
                SignatureAlgorithm::RsaPkcs1v15Sha3_512,
                SigningInput::Sha3_512Digest(digest),
            ) => key
                .sign(Pkcs1v15Sign::new::<sha3::Sha3_512>(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha256,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha256.digest(message);
                key.sign_with_rng(&mut SysRngAdapter, Pss::<sha2::Sha256>::new(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha256,
                SigningInput::Sha256Digest(digest),
            ) => key
                .sign_with_rng(&mut SysRngAdapter, Pss::<sha2::Sha256>::new(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha384,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha384.digest(message);
                key.sign_with_rng(&mut SysRngAdapter, Pss::<sha2::Sha384>::new(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha384,
                SigningInput::Sha384Digest(digest),
            ) => key
                .sign_with_rng(&mut SysRngAdapter, Pss::<sha2::Sha384>::new(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha512,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha512.digest(message);
                key.sign_with_rng(&mut SysRngAdapter, Pss::<sha2::Sha512>::new(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha512,
                SigningInput::Sha512Digest(digest),
            ) => key
                .sign_with_rng(&mut SysRngAdapter, Pss::<sha2::Sha512>::new(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha3_256,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_256.digest(message);
                key.sign_with_rng(&mut SysRngAdapter, Pss::<sha3::Sha3_256>::new(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha3_256,
                SigningInput::Sha3_256Digest(digest),
            ) => key
                .sign_with_rng(&mut SysRngAdapter, Pss::<sha3::Sha3_256>::new(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha3_384,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_384.digest(message);
                key.sign_with_rng(&mut SysRngAdapter, Pss::<sha3::Sha3_384>::new(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha3_384,
                SigningInput::Sha3_384Digest(digest),
            ) => key
                .sign_with_rng(&mut SysRngAdapter, Pss::<sha3::Sha3_384>::new(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha3_512,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_512.digest(message);
                key.sign_with_rng(&mut SysRngAdapter, Pss::<sha3::Sha3_512>::new(), &digest)
                    .map_err(|_| SigningError::BackendFailure)?
            }
            (
                KeyMaterial::Rsa { key, .. },
                SignatureAlgorithm::RsaPssSha3_512,
                SigningInput::Sha3_512Digest(digest),
            ) => key
                .sign_with_rng(&mut SysRngAdapter, Pss::<sha3::Sha3_512>::new(), digest)
                .map_err(|_| SigningError::BackendFailure)?,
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
                KeyMaterial::P256(key),
                SignatureAlgorithm::EcdsaP256Sha3_256,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_256.digest(message);
                let sig: P256DerSignature = key
                    .sign_prehash(&digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P256(key),
                SignatureAlgorithm::EcdsaP256Sha3_256,
                SigningInput::Sha3_256Digest(digest),
            ) => {
                let sig: P256DerSignature = key
                    .sign_prehash(digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P256(key),
                SignatureAlgorithm::EcdsaP256Sha1,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha1.digest(message);
                let sig: P256DerSignature = key
                    .sign_prehash(&digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P256(key),
                SignatureAlgorithm::EcdsaP256Sha1,
                SigningInput::Sha1Digest(digest),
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
                KeyMaterial::P384(key),
                SignatureAlgorithm::EcdsaP384Sha3_384,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_384.digest(message);
                let sig: P384DerSignature = key
                    .sign_prehash(&digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P384(key),
                SignatureAlgorithm::EcdsaP384Sha3_384,
                SigningInput::Sha3_384Digest(digest),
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
                KeyMaterial::P521(key),
                SignatureAlgorithm::EcdsaP521Sha3_512,
                SigningInput::Message(message),
            ) => {
                let digest = DigestAlgorithm::Sha3_512.digest(message);
                let sig: P521DerSignature = key
                    .sign_prehash(&digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::P521(key),
                SignatureAlgorithm::EcdsaP521Sha3_512,
                SigningInput::Sha3_512Digest(digest),
            ) => {
                let sig: P521DerSignature = key
                    .sign_prehash(digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            #[cfg(feature = "brainpool")]
            (
                KeyMaterial::Bp256(key),
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
                SigningInput::Message(message),
            ) => {
                let sig: Bp256DerSignature = key.sign(message);
                sig.as_bytes().to_vec()
            }
            #[cfg(feature = "brainpool")]
            (
                KeyMaterial::Bp256(key),
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
                SigningInput::Sha256Digest(digest),
            ) => {
                let sig: Bp256DerSignature = key
                    .sign_prehash(digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            #[cfg(feature = "brainpool")]
            (
                KeyMaterial::Bp384(key),
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384,
                SigningInput::Message(message),
            ) => {
                let sig: Bp384DerSignature = key.sign(message);
                sig.as_bytes().to_vec()
            }
            #[cfg(feature = "brainpool")]
            (
                KeyMaterial::Bp384(key),
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384,
                SigningInput::Sha384Digest(digest),
            ) => {
                let sig: Bp384DerSignature = key
                    .sign_prehash(digest)
                    .map_err(|_| SigningError::BackendFailure)?;
                sig.as_bytes().to_vec()
            }
            (
                KeyMaterial::Ed25519(key),
                SignatureAlgorithm::Ed25519,
                SigningInput::Message(message),
            ) => key.sign(message).to_bytes().to_vec(),
            #[cfg(feature = "ed448")]
            (
                KeyMaterial::Ed448(key),
                SignatureAlgorithm::Ed448,
                SigningInput::Message(message),
            ) => key.sign_raw(message).to_bytes().to_vec(),
            #[cfg(feature = "legacy-crypto")]
            (KeyMaterial::Dsa(key), SignatureAlgorithm::DsaSha256, SigningInput::Message(m)) => {
                let digest = DigestAlgorithm::Sha256.digest(m);
                key.sign_prehash(&digest)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_vec()
            }
            #[cfg(feature = "legacy-crypto")]
            (
                KeyMaterial::Dsa(key),
                SignatureAlgorithm::DsaSha256,
                SigningInput::Sha256Digest(d),
            ) => key
                .sign_prehash(d)
                .map_err(|_| SigningError::BackendFailure)?
                .to_vec(),
            #[cfg(feature = "legacy-crypto")]
            (KeyMaterial::Dsa(key), SignatureAlgorithm::DsaSha1, SigningInput::Message(m)) => {
                let digest = DigestAlgorithm::Sha1.digest(m);
                key.sign_prehash(&digest)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_vec()
            }
            #[cfg(feature = "legacy-crypto")]
            (KeyMaterial::Dsa(key), SignatureAlgorithm::DsaSha1, SigningInput::Sha1Digest(d)) => {
                key.sign_prehash(d)
                    .map_err(|_| SigningError::BackendFailure)?
                    .to_vec()
            }
            #[cfg(feature = "pqc")]
            (KeyMaterial::Pqc(key), alg, SigningInput::Message(message))
                if key.algorithm() == alg =>
            {
                key.sign_message(message)
            }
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
    for cert in &identity.additional_certificates {
        if cert.is_empty() || cert.len() > MAX_CERTIFICATE_BYTES {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        Certificate::from_der(cert).map_err(|_| SoftwareKeyError::InvalidEncoding)?;
    }
    Ok(leaf)
}

fn decode_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, SoftwareKeyError> {
    let mut certs = Vec::new();
    let mut rest = pem.trim();
    while !rest.is_empty() {
        let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") else {
            break;
        };
        let slice = &rest[start..];
        let Some(end_marker) = slice.find("-----END CERTIFICATE-----") else {
            return Err(SoftwareKeyError::InvalidEncoding);
        };
        let end = end_marker + "-----END CERTIFICATE-----".len();
        let block = &slice[..end];
        let (label, der) = pem_rfc7468::decode_vec(block.as_bytes())
            .map_err(|_| SoftwareKeyError::InvalidEncoding)?;
        if label != "CERTIFICATE" {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        certs.push(der);
        if certs.len() > MAX_CERTIFICATES {
            return Err(SoftwareKeyError::InvalidEncoding);
        }
        rest = slice[end..].trim();
    }
    if certs.is_empty() {
        return Err(SoftwareKeyError::InvalidEncoding);
    }
    Ok(certs)
}
