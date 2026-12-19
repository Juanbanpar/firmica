//! Signing-provider contracts and owned format choices, independent of encoders,
//! key storage, and UI.
//!
//! These operations neither authorize a signature nor establish certificate trust;
//! callers must obtain consent and apply certificate policy before signing.
//! Implementations may block for native cryptography or token I/O; call them off
//! the main thread.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Crypto-agility algorithm selection and policy enforcement.
pub mod agility;
pub mod format;
pub mod limits;
/// Pure-Rust in-memory PKCS#8 software signing key (no OpenSSL required).
#[cfg(feature = "software-key")]
pub mod software_key;
/// Offline cryptographic signature checks shared by document formats.
#[cfg(feature = "verification")]
pub mod verification;

pub use agility::{CryptoAgilityPolicy, RsaPaddingPreference};

use sha2::{Digest, Sha256, Sha384, Sha512};

/// Hash algorithm paired with a [`SignatureAlgorithm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DigestAlgorithm {
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-384 (48 bytes).
    Sha384,
    /// SHA-512 (64 bytes).
    Sha512,
}

impl DigestAlgorithm {
    /// Output length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Canonical lowercase configuration identifier.
    pub const fn as_config_id(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
        }
    }

    /// Parse a canonical configuration identifier.
    pub fn from_config_id(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sha256" | "sha-256" => Some(Self::Sha256),
            "sha384" | "sha-384" => Some(Self::Sha384),
            "sha512" | "sha-512" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Hash `data` with this digest algorithm.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        self.digest_slices(&[data])
    }

    /// Hash a sequence of slices without copying them into one buffer.
    pub fn digest_slices(self, slices: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut h = Sha256::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut h = Sha384::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
            Self::Sha512 => {
                let mut h = Sha512::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
        }
    }
}

/// Supported signature algorithms; no implicit hash or RSA padding selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256 and a modulus of at least 2048 bits.
    RsaPkcs1v15Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384 and a modulus of at least 2048 bits.
    RsaPkcs1v15Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512 and a modulus of at least 2048 bits.
    RsaPkcs1v15Sha512,
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256, 32-byte salt, and a modulus of at least 2048 bits.
    RsaPssSha256,
    /// RSASSA-PSS with SHA-384, MGF1-SHA-384, 48-byte salt, and a modulus of at least 2048 bits.
    RsaPssSha384,
    /// RSASSA-PSS with SHA-512, MGF1-SHA-512, 64-byte salt, and a modulus of at least 2048 bits.
    RsaPssSha512,
    /// ECDSA on NIST P-256 with SHA-256.
    EcdsaP256Sha256,
    /// ECDSA on NIST P-384 with SHA-384.
    EcdsaP384Sha384,
    /// ECDSA on NIST P-521 with SHA-512.
    EcdsaP521Sha512,
    /// PureEdDSA on Curve25519 (RFC 8410 / RFC 8419 / RFC 9231 §2.3.11).
    Ed25519,
}

/// Wire representation of the cryptographic signature, before a format embeds it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignatureEncoding {
    /// Unsigned, big-endian RSA value, padded to the modulus length.
    RsaBigEndian,
    /// DER SEQUENCE of positive INTEGERs r and s; never PKCS#11's raw r || s.
    EcdsaDer,
    /// Fixed 64-byte raw Ed25519 signature (`R || S`, RFC 8032).
    Ed25519Raw,
}

impl SignatureAlgorithm {
    /// Every signature algorithm supported by Firmica.
    pub const ALL: &'static [Self] = &[
        Self::RsaPkcs1v15Sha256,
        Self::RsaPkcs1v15Sha384,
        Self::RsaPkcs1v15Sha512,
        Self::RsaPssSha256,
        Self::RsaPssSha384,
        Self::RsaPssSha512,
        Self::EcdsaP256Sha256,
        Self::EcdsaP384Sha384,
        Self::EcdsaP521Sha512,
        Self::Ed25519,
    ];

    /// Canonical lowercase configuration identifier.
    pub const fn as_config_id(self) -> &'static str {
        match self {
            Self::RsaPkcs1v15Sha256 => "rsa_pkcs1v15_sha256",
            Self::RsaPkcs1v15Sha384 => "rsa_pkcs1v15_sha384",
            Self::RsaPkcs1v15Sha512 => "rsa_pkcs1v15_sha512",
            Self::RsaPssSha256 => "rsa_pss_sha256",
            Self::RsaPssSha384 => "rsa_pss_sha384",
            Self::RsaPssSha512 => "rsa_pss_sha512",
            Self::EcdsaP256Sha256 => "ecdsa_p256_sha256",
            Self::EcdsaP384Sha384 => "ecdsa_p384_sha384",
            Self::EcdsaP521Sha512 => "ecdsa_p521_sha512",
            Self::Ed25519 => "ed25519",
        }
    }

    /// Parse a canonical configuration identifier.
    pub fn from_config_id(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rsa_pkcs1v15_sha256" => Some(Self::RsaPkcs1v15Sha256),
            "rsa_pkcs1v15_sha384" => Some(Self::RsaPkcs1v15Sha384),
            "rsa_pkcs1v15_sha512" => Some(Self::RsaPkcs1v15Sha512),
            "rsa_pss_sha256" => Some(Self::RsaPssSha256),
            "rsa_pss_sha384" => Some(Self::RsaPssSha384),
            "rsa_pss_sha512" => Some(Self::RsaPssSha512),
            "ecdsa_p256_sha256" => Some(Self::EcdsaP256Sha256),
            "ecdsa_p384_sha384" => Some(Self::EcdsaP384Sha384),
            "ecdsa_p521_sha512" => Some(Self::EcdsaP521Sha512),
            "ed25519" => Some(Self::Ed25519),
            _ => None,
        }
    }

    /// Digest algorithm paired with this signature algorithm.
    ///
    /// For [`Self::Ed25519`], returns [`DigestAlgorithm::Sha512`] as required by
    /// RFC 8419 §3.1 for CMS `SignedData` (`signedAttrs`) and XMLDSig references.
    pub const fn digest(self) -> DigestAlgorithm {
        match self {
            Self::RsaPkcs1v15Sha256 | Self::RsaPssSha256 | Self::EcdsaP256Sha256 => {
                DigestAlgorithm::Sha256
            }
            Self::RsaPkcs1v15Sha384 | Self::RsaPssSha384 | Self::EcdsaP384Sha384 => {
                DigestAlgorithm::Sha384
            }
            Self::RsaPkcs1v15Sha512
            | Self::RsaPssSha512
            | Self::EcdsaP521Sha512
            | Self::Ed25519 => DigestAlgorithm::Sha512,
        }
    }

    /// Required output encoding for this algorithm.
    pub const fn encoding(self) -> SignatureEncoding {
        match self {
            Self::RsaPkcs1v15Sha256
            | Self::RsaPkcs1v15Sha384
            | Self::RsaPkcs1v15Sha512
            | Self::RsaPssSha256
            | Self::RsaPssSha384
            | Self::RsaPssSha512 => SignatureEncoding::RsaBigEndian,
            Self::EcdsaP256Sha256 | Self::EcdsaP384Sha384 | Self::EcdsaP521Sha512 => {
                SignatureEncoding::EcdsaDer
            }
            Self::Ed25519 => SignatureEncoding::Ed25519Raw,
        }
    }

    /// Whether this algorithm uses RSA (either PKCS#1 v1.5 or RSASSA-PSS).
    pub const fn is_rsa(self) -> bool {
        matches!(self.encoding(), SignatureEncoding::RsaBigEndian)
    }

    /// Whether this algorithm uses RSASSA-PSS padding.
    pub const fn is_rsa_pss(self) -> bool {
        matches!(
            self,
            Self::RsaPssSha256 | Self::RsaPssSha384 | Self::RsaPssSha512
        )
    }

    /// Whether this algorithm is PureEd25519 (signs raw message bytes directly).
    pub const fn is_ed25519(self) -> bool {
        matches!(self, Self::Ed25519)
    }

    /// Coordinate byte width (`r` and `s` each) for ECDSA algorithms, or `None` for RSA/Ed25519.
    pub const fn ecdsa_coord_len(self) -> Option<usize> {
        match self {
            Self::EcdsaP256Sha256 => Some(32),
            Self::EcdsaP384Sha384 => Some(48),
            Self::EcdsaP521Sha512 => Some(66),
            Self::RsaPkcs1v15Sha256
            | Self::RsaPkcs1v15Sha384
            | Self::RsaPkcs1v15Sha512
            | Self::RsaPssSha256
            | Self::RsaPssSha384
            | Self::RsaPssSha512
            | Self::Ed25519 => None,
        }
    }

    /// Precomputed digest input kind matching this algorithm's hash.
    pub const fn digest_input_kind(self) -> InputKind {
        match self.digest() {
            DigestAlgorithm::Sha256 => InputKind::Sha256Digest,
            DigestAlgorithm::Sha384 => InputKind::Sha384Digest,
            DigestAlgorithm::Sha512 => InputKind::Sha512Digest,
        }
    }

    /// RSA PKCS#1 v1.5-only subset for backends without RSASSA-PSS support.
    pub const fn supported_rsa_pkcs1v15_only() -> &'static [Self] {
        &[
            Self::RsaPkcs1v15Sha256,
            Self::RsaPkcs1v15Sha384,
            Self::RsaPkcs1v15Sha512,
        ]
    }

    /// All signature algorithms usable with a key whose default profile is `self`.
    ///
    /// RSA keys (≥ 2048 bits) support PKCS#1 v1.5 and RSASSA-PSS with SHA-256,
    /// SHA-384, and SHA-512; ECDSA keys are paired with their curve's matching digest.
    pub const fn supported_for_key(self) -> &'static [Self] {
        match self {
            Self::RsaPkcs1v15Sha256
            | Self::RsaPkcs1v15Sha384
            | Self::RsaPkcs1v15Sha512
            | Self::RsaPssSha256
            | Self::RsaPssSha384
            | Self::RsaPssSha512 => &[
                Self::RsaPkcs1v15Sha256,
                Self::RsaPkcs1v15Sha384,
                Self::RsaPkcs1v15Sha512,
                Self::RsaPssSha256,
                Self::RsaPssSha384,
                Self::RsaPssSha512,
            ],
            Self::EcdsaP256Sha256 => &[Self::EcdsaP256Sha256],
            Self::EcdsaP384Sha384 => &[Self::EcdsaP384Sha384],
            Self::EcdsaP521Sha512 => &[Self::EcdsaP521Sha512],
            Self::Ed25519 => &[Self::Ed25519],
        }
    }

    /// Whether a key with default profile `self` can perform `other`.
    pub fn compatible_with(self, other: Self) -> bool {
        self.supported_for_key().contains(&other)
    }
}

/// Distinguishes hashing by the provider from signing an already computed hash.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InputKind {
    /// Hash the supplied message exactly once with the algorithm's digest.
    Message,
    /// Sign an existing 32-byte SHA-256 digest without hashing it again.
    Sha256Digest,
    /// Sign an existing 48-byte SHA-384 digest without hashing it again.
    Sha384Digest,
    /// Sign an existing 64-byte SHA-512 digest without hashing it again.
    Sha512Digest,
}

impl InputKind {
    /// Sign a message using the chosen input kind. Digest mode hashes the
    /// message here. Message mode leaves hashing to the provider.
    ///
    /// # Errors
    /// Returns [`SigningError::UnsupportedOperation`] if a digest input kind does
    /// not match `algorithm`, or propagates the provider's error.
    pub fn sign_message(
        self,
        key: &mut dyn SigningKey,
        algorithm: SignatureAlgorithm,
        message: &[u8],
    ) -> Result<Signature, SigningError> {
        match self {
            Self::Message => key.sign(algorithm, SigningInput::Message(message)),
            _ if algorithm.is_ed25519() => Err(SigningError::UnsupportedOperation),
            Self::Sha256Digest if algorithm.digest() == DigestAlgorithm::Sha256 => {
                let digest: [u8; 32] = Sha256::digest(message).into();
                key.sign(algorithm, SigningInput::Sha256Digest(&digest))
            }
            Self::Sha384Digest if algorithm.digest() == DigestAlgorithm::Sha384 => {
                let digest: [u8; 48] = Sha384::digest(message).into();
                key.sign(algorithm, SigningInput::Sha384Digest(&digest))
            }
            Self::Sha512Digest if algorithm.digest() == DigestAlgorithm::Sha512 => {
                let digest: [u8; 64] = Sha512::digest(message).into();
                key.sign(algorithm, SigningInput::Sha512Digest(&digest))
            }
            _ => Err(SigningError::UnsupportedOperation),
        }
    }
}

/// Borrowed signing input. Deliberately has no `Debug` implementation.
#[derive(Clone, Copy)]
pub enum SigningInput<'a> {
    /// Message bytes; the provider computes the algorithm's digest.
    Message(&'a [u8]),
    /// A SHA-256 digest, with its size enforced by the type system.
    Sha256Digest(&'a [u8; 32]),
    /// A SHA-384 digest, with its size enforced by the type system.
    Sha384Digest(&'a [u8; 48]),
    /// A SHA-512 digest, with its size enforced by the type system.
    Sha512Digest(&'a [u8; 64]),
}

impl<'a> SigningInput<'a> {
    /// Build a typed digest input matching `algorithm` from raw digest bytes.
    ///
    /// # Errors
    /// Returns [`SigningError::UnsupportedOperation`] when `digest` does not
    /// have the byte length required by `algorithm`.
    pub fn from_digest(
        algorithm: SignatureAlgorithm,
        digest: &'a [u8],
    ) -> Result<Self, SigningError> {
        match algorithm.digest() {
            DigestAlgorithm::Sha256 => digest.try_into().map(Self::Sha256Digest),
            DigestAlgorithm::Sha384 => digest.try_into().map(Self::Sha384Digest),
            DigestAlgorithm::Sha512 => digest.try_into().map(Self::Sha512Digest),
        }
        .map_err(|_| SigningError::UnsupportedOperation)
    }

    /// Whether the provider must hash this input.
    pub const fn kind(self) -> InputKind {
        match self {
            Self::Message(_) => InputKind::Message,
            Self::Sha256Digest(_) => InputKind::Sha256Digest,
            Self::Sha384Digest(_) => InputKind::Sha384Digest,
            Self::Sha512Digest(_) => InputKind::Sha512Digest,
        }
    }

    /// Hash a message with `algorithm`'s digest or return the matching precomputed digest.
    ///
    /// # Errors
    /// Returns [`SigningError::UnsupportedOperation`] when a precomputed digest
    /// does not match `algorithm`.
    pub fn digest_for(self, algorithm: SignatureAlgorithm) -> Result<Vec<u8>, SigningError> {
        match (self, algorithm.digest()) {
            (Self::Message(message), digest) => Ok(digest.digest(message)),
            (Self::Sha256Digest(digest), DigestAlgorithm::Sha256) => Ok(digest.to_vec()),
            (Self::Sha384Digest(digest), DigestAlgorithm::Sha384) => Ok(digest.to_vec()),
            (Self::Sha512Digest(digest), DigestAlgorithm::Sha512) => Ok(digest.to_vec()),
            _ => Err(SigningError::UnsupportedOperation),
        }
    }
}

/// One operation advertised by a key. Token policy can still deny it at execution time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SigningCapability {
    /// Hash, key type and padding/curve requirements.
    pub algorithm: SignatureAlgorithm,
    /// Message or precomputed digest operation.
    pub input: InputKind,
}

impl SigningCapability {
    /// Both message and precomputed digest capabilities for `algorithm`.
    pub const fn both_inputs(algorithm: SignatureAlgorithm) -> [Self; 2] {
        [
            Self {
                algorithm,
                input: InputKind::Message,
            },
            Self {
                algorithm,
                input: algorithm.digest_input_kind(),
            },
        ]
    }

    /// All message and digest capabilities for an explicit slice of algorithms.
    ///
    /// PureEd25519 advertises message-only input (RFC 8032 / RFC 8419).
    pub fn for_key_algorithms(algorithms: &[SignatureAlgorithm]) -> Vec<Self> {
        let mut out = Vec::with_capacity(algorithms.len() * 2);
        for &algorithm in algorithms {
            if algorithm.is_ed25519() {
                out.push(Self {
                    algorithm,
                    input: InputKind::Message,
                });
            } else {
                out.extend(Self::both_inputs(algorithm));
            }
        }
        out
    }

    /// All message and digest capabilities for a key whose default profile is `default`.
    pub fn for_key(default: SignatureAlgorithm) -> Vec<Self> {
        Self::for_key_algorithms(default.supported_for_key())
    }

    /// Message-only capabilities for an explicit slice of algorithms.
    pub fn message_only_for_key_algorithms(algorithms: &[SignatureAlgorithm]) -> Vec<Self> {
        algorithms
            .iter()
            .map(|&algorithm| Self {
                algorithm,
                input: InputKind::Message,
            })
            .collect()
    }

    /// Message-only capabilities for a key whose default profile is `default`.
    pub fn message_only_for_key(default: SignatureAlgorithm) -> Vec<Self> {
        Self::message_only_for_key_algorithms(default.supported_for_key())
    }

    /// Select an advertised input for a message, preferring provider-side hashing.
    pub fn preferred_input(
        capabilities: &[Self],
        algorithm: SignatureAlgorithm,
    ) -> Option<InputKind> {
        if algorithm.is_ed25519() {
            return capabilities
                .contains(&Self {
                    algorithm,
                    input: InputKind::Message,
                })
                .then_some(InputKind::Message);
        }
        [InputKind::Message, algorithm.digest_input_kind()]
            .into_iter()
            .find(|&input| capabilities.contains(&Self { algorithm, input }))
    }
}

/// Leaf certificate and additional certificates supplied by a provider.
///
/// Additional certificates are an unordered, untrusted collection, not a validated
/// chain. No private-key material or authentication secrets belong in this value.
#[derive(Clone, Eq, PartialEq)]
pub struct CertificateIdentity {
    /// DER-encoded leaf X.509 certificate.
    pub certificate_der: Vec<u8>,
    /// Other DER-encoded X.509 certificates, without trust or ordering guarantees.
    pub additional_certificates: Vec<Vec<u8>>,
}

impl CertificateIdentity {
    /// Check the shared certificate count and size limits. Each supplied
    /// certificate still needs validation at its point of use.
    pub fn within_limits(&self) -> bool {
        self.additional_certificates.len() < limits::MAX_CERTIFICATES
            && std::iter::once(&self.certificate_der)
                .chain(&self.additional_certificates)
                .all(|der| der.len() <= limits::MAX_CERTIFICATE_BYTES)
    }
}

/// Compute the SHA-256 fingerprint of the supplied DER certificate bytes.
pub fn certificate_fingerprint(der: &[u8]) -> [u8; 32] {
    Sha256::digest(der).into()
}

/// Signature bytes with their algorithm and therefore their required encoding.
/// No document, certificate chain or trust decision is encoded here.
pub struct Signature {
    /// Algorithm used to generate the signature.
    pub algorithm: SignatureAlgorithm,
    /// Value in the encoding returned by [`SignatureAlgorithm::encoding`].
    pub value: Vec<u8>,
}

/// Static errors that do not disclose message bytes, passwords, PINs or native stacks.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SigningError {
    /// The key does not advertise this exact algorithm/input combination.
    #[error("the key does not support this signing operation")]
    UnsupportedOperation,
    /// A native operation failed, including token removal or missing authentication.
    #[error("the signing backend failed")]
    BackendFailure,
    /// Output failed verification against the selected certificate.
    #[error("the signature does not match the selected certificate")]
    InvalidSignature,
}

/// Access to a signing key, including a non-exportable key in a native provider.
///
/// There is deliberately no private-key export operation. The mutable receiver
/// serializes operations on a handle. Providers must verify successful output against
/// the selected leaf certificate before returning it. Authentication and native-session
/// cleanup are separate lifecycle responsibilities documented by each provider.
pub trait SigningKey {
    /// Selected leaf and additional certificates.
    fn identity(&self) -> &CertificateIdentity;

    /// Supported algorithm/input pairs, without a promise of token availability.
    fn capabilities(&self) -> &[SigningCapability];

    /// Perform exactly one operation, returning a verified cryptographic signature.
    ///
    /// # Errors
    /// Returns [`SigningError::UnsupportedOperation`] before invoking the key when the
    /// pair is unsupported. Other failures must not return partially produced output.
    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError>;
}
