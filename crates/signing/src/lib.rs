//! Signing-provider contracts and owned format choices, independent of encoders,
//! key storage, and UI.
//!
//! These operations neither authorize a signature nor establish certificate trust;
//! callers must obtain consent and apply certificate policy before signing.
//! Implementations may block for native cryptography or token I/O; call them off
//! the main thread.
//!
//! # Example
//! ```
//! use firmica_signing::{DigestAlgorithm, SignatureAlgorithm};
//!
//! let digest = DigestAlgorithm::Sha256.digest(b"hello firmica");
//! assert_eq!(digest.len(), 32);
//! assert_eq!(SignatureAlgorithm::EcdsaP256Sha256.digest(), DigestAlgorithm::Sha256);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Crypto-agility algorithm selection and policy enforcement.
pub mod agility;
#[cfg(all(feature = "verify-core", feature = "brainpool"))]
mod brainpool512;
/// Pure-Rust ECDSA fixed-width (`r || s`) ↔ ASN.1 DER signature encoding conversions.
pub mod ecdsa_encoding;
pub mod format;
pub mod limits;
/// Pure-Rust RFC 7292 PKCS#12 (`.p12` / `.pfx`) container reader (WASM-compatible, no OpenSSL).
#[cfg(feature = "pkcs12")]
pub mod pkcs12;
/// Shared normalized `[0, 1]` PDF placement geometry and page-range parsing.
pub mod placement;
/// NIST FIPS 204 (ML-DSA) and FIPS 205 (SLH-DSA) OIDs and post-quantum primitives.
#[cfg(any(feature = "verify-core", feature = "software-key-core"))]
pub mod pqc;
/// Pure-Rust in-memory PKCS#8 software signing key (no OpenSSL required).
#[cfg(feature = "software-key-core")]
pub mod software_key;
/// Offline cryptographic signature checks shared by document formats.
#[cfg(feature = "verify-core")]
pub mod verification;

pub use agility::{CryptoAgilityPolicy, RsaPaddingPreference};

use ripemd::Ripemd160;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};

/// Output of a single-pass multi-algorithm streaming digest via
/// [`DigestAlgorithm::digest_reader_multi`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamDigests {
    /// Computed `(algorithm, digest_bytes)` pairs in the requested order.
    pub digests: Vec<(DigestAlgorithm, Vec<u8>)>,
    /// Total number of bytes read from the stream.
    pub bytes_read: u64,
}

impl StreamDigests {
    /// Look up the computed digest bytes for `algorithm`, if present.
    pub fn get(&self, algorithm: DigestAlgorithm) -> Option<&[u8]> {
        self.digests
            .iter()
            .find(|(alg, _)| *alg == algorithm)
            .map(|(_, digest)| digest.as_slice())
    }
}

/// Hash algorithm paired with a [`SignatureAlgorithm`] or digest reference.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum DigestAlgorithm {
    /// Legacy SHA-1 (20 bytes; verification and explicit opt-in legacy creation only).
    Sha1,
    /// Legacy SHA-224 (28 bytes; verification and explicit opt-in legacy creation only).
    Sha224,
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-384 (48 bytes).
    Sha384,
    /// SHA-512 (64 bytes).
    Sha512,
    /// Legacy SHA3-224 (28 bytes; verification and explicit opt-in legacy creation only).
    Sha3_224,
    /// SHA3-256 (32 bytes, FIPS 202 / ETSI TS 119 312).
    Sha3_256,
    /// SHA3-384 (48 bytes, FIPS 202 / ETSI TS 119 312).
    Sha3_384,
    /// SHA3-512 (64 bytes, FIPS 202 / ETSI TS 119 312).
    Sha3_512,
    /// SHAKE256 with 512-bit (64-byte) output (RFC 8419 §3.1 for Ed448 in CMS / ETSI TS 119 312).
    Shake256,
    /// Legacy RIPEMD-160 (20 bytes; verification and explicit opt-in legacy creation only).
    Ripemd160,
}

impl DigestAlgorithm {
    /// Output length in bytes.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Ripemd160 => 20,
            Self::Sha224 | Self::Sha3_224 => 28,
            Self::Sha256 | Self::Sha3_256 => 32,
            Self::Sha384 | Self::Sha3_384 => 48,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 64,
        }
    }

    /// Whether this digest algorithm is deprecated/legacy under ETSI TS 119 312.
    pub const fn is_legacy(self) -> bool {
        matches!(
            self,
            Self::Sha1 | Self::Sha224 | Self::Sha3_224 | Self::Ripemd160
        )
    }

    /// Canonical lowercase configuration identifier.
    pub const fn as_config_id(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha224 => "sha224",
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
            Self::Sha512 => "sha512",
            Self::Sha3_224 => "sha3_224",
            Self::Sha3_256 => "sha3_256",
            Self::Sha3_384 => "sha3_384",
            Self::Sha3_512 => "sha3_512",
            Self::Shake256 => "shake256",
            Self::Ripemd160 => "ripemd160",
        }
    }

    /// Parse a canonical configuration identifier.
    pub fn from_config_id(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "sha1" | "sha-1" => Some(Self::Sha1),
            "sha224" | "sha-224" => Some(Self::Sha224),
            "sha256" | "sha-256" => Some(Self::Sha256),
            "sha384" | "sha-384" => Some(Self::Sha384),
            "sha512" | "sha-512" => Some(Self::Sha512),
            "sha3_224" | "sha3-224" => Some(Self::Sha3_224),
            "sha3_256" | "sha3-256" => Some(Self::Sha3_256),
            "sha3_384" | "sha3-384" => Some(Self::Sha3_384),
            "sha3_512" | "sha3-512" => Some(Self::Sha3_512),
            "shake256" | "shake-256" => Some(Self::Shake256),
            "ripemd160" | "ripemd-160" => Some(Self::Ripemd160),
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
            Self::Sha1 => {
                let mut h = Sha1::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
            Self::Sha224 => {
                let mut h = Sha224::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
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
            Self::Sha3_224 => {
                let mut h = Sha3_224::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
            Self::Sha3_256 => {
                let mut h = Sha3_256::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
            Self::Sha3_384 => {
                let mut h = Sha3_384::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
            Self::Sha3_512 => {
                let mut h = Sha3_512::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
            Self::Shake256 => {
                use shake::{ExtendableOutput, Update, XofReader};
                let mut h = shake::Shake256::default();
                for slice in slices {
                    h.update(slice);
                }
                let mut out = vec![0u8; 64];
                h.finalize_xof().read(&mut out);
                out
            }
            Self::Ripemd160 => {
                let mut h = Ripemd160::new();
                for slice in slices {
                    h.update(slice);
                }
                h.finalize().to_vec()
            }
        }
    }

    /// Stream-hash bytes from `reader` in fixed 64 KiB chunks simultaneously across
    /// one or more digest algorithms in a single O(1)-memory pass.
    ///
    /// When `max_bytes` is `Some(limit)`, returns [`std::io::ErrorKind::InvalidData`]
    /// if the stream yields more than `limit` bytes.
    pub fn digest_reader_multi<R: std::io::Read>(
        algorithms: &[Self],
        reader: &mut R,
        max_bytes: Option<u64>,
    ) -> std::io::Result<StreamDigests> {
        enum ActiveHasher {
            Sha1(Sha1),
            Sha224(Sha224),
            Sha256(Sha256),
            Sha384(Sha384),
            Sha512(Sha512),
            Sha3_224(Sha3_224),
            Sha3_256(Sha3_256),
            Sha3_384(Sha3_384),
            Sha3_512(Sha3_512),
            Shake256(shake::Shake256),
            Ripemd160(Ripemd160),
        }

        let mut active: Vec<(Self, ActiveHasher)> = algorithms
            .iter()
            .copied()
            .map(|alg| {
                let h = match alg {
                    Self::Sha1 => ActiveHasher::Sha1(Sha1::new()),
                    Self::Sha224 => ActiveHasher::Sha224(Sha224::new()),
                    Self::Sha256 => ActiveHasher::Sha256(Sha256::new()),
                    Self::Sha384 => ActiveHasher::Sha384(Sha384::new()),
                    Self::Sha512 => ActiveHasher::Sha512(Sha512::new()),
                    Self::Sha3_224 => ActiveHasher::Sha3_224(Sha3_224::new()),
                    Self::Sha3_256 => ActiveHasher::Sha3_256(Sha3_256::new()),
                    Self::Sha3_384 => ActiveHasher::Sha3_384(Sha3_384::new()),
                    Self::Sha3_512 => ActiveHasher::Sha3_512(Sha3_512::new()),
                    Self::Shake256 => ActiveHasher::Shake256(shake::Shake256::default()),
                    Self::Ripemd160 => ActiveHasher::Ripemd160(Ripemd160::new()),
                };
                (alg, h)
            })
            .collect();

        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if let Some(limit) = max_bytes {
                if total > limit {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "input stream exceeded maximum byte bound",
                    ));
                }
            }
            let chunk = &buf[..n];
            for (_, h) in &mut active {
                match h {
                    ActiveHasher::Sha1(x) => x.update(chunk),
                    ActiveHasher::Sha224(x) => x.update(chunk),
                    ActiveHasher::Sha256(x) => x.update(chunk),
                    ActiveHasher::Sha384(x) => x.update(chunk),
                    ActiveHasher::Sha512(x) => x.update(chunk),
                    ActiveHasher::Sha3_224(x) => x.update(chunk),
                    ActiveHasher::Sha3_256(x) => x.update(chunk),
                    ActiveHasher::Sha3_384(x) => x.update(chunk),
                    ActiveHasher::Sha3_512(x) => x.update(chunk),
                    ActiveHasher::Shake256(x) => {
                        use shake::Update;
                        x.update(chunk);
                    }
                    ActiveHasher::Ripemd160(x) => x.update(chunk),
                }
            }
        }
        let digests = active
            .into_iter()
            .map(|(alg, h)| {
                let d = match h {
                    ActiveHasher::Sha1(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha224(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha256(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha384(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha512(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha3_224(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha3_256(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha3_384(x) => x.finalize().to_vec(),
                    ActiveHasher::Sha3_512(x) => x.finalize().to_vec(),
                    ActiveHasher::Shake256(x) => {
                        use shake::{ExtendableOutput, XofReader};
                        let mut out = vec![0u8; 64];
                        x.finalize_xof().read(&mut out);
                        out
                    }
                    ActiveHasher::Ripemd160(x) => x.finalize().to_vec(),
                };
                (alg, d)
            })
            .collect();
        Ok(StreamDigests {
            digests,
            bytes_read: total,
        })
    }

    /// Stream-hash bytes from `reader` in fixed 64 KiB chunks without loading the
    /// full input into memory, returning `(digest_bytes, total_bytes_read)`.
    ///
    /// When `max_bytes` is `Some(limit)`, returns [`std::io::ErrorKind::InvalidData`]
    /// if the stream yields more than `limit` bytes.
    pub fn digest_reader<R: std::io::Read>(
        self,
        reader: &mut R,
        max_bytes: Option<u64>,
    ) -> std::io::Result<(Vec<u8>, u64)> {
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        macro_rules! stream_hasher {
            ($h:expr) => {{
                let mut hasher = $h;
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if let Some(limit) = max_bytes {
                        if total > limit {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "input stream exceeded maximum byte bound",
                            ));
                        }
                    }
                    hasher.update(&buf[..n]);
                }
                Ok((hasher.finalize().to_vec(), total))
            }};
        }
        match self {
            Self::Sha1 => stream_hasher!(Sha1::new()),
            Self::Sha224 => stream_hasher!(Sha224::new()),
            Self::Sha256 => stream_hasher!(Sha256::new()),
            Self::Sha384 => stream_hasher!(Sha384::new()),
            Self::Sha512 => stream_hasher!(Sha512::new()),
            Self::Sha3_224 => stream_hasher!(Sha3_224::new()),
            Self::Sha3_256 => stream_hasher!(Sha3_256::new()),
            Self::Sha3_384 => stream_hasher!(Sha3_384::new()),
            Self::Sha3_512 => stream_hasher!(Sha3_512::new()),
            Self::Shake256 => {
                use shake::{ExtendableOutput, Update, XofReader};
                let mut hasher = shake::Shake256::default();
                loop {
                    let n = reader.read(&mut buf)?;
                    if n == 0 {
                        break;
                    }
                    total = total.saturating_add(n as u64);
                    if let Some(limit) = max_bytes {
                        if total > limit {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "input stream exceeded maximum byte bound",
                            ));
                        }
                    }
                    hasher.update(&buf[..n]);
                }
                let mut out = vec![0u8; 64];
                hasher.finalize_xof().read(&mut out);
                Ok((out, total))
            }
            Self::Ripemd160 => stream_hasher!(Ripemd160::new()),
        }
    }
}

/// Supported signature algorithms; no implicit hash or RSA padding selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SignatureAlgorithm {
    /// Legacy RSASSA-PKCS1-v1_5 with SHA-1 (verification & explicit opt-in legacy creation only).
    RsaPkcs1v15Sha1,
    /// RSASSA-PKCS1-v1_5 with SHA-256 and a modulus of at least 2048 bits.
    RsaPkcs1v15Sha256,
    /// RSASSA-PKCS1-v1_5 with SHA-384 and a modulus of at least 2048 bits.
    RsaPkcs1v15Sha384,
    /// RSASSA-PKCS1-v1_5 with SHA-512 and a modulus of at least 2048 bits.
    RsaPkcs1v15Sha512,
    /// RSASSA-PKCS1-v1_5 with SHA3-256 (NIST FIPS 202 / ETSI TS 119 312).
    RsaPkcs1v15Sha3_256,
    /// RSASSA-PKCS1-v1_5 with SHA3-384 (NIST FIPS 202 / ETSI TS 119 312).
    RsaPkcs1v15Sha3_384,
    /// RSASSA-PKCS1-v1_5 with SHA3-512 (NIST FIPS 202 / ETSI TS 119 312).
    RsaPkcs1v15Sha3_512,
    /// RSASSA-PSS with SHA-256, MGF1-SHA-256, 32-byte salt, and a modulus of at least 2048 bits.
    RsaPssSha256,
    /// RSASSA-PSS with SHA-384, MGF1-SHA-384, 48-byte salt, and a modulus of at least 2048 bits.
    RsaPssSha384,
    /// RSASSA-PSS with SHA-512, MGF1-SHA-512, 64-byte salt, and a modulus of at least 2048 bits.
    RsaPssSha512,
    /// RSASSA-PSS with SHA3-256, MGF1-SHA3-256, and 32-byte salt (RFC 8702 / ETSI TS 119 312).
    RsaPssSha3_256,
    /// RSASSA-PSS with SHA3-384, MGF1-SHA3-384, and 48-byte salt (RFC 8702 / ETSI TS 119 312).
    RsaPssSha3_384,
    /// RSASSA-PSS with SHA3-512, MGF1-SHA3-512, and 64-byte salt (RFC 8702 / ETSI TS 119 312).
    RsaPssSha3_512,
    /// Legacy ECDSA on NIST P-256 with SHA-1 (verification & explicit opt-in legacy creation only).
    EcdsaP256Sha1,
    /// ECDSA on NIST P-256 with SHA-256.
    EcdsaP256Sha256,
    /// ECDSA on NIST P-384 with SHA-384.
    EcdsaP384Sha384,
    /// ECDSA on NIST P-521 with SHA-512.
    EcdsaP521Sha512,
    /// ECDSA on NIST P-256 with SHA3-256.
    EcdsaP256Sha3_256,
    /// ECDSA on NIST P-384 with SHA3-384.
    EcdsaP384Sha3_384,
    /// ECDSA on NIST P-521 with SHA3-512.
    EcdsaP521Sha3_512,
    /// ECDSA on Brainpool P-256r1 (RFC 5639) with SHA-256.
    EcdsaBrainpoolP256r1Sha256,
    /// ECDSA on Brainpool P-384r1 (RFC 5639) with SHA-384.
    EcdsaBrainpoolP384r1Sha384,
    /// ECDSA on Brainpool P-512r1 (RFC 5639) with SHA-512.
    EcdsaBrainpoolP512r1Sha512,
    /// PureEdDSA on Curve25519 (RFC 8410 / RFC 8419 / RFC 9231 §2.3.11).
    Ed25519,
    /// PureEdDSA on Curve448 (RFC 8410 / RFC 8419 / RFC 9231 §2.3.11).
    Ed448,
    /// Legacy FIPS 186-4 DSA with SHA-1 (verification & explicit opt-in legacy creation only).
    DsaSha1,
    /// Legacy FIPS 186-4 DSA with SHA-256 (verification & explicit opt-in legacy creation only).
    DsaSha256,
    /// Post-quantum FIPS 204 ML-DSA-44 (Category 2, RFC 9881 / RFC 9882 / RFC 9964).
    MlDsa44,
    /// Post-quantum FIPS 204 ML-DSA-65 (Category 3, RFC 9881 / RFC 9882 / RFC 9964).
    MlDsa65,
    /// Post-quantum FIPS 204 ML-DSA-87 (Category 5, RFC 9881 / RFC 9882 / RFC 9964).
    MlDsa87,
    /// Post-quantum FIPS 205 SLH-DSA-SHA2-128s (Category 1 small, RFC 9909).
    SlhDsaSha2_128s,
    /// Post-quantum FIPS 205 SLH-DSA-SHA2-128f (Category 1 fast, RFC 9909).
    SlhDsaSha2_128f,
    /// Post-quantum FIPS 205 SLH-DSA-SHA2-192s (Category 3 small, RFC 9909).
    SlhDsaSha2_192s,
    /// Post-quantum FIPS 205 SLH-DSA-SHA2-192f (Category 3 fast, RFC 9909).
    SlhDsaSha2_192f,
    /// Post-quantum FIPS 205 SLH-DSA-SHA2-256s (Category 5 small, RFC 9909).
    SlhDsaSha2_256s,
    /// Post-quantum FIPS 205 SLH-DSA-SHA2-256f (Category 5 fast, RFC 9909).
    SlhDsaSha2_256f,
    /// Post-quantum FIPS 205 SLH-DSA-SHAKE-128s (Category 1 small, RFC 9909).
    SlhDsaShake128s,
    /// Post-quantum FIPS 205 SLH-DSA-SHAKE-128f (Category 1 fast, RFC 9909).
    SlhDsaShake128f,
    /// Post-quantum FIPS 205 SLH-DSA-SHAKE-192s (Category 3 small, RFC 9909).
    SlhDsaShake192s,
    /// Post-quantum FIPS 205 SLH-DSA-SHAKE-192f (Category 3 fast, RFC 9909).
    SlhDsaShake192f,
    /// Post-quantum FIPS 205 SLH-DSA-SHAKE-256s (Category 5 small, RFC 9909).
    SlhDsaShake256s,
    /// Post-quantum FIPS 205 SLH-DSA-SHAKE-256f (Category 5 fast, RFC 9909).
    SlhDsaShake256f,
}

/// Wire representation of the cryptographic signature, before a format embeds it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum SignatureEncoding {
    /// Unsigned, big-endian RSA value, padded to the modulus length.
    RsaBigEndian,
    /// DER SEQUENCE of positive INTEGERs r and s; never PKCS#11's raw r || s.
    EcdsaDer,
    /// Fixed 64-byte raw Ed25519 signature (`R || S`, RFC 8032).
    Ed25519Raw,
    /// Fixed 114-byte raw Ed448 signature (`R || S`, RFC 8032).
    Ed448Raw,
    /// DER SEQUENCE of positive INTEGERs r and s for FIPS 186-4 DSA.
    DsaDer,
    /// Fixed-length raw post-quantum signature bytes (FIPS 204 ML-DSA / FIPS 205 SLH-DSA).
    PqcRaw,
}

impl SignatureAlgorithm {
    /// Every modern (non-legacy) signature algorithm supported by Firmica.
    pub const ALL: &'static [Self] = &[
        Self::RsaPkcs1v15Sha256,
        Self::RsaPkcs1v15Sha384,
        Self::RsaPkcs1v15Sha512,
        Self::RsaPkcs1v15Sha3_256,
        Self::RsaPkcs1v15Sha3_384,
        Self::RsaPkcs1v15Sha3_512,
        Self::RsaPssSha256,
        Self::RsaPssSha384,
        Self::RsaPssSha512,
        Self::RsaPssSha3_256,
        Self::RsaPssSha3_384,
        Self::RsaPssSha3_512,
        Self::EcdsaP256Sha256,
        Self::EcdsaP384Sha384,
        Self::EcdsaP521Sha512,
        Self::EcdsaP256Sha3_256,
        Self::EcdsaP384Sha3_384,
        Self::EcdsaP521Sha3_512,
        Self::EcdsaBrainpoolP256r1Sha256,
        Self::EcdsaBrainpoolP384r1Sha384,
        Self::EcdsaBrainpoolP512r1Sha512,
        Self::Ed25519,
        Self::Ed448,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::SlhDsaSha2_128s,
        Self::SlhDsaSha2_128f,
        Self::SlhDsaSha2_192s,
        Self::SlhDsaSha2_192f,
        Self::SlhDsaSha2_256s,
        Self::SlhDsaSha2_256f,
        Self::SlhDsaShake128s,
        Self::SlhDsaShake128f,
        Self::SlhDsaShake192s,
        Self::SlhDsaShake192f,
        Self::SlhDsaShake256s,
        Self::SlhDsaShake256f,
    ];

    /// Every signature algorithm including deprecated/legacy opt-in algorithms.
    pub const ALL_INCLUDING_LEGACY: &'static [Self] = &[
        Self::RsaPkcs1v15Sha1,
        Self::RsaPkcs1v15Sha256,
        Self::RsaPkcs1v15Sha384,
        Self::RsaPkcs1v15Sha512,
        Self::RsaPkcs1v15Sha3_256,
        Self::RsaPkcs1v15Sha3_384,
        Self::RsaPkcs1v15Sha3_512,
        Self::RsaPssSha256,
        Self::RsaPssSha384,
        Self::RsaPssSha512,
        Self::RsaPssSha3_256,
        Self::RsaPssSha3_384,
        Self::RsaPssSha3_512,
        Self::EcdsaP256Sha1,
        Self::EcdsaP256Sha256,
        Self::EcdsaP384Sha384,
        Self::EcdsaP521Sha512,
        Self::EcdsaP256Sha3_256,
        Self::EcdsaP384Sha3_384,
        Self::EcdsaP521Sha3_512,
        Self::EcdsaBrainpoolP256r1Sha256,
        Self::EcdsaBrainpoolP384r1Sha384,
        Self::EcdsaBrainpoolP512r1Sha512,
        Self::Ed25519,
        Self::Ed448,
        Self::DsaSha1,
        Self::DsaSha256,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
        Self::SlhDsaSha2_128s,
        Self::SlhDsaSha2_128f,
        Self::SlhDsaSha2_192s,
        Self::SlhDsaSha2_192f,
        Self::SlhDsaSha2_256s,
        Self::SlhDsaSha2_256f,
        Self::SlhDsaShake128s,
        Self::SlhDsaShake128f,
        Self::SlhDsaShake192s,
        Self::SlhDsaShake192f,
        Self::SlhDsaShake256s,
        Self::SlhDsaShake256f,
    ];

    /// Whether this signature algorithm is deprecated/legacy under ETSI TS 119 312.
    pub const fn is_legacy(self) -> bool {
        matches!(
            self,
            Self::RsaPkcs1v15Sha1 | Self::EcdsaP256Sha1 | Self::DsaSha1 | Self::DsaSha256
        )
    }

    /// Canonical lowercase configuration identifier.
    pub const fn as_config_id(self) -> &'static str {
        match self {
            Self::RsaPkcs1v15Sha1 => "rsa_pkcs1v15_sha1",
            Self::RsaPkcs1v15Sha256 => "rsa_pkcs1v15_sha256",
            Self::RsaPkcs1v15Sha384 => "rsa_pkcs1v15_sha384",
            Self::RsaPkcs1v15Sha512 => "rsa_pkcs1v15_sha512",
            Self::RsaPkcs1v15Sha3_256 => "rsa_pkcs1v15_sha3_256",
            Self::RsaPkcs1v15Sha3_384 => "rsa_pkcs1v15_sha3_384",
            Self::RsaPkcs1v15Sha3_512 => "rsa_pkcs1v15_sha3_512",
            Self::RsaPssSha256 => "rsa_pss_sha256",
            Self::RsaPssSha384 => "rsa_pss_sha384",
            Self::RsaPssSha512 => "rsa_pss_sha512",
            Self::RsaPssSha3_256 => "rsa_pss_sha3_256",
            Self::RsaPssSha3_384 => "rsa_pss_sha3_384",
            Self::RsaPssSha3_512 => "rsa_pss_sha3_512",
            Self::EcdsaP256Sha1 => "ecdsa_p256_sha1",
            Self::EcdsaP256Sha256 => "ecdsa_p256_sha256",
            Self::EcdsaP384Sha384 => "ecdsa_p384_sha384",
            Self::EcdsaP521Sha512 => "ecdsa_p521_sha512",
            Self::EcdsaP256Sha3_256 => "ecdsa_p256_sha3_256",
            Self::EcdsaP384Sha3_384 => "ecdsa_p384_sha3_384",
            Self::EcdsaP521Sha3_512 => "ecdsa_p521_sha3_512",
            Self::EcdsaBrainpoolP256r1Sha256 => "ecdsa_brainpool_p256r1_sha256",
            Self::EcdsaBrainpoolP384r1Sha384 => "ecdsa_brainpool_p384r1_sha384",
            Self::EcdsaBrainpoolP512r1Sha512 => "ecdsa_brainpool_p512r1_sha512",
            Self::Ed25519 => "ed25519",
            Self::Ed448 => "ed448",
            Self::DsaSha1 => "dsa_sha1",
            Self::DsaSha256 => "dsa_sha256",
            Self::MlDsa44 => "ml_dsa_44",
            Self::MlDsa65 => "ml_dsa_65",
            Self::MlDsa87 => "ml_dsa_87",
            Self::SlhDsaSha2_128s => "slh_dsa_sha2_128s",
            Self::SlhDsaSha2_128f => "slh_dsa_sha2_128f",
            Self::SlhDsaSha2_192s => "slh_dsa_sha2_192s",
            Self::SlhDsaSha2_192f => "slh_dsa_sha2_192f",
            Self::SlhDsaSha2_256s => "slh_dsa_sha2_256s",
            Self::SlhDsaSha2_256f => "slh_dsa_sha2_256f",
            Self::SlhDsaShake128s => "slh_dsa_shake_128s",
            Self::SlhDsaShake128f => "slh_dsa_shake_128f",
            Self::SlhDsaShake192s => "slh_dsa_shake_192s",
            Self::SlhDsaShake192f => "slh_dsa_shake_192f",
            Self::SlhDsaShake256s => "slh_dsa_shake_256s",
            Self::SlhDsaShake256f => "slh_dsa_shake_256f",
        }
    }

    /// Parse a canonical configuration identifier.
    pub fn from_config_id(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "rsa_pkcs1v15_sha1" => Some(Self::RsaPkcs1v15Sha1),
            "rsa_pkcs1v15_sha256" => Some(Self::RsaPkcs1v15Sha256),
            "rsa_pkcs1v15_sha384" => Some(Self::RsaPkcs1v15Sha384),
            "rsa_pkcs1v15_sha512" => Some(Self::RsaPkcs1v15Sha512),
            "rsa_pkcs1v15_sha3_256" => Some(Self::RsaPkcs1v15Sha3_256),
            "rsa_pkcs1v15_sha3_384" => Some(Self::RsaPkcs1v15Sha3_384),
            "rsa_pkcs1v15_sha3_512" => Some(Self::RsaPkcs1v15Sha3_512),
            "rsa_pss_sha256" => Some(Self::RsaPssSha256),
            "rsa_pss_sha384" => Some(Self::RsaPssSha384),
            "rsa_pss_sha512" => Some(Self::RsaPssSha512),
            "rsa_pss_sha3_256" => Some(Self::RsaPssSha3_256),
            "rsa_pss_sha3_384" => Some(Self::RsaPssSha3_384),
            "rsa_pss_sha3_512" => Some(Self::RsaPssSha3_512),
            "ecdsa_p256_sha1" => Some(Self::EcdsaP256Sha1),
            "ecdsa_p256_sha256" => Some(Self::EcdsaP256Sha256),
            "ecdsa_p384_sha384" => Some(Self::EcdsaP384Sha384),
            "ecdsa_p521_sha512" => Some(Self::EcdsaP521Sha512),
            "ecdsa_p256_sha3_256" => Some(Self::EcdsaP256Sha3_256),
            "ecdsa_p384_sha3_384" => Some(Self::EcdsaP384Sha3_384),
            "ecdsa_p521_sha3_512" => Some(Self::EcdsaP521Sha3_512),
            "ecdsa_brainpool_p256r1_sha256" => Some(Self::EcdsaBrainpoolP256r1Sha256),
            "ecdsa_brainpool_p384r1_sha384" => Some(Self::EcdsaBrainpoolP384r1Sha384),
            "ecdsa_brainpool_p512r1_sha512" => Some(Self::EcdsaBrainpoolP512r1Sha512),
            "ed25519" => Some(Self::Ed25519),
            "ed448" => Some(Self::Ed448),
            "dsa_sha1" => Some(Self::DsaSha1),
            "dsa_sha256" => Some(Self::DsaSha256),
            "ml_dsa_44" | "ml-dsa-44" => Some(Self::MlDsa44),
            "ml_dsa_65" | "ml-dsa-65" => Some(Self::MlDsa65),
            "ml_dsa_87" | "ml-dsa-87" => Some(Self::MlDsa87),
            "slh_dsa_sha2_128s" | "slh-dsa-sha2-128s" => Some(Self::SlhDsaSha2_128s),
            "slh_dsa_sha2_128f" | "slh-dsa-sha2-128f" => Some(Self::SlhDsaSha2_128f),
            "slh_dsa_sha2_192s" | "slh-dsa-sha2-192s" => Some(Self::SlhDsaSha2_192s),
            "slh_dsa_sha2_192f" | "slh-dsa-sha2-192f" => Some(Self::SlhDsaSha2_192f),
            "slh_dsa_sha2_256s" | "slh-dsa-sha2-256s" => Some(Self::SlhDsaSha2_256s),
            "slh_dsa_sha2_256f" | "slh-dsa-sha2-256f" => Some(Self::SlhDsaSha2_256f),
            "slh_dsa_shake_128s" | "slh-dsa-shake-128s" => Some(Self::SlhDsaShake128s),
            "slh_dsa_shake_128f" | "slh-dsa-shake-128f" => Some(Self::SlhDsaShake128f),
            "slh_dsa_shake_192s" | "slh-dsa-shake-192s" => Some(Self::SlhDsaShake192s),
            "slh_dsa_shake_192f" | "slh-dsa-shake-192f" => Some(Self::SlhDsaShake192f),
            "slh_dsa_shake_256s" | "slh-dsa-shake-256s" => Some(Self::SlhDsaShake256s),
            "slh_dsa_shake_256f" | "slh-dsa-shake-256f" => Some(Self::SlhDsaShake256f),
            _ => None,
        }
    }

    /// Digest algorithm paired with this signature algorithm.
    ///
    /// For PureEdDSA (`Ed25519`/`Ed448`) and Pure PQC (`ML-DSA`/`SLH-DSA`), returns the
    /// companion digest used for document references and signed-attribute message digests
    /// (SHA-256 for SLH-DSA-SHA2-128*, SHA-512 for ML-DSA and higher security levels).
    pub const fn digest(self) -> DigestAlgorithm {
        match self {
            Self::RsaPkcs1v15Sha1 | Self::EcdsaP256Sha1 | Self::DsaSha1 => DigestAlgorithm::Sha1,
            Self::RsaPkcs1v15Sha256
            | Self::RsaPssSha256
            | Self::EcdsaP256Sha256
            | Self::EcdsaBrainpoolP256r1Sha256
            | Self::DsaSha256
            | Self::SlhDsaSha2_128s
            | Self::SlhDsaSha2_128f => DigestAlgorithm::Sha256,
            Self::RsaPkcs1v15Sha384
            | Self::RsaPssSha384
            | Self::EcdsaP384Sha384
            | Self::EcdsaBrainpoolP384r1Sha384 => DigestAlgorithm::Sha384,
            Self::RsaPkcs1v15Sha512
            | Self::RsaPssSha512
            | Self::EcdsaP521Sha512
            | Self::EcdsaBrainpoolP512r1Sha512
            | Self::Ed25519
            | Self::Ed448
            | Self::MlDsa44
            | Self::MlDsa65
            | Self::MlDsa87
            | Self::SlhDsaSha2_192s
            | Self::SlhDsaSha2_192f
            | Self::SlhDsaSha2_256s
            | Self::SlhDsaSha2_256f
            | Self::SlhDsaShake128s
            | Self::SlhDsaShake128f
            | Self::SlhDsaShake192s
            | Self::SlhDsaShake192f
            | Self::SlhDsaShake256s
            | Self::SlhDsaShake256f => DigestAlgorithm::Sha512,
            Self::RsaPkcs1v15Sha3_256 | Self::RsaPssSha3_256 | Self::EcdsaP256Sha3_256 => {
                DigestAlgorithm::Sha3_256
            }
            Self::RsaPkcs1v15Sha3_384 | Self::RsaPssSha3_384 | Self::EcdsaP384Sha3_384 => {
                DigestAlgorithm::Sha3_384
            }
            Self::RsaPkcs1v15Sha3_512 | Self::RsaPssSha3_512 | Self::EcdsaP521Sha3_512 => {
                DigestAlgorithm::Sha3_512
            }
        }
    }

    /// Digest algorithm required by CMS / CAdES / PAdES (`SignedData.digestAlgorithms` and
    /// `messageDigest`) for this signature algorithm.
    ///
    /// - Per RFC 8419 §3.1, `Ed448` uses 512-bit `SHAKE256`.
    /// - Per RFC 9882 §3, `ML-DSA-44`/`65`/`87` default to `SHA-512`.
    /// - Per RFC 9814 (SLH-DSA in CMS), `SLH-DSA-SHA2-128*` uses `SHA-256`,
    ///   `SLH-DSA-SHA2-192*/256*` uses `SHA-512`, and `SLH-DSA-SHAKE-*` uses `SHAKE256`.
    pub const fn cms_digest(self) -> DigestAlgorithm {
        match self {
            Self::Ed448
            | Self::SlhDsaShake128s
            | Self::SlhDsaShake128f
            | Self::SlhDsaShake192s
            | Self::SlhDsaShake192f
            | Self::SlhDsaShake256s
            | Self::SlhDsaShake256f => DigestAlgorithm::Shake256,
            other => other.digest(),
        }
    }

    /// Required output encoding for this algorithm.
    pub const fn encoding(self) -> SignatureEncoding {
        match self {
            Self::RsaPkcs1v15Sha1
            | Self::RsaPkcs1v15Sha256
            | Self::RsaPkcs1v15Sha384
            | Self::RsaPkcs1v15Sha512
            | Self::RsaPkcs1v15Sha3_256
            | Self::RsaPkcs1v15Sha3_384
            | Self::RsaPkcs1v15Sha3_512
            | Self::RsaPssSha256
            | Self::RsaPssSha384
            | Self::RsaPssSha512
            | Self::RsaPssSha3_256
            | Self::RsaPssSha3_384
            | Self::RsaPssSha3_512 => SignatureEncoding::RsaBigEndian,
            Self::EcdsaP256Sha1
            | Self::EcdsaP256Sha256
            | Self::EcdsaP384Sha384
            | Self::EcdsaP521Sha512
            | Self::EcdsaP256Sha3_256
            | Self::EcdsaP384Sha3_384
            | Self::EcdsaP521Sha3_512
            | Self::EcdsaBrainpoolP256r1Sha256
            | Self::EcdsaBrainpoolP384r1Sha384
            | Self::EcdsaBrainpoolP512r1Sha512 => SignatureEncoding::EcdsaDer,
            Self::Ed25519 => SignatureEncoding::Ed25519Raw,
            Self::Ed448 => SignatureEncoding::Ed448Raw,
            Self::DsaSha1 | Self::DsaSha256 => SignatureEncoding::DsaDer,
            Self::MlDsa44
            | Self::MlDsa65
            | Self::MlDsa87
            | Self::SlhDsaSha2_128s
            | Self::SlhDsaSha2_128f
            | Self::SlhDsaSha2_192s
            | Self::SlhDsaSha2_192f
            | Self::SlhDsaSha2_256s
            | Self::SlhDsaSha2_256f
            | Self::SlhDsaShake128s
            | Self::SlhDsaShake128f
            | Self::SlhDsaShake192s
            | Self::SlhDsaShake192f
            | Self::SlhDsaShake256s
            | Self::SlhDsaShake256f => SignatureEncoding::PqcRaw,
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
            Self::RsaPssSha256
                | Self::RsaPssSha384
                | Self::RsaPssSha512
                | Self::RsaPssSha3_256
                | Self::RsaPssSha3_384
                | Self::RsaPssSha3_512
        )
    }

    /// Whether this algorithm is PureEd25519 (signs raw message bytes directly).
    pub const fn is_ed25519(self) -> bool {
        matches!(self, Self::Ed25519)
    }

    /// Whether this algorithm is PureEdDSA (`Ed25519` or `Ed448`, signing raw message bytes directly).
    pub const fn is_eddsa(self) -> bool {
        matches!(self, Self::Ed25519 | Self::Ed448)
    }

    /// Whether this algorithm is FIPS 204 ML-DSA (`ML-DSA-44`, `ML-DSA-65`, or `ML-DSA-87`).
    pub const fn is_ml_dsa(self) -> bool {
        matches!(self, Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87)
    }

    /// Whether this algorithm is FIPS 205 SLH-DSA (any SHA2 or SHAKE parameter set).
    pub const fn is_slh_dsa(self) -> bool {
        matches!(
            self,
            Self::SlhDsaSha2_128s
                | Self::SlhDsaSha2_128f
                | Self::SlhDsaSha2_192s
                | Self::SlhDsaSha2_192f
                | Self::SlhDsaSha2_256s
                | Self::SlhDsaSha2_256f
                | Self::SlhDsaShake128s
                | Self::SlhDsaShake128f
                | Self::SlhDsaShake192s
                | Self::SlhDsaShake192f
                | Self::SlhDsaShake256s
                | Self::SlhDsaShake256f
        )
    }

    /// Whether this algorithm is a post-quantum signature scheme (ML-DSA or SLH-DSA).
    pub const fn is_pqc(self) -> bool {
        self.is_ml_dsa() || self.is_slh_dsa()
    }

    /// Whether this algorithm signs raw message bytes directly and does not accept prehashed digests.
    pub const fn is_message_only(self) -> bool {
        self.is_eddsa() || self.is_pqc()
    }

    /// Exact raw signature byte length for post-quantum algorithms, or `None` for classical algorithms.
    pub const fn pqc_signature_len(self) -> Option<usize> {
        match self {
            Self::MlDsa44 => Some(2420),
            Self::MlDsa65 => Some(3309),
            Self::MlDsa87 => Some(4627),
            Self::SlhDsaSha2_128s | Self::SlhDsaShake128s => Some(7856),
            Self::SlhDsaSha2_128f | Self::SlhDsaShake128f => Some(17088),
            Self::SlhDsaSha2_192s | Self::SlhDsaShake192s => Some(16224),
            Self::SlhDsaSha2_192f | Self::SlhDsaShake192f => Some(35664),
            Self::SlhDsaSha2_256s | Self::SlhDsaShake256s => Some(29792),
            Self::SlhDsaSha2_256f | Self::SlhDsaShake256f => Some(49856),
            _ => None,
        }
    }

    /// Whether this algorithm uses FIPS 186-4 DSA.
    pub const fn is_dsa(self) -> bool {
        matches!(self, Self::DsaSha1 | Self::DsaSha256)
    }

    /// Coordinate byte width (`r` and `s` each) for ECDSA algorithms, or `None` for RSA/EdDSA/DSA/PQC.
    pub const fn ecdsa_coord_len(self) -> Option<usize> {
        match self {
            Self::EcdsaP256Sha1
            | Self::EcdsaP256Sha256
            | Self::EcdsaP256Sha3_256
            | Self::EcdsaBrainpoolP256r1Sha256 => Some(32),
            Self::EcdsaP384Sha384 | Self::EcdsaP384Sha3_384 | Self::EcdsaBrainpoolP384r1Sha384 => {
                Some(48)
            }
            Self::EcdsaP521Sha512 | Self::EcdsaP521Sha3_512 => Some(66),
            Self::EcdsaBrainpoolP512r1Sha512 => Some(64),
            _ => None,
        }
    }

    /// Precomputed digest input kind matching this algorithm's hash.
    pub const fn digest_input_kind(self) -> InputKind {
        match self.digest() {
            DigestAlgorithm::Sha1 => InputKind::Sha1Digest,
            DigestAlgorithm::Sha256 => InputKind::Sha256Digest,
            DigestAlgorithm::Sha384 => InputKind::Sha384Digest,
            DigestAlgorithm::Sha512 => InputKind::Sha512Digest,
            DigestAlgorithm::Sha3_256 => InputKind::Sha3_256Digest,
            DigestAlgorithm::Sha3_384 => InputKind::Sha3_384Digest,
            DigestAlgorithm::Sha3_512 => InputKind::Sha3_512Digest,
            DigestAlgorithm::Sha224
            | DigestAlgorithm::Sha3_224
            | DigestAlgorithm::Shake256
            | DigestAlgorithm::Ripemd160 => InputKind::Message,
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

    /// SHA-2 subset of [`Self::supported_for_key`] for native OS/token backends
    /// (Windows CNG, macOS Security.framework, NSS Softoken) that do not support SHA-3.
    pub const fn supported_sha2_for_key(self) -> &'static [Self] {
        match self {
            Self::RsaPkcs1v15Sha1
            | Self::RsaPkcs1v15Sha256
            | Self::RsaPkcs1v15Sha384
            | Self::RsaPkcs1v15Sha512
            | Self::RsaPkcs1v15Sha3_256
            | Self::RsaPkcs1v15Sha3_384
            | Self::RsaPkcs1v15Sha3_512
            | Self::RsaPssSha256
            | Self::RsaPssSha384
            | Self::RsaPssSha512
            | Self::RsaPssSha3_256
            | Self::RsaPssSha3_384
            | Self::RsaPssSha3_512 => &[
                Self::RsaPkcs1v15Sha256,
                Self::RsaPkcs1v15Sha384,
                Self::RsaPkcs1v15Sha512,
                Self::RsaPssSha256,
                Self::RsaPssSha384,
                Self::RsaPssSha512,
            ],
            Self::EcdsaP256Sha1 | Self::EcdsaP256Sha256 | Self::EcdsaP256Sha3_256 => {
                &[Self::EcdsaP256Sha256]
            }
            Self::EcdsaP384Sha384 | Self::EcdsaP384Sha3_384 => &[Self::EcdsaP384Sha384],
            Self::EcdsaP521Sha512 | Self::EcdsaP521Sha3_512 => &[Self::EcdsaP521Sha512],
            other => other.supported_for_key(),
        }
    }

    /// All modern signature algorithms usable with a key whose default profile is `self`.
    pub const fn supported_for_key(self) -> &'static [Self] {
        match self {
            Self::RsaPkcs1v15Sha1
            | Self::RsaPkcs1v15Sha256
            | Self::RsaPkcs1v15Sha384
            | Self::RsaPkcs1v15Sha512
            | Self::RsaPkcs1v15Sha3_256
            | Self::RsaPkcs1v15Sha3_384
            | Self::RsaPkcs1v15Sha3_512
            | Self::RsaPssSha256
            | Self::RsaPssSha384
            | Self::RsaPssSha512
            | Self::RsaPssSha3_256
            | Self::RsaPssSha3_384
            | Self::RsaPssSha3_512 => &[
                Self::RsaPkcs1v15Sha256,
                Self::RsaPkcs1v15Sha384,
                Self::RsaPkcs1v15Sha512,
                Self::RsaPssSha256,
                Self::RsaPssSha384,
                Self::RsaPssSha512,
                Self::RsaPkcs1v15Sha3_256,
                Self::RsaPkcs1v15Sha3_384,
                Self::RsaPkcs1v15Sha3_512,
                Self::RsaPssSha3_256,
                Self::RsaPssSha3_384,
                Self::RsaPssSha3_512,
            ],
            Self::EcdsaP256Sha1 | Self::EcdsaP256Sha256 | Self::EcdsaP256Sha3_256 => {
                &[Self::EcdsaP256Sha256, Self::EcdsaP256Sha3_256]
            }
            Self::EcdsaP384Sha384 | Self::EcdsaP384Sha3_384 => {
                &[Self::EcdsaP384Sha384, Self::EcdsaP384Sha3_384]
            }
            Self::EcdsaP521Sha512 | Self::EcdsaP521Sha3_512 => {
                &[Self::EcdsaP521Sha512, Self::EcdsaP521Sha3_512]
            }
            Self::EcdsaBrainpoolP256r1Sha256 => &[Self::EcdsaBrainpoolP256r1Sha256],
            Self::EcdsaBrainpoolP384r1Sha384 => &[Self::EcdsaBrainpoolP384r1Sha384],
            Self::EcdsaBrainpoolP512r1Sha512 => &[Self::EcdsaBrainpoolP512r1Sha512],
            Self::Ed25519 => &[Self::Ed25519],
            Self::Ed448 => &[Self::Ed448],
            Self::DsaSha1 | Self::DsaSha256 => &[Self::DsaSha256, Self::DsaSha1],
            Self::MlDsa44 => &[Self::MlDsa44],
            Self::MlDsa65 => &[Self::MlDsa65],
            Self::MlDsa87 => &[Self::MlDsa87],
            Self::SlhDsaSha2_128s => &[Self::SlhDsaSha2_128s],
            Self::SlhDsaSha2_128f => &[Self::SlhDsaSha2_128f],
            Self::SlhDsaSha2_192s => &[Self::SlhDsaSha2_192s],
            Self::SlhDsaSha2_192f => &[Self::SlhDsaSha2_192f],
            Self::SlhDsaSha2_256s => &[Self::SlhDsaSha2_256s],
            Self::SlhDsaSha2_256f => &[Self::SlhDsaSha2_256f],
            Self::SlhDsaShake128s => &[Self::SlhDsaShake128s],
            Self::SlhDsaShake128f => &[Self::SlhDsaShake128f],
            Self::SlhDsaShake192s => &[Self::SlhDsaShake192s],
            Self::SlhDsaShake192f => &[Self::SlhDsaShake192f],
            Self::SlhDsaShake256s => &[Self::SlhDsaShake256s],
            Self::SlhDsaShake256f => &[Self::SlhDsaShake256f],
        }
    }

    /// Whether a key with default profile `self` can perform `other`.
    pub fn compatible_with(self, other: Self) -> bool {
        if self.supported_for_key().contains(&other) {
            return true;
        }
        // Explicitly allow opting into legacy SHA-1 on matching RSA/P-256 keys.
        matches!((self.is_rsa(), other), (true, Self::RsaPkcs1v15Sha1))
            || matches!(
                (self, other),
                (
                    Self::EcdsaP256Sha256 | Self::EcdsaP256Sha3_256 | Self::EcdsaP256Sha1,
                    Self::EcdsaP256Sha1
                )
            )
    }
}

/// Distinguishes hashing by the provider from signing an already computed hash.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum InputKind {
    /// Hash the supplied message exactly once with the algorithm's digest.
    Message,
    /// Sign an existing 20-byte legacy SHA-1 digest without hashing it again.
    Sha1Digest,
    /// Sign an existing 32-byte SHA-256 digest without hashing it again.
    Sha256Digest,
    /// Sign an existing 48-byte SHA-384 digest without hashing it again.
    Sha384Digest,
    /// Sign an existing 64-byte SHA-512 digest without hashing it again.
    Sha512Digest,
    /// Sign an existing 32-byte SHA3-256 digest without hashing it again.
    Sha3_256Digest,
    /// Sign an existing 48-byte SHA3-384 digest without hashing it again.
    Sha3_384Digest,
    /// Sign an existing 64-byte SHA3-512 digest without hashing it again.
    Sha3_512Digest,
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
            _ if algorithm.is_message_only() => Err(SigningError::UnsupportedOperation),
            Self::Sha1Digest if algorithm.digest() == DigestAlgorithm::Sha1 => {
                let digest: [u8; 20] = Sha1::digest(message).into();
                key.sign(algorithm, SigningInput::Sha1Digest(&digest))
            }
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
            Self::Sha3_256Digest if algorithm.digest() == DigestAlgorithm::Sha3_256 => {
                let digest: [u8; 32] = Sha3_256::digest(message).into();
                key.sign(algorithm, SigningInput::Sha3_256Digest(&digest))
            }
            Self::Sha3_384Digest if algorithm.digest() == DigestAlgorithm::Sha3_384 => {
                let digest: [u8; 48] = Sha3_384::digest(message).into();
                key.sign(algorithm, SigningInput::Sha3_384Digest(&digest))
            }
            Self::Sha3_512Digest if algorithm.digest() == DigestAlgorithm::Sha3_512 => {
                let digest: [u8; 64] = Sha3_512::digest(message).into();
                key.sign(algorithm, SigningInput::Sha3_512Digest(&digest))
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
    /// A legacy SHA-1 digest, with its size enforced by the type system.
    Sha1Digest(&'a [u8; 20]),
    /// A SHA-256 digest, with its size enforced by the type system.
    Sha256Digest(&'a [u8; 32]),
    /// A SHA-384 digest, with its size enforced by the type system.
    Sha384Digest(&'a [u8; 48]),
    /// A SHA-512 digest, with its size enforced by the type system.
    Sha512Digest(&'a [u8; 64]),
    /// A SHA3-256 digest, with its size enforced by the type system.
    Sha3_256Digest(&'a [u8; 32]),
    /// A SHA3-384 digest, with its size enforced by the type system.
    Sha3_384Digest(&'a [u8; 48]),
    /// A SHA3-512 digest, with its size enforced by the type system.
    Sha3_512Digest(&'a [u8; 64]),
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
            DigestAlgorithm::Sha1 => digest.try_into().map(Self::Sha1Digest),
            DigestAlgorithm::Sha256 => digest.try_into().map(Self::Sha256Digest),
            DigestAlgorithm::Sha384 => digest.try_into().map(Self::Sha384Digest),
            DigestAlgorithm::Sha512 => digest.try_into().map(Self::Sha512Digest),
            DigestAlgorithm::Sha3_256 => digest.try_into().map(Self::Sha3_256Digest),
            DigestAlgorithm::Sha3_384 => digest.try_into().map(Self::Sha3_384Digest),
            DigestAlgorithm::Sha3_512 => digest.try_into().map(Self::Sha3_512Digest),
            DigestAlgorithm::Sha224
            | DigestAlgorithm::Sha3_224
            | DigestAlgorithm::Shake256
            | DigestAlgorithm::Ripemd160 => {
                return Err(SigningError::UnsupportedOperation);
            }
        }
        .map_err(|_| SigningError::UnsupportedOperation)
    }

    /// Whether the provider must hash this input.
    pub const fn kind(self) -> InputKind {
        match self {
            Self::Message(_) => InputKind::Message,
            Self::Sha1Digest(_) => InputKind::Sha1Digest,
            Self::Sha256Digest(_) => InputKind::Sha256Digest,
            Self::Sha384Digest(_) => InputKind::Sha384Digest,
            Self::Sha512Digest(_) => InputKind::Sha512Digest,
            Self::Sha3_256Digest(_) => InputKind::Sha3_256Digest,
            Self::Sha3_384Digest(_) => InputKind::Sha3_384Digest,
            Self::Sha3_512Digest(_) => InputKind::Sha3_512Digest,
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
            (Self::Sha1Digest(digest), DigestAlgorithm::Sha1) => Ok(digest.to_vec()),
            (Self::Sha256Digest(digest), DigestAlgorithm::Sha256) => Ok(digest.to_vec()),
            (Self::Sha384Digest(digest), DigestAlgorithm::Sha384) => Ok(digest.to_vec()),
            (Self::Sha512Digest(digest), DigestAlgorithm::Sha512) => Ok(digest.to_vec()),
            (Self::Sha3_256Digest(digest), DigestAlgorithm::Sha3_256) => Ok(digest.to_vec()),
            (Self::Sha3_384Digest(digest), DigestAlgorithm::Sha3_384) => Ok(digest.to_vec()),
            (Self::Sha3_512Digest(digest), DigestAlgorithm::Sha3_512) => Ok(digest.to_vec()),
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
    /// PureEdDSA (`Ed25519`, `Ed448`) and pure PQC (`ML-DSA`, `SLH-DSA`) advertise
    /// message-only input (RFC 8032 / RFC 8419 / RFC 9882 / RFC 9909).
    pub fn for_key_algorithms(algorithms: &[SignatureAlgorithm]) -> Vec<Self> {
        let mut out = Vec::with_capacity(algorithms.len() * 2);
        for &algorithm in algorithms {
            if algorithm.is_message_only() {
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
        if algorithm.is_message_only() {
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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

    /// Choose a sensible default modern (non-legacy) [`SignatureAlgorithm`] from
    /// [`Self::capabilities`], preferring SHA-256/384/512 and strong modern suites.
    ///
    /// Returns `None` if the key advertises no capabilities. Callers with strict
    /// algorithm policy requirements should use [`CryptoAgilityPolicy`] instead.
    fn default_algorithm(&self) -> Option<SignatureAlgorithm> {
        const PREFERRED: &[SignatureAlgorithm] = &[
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::Ed448,
            SignatureAlgorithm::EcdsaP384Sha384,
            SignatureAlgorithm::EcdsaP256Sha256,
            SignatureAlgorithm::EcdsaP521Sha512,
            SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384,
            SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
            SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512,
            SignatureAlgorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SignatureAlgorithm::RsaPssSha384,
            SignatureAlgorithm::RsaPkcs1v15Sha384,
            SignatureAlgorithm::RsaPssSha512,
            SignatureAlgorithm::RsaPkcs1v15Sha512,
        ];
        let caps = self.capabilities();
        for &alg in PREFERRED {
            if caps.iter().any(|c| c.algorithm == alg) {
                return Some(alg);
            }
        }
        caps.iter()
            .map(|c| c.algorithm)
            .find(|a| !a.is_legacy())
            .or_else(|| caps.first().map(|c| c.algorithm))
    }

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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn digest_reader_matches_in_memory_digest_and_enforces_max_bytes() {
        let payload = vec![0xA5u8; 200_000]; // spans multiple 64 KiB chunks
        for alg in [
            DigestAlgorithm::Sha1,
            DigestAlgorithm::Sha224,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha3_224,
            DigestAlgorithm::Sha3_256,
            DigestAlgorithm::Sha3_384,
            DigestAlgorithm::Sha3_512,
            DigestAlgorithm::Shake256,
            DigestAlgorithm::Ripemd160,
        ] {
            let expected = alg.digest(&payload);
            let mut cursor = Cursor::new(&payload);
            let (actual, len) = alg
                .digest_reader(&mut cursor, Some(payload.len() as u64))
                .expect("digest_reader should succeed at exact limit");
            assert_eq!(len, payload.len() as u64);
            assert_eq!(actual, expected, "mismatch for {alg:?}");

            let mut cursor_over = Cursor::new(&payload);
            let err = alg
                .digest_reader(&mut cursor_over, Some((payload.len() - 1) as u64))
                .expect_err("must reject stream exceeding max_bytes");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        }
    }
}
