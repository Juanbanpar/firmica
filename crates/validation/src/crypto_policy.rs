//! ETSI TS 119 312 validation-time cryptographic algorithm and key-size policy.
//!
//! Evaluates whether signature algorithms, digest algorithms, X.509 public keys,
//! certificate issuer signatures, and CRL/OCSP issuer signatures remain
//! cryptographically acceptable at a given validation or Proof-of-Existence (POE)
//! instant.

use crate::time::parse_iso8601_time;
use der::{
    asn1::{ObjectIdentifier, UintRef},
    AnyRef, Decode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use firmica_signing::{DigestAlgorithm, SignatureAlgorithm};
use std::time::SystemTime;
use x509_cert::{
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    Certificate,
};

const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_PSS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const DSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");
const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const BRAINPOOL_P256R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
const BRAINPOOL_P384R1_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
const BRAINPOOL_P512R1_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const ED448_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
const MGF1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");

const OID_RSA_MD5: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.4");
const OID_RSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const OID_RSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.14");
const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_RSA_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.14");
const OID_RSA_SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.15");
const OID_RSA_SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.16");
const OID_ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
const OID_ECDSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const OID_ECDSA_SHA3_256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.10");
const OID_ECDSA_SHA3_384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.11");
const OID_ECDSA_SHA3_512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.12");
const OID_PLAIN_ECDSA_SHA1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.1");
const OID_PLAIN_ECDSA_SHA224: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.2");
const OID_PLAIN_ECDSA_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.3");
const OID_PLAIN_ECDSA_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.4");
const OID_PLAIN_ECDSA_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.5");
const OID_PLAIN_ECDSA_RIPEMD160: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.6");
const OID_DSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.3");
const OID_DSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.2");

const OID_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const OID_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4");
const OID_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const OID_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const OID_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const OID_SHA3_224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.7");
const OID_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8");
const OID_SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.9");
const OID_SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.10");
const OID_RIPEMD160: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.2.1");

/// Outcome of evaluating a cryptographic algorithm or key against a [`CryptoValidationPolicy`]
/// at a specific instant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CryptoAlgorithmStatus {
    /// Cryptographic algorithm and key parameters are acceptable at the evaluated instant.
    Accepted,
    /// Algorithm or key size was acceptable earlier, but expired at the enclosed instant.
    ///
    /// Under ETSI EN 319 102-1 §5.6, a trusted Proof of Existence (POE) strictly before this
    /// instant still permits acceptance; without such a POE, validation yields
    /// `INDETERMINATE / CRYPTO_CONSTRAINTS_FAILURE_NO_POE`.
    ExpiredAt {
        /// Instant after which the algorithm or key size ceased to be acceptable.
        expired_at: SystemTime,
        /// Short human-readable reason (contains no PII).
        reason: String,
    },
    /// Algorithm or key parameters are unconditionally rejected under this policy.
    Rejected(String),
}

/// Minimum RSA modulus size rule effective from a specific cutoff instant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RsaKeySizeRule {
    /// Minimum RSA modulus length in bits required starting at `effective_from`.
    pub min_bits: u32,
    /// Instant from which keys smaller than `min_bits` are considered expired.
    pub effective_from: SystemTime,
}

/// Validation-time cryptographic policy aligned with ETSI TS 119 312.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CryptoValidationPolicy {
    /// Optional expiration timestamps for digest algorithms (SHA-2, SHA-3, SHA-224, etc.).
    pub digest_expirations: Vec<(DigestAlgorithm, SystemTime)>,
    /// Explicitly disallowed digest algorithms (rejected regardless of timestamp).
    pub disallowed_digests: Vec<DigestAlgorithm>,
    /// Optional expiration timestamps for signature algorithms.
    pub signature_expirations: Vec<(SignatureAlgorithm, SystemTime)>,
    /// RSA key-size minimum cutoff rules (checked in order; earliest matching cutoff applies).
    pub rsa_key_size_rules: Vec<RsaKeySizeRule>,
    /// Static minimum RSA modulus size in bits (from `<MiniPublicKeySize><Algo Size="...">RSA</Algo>`).
    pub min_rsa_bits: u32,
    /// Cutoff after which legacy SHA-1 certificate/signature/digest algorithms are considered expired.
    pub sha1_expiration: Option<SystemTime>,
    /// Cutoff after which legacy RIPEMD-160 digests are considered expired.
    pub ripemd160_expiration: Option<SystemTime>,
    /// Cutoff after which legacy FIPS 186-4 DSA signatures/keys are considered expired.
    pub dsa_expiration: Option<SystemTime>,
    /// Whether PKCS#1 v1.5 RSA signatures and RSA keys are accepted.
    pub allow_rsa: bool,
    /// Whether RSASSA-PSS signatures are accepted.
    pub allow_rsa_pss: bool,
    /// Whether Ed25519 keys and signatures are accepted.
    pub allow_ed25519: bool,
    /// Whether Ed448 keys and signatures are accepted.
    pub allow_ed448: bool,
    /// Whether NIST FIPS 204 ML-DSA (`ML-DSA-44`/`65`/`87`) keys and signatures are accepted.
    pub allow_ml_dsa: bool,
    /// Whether NIST FIPS 205 SLH-DSA keys and signatures are accepted.
    pub allow_slh_dsa: bool,
    /// Whether NIST P-256 / P-384 / P-521 ECDSA keys are accepted.
    pub allow_ecdsa_nist: bool,
    /// Whether RFC 5639 Brainpool P-256r1 / P-384r1 / P-512r1 ECDSA keys are accepted.
    pub allow_brainpool: bool,
    /// Minimum ECDSA curve bit size permitted (default: 256).
    pub min_ecdsa_bits: u32,
    /// Minimum DSA key size permitted in bits (default: 2048).
    pub min_dsa_bits: u32,
}

impl Default for CryptoValidationPolicy {
    fn default() -> Self {
        Self::default_etsi_119_312()
    }
}

impl CryptoValidationPolicy {
    /// Built-in cryptographic policy aligned with ETSI TS 119 312 / EU DSS default constraints:
    /// - MD5 unconditionally rejected
    /// - SHA-1 expired `2013-01-01T00:00:00Z`, RIPEMD-160 expired `2015-01-01T00:00:00Z`
    /// - DSA expired `2020-01-01T00:00:00Z`
    /// - RSA `< 1900` bits expired `2020-01-01T00:00:00Z`; `< 2048` bits expired `2024-01-01T00:00:00Z`
    /// - SHA-256/384/512, SHA3-256/384/512, RSA >= 2048, ECDSA NIST P-256/384/521,
    ///   Brainpool P-256r1/384r1/512r1, Ed25519, and Ed448 accepted.
    pub fn default_etsi_119_312() -> Self {
        let t_2013 = parse_iso8601_time("2013-01-01T00:00:00Z").expect("valid constant");
        let t_2015 = parse_iso8601_time("2015-01-01T00:00:00Z").expect("valid constant");
        let t_2020 = parse_iso8601_time("2020-01-01T00:00:00Z").expect("valid constant");
        let t_2024 = parse_iso8601_time("2024-01-01T00:00:00Z").expect("valid constant");
        Self {
            digest_expirations: Vec::new(),
            disallowed_digests: Vec::new(),
            signature_expirations: Vec::new(),
            rsa_key_size_rules: vec![
                RsaKeySizeRule {
                    min_bits: 1900,
                    effective_from: t_2020,
                },
                RsaKeySizeRule {
                    min_bits: 2048,
                    effective_from: t_2024,
                },
            ],
            min_rsa_bits: 1024,
            sha1_expiration: Some(t_2013),
            ripemd160_expiration: Some(t_2015),
            dsa_expiration: Some(t_2020),
            allow_rsa: true,
            allow_rsa_pss: true,
            allow_ed25519: true,
            allow_ed448: true,
            allow_ml_dsa: true,
            allow_slh_dsa: true,
            allow_ecdsa_nist: true,
            allow_brainpool: true,
            min_ecdsa_bits: 256,
            min_dsa_bits: 2048,
        }
    }

    /// Add or override an expiration instant for a specific [`DigestAlgorithm`].
    pub fn with_digest_expiration(mut self, alg: DigestAlgorithm, expires_at: SystemTime) -> Self {
        self.digest_expirations.retain(|(a, _)| *a != alg);
        self.digest_expirations.push((alg, expires_at));
        self
    }

    /// Add or override an expiration instant for a specific [`SignatureAlgorithm`].
    pub fn with_signature_expiration(
        mut self,
        alg: SignatureAlgorithm,
        expires_at: SystemTime,
    ) -> Self {
        self.signature_expirations.retain(|(a, _)| *a != alg);
        self.signature_expirations.push((alg, expires_at));
        self
    }

    /// Add a minimum RSA modulus-size rule effective from `effective_from`.
    pub fn with_rsa_min_bits(mut self, min_bits: u32, effective_from: SystemTime) -> Self {
        self.rsa_key_size_rules.push(RsaKeySizeRule {
            min_bits,
            effective_from,
        });
        self
    }

    /// Evaluate whether `alg` is acceptable at `at_time`.
    pub fn check_digest_algorithm(
        &self,
        alg: DigestAlgorithm,
        at_time: SystemTime,
    ) -> CryptoAlgorithmStatus {
        if self.disallowed_digests.contains(&alg) {
            return CryptoAlgorithmStatus::Rejected(format!(
                "digest algorithm {alg:?} disallowed by crypto policy"
            ));
        }
        if let Some((_, expires_at)) = self.digest_expirations.iter().find(|(a, _)| *a == alg) {
            if at_time >= *expires_at {
                return CryptoAlgorithmStatus::ExpiredAt {
                    expired_at: *expires_at,
                    reason: format!("digest algorithm {alg:?} expired under crypto policy"),
                };
            }
            return CryptoAlgorithmStatus::Accepted;
        }
        match alg {
            DigestAlgorithm::Sha1 => match self.sha1_expiration {
                Some(exp) if at_time >= exp => CryptoAlgorithmStatus::ExpiredAt {
                    expired_at: exp,
                    reason: "SHA-1 digest expired under crypto policy".into(),
                },
                Some(_) => CryptoAlgorithmStatus::Accepted,
                None => CryptoAlgorithmStatus::Rejected("SHA-1 disallowed by crypto policy".into()),
            },
            DigestAlgorithm::Ripemd160 => match self.ripemd160_expiration {
                Some(exp) if at_time >= exp => CryptoAlgorithmStatus::ExpiredAt {
                    expired_at: exp,
                    reason: "RIPEMD-160 digest expired under crypto policy".into(),
                },
                Some(_) => CryptoAlgorithmStatus::Accepted,
                None => {
                    CryptoAlgorithmStatus::Rejected("RIPEMD-160 disallowed by crypto policy".into())
                }
            },
            _ => CryptoAlgorithmStatus::Accepted,
        }
    }

    /// Evaluate a signature algorithm and optional RSA key size at `at_time`.
    pub fn check_signature_algorithm(
        &self,
        alg: SignatureAlgorithm,
        rsa_bits: Option<u32>,
        at_time: SystemTime,
    ) -> CryptoAlgorithmStatus {
        if matches!(
            alg,
            SignatureAlgorithm::RsaPkcs1v15Sha1
                | SignatureAlgorithm::RsaPkcs1v15Sha256
                | SignatureAlgorithm::RsaPkcs1v15Sha384
                | SignatureAlgorithm::RsaPkcs1v15Sha512
                | SignatureAlgorithm::RsaPkcs1v15Sha3_256
                | SignatureAlgorithm::RsaPkcs1v15Sha3_384
                | SignatureAlgorithm::RsaPkcs1v15Sha3_512
        ) && !self.allow_rsa
        {
            return CryptoAlgorithmStatus::Rejected(
                "RSA PKCS#1 v1.5 disallowed by crypto policy".into(),
            );
        }
        if alg.is_rsa_pss() && !self.allow_rsa_pss {
            return CryptoAlgorithmStatus::Rejected(
                "RSASSA-PSS disallowed by crypto policy".into(),
            );
        }
        if matches!(
            alg,
            SignatureAlgorithm::EcdsaP256Sha1
                | SignatureAlgorithm::EcdsaP256Sha256
                | SignatureAlgorithm::EcdsaP384Sha384
                | SignatureAlgorithm::EcdsaP521Sha512
                | SignatureAlgorithm::EcdsaP256Sha3_256
                | SignatureAlgorithm::EcdsaP384Sha3_384
                | SignatureAlgorithm::EcdsaP521Sha3_512
        ) && !self.allow_ecdsa_nist
        {
            return CryptoAlgorithmStatus::Rejected(
                "NIST ECDSA disallowed by crypto policy".into(),
            );
        }
        if matches!(
            alg,
            SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
                | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
                | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
        ) && !self.allow_brainpool
        {
            return CryptoAlgorithmStatus::Rejected(
                "Brainpool ECDSA disallowed by crypto policy".into(),
            );
        }
        if let Some(curve_bits) = ecdsa_curve_bits(alg) {
            if curve_bits < self.min_ecdsa_bits {
                return CryptoAlgorithmStatus::Rejected(format!(
                    "ECDSA curve size {curve_bits} bits is below required {} bits",
                    self.min_ecdsa_bits
                ));
            }
        }
        if alg == SignatureAlgorithm::Ed25519 && !self.allow_ed25519 {
            return CryptoAlgorithmStatus::Rejected("Ed25519 disallowed by crypto policy".into());
        }
        if alg == SignatureAlgorithm::Ed448 && !self.allow_ed448 {
            return CryptoAlgorithmStatus::Rejected("Ed448 disallowed by crypto policy".into());
        }
        if alg.is_ml_dsa() && !self.allow_ml_dsa {
            return CryptoAlgorithmStatus::Rejected("ML-DSA disallowed by crypto policy".into());
        }
        if alg.is_slh_dsa() && !self.allow_slh_dsa {
            return CryptoAlgorithmStatus::Rejected("SLH-DSA disallowed by crypto policy".into());
        }
        if alg.is_dsa() {
            match self.dsa_expiration {
                Some(exp) if at_time >= exp => {
                    return CryptoAlgorithmStatus::ExpiredAt {
                        expired_at: exp,
                        reason: "DSA signature algorithm expired under crypto policy".into(),
                    };
                }
                None => {
                    return CryptoAlgorithmStatus::Rejected(
                        "DSA disallowed by crypto policy".into(),
                    );
                }
                Some(_) => {}
            }
        }

        if let Some((_, expires_at)) = self.signature_expirations.iter().find(|(a, _)| *a == alg) {
            if at_time >= *expires_at {
                return CryptoAlgorithmStatus::ExpiredAt {
                    expired_at: *expires_at,
                    reason: format!("signature algorithm {alg:?} expired under crypto policy"),
                };
            }
        }

        if let Some(digest_alg) = signature_digest(alg) {
            let d_status = self.check_digest_algorithm(digest_alg, at_time);
            if d_status != CryptoAlgorithmStatus::Accepted {
                return d_status;
            }
        }

        if let Some(bits) = rsa_bits {
            let rsa_status = self.check_rsa_bits(bits, at_time);
            if rsa_status != CryptoAlgorithmStatus::Accepted {
                return rsa_status;
            }
        }

        CryptoAlgorithmStatus::Accepted
    }

    /// Evaluate an X.509 `AlgorithmIdentifier` (used on certificates, CRLs, and OCSP
    /// responses) against this cryptographic policy at `at_time`.
    pub fn check_x509_signature_algorithm(
        &self,
        sig_alg: &AlgorithmIdentifierOwned,
        at_time: SystemTime,
    ) -> CryptoAlgorithmStatus {
        let oid = sig_alg.oid;
        if oid == OID_RSA_MD5 {
            return CryptoAlgorithmStatus::Rejected(
                "MD5 signature disallowed by crypto policy".into(),
            );
        }
        if oid == ED25519_OID {
            return self.check_signature_algorithm(SignatureAlgorithm::Ed25519, None, at_time);
        }
        if oid == ED448_OID {
            return self.check_signature_algorithm(SignatureAlgorithm::Ed448, None, at_time);
        }
        if let Some(pqc_alg) = firmica_signing::pqc::pqc_algorithm_from_oid(oid) {
            return self.check_signature_algorithm(pqc_alg, None, at_time);
        }
        if oid == OID_DSA_SHA1 {
            return self.check_signature_algorithm(SignatureAlgorithm::DsaSha1, None, at_time);
        }
        if oid == OID_DSA_SHA256 {
            return self.check_signature_algorithm(SignatureAlgorithm::DsaSha256, None, at_time);
        }
        if oid == RSA_PSS_OID {
            if !self.allow_rsa_pss {
                return CryptoAlgorithmStatus::Rejected(
                    "RSASSA-PSS disallowed by crypto policy".into(),
                );
            }
            let hash = extract_pss_hash_digest(sig_alg.parameters.as_ref())
                .unwrap_or(DigestAlgorithm::Sha1);
            return self.check_digest_algorithm(hash, at_time);
        }
        if (oid == OID_RSA_SHA1
            || oid == OID_RSA_SHA224
            || oid == OID_RSA_SHA256
            || oid == OID_RSA_SHA384
            || oid == OID_RSA_SHA512
            || oid == OID_RSA_SHA3_256
            || oid == OID_RSA_SHA3_384
            || oid == OID_RSA_SHA3_512)
            && !self.allow_rsa
        {
            return CryptoAlgorithmStatus::Rejected(
                "RSA PKCS#1 v1.5 disallowed by crypto policy".into(),
            );
        }
        if let Some(digest) = x509_sig_oid_digest(oid) {
            return self.check_digest_algorithm(digest, at_time);
        }
        CryptoAlgorithmStatus::Rejected("unsupported X.509 signature algorithm OID".into())
    }

    /// Evaluate an X.509 certificate's public key and issuer-signature algorithm at `at_time`.
    pub fn check_certificate_crypto(
        &self,
        cert_der: &[u8],
        at_time: SystemTime,
    ) -> CryptoAlgorithmStatus {
        let Ok(cert) = Certificate::from_der(cert_der) else {
            return CryptoAlgorithmStatus::Rejected("malformed X.509 certificate".into());
        };
        // Check issuer signature algorithm on the certificate itself (all OIDs, not just MD5/SHA-1).
        let sig_status = self.check_x509_signature_algorithm(&cert.signature_algorithm, at_time);
        if sig_status != CryptoAlgorithmStatus::Accepted {
            return sig_status;
        }

        // Check public key type and size.
        let spki = &cert.tbs_certificate.subject_public_key_info;
        if spki.algorithm.oid == RSA_OID || spki.algorithm.oid == RSA_PSS_OID {
            if !self.allow_rsa && !self.allow_rsa_pss {
                return CryptoAlgorithmStatus::Rejected(
                    "RSA public keys disallowed by crypto policy".into(),
                );
            }
            let Some(bits) = rsa_modulus_bits(spki) else {
                return CryptoAlgorithmStatus::Rejected("malformed RSA public key".into());
            };
            return self.check_rsa_bits(bits, at_time);
        }
        if spki.algorithm.oid == EC_OID {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
            return match curve {
                Some(c) if c == P256_OID => {
                    if !self.allow_ecdsa_nist {
                        CryptoAlgorithmStatus::Rejected(
                            "NIST ECDSA keys disallowed by crypto policy".into(),
                        )
                    } else if 256 < self.min_ecdsa_bits {
                        CryptoAlgorithmStatus::Rejected("ECDSA key size below minimum".into())
                    } else {
                        CryptoAlgorithmStatus::Accepted
                    }
                }
                Some(c) if c == P384_OID => {
                    if !self.allow_ecdsa_nist {
                        CryptoAlgorithmStatus::Rejected(
                            "NIST ECDSA keys disallowed by crypto policy".into(),
                        )
                    } else if 384 < self.min_ecdsa_bits {
                        CryptoAlgorithmStatus::Rejected("ECDSA key size below minimum".into())
                    } else {
                        CryptoAlgorithmStatus::Accepted
                    }
                }
                Some(c) if c == P521_OID => {
                    if !self.allow_ecdsa_nist {
                        CryptoAlgorithmStatus::Rejected(
                            "NIST ECDSA keys disallowed by crypto policy".into(),
                        )
                    } else if 521 < self.min_ecdsa_bits {
                        CryptoAlgorithmStatus::Rejected("ECDSA key size below minimum".into())
                    } else {
                        CryptoAlgorithmStatus::Accepted
                    }
                }
                Some(c) if c == BRAINPOOL_P256R1_OID => {
                    if !self.allow_brainpool {
                        CryptoAlgorithmStatus::Rejected(
                            "Brainpool ECDSA keys disallowed by crypto policy".into(),
                        )
                    } else if 256 < self.min_ecdsa_bits {
                        CryptoAlgorithmStatus::Rejected("ECDSA key size below minimum".into())
                    } else {
                        CryptoAlgorithmStatus::Accepted
                    }
                }
                Some(c) if c == BRAINPOOL_P384R1_OID => {
                    if !self.allow_brainpool {
                        CryptoAlgorithmStatus::Rejected(
                            "Brainpool ECDSA keys disallowed by crypto policy".into(),
                        )
                    } else if 384 < self.min_ecdsa_bits {
                        CryptoAlgorithmStatus::Rejected("ECDSA key size below minimum".into())
                    } else {
                        CryptoAlgorithmStatus::Accepted
                    }
                }
                Some(c) if c == BRAINPOOL_P512R1_OID => {
                    if !self.allow_brainpool {
                        CryptoAlgorithmStatus::Rejected(
                            "Brainpool ECDSA keys disallowed by crypto policy".into(),
                        )
                    } else if 512 < self.min_ecdsa_bits {
                        CryptoAlgorithmStatus::Rejected("ECDSA key size below minimum".into())
                    } else {
                        CryptoAlgorithmStatus::Accepted
                    }
                }
                _ => CryptoAlgorithmStatus::Rejected(
                    "unsupported or weak elliptic curve under crypto policy".into(),
                ),
            };
        }
        if spki.algorithm.oid == ED25519_OID {
            return if self.allow_ed25519 {
                CryptoAlgorithmStatus::Accepted
            } else {
                CryptoAlgorithmStatus::Rejected("Ed25519 keys disallowed by crypto policy".into())
            };
        }
        if spki.algorithm.oid == ED448_OID {
            return if self.allow_ed448 {
                CryptoAlgorithmStatus::Accepted
            } else {
                CryptoAlgorithmStatus::Rejected("Ed448 keys disallowed by crypto policy".into())
            };
        }
        if let Some(pqc_alg) = firmica_signing::pqc::pqc_algorithm_from_oid(spki.algorithm.oid) {
            return self.check_signature_algorithm(pqc_alg, None, at_time);
        }
        if spki.algorithm.oid == DSA_OID {
            return match self.dsa_expiration {
                Some(exp) if at_time >= exp => CryptoAlgorithmStatus::ExpiredAt {
                    expired_at: exp,
                    reason: "DSA public key expired under crypto policy".into(),
                },
                Some(_) => CryptoAlgorithmStatus::Accepted,
                None => CryptoAlgorithmStatus::Rejected("DSA keys disallowed by policy".into()),
            };
        }
        CryptoAlgorithmStatus::Rejected("unsupported certificate public key algorithm".into())
    }

    /// Evaluate a DER-encoded CRL's issuer signature algorithm against this crypto policy.
    ///
    /// Uses O(1) DER TLV skipping over `tbsCertList` so multi-megabyte CRLs with
    /// tens of thousands of revoked serials are never decoded just to inspect
    /// `CertificateList.signatureAlgorithm`.
    pub fn check_crl_crypto(&self, crl_der: &[u8], at_time: SystemTime) -> CryptoAlgorithmStatus {
        let Some(sig_alg) = extract_crl_signature_algorithm(crl_der) else {
            return CryptoAlgorithmStatus::Rejected("malformed CRL".into());
        };
        self.check_x509_signature_algorithm(&sig_alg, at_time)
    }

    /// Evaluate a DER-encoded RFC 6960 `OCSPResponse`'s signature algorithm against this crypto policy.
    pub fn check_ocsp_crypto(&self, ocsp_der: &[u8], at_time: SystemTime) -> CryptoAlgorithmStatus {
        let Some(sig_alg) = crate::revocation::extract_ocsp_signature_algorithm(ocsp_der) else {
            return CryptoAlgorithmStatus::Rejected("malformed OCSP response".into());
        };
        self.check_x509_signature_algorithm(&sig_alg, at_time)
    }

    fn check_rsa_bits(&self, bits: u32, at_time: SystemTime) -> CryptoAlgorithmStatus {
        if bits < 1024 || bits < self.min_rsa_bits {
            return CryptoAlgorithmStatus::Rejected(format!(
                "RSA key size {bits} bits is below required minimum {} bits",
                self.min_rsa_bits.max(1024)
            ));
        }
        let mut earliest_violation: Option<(u32, SystemTime)> = None;
        for rule in &self.rsa_key_size_rules {
            if bits < rule.min_bits && at_time >= rule.effective_from {
                match earliest_violation {
                    Some((_, prev_t)) if rule.effective_from >= prev_t => {}
                    _ => earliest_violation = Some((rule.min_bits, rule.effective_from)),
                }
            }
        }
        if let Some((min_bits, expired_at)) = earliest_violation {
            return CryptoAlgorithmStatus::ExpiredAt {
                expired_at,
                reason: format!("RSA key size {bits} bits is below required {min_bits} bits"),
            };
        }
        CryptoAlgorithmStatus::Accepted
    }
}

fn extract_crl_signature_algorithm(crl_der: &[u8]) -> Option<AlgorithmIdentifierOwned> {
    let mut outer = SliceReader::new(crl_der).ok()?;
    let alg = outer
        .sequence(|seq| {
            // Skip `tbsCertList` (SEQUENCE) without parsing `revokedCertificates`.
            let tbs = AnyRef::decode(seq)?;
            if tbs.tag() != Tag::Sequence {
                return Err(der::Error::new(
                    der::ErrorKind::TagUnexpected {
                        expected: Some(Tag::Sequence),
                        actual: tbs.tag(),
                    },
                    seq.position(),
                ));
            }
            let sig_alg = AlgorithmIdentifierOwned::decode(seq)?;
            // Confirm a trailing BIT STRING `signatureValue` is present.
            let sig_val = AnyRef::decode(seq)?;
            if sig_val.tag() != Tag::BitString || !seq.is_finished() {
                return Err(der::Error::new(
                    der::ErrorKind::TagUnexpected {
                        expected: Some(Tag::BitString),
                        actual: sig_val.tag(),
                    },
                    seq.position(),
                ));
            }
            Ok(sig_alg)
        })
        .ok()?;
    outer.is_finished().then_some(alg)
}

fn ecdsa_curve_bits(alg: SignatureAlgorithm) -> Option<u32> {
    match alg {
        SignatureAlgorithm::EcdsaP256Sha1
        | SignatureAlgorithm::EcdsaP256Sha256
        | SignatureAlgorithm::EcdsaP256Sha3_256
        | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => Some(256),
        SignatureAlgorithm::EcdsaP384Sha384
        | SignatureAlgorithm::EcdsaP384Sha3_384
        | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => Some(384),
        SignatureAlgorithm::EcdsaP521Sha512 | SignatureAlgorithm::EcdsaP521Sha3_512 => Some(521),
        SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => Some(512),
        _ => None,
    }
}

fn signature_digest(alg: SignatureAlgorithm) -> Option<DigestAlgorithm> {
    if alg.is_message_only() {
        None
    } else {
        Some(alg.digest())
    }
}

fn x509_sig_oid_digest(oid: ObjectIdentifier) -> Option<DigestAlgorithm> {
    if oid == OID_RSA_SHA1 || oid == OID_ECDSA_SHA1 || oid == OID_PLAIN_ECDSA_SHA1 {
        Some(DigestAlgorithm::Sha1)
    } else if oid == OID_RSA_SHA224 || oid == OID_ECDSA_SHA224 || oid == OID_PLAIN_ECDSA_SHA224 {
        Some(DigestAlgorithm::Sha224)
    } else if oid == OID_RSA_SHA256 || oid == OID_ECDSA_SHA256 || oid == OID_PLAIN_ECDSA_SHA256 {
        Some(DigestAlgorithm::Sha256)
    } else if oid == OID_RSA_SHA384 || oid == OID_ECDSA_SHA384 || oid == OID_PLAIN_ECDSA_SHA384 {
        Some(DigestAlgorithm::Sha384)
    } else if oid == OID_RSA_SHA512 || oid == OID_ECDSA_SHA512 || oid == OID_PLAIN_ECDSA_SHA512 {
        Some(DigestAlgorithm::Sha512)
    } else if oid == OID_RSA_SHA3_256 || oid == OID_ECDSA_SHA3_256 {
        Some(DigestAlgorithm::Sha3_256)
    } else if oid == OID_RSA_SHA3_384 || oid == OID_ECDSA_SHA3_384 {
        Some(DigestAlgorithm::Sha3_384)
    } else if oid == OID_RSA_SHA3_512 || oid == OID_ECDSA_SHA3_512 {
        Some(DigestAlgorithm::Sha3_512)
    } else if oid == OID_PLAIN_ECDSA_RIPEMD160 {
        Some(DigestAlgorithm::Ripemd160)
    } else {
        None
    }
}

fn oid_to_digest(oid: ObjectIdentifier) -> Option<DigestAlgorithm> {
    if oid == OID_SHA1 {
        Some(DigestAlgorithm::Sha1)
    } else if oid == OID_SHA224 {
        Some(DigestAlgorithm::Sha224)
    } else if oid == OID_SHA256 {
        Some(DigestAlgorithm::Sha256)
    } else if oid == OID_SHA384 {
        Some(DigestAlgorithm::Sha384)
    } else if oid == OID_SHA512 {
        Some(DigestAlgorithm::Sha512)
    } else if oid == OID_SHA3_224 {
        Some(DigestAlgorithm::Sha3_224)
    } else if oid == OID_SHA3_256 {
        Some(DigestAlgorithm::Sha3_256)
    } else if oid == OID_SHA3_384 {
        Some(DigestAlgorithm::Sha3_384)
    } else if oid == OID_SHA3_512 {
        Some(DigestAlgorithm::Sha3_512)
    } else if oid == OID_RIPEMD160 {
        Some(DigestAlgorithm::Ripemd160)
    } else {
        None
    }
}

fn extract_pss_hash_digest(params: Option<&der::Any>) -> Option<DigestAlgorithm> {
    let params = params?;
    if params.tag() != Tag::Sequence {
        return None;
    }
    let mut reader = SliceReader::new(params.value()).ok()?;
    let mut hash = DigestAlgorithm::Sha1;
    while !reader.is_finished() {
        let field = der::Any::decode(&mut reader).ok()?;
        if field.tag()
            == (Tag::ContextSpecific {
                number: der::TagNumber::N0,
                constructed: true,
            })
        {
            let alg = AlgorithmIdentifierOwned::from_der(field.value()).ok()?;
            hash = oid_to_digest(alg.oid)?;
        } else if field.tag()
            == (Tag::ContextSpecific {
                number: der::TagNumber::N1,
                constructed: true,
            })
        {
            let mgf = AlgorithmIdentifierOwned::from_der(field.value()).ok()?;
            if mgf.oid != MGF1_OID {
                return None;
            }
        }
    }
    Some(hash)
}

#[derive(Sequence)]
struct RsaPubKeyRef<'a> {
    modulus: UintRef<'a>,
    _exponent: UintRef<'a>,
}

fn rsa_modulus_bits(spki: &SubjectPublicKeyInfoOwned) -> Option<u32> {
    let key_bytes = spki.subject_public_key.as_bytes()?;
    let pk = RsaPubKeyRef::from_der(key_bytes).ok()?;
    let bytes = pk.modulus.as_bytes();
    let first = *bytes.first()?;
    if first == 0 {
        return None;
    }
    (bytes.len() as u32)
        .checked_mul(8)?
        .checked_sub(first.leading_zeros())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_etsi_119_312_key_size_and_algorithm_cutoffs() {
        let policy = CryptoValidationPolicy::default_etsi_119_312();
        let t_2026 = parse_iso8601_time("2026-06-01T00:00:00Z").unwrap();
        let t_2022 = parse_iso8601_time("2022-06-01T00:00:00Z").unwrap();
        let t_2012 = parse_iso8601_time("2012-06-01T00:00:00Z").unwrap();

        assert_eq!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                Some(2048),
                t_2026
            ),
            CryptoAlgorithmStatus::Accepted
        );
        assert_eq!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPssSha3_256,
                Some(2048),
                t_2026
            ),
            CryptoAlgorithmStatus::Accepted
        );
        assert_eq!(
            policy.check_signature_algorithm(SignatureAlgorithm::Ed448, None, t_2026),
            CryptoAlgorithmStatus::Accepted
        );
        assert_eq!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
                None,
                t_2026
            ),
            CryptoAlgorithmStatus::Accepted
        );
        // SHA-1 accepted in 2012, expired in 2026.
        assert_eq!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha1,
                Some(2048),
                t_2012
            ),
            CryptoAlgorithmStatus::Accepted
        );
        assert!(matches!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha1,
                Some(2048),
                t_2026
            ),
            CryptoAlgorithmStatus::ExpiredAt { .. }
        ));
        // DSA expired in 2020.
        assert!(matches!(
            policy.check_signature_algorithm(SignatureAlgorithm::DsaSha256, None, t_2026),
            CryptoAlgorithmStatus::ExpiredAt { .. }
        ));
        // 1920-bit RSA accepted in 2022 (>= 1900), expired in 2026 (< 2048 effective 2024).
        assert_eq!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                Some(1920),
                t_2022
            ),
            CryptoAlgorithmStatus::Accepted
        );
        assert!(matches!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                Some(1920),
                t_2026
            ),
            CryptoAlgorithmStatus::ExpiredAt { .. }
        ));

        // Custom digest expiration.
        let strict = policy.with_digest_expiration(
            DigestAlgorithm::Sha256,
            parse_iso8601_time("2025-01-01T00:00:00Z").unwrap(),
        );
        assert!(matches!(
            strict.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                Some(2048),
                t_2026
            ),
            CryptoAlgorithmStatus::ExpiredAt { .. }
        ));
    }
}
