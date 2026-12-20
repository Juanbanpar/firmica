//! ETSI TS 119 312 validation-time cryptographic algorithm and key-size policy.
//!
//! Evaluates whether signature algorithms, digest algorithms, and X.509 public keys
//! remain cryptographically acceptable at a given validation or Proof-of-Existence
//! (POE) instant.

use crate::time::parse_iso8601_time;
use der::{
    asn1::{ObjectIdentifier, UintRef},
    Decode, Sequence,
};
use firmica_signing::{DigestAlgorithm, SignatureAlgorithm};
use std::time::SystemTime;
use x509_cert::{spki::SubjectPublicKeyInfoOwned, Certificate};

const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_PSS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

const OID_RSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const OID_RSA_MD5: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.4");
const OID_ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");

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
    /// Optional expiration timestamps for SHA-2 digest algorithms.
    pub digest_expirations: Vec<(DigestAlgorithm, SystemTime)>,
    /// Optional expiration timestamps for signature algorithms.
    pub signature_expirations: Vec<(SignatureAlgorithm, SystemTime)>,
    /// RSA key-size minimum cutoff rules (checked in order; earliest matching cutoff applies).
    pub rsa_key_size_rules: Vec<RsaKeySizeRule>,
    /// Cutoff after which legacy SHA-1 certificate/signature algorithms are considered expired.
    pub sha1_expiration: Option<SystemTime>,
    /// Whether Ed25519 keys and signatures are accepted.
    pub allow_ed25519: bool,
    /// Whether NIST P-256 / P-384 / P-521 ECDSA keys are accepted.
    pub allow_ecdsa_nist: bool,
}

impl Default for CryptoValidationPolicy {
    fn default() -> Self {
        Self::default_etsi_119_312()
    }
}

impl CryptoValidationPolicy {
    /// Built-in cryptographic policy aligned with ETSI TS 119 312 / EU DSS default constraints:
    /// - SHA-1 considered expired after `2013-01-01T00:00:00Z`
    /// - MD5 unconditionally rejected
    /// - RSA `< 1900` bits expired `2020-01-01T00:00:00Z`; `< 2048` bits expired `2024-01-01T00:00:00Z`
    /// - SHA-256 / SHA-384 / SHA-512, RSA >= 2048, ECDSA P-256/P-384/P-521, and Ed25519 accepted
    pub fn default_etsi_119_312() -> Self {
        let t_2013 = parse_iso8601_time("2013-01-01T00:00:00Z").expect("valid constant");
        let t_2020 = parse_iso8601_time("2020-01-01T00:00:00Z").expect("valid constant");
        let t_2024 = parse_iso8601_time("2024-01-01T00:00:00Z").expect("valid constant");
        Self {
            digest_expirations: Vec::new(),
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
            sha1_expiration: Some(t_2013),
            allow_ed25519: true,
            allow_ecdsa_nist: true,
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
        if let Some((_, expires_at)) = self.digest_expirations.iter().find(|(a, _)| *a == alg) {
            if at_time >= *expires_at {
                return CryptoAlgorithmStatus::ExpiredAt {
                    expired_at: *expires_at,
                    reason: format!("digest algorithm {alg:?} expired under crypto policy"),
                };
            }
        }
        CryptoAlgorithmStatus::Accepted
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
            SignatureAlgorithm::EcdsaP256Sha256
                | SignatureAlgorithm::EcdsaP384Sha384
                | SignatureAlgorithm::EcdsaP521Sha512
        ) && !self.allow_ecdsa_nist
        {
            return CryptoAlgorithmStatus::Rejected(
                "NIST ECDSA disallowed by crypto policy".into(),
            );
        }
        if alg == SignatureAlgorithm::Ed25519 && !self.allow_ed25519 {
            return CryptoAlgorithmStatus::Rejected("Ed25519 disallowed by crypto policy".into());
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

    /// Evaluate an X.509 certificate's public key and issuer-signature algorithm at `at_time`.
    pub fn check_certificate_crypto(
        &self,
        cert_der: &[u8],
        at_time: SystemTime,
    ) -> CryptoAlgorithmStatus {
        let Ok(cert) = Certificate::from_der(cert_der) else {
            return CryptoAlgorithmStatus::Rejected("malformed X.509 certificate".into());
        };
        // Check issuer signature algorithm on the certificate itself.
        let sig_oid = cert.signature_algorithm.oid;
        if sig_oid == OID_RSA_MD5 {
            return CryptoAlgorithmStatus::Rejected(
                "MD5 certificate signature disallowed by crypto policy".into(),
            );
        }
        if sig_oid == OID_RSA_SHA1 || sig_oid == OID_ECDSA_SHA1 {
            return match self.sha1_expiration {
                Some(exp) if at_time >= exp => CryptoAlgorithmStatus::ExpiredAt {
                    expired_at: exp,
                    reason: "SHA-1 certificate signature expired under crypto policy".into(),
                },
                Some(_) => CryptoAlgorithmStatus::Accepted,
                None => CryptoAlgorithmStatus::Rejected(
                    "SHA-1 certificate signature disallowed by crypto policy".into(),
                ),
            };
        }

        // Check public key type and size.
        let spki = &cert.tbs_certificate.subject_public_key_info;
        if spki.algorithm.oid == RSA_OID || spki.algorithm.oid == RSA_PSS_OID {
            let Some(bits) = rsa_modulus_bits(spki) else {
                return CryptoAlgorithmStatus::Rejected("malformed RSA public key".into());
            };
            return self.check_rsa_bits(bits, at_time);
        }
        if spki.algorithm.oid == EC_OID {
            if !self.allow_ecdsa_nist {
                return CryptoAlgorithmStatus::Rejected(
                    "ECDSA keys disallowed by crypto policy".into(),
                );
            }
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<ObjectIdentifier>().ok());
            return match curve {
                Some(c) if c == P256_OID || c == P384_OID || c == P521_OID => {
                    CryptoAlgorithmStatus::Accepted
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
        CryptoAlgorithmStatus::Rejected("unsupported certificate public key algorithm".into())
    }

    fn check_rsa_bits(&self, bits: u32, at_time: SystemTime) -> CryptoAlgorithmStatus {
        if bits < 1024 {
            return CryptoAlgorithmStatus::Rejected(format!(
                "RSA key size {bits} bits is below absolute minimum"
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

fn signature_digest(alg: SignatureAlgorithm) -> Option<DigestAlgorithm> {
    match alg {
        SignatureAlgorithm::RsaPkcs1v15Sha256
        | SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::EcdsaP256Sha256 => Some(DigestAlgorithm::Sha256),
        SignatureAlgorithm::RsaPkcs1v15Sha384
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::EcdsaP384Sha384 => Some(DigestAlgorithm::Sha384),
        SignatureAlgorithm::RsaPkcs1v15Sha512
        | SignatureAlgorithm::RsaPssSha512
        | SignatureAlgorithm::EcdsaP521Sha512 => Some(DigestAlgorithm::Sha512),
        SignatureAlgorithm::Ed25519 => None,
    }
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

        assert_eq!(
            policy.check_signature_algorithm(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                Some(2048),
                t_2026
            ),
            CryptoAlgorithmStatus::Accepted
        );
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
