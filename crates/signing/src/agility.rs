//! Crypto-agility policy for deterministic signature algorithm selection and enforcement.

use crate::{DigestAlgorithm, SignatureAlgorithm, SigningCapability};

/// Preferred RSA signature padding scheme when a key supports both PKCS#1 v1.5 and RSASSA-PSS.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RsaPaddingPreference {
    /// RSASSA-PKCS1-v1_5 (default for broad compatibility with legacy Spanish e-Admin portals).
    #[default]
    Pkcs1v15,
    /// RSASSA-PSS with MGF1 matching the signature hash and salt length equal to digest length.
    Pss,
}

impl RsaPaddingPreference {
    /// Canonical lowercase configuration identifier.
    pub const fn as_config_id(self) -> &'static str {
        match self {
            Self::Pkcs1v15 => "pkcs1v15",
            Self::Pss => "pss",
        }
    }

    /// Parse a canonical configuration identifier.
    pub fn from_config_id(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "pkcs1v15" | "pkcs1" | "pkcs1_v15" => Some(Self::Pkcs1v15),
            "pss" | "rsassa_pss" | "rsassa-pss" => Some(Self::Pss),
            _ => None,
        }
    }
}

/// User- or organization-configured cryptographic agility rules.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CryptoAgilityPolicy {
    /// Preferred digest algorithm for RSA signing (`SHA-256`, `SHA-384`, or `SHA-512`).
    pub preferred_digest: DigestAlgorithm,
    /// Preferred RSA padding (`Pkcs1v15` or `Pss`) when the signing provider supports both.
    pub preferred_rsa_padding: RsaPaddingPreference,
    /// Digest algorithm used for outbound RFC 3161 `TimeStampReq` message imprints.
    pub tsa_digest: DigestAlgorithm,
    /// Explicit allowlist of permitted signature algorithms.
    pub allowed_algorithms: Vec<SignatureAlgorithm>,
    /// Minimum permitted RSA modulus length in bits (`2048`, `3072`, or `4096`).
    pub min_rsa_bits: u32,
    /// Whether legacy SHA-1 policy document hashes (used by AGE 1.8/1.9 and FacturaE 3.0/3.1)
    /// are permitted in signature policies.
    pub allow_legacy_policy_sha1: bool,
}

impl Default for CryptoAgilityPolicy {
    fn default() -> Self {
        Self {
            preferred_digest: DigestAlgorithm::Sha256,
            preferred_rsa_padding: RsaPaddingPreference::Pkcs1v15,
            tsa_digest: DigestAlgorithm::Sha256,
            allowed_algorithms: SignatureAlgorithm::ALL.to_vec(),
            min_rsa_bits: 2048,
            allow_legacy_policy_sha1: true,
        }
    }
}

impl CryptoAgilityPolicy {
    /// Returns `true` when `algorithm` (and optional RSA modulus size) is allowed by this policy.
    ///
    /// Fails closed for RSA algorithms when `rsa_bits` is `None` or smaller than `min_rsa_bits`.
    pub fn permits(&self, algorithm: SignatureAlgorithm, rsa_bits: Option<u32>) -> bool {
        if !self.allowed_algorithms.contains(&algorithm) {
            return false;
        }
        if algorithm.is_rsa() && rsa_bits.is_none_or(|bits| bits < self.min_rsa_bits) {
            return false;
        }
        true
    }

    /// Deterministically choose the best permitted algorithm from a key's advertised capabilities.
    ///
    /// Returns `None` if no advertised capability satisfies [`Self::allowed_algorithms`] and
    /// [`Self::min_rsa_bits`] (fail-closed).
    pub fn select_algorithm(
        &self,
        capabilities: &[SigningCapability],
        rsa_bits: Option<u32>,
    ) -> Option<SignatureAlgorithm> {
        let mut available: Vec<SignatureAlgorithm> = Vec::new();
        for cap in capabilities {
            if self.permits(cap.algorithm, rsa_bits) && !available.contains(&cap.algorithm) {
                available.push(cap.algorithm);
            }
        }
        if available.is_empty() {
            return None;
        }
        // Non-RSA keys (ECDSA, EdDSA, DSA): honor preferred digest family when multiple options exist.
        if !available.iter().any(|alg| alg.is_rsa()) {
            if let Some(&exact) = available
                .iter()
                .find(|alg| alg.digest() == self.preferred_digest)
            {
                return Some(exact);
            }
            return available.first().copied();
        }
        // For RSA keys, build a deterministic preference order honoring preferred padding & digest.
        let digest_order: &[DigestAlgorithm] = match self.preferred_digest {
            DigestAlgorithm::Sha256 => &[
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
                DigestAlgorithm::Sha3_256,
                DigestAlgorithm::Sha3_384,
                DigestAlgorithm::Sha3_512,
            ],
            DigestAlgorithm::Sha384 => &[
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha3_384,
                DigestAlgorithm::Sha3_512,
                DigestAlgorithm::Sha3_256,
            ],
            DigestAlgorithm::Sha512 => &[
                DigestAlgorithm::Sha512,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha3_512,
                DigestAlgorithm::Sha3_384,
                DigestAlgorithm::Sha3_256,
            ],
            DigestAlgorithm::Sha3_256 => &[
                DigestAlgorithm::Sha3_256,
                DigestAlgorithm::Sha3_384,
                DigestAlgorithm::Sha3_512,
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
            ],
            DigestAlgorithm::Sha3_384 => &[
                DigestAlgorithm::Sha3_384,
                DigestAlgorithm::Sha3_512,
                DigestAlgorithm::Sha3_256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
                DigestAlgorithm::Sha256,
            ],
            DigestAlgorithm::Sha3_512 => &[
                DigestAlgorithm::Sha3_512,
                DigestAlgorithm::Sha3_384,
                DigestAlgorithm::Sha3_256,
                DigestAlgorithm::Sha512,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha256,
            ],
            DigestAlgorithm::Sha1 => &[
                DigestAlgorithm::Sha1,
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
            ],
            DigestAlgorithm::Sha224
            | DigestAlgorithm::Sha3_224
            | DigestAlgorithm::Shake256
            | DigestAlgorithm::Ripemd160 => &[
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
            ],
        };
        let padding_order = match self.preferred_rsa_padding {
            RsaPaddingPreference::Pkcs1v15 => {
                [RsaPaddingPreference::Pkcs1v15, RsaPaddingPreference::Pss]
            }
            RsaPaddingPreference::Pss => {
                [RsaPaddingPreference::Pss, RsaPaddingPreference::Pkcs1v15]
            }
        };
        for padding in padding_order {
            for &digest in digest_order {
                let candidate = match (padding, digest) {
                    (RsaPaddingPreference::Pkcs1v15, DigestAlgorithm::Sha1) => {
                        Some(SignatureAlgorithm::RsaPkcs1v15Sha1)
                    }
                    (RsaPaddingPreference::Pkcs1v15, DigestAlgorithm::Sha256) => {
                        Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
                    }
                    (RsaPaddingPreference::Pkcs1v15, DigestAlgorithm::Sha384) => {
                        Some(SignatureAlgorithm::RsaPkcs1v15Sha384)
                    }
                    (RsaPaddingPreference::Pkcs1v15, DigestAlgorithm::Sha512) => {
                        Some(SignatureAlgorithm::RsaPkcs1v15Sha512)
                    }
                    (RsaPaddingPreference::Pkcs1v15, DigestAlgorithm::Sha3_256) => {
                        Some(SignatureAlgorithm::RsaPkcs1v15Sha3_256)
                    }
                    (RsaPaddingPreference::Pkcs1v15, DigestAlgorithm::Sha3_384) => {
                        Some(SignatureAlgorithm::RsaPkcs1v15Sha3_384)
                    }
                    (RsaPaddingPreference::Pkcs1v15, DigestAlgorithm::Sha3_512) => {
                        Some(SignatureAlgorithm::RsaPkcs1v15Sha3_512)
                    }
                    (RsaPaddingPreference::Pss, DigestAlgorithm::Sha256) => {
                        Some(SignatureAlgorithm::RsaPssSha256)
                    }
                    (RsaPaddingPreference::Pss, DigestAlgorithm::Sha384) => {
                        Some(SignatureAlgorithm::RsaPssSha384)
                    }
                    (RsaPaddingPreference::Pss, DigestAlgorithm::Sha512) => {
                        Some(SignatureAlgorithm::RsaPssSha512)
                    }
                    (RsaPaddingPreference::Pss, DigestAlgorithm::Sha3_256) => {
                        Some(SignatureAlgorithm::RsaPssSha3_256)
                    }
                    (RsaPaddingPreference::Pss, DigestAlgorithm::Sha3_384) => {
                        Some(SignatureAlgorithm::RsaPssSha3_384)
                    }
                    (RsaPaddingPreference::Pss, DigestAlgorithm::Sha3_512) => {
                        Some(SignatureAlgorithm::RsaPssSha3_512)
                    }
                    _ => None,
                };
                if let Some(cand) = candidate {
                    if available.contains(&cand) {
                        return Some(cand);
                    }
                }
            }
        }
        available.first().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_preferred_rsa_padding_and_digest_and_enforces_bounds() {
        let rsa_caps = SigningCapability::for_key(SignatureAlgorithm::RsaPkcs1v15Sha256);

        let default_policy = CryptoAgilityPolicy::default();
        assert_eq!(
            default_policy.select_algorithm(&rsa_caps, Some(2048)),
            Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
        );

        let pss_384 = CryptoAgilityPolicy {
            preferred_digest: DigestAlgorithm::Sha384,
            preferred_rsa_padding: RsaPaddingPreference::Pss,
            ..CryptoAgilityPolicy::default()
        };
        assert_eq!(
            pss_384.select_algorithm(&rsa_caps, Some(3072)),
            Some(SignatureAlgorithm::RsaPssSha384)
        );

        // Enforce minimum RSA modulus size (fail-closed, including unknown bit length).
        let rsa_3072_min = CryptoAgilityPolicy {
            min_rsa_bits: 3072,
            ..CryptoAgilityPolicy::default()
        };
        assert_eq!(rsa_3072_min.select_algorithm(&rsa_caps, None), None);
        assert_eq!(rsa_3072_min.select_algorithm(&rsa_caps, Some(2048)), None);
        assert_eq!(
            rsa_3072_min.select_algorithm(&rsa_caps, Some(3072)),
            Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
        );

        // Fallback to PKCS#1 v1.5 if backend does not advertise PSS.
        let pkcs1_only_caps = SigningCapability::for_key_algorithms(
            SignatureAlgorithm::supported_rsa_pkcs1v15_only(),
        );
        assert_eq!(
            pss_384.select_algorithm(&pkcs1_only_caps, Some(2048)),
            Some(SignatureAlgorithm::RsaPkcs1v15Sha384)
        );

        // ECDSA P-521 obeys allowlist.
        let p521_caps = SigningCapability::for_key(SignatureAlgorithm::EcdsaP521Sha512);
        assert_eq!(
            default_policy.select_algorithm(&p521_caps, None),
            Some(SignatureAlgorithm::EcdsaP521Sha512)
        );
        let p256_only = CryptoAgilityPolicy {
            allowed_algorithms: vec![SignatureAlgorithm::EcdsaP256Sha256],
            ..CryptoAgilityPolicy::default()
        };
        assert_eq!(p256_only.select_algorithm(&p521_caps, None), None);
    }
}
