//! RFC 5280 X.509 certificate path building and cryptographic chain verification.
//!
//! Performs offline verification of certificate chains against caller-supplied
//! [`TrustAnchor`]s at a supplied reference time. Does not access OS trust
//! stores or the network.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{asn1::ObjectIdentifier, Decode, Encode, Reader, SliceReader, Tag, Tagged};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_ecdsa_with_digest, check_signature, Integrity},
    DigestAlgorithm, SignatureAlgorithm,
};
use std::time::SystemTime;
use x509_cert::{
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
    },
    spki::AlgorithmIdentifierOwned,
    Certificate,
};

const MAX_CHAIN_DEPTH: usize = 8;
const MAX_PEM_BUNDLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PEM_ANCHORS: usize = 512;

const RSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const RSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.14");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const RSA_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.14");
const RSA_SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.15");
const RSA_SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.16");
const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const SHA3_224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.7");
const SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8");
const SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.9");
const SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.10");
const RIPEMD160: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.2.1");
const ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
const ECDSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const ECDSA_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.10");
const ECDSA_SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.11");
const ECDSA_SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.12");
const PLAIN_ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.1");
const PLAIN_ECDSA_SHA224: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.2");
const PLAIN_ECDSA_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.3");
const PLAIN_ECDSA_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.4");
const PLAIN_ECDSA_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.5");
const PLAIN_ECDSA_RIPEMD160: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.6");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
const DSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.3");
const DSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.2");

/// A caller-supplied X.509 trust anchor (root or directly trusted CA certificate).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustAnchor {
    /// DER-encoded X.509 certificate.
    pub certificate_der: Vec<u8>,
    /// Optional human-readable provider or anchor label (e.g. from an eIDAS TSL).
    pub label: Option<String>,
    /// Optional ETSI TS 119 612 service type URI (e.g. `CA/QC` or `TSA/QTST`).
    pub qualified_service_type: Option<String>,
}

impl TrustAnchor {
    /// Create a trust anchor from a DER-encoded X.509 certificate.
    pub fn from_der(der: Vec<u8>) -> Option<Self> {
        if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
            return None;
        }
        Certificate::from_der(&der).ok()?;
        Some(Self {
            certificate_der: der,
            label: None,
            qualified_service_type: None,
        })
    }

    /// Parse one or more `-----BEGIN CERTIFICATE-----` PEM blocks into trust anchors.
    pub fn from_pem_bundle(pem: &[u8]) -> Vec<Self> {
        if pem.len() > MAX_PEM_BUNDLE_BYTES {
            return Vec::new();
        }
        let Ok(text) = std::str::from_utf8(pem) else {
            return Vec::new();
        };
        let mut anchors = Vec::new();
        let mut in_block = false;
        let mut body = String::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed == "-----BEGIN CERTIFICATE-----" {
                in_block = true;
                body.clear();
            } else if trimmed == "-----END CERTIFICATE-----" && in_block {
                in_block = false;
                if let Ok(der) = B64.decode(&body) {
                    if let Some(anchor) = Self::from_der(der) {
                        anchors.push(anchor);
                        if anchors.len() >= MAX_PEM_ANCHORS {
                            break;
                        }
                    }
                }
                body.clear();
            } else if in_block {
                body.push_str(trimmed);
            }
        }
        anchors
    }
}

/// Outcome of RFC 5280 certificate path building and signature verification.
#[non_exhaustive]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChainStatus {
    /// Verified cryptographic path to a provided [`TrustAnchor`] with valid CA constraints
    /// and validity windows at the reference time.
    Trusted {
        /// Subject distinguished name of the matched trust anchor.
        anchor_subject: String,
        /// Number of certificates in the verified path (including leaf and anchor).
        chain_len: usize,
    },
    /// Cryptographically valid chain ending in a self-signed root not in `trust_anchors`.
    UntrustedRoot {
        /// Number of certificates in the verified path.
        chain_len: usize,
    },
    /// An issuer certificate along the path could not be found.
    IncompleteChain,
    /// At least one certificate in the path is expired or not yet valid at the reference time.
    ExpiredOrNotYetValid,
    /// A CA certificate in the path violates `BasicConstraints` (`cA=true` / `pathLenConstraint`)
    /// or `KeyUsage` (`keyCertSign`).
    ConstraintViolation,
    /// Cryptographic signature verification failed on a certificate link.
    InvalidSignature,
    /// A certificate link uses an unsupported signature algorithm (e.g. SHA-1/MD5).
    UnsupportedAlgorithm,
    /// Leaf certificate DER is malformed or exceeds bounds.
    InvalidCertificate,
}

/// Detailed result of offline certificate path verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ChainVerification {
    /// Overall path verification outcome.
    pub status: ChainStatus,
    /// Verified immediate issuer certificate DER (for downstream OCSP/CRL checks), when found.
    pub issuer_der: Option<Vec<u8>>,
    /// Matched trust anchor when `status` is [`ChainStatus::Trusted`].
    pub matched_anchor: Option<TrustAnchor>,
    /// Ordered chain `[leaf, intermediate..., root]` of DER certificates traversed.
    pub verified_chain_der: Vec<Vec<u8>>,
}

/// Verify an X.509 certificate chain from `leaf_der` through `intermediates_der`
/// up to `trust_anchors` at `at_time`.
pub fn verify_certificate_chain(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    trust_anchors: &[TrustAnchor],
    at_time: SystemTime,
) -> ChainVerification {
    let invalid = |status| ChainVerification {
        status,
        issuer_der: None,
        matched_anchor: None,
        verified_chain_der: Vec::new(),
    };
    if leaf_der.is_empty() || leaf_der.len() > MAX_CERTIFICATE_BYTES {
        return invalid(ChainStatus::InvalidCertificate);
    }
    let Ok(leaf) = Certificate::from_der(leaf_der) else {
        return invalid(ChainStatus::InvalidCertificate);
    };

    // Parse candidate intermediates and trust anchors up front.
    let parsed_anchors: Vec<(&TrustAnchor, Certificate)> = trust_anchors
        .iter()
        .filter(|a| a.certificate_der.len() <= MAX_CERTIFICATE_BYTES)
        .filter_map(|a| Some((a, Certificate::from_der(&a.certificate_der).ok()?)))
        .collect();
    let parsed_intermediates: Vec<(&[u8], Certificate)> = intermediates_der
        .iter()
        .filter(|d| !d.is_empty() && d.len() <= MAX_CERTIFICATE_BYTES)
        .filter_map(|d| Some((d.as_slice(), Certificate::from_der(d).ok()?)))
        .collect();

    if !is_valid_at(&leaf, at_time) {
        return invalid(ChainStatus::ExpiredOrNotYetValid);
    }

    // Direct trust anchor match (e.g. pinned leaf or trusted self-signed certificate).
    if let Some((anchor, cert)) = parsed_anchors
        .iter()
        .find(|(a, _)| a.certificate_der.as_slice() == leaf_der)
    {
        return ChainVerification {
            status: ChainStatus::Trusted {
                anchor_subject: cert.tbs_certificate.subject.to_string(),
                chain_len: 1,
            },
            issuer_der: Some(anchor.certificate_der.clone()),
            matched_anchor: Some((*anchor).clone()),
            verified_chain_der: vec![leaf_der.to_vec()],
        };
    }

    let mut path_der = vec![leaf_der.to_vec()];
    let mut current = leaf;
    let mut immediate_issuer_der: Option<Vec<u8>> = None;
    let mut intermediate_ca_count: usize = 0;

    for depth in 0..MAX_CHAIN_DEPTH {
        // 1. Check trust anchors first as direct issuer of `current`.
        if let Some((anchor, anchor_cert)) =
            find_verified_issuer(&current, parsed_anchors.iter().map(|(a, c)| (*a, c)))
        {
            match verify_cert_link(&current, anchor_cert) {
                Ok(()) => {}
                Err(status) => {
                    return ChainVerification {
                        status,
                        issuer_der: immediate_issuer_der,
                        matched_anchor: None,
                        verified_chain_der: path_der,
                    };
                }
            }
            if !is_valid_at(anchor_cert, at_time) {
                return ChainVerification {
                    status: ChainStatus::ExpiredOrNotYetValid,
                    issuer_der: immediate_issuer_der,
                    matched_anchor: None,
                    verified_chain_der: path_der,
                };
            }
            if !check_ca_constraints(anchor_cert, intermediate_ca_count) {
                return ChainVerification {
                    status: ChainStatus::ConstraintViolation,
                    issuer_der: immediate_issuer_der,
                    matched_anchor: None,
                    verified_chain_der: path_der,
                };
            }
            if depth == 0 {
                immediate_issuer_der = Some(anchor.certificate_der.clone());
            }
            path_der.push(anchor.certificate_der.clone());
            return ChainVerification {
                status: ChainStatus::Trusted {
                    anchor_subject: anchor_cert.tbs_certificate.subject.to_string(),
                    chain_len: path_der.len(),
                },
                issuer_der: immediate_issuer_der,
                matched_anchor: Some(anchor.clone()),
                verified_chain_der: path_der,
            };
        }

        // 2. Check if `current` is self-issued and self-signed (untrusted root).
        if current.tbs_certificate.issuer == current.tbs_certificate.subject
            && verify_cert_link(&current, &current).is_ok()
        {
            if depth == 0 {
                immediate_issuer_der = Some(path_der[0].clone());
            }
            return ChainVerification {
                status: ChainStatus::UntrustedRoot {
                    chain_len: path_der.len(),
                },
                issuer_der: immediate_issuer_der,
                matched_anchor: None,
                verified_chain_der: path_der,
            };
        }

        // 3. Look for a verified intermediate issuer not already in `path_der`.
        let next = find_verified_issuer(
            &current,
            parsed_intermediates
                .iter()
                .filter(|(raw, _)| !path_der.iter().any(|seen| seen.as_slice() == *raw))
                .map(|(raw, c)| (*raw, c)),
        );
        let Some((issuer_raw, issuer_cert)) = next else {
            return ChainVerification {
                status: ChainStatus::IncompleteChain,
                issuer_der: immediate_issuer_der,
                matched_anchor: None,
                verified_chain_der: path_der,
            };
        };

        if let Err(status) = verify_cert_link(&current, issuer_cert) {
            return ChainVerification {
                status,
                issuer_der: immediate_issuer_der,
                matched_anchor: None,
                verified_chain_der: path_der,
            };
        }
        if !is_valid_at(issuer_cert, at_time) {
            return ChainVerification {
                status: ChainStatus::ExpiredOrNotYetValid,
                issuer_der: immediate_issuer_der,
                matched_anchor: None,
                verified_chain_der: path_der,
            };
        }
        if !check_ca_constraints(issuer_cert, intermediate_ca_count) {
            return ChainVerification {
                status: ChainStatus::ConstraintViolation,
                issuer_der: immediate_issuer_der,
                matched_anchor: None,
                verified_chain_der: path_der,
            };
        }

        if depth == 0 {
            immediate_issuer_der = Some(issuer_raw.to_vec());
        }
        path_der.push(issuer_raw.to_vec());
        if issuer_cert.tbs_certificate.issuer != issuer_cert.tbs_certificate.subject {
            intermediate_ca_count += 1;
        }
        current = issuer_cert.clone();
    }

    ChainVerification {
        status: ChainStatus::ConstraintViolation,
        issuer_der: immediate_issuer_der,
        matched_anchor: None,
        verified_chain_der: path_der,
    }
}

/// Verify an arbitrary ASN.1 `TBS` payload signature under `issuer` using
/// `signature_algorithm` and `signature_bytes` (DER ECDSA, big-endian RSA, or raw Ed25519).
pub(crate) fn verify_x509_signature(
    issuer: &Certificate,
    signature_algorithm: &AlgorithmIdentifierOwned,
    tbs_bytes: &[u8],
    signature_bytes: &[u8],
) -> Result<(), ChainStatus> {
    enum VerifierAlg {
        Standard(SignatureAlgorithm),
        RsaPkcs1(DigestAlgorithm),
        RsaPss {
            hash: DigestAlgorithm,
            mgf1: DigestAlgorithm,
            salt_len: usize,
        },
        Ecdsa {
            digest: DigestAlgorithm,
            fixed: bool,
        },
        Dsa(DigestAlgorithm),
    }

    let rsa_params_ok = signature_algorithm
        .parameters
        .as_ref()
        .is_none_or(|p| p.is_null());
    let params_absent = signature_algorithm.parameters.is_none();
    let alg = match signature_algorithm.oid {
        RSA_SHA1 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha1),
        RSA_SHA224 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha224),
        RSA_SHA256 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha256),
        RSA_SHA384 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha384),
        RSA_SHA512 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha512),
        RSA_SHA3_256 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha3_256),
        RSA_SHA3_384 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha3_384),
        RSA_SHA3_512 if rsa_params_ok => VerifierAlg::RsaPkcs1(DigestAlgorithm::Sha3_512),
        RSASSA_PSS => {
            let (hash, mgf1, salt_len) =
                decode_pss_params(signature_algorithm.parameters.as_ref())?;
            VerifierAlg::RsaPss {
                hash,
                mgf1,
                salt_len,
            }
        }
        ECDSA_SHA1 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha1,
            fixed: false,
        },
        ECDSA_SHA224 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha224,
            fixed: false,
        },
        ECDSA_SHA256 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha256,
            fixed: false,
        },
        ECDSA_SHA384 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha384,
            fixed: false,
        },
        ECDSA_SHA512 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha512,
            fixed: false,
        },
        ECDSA_SHA3_256 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha3_256,
            fixed: false,
        },
        ECDSA_SHA3_384 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha3_384,
            fixed: false,
        },
        ECDSA_SHA3_512 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha3_512,
            fixed: false,
        },
        PLAIN_ECDSA_SHA1 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha1,
            fixed: true,
        },
        PLAIN_ECDSA_SHA224 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha224,
            fixed: true,
        },
        PLAIN_ECDSA_SHA256 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha256,
            fixed: true,
        },
        PLAIN_ECDSA_SHA384 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha384,
            fixed: true,
        },
        PLAIN_ECDSA_SHA512 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Sha512,
            fixed: true,
        },
        PLAIN_ECDSA_RIPEMD160 if params_absent => VerifierAlg::Ecdsa {
            digest: DigestAlgorithm::Ripemd160,
            fixed: true,
        },
        ED25519 if params_absent => VerifierAlg::Standard(SignatureAlgorithm::Ed25519),
        ED448 if params_absent => VerifierAlg::Standard(SignatureAlgorithm::Ed448),
        DSA_SHA1 => VerifierAlg::Dsa(DigestAlgorithm::Sha1),
        DSA_SHA256 => VerifierAlg::Dsa(DigestAlgorithm::Sha256),
        _ => return Err(ChainStatus::UnsupportedAlgorithm),
    };

    let check = match alg {
        VerifierAlg::Standard(a) => check_signature(issuer, a, tbs_bytes, signature_bytes, false),
        VerifierAlg::RsaPkcs1(d) => firmica_signing::verification::check_rsa_pkcs1_with_digest(
            issuer,
            d,
            tbs_bytes,
            signature_bytes,
        ),
        VerifierAlg::RsaPss {
            hash,
            mgf1,
            salt_len,
        } => firmica_signing::verification::check_rsa_pss_with_params(
            issuer,
            hash,
            mgf1,
            salt_len,
            tbs_bytes,
            signature_bytes,
        ),
        VerifierAlg::Ecdsa { digest, fixed } => {
            check_ecdsa_with_digest(issuer, digest, tbs_bytes, signature_bytes, fixed)
        }
        VerifierAlg::Dsa(d) => firmica_signing::verification::check_dsa_with_digest(
            issuer,
            d,
            tbs_bytes,
            signature_bytes,
        ),
    };
    match check.status {
        Integrity::Valid => Ok(()),
        Integrity::Invalid => Err(ChainStatus::InvalidSignature),
        Integrity::Unsupported => Err(ChainStatus::UnsupportedAlgorithm),
    }
}

pub(crate) fn verify_cert_link(
    subject: &Certificate,
    issuer: &Certificate,
) -> Result<(), ChainStatus> {
    let tbs = subject
        .tbs_certificate
        .to_der()
        .map_err(|_| ChainStatus::InvalidCertificate)?;
    let sig = subject
        .signature
        .as_bytes()
        .ok_or(ChainStatus::InvalidSignature)?;
    verify_x509_signature(issuer, &subject.signature_algorithm, &tbs, sig)
}

pub(crate) fn is_valid_at(cert: &Certificate, at_time: SystemTime) -> bool {
    let validity = &cert.tbs_certificate.validity;
    let not_before = validity.not_before.to_system_time();
    let not_after = validity.not_after.to_system_time();
    at_time >= not_before && at_time <= not_after
}

fn find_verified_issuer<'a, T: Copy>(
    subject: &Certificate,
    candidates: impl Iterator<Item = (T, &'a Certificate)>,
) -> Option<(T, &'a Certificate)> {
    let subject_aki = extract_aki_key_id(subject);
    let mut name_matches: Vec<(T, &'a Certificate, bool)> = candidates
        .filter(|(_, cand)| cand.tbs_certificate.subject == subject.tbs_certificate.issuer)
        .map(|(tag, cand)| {
            let ski_match = match (&subject_aki, extract_ski_key_id(cand)) {
                (Some(aki), Some(ski)) => aki == &ski,
                _ => false,
            };
            (tag, cand, ski_match)
        })
        .collect();
    // Prefer candidates whose SKI matches the child's AKI.
    name_matches.sort_by_key(|(_, _, ski_match)| !*ski_match);
    // Prefer a candidate whose signature verifies cleanly, falling back to first name match so
    // an invalid signature is reported as InvalidSignature rather than IncompleteChain.
    if let Some((tag, cand, _)) = name_matches
        .iter()
        .find(|(_, cand, _)| verify_cert_link(subject, cand).is_ok())
    {
        return Some((*tag, *cand));
    }
    name_matches.first().map(|(tag, cand, _)| (*tag, *cand))
}

fn check_ca_constraints(ca: &Certificate, sub_ca_count: usize) -> bool {
    let Some(exts) = &ca.tbs_certificate.extensions else {
        return false;
    };
    let mut is_ca = false;
    for ext in exts {
        if ext.extn_id == ObjectIdentifier::new_unwrap("2.5.29.19") {
            let Ok(bc) = BasicConstraints::from_der(ext.extn_value.as_bytes()) else {
                return false;
            };
            if !bc.ca {
                return false;
            }
            if let Some(max_len) = bc.path_len_constraint {
                if sub_ca_count > usize::from(max_len) {
                    return false;
                }
            }
            is_ca = true;
        } else if ext.extn_id == ObjectIdentifier::new_unwrap("2.5.29.15") {
            let Ok(ku) = KeyUsage::from_der(ext.extn_value.as_bytes()) else {
                return false;
            };
            if !ku.0.contains(KeyUsages::KeyCertSign) {
                return false;
            }
        }
    }
    is_ca
}

fn extract_aki_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    let ext = exts
        .iter()
        .find(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.35"))?;
    let aki = AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    aki.key_identifier.map(|id| id.as_bytes().to_vec())
}

fn extract_ski_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    let ext = exts
        .iter()
        .find(|e| e.extn_id == ObjectIdentifier::new_unwrap("2.5.29.14"))?;
    let ski = SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    Some(ski.0.as_bytes().to_vec())
}

fn oid_to_digest(oid: ObjectIdentifier) -> Option<DigestAlgorithm> {
    if oid == SHA1 {
        Some(DigestAlgorithm::Sha1)
    } else if oid == SHA224 {
        Some(DigestAlgorithm::Sha224)
    } else if oid == SHA256 {
        Some(DigestAlgorithm::Sha256)
    } else if oid == SHA384 {
        Some(DigestAlgorithm::Sha384)
    } else if oid == SHA512 {
        Some(DigestAlgorithm::Sha512)
    } else if oid == SHA3_224 {
        Some(DigestAlgorithm::Sha3_224)
    } else if oid == SHA3_256 {
        Some(DigestAlgorithm::Sha3_256)
    } else if oid == SHA3_384 {
        Some(DigestAlgorithm::Sha3_384)
    } else if oid == SHA3_512 {
        Some(DigestAlgorithm::Sha3_512)
    } else if oid == RIPEMD160 {
        Some(DigestAlgorithm::Ripemd160)
    } else {
        None
    }
}

fn decode_pss_params(
    params: Option<&der::Any>,
) -> Result<(DigestAlgorithm, DigestAlgorithm, usize), ChainStatus> {
    let params = params.ok_or(ChainStatus::UnsupportedAlgorithm)?;
    if params.tag() != Tag::Sequence {
        return Err(ChainStatus::InvalidSignature);
    }
    let mut reader = SliceReader::new(params.value()).map_err(|_| ChainStatus::InvalidSignature)?;
    let mut hash_oid: ObjectIdentifier = SHA1;
    let mut mgf_hash_oid: ObjectIdentifier = SHA1;
    let mut salt_len: u32 = 20;
    let mut trailer: u8 = 1;
    while !reader.is_finished() {
        let field = der::Any::decode(&mut reader).map_err(|_| ChainStatus::InvalidSignature)?;
        match field.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                let alg = AlgorithmIdentifierOwned::from_der(field.value())
                    .map_err(|_| ChainStatus::InvalidSignature)?;
                if alg.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                    return Err(ChainStatus::InvalidSignature);
                }
                hash_oid = alg.oid;
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {
                let mgf = AlgorithmIdentifierOwned::from_der(field.value())
                    .map_err(|_| ChainStatus::InvalidSignature)?;
                if mgf.oid != MGF1 {
                    return Err(ChainStatus::UnsupportedAlgorithm);
                }
                let inner: AlgorithmIdentifierOwned = mgf
                    .parameters
                    .as_ref()
                    .ok_or(ChainStatus::InvalidSignature)?
                    .decode_as()
                    .map_err(|_| ChainStatus::InvalidSignature)?;
                if inner.parameters.as_ref().is_some_and(|p| !p.is_null()) {
                    return Err(ChainStatus::InvalidSignature);
                }
                mgf_hash_oid = inner.oid;
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 2 => {
                salt_len =
                    u32::from_der(field.value()).map_err(|_| ChainStatus::InvalidSignature)?;
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 3 => {
                trailer = u8::from_der(field.value()).map_err(|_| ChainStatus::InvalidSignature)?;
            }
            _ => return Err(ChainStatus::UnsupportedAlgorithm),
        }
    }
    if trailer != 1 {
        return Err(ChainStatus::UnsupportedAlgorithm);
    }
    let hash = oid_to_digest(hash_oid).ok_or(ChainStatus::UnsupportedAlgorithm)?;
    let mgf1 = oid_to_digest(mgf_hash_oid).ok_or(ChainStatus::UnsupportedAlgorithm)?;
    Ok((hash, mgf1, salt_len as usize))
}
