//! RFC 5280 X.509 certificate path building and cryptographic chain verification.
//!
//! Performs offline verification of certificate chains against caller-supplied
//! [`TrustAnchor`]s under configurable [`ValidationModel`] (`Shell`, `Chain`, `Hybrid`),
//! with backtracking across bridge/cross-certified CAs and RFC 5280 enforcement of
//! `BasicConstraints`, `KeyUsage`, `NameConstraints`, `CertificatePolicies` /
//! `PolicyMappings` / `PolicyConstraints` / `InhibitAnyPolicy`, and critical CA extensions.
//!
//! Does not access OS trust stores or the network.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{asn1::ObjectIdentifier, Any, Decode, Encode, Reader, SliceReader, Tag, Tagged};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_ecdsa_with_digest, check_signature, Integrity},
    DigestAlgorithm, SignatureAlgorithm,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
    time::SystemTime,
};
use x509_cert::{
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, KeyUsage, KeyUsages, SubjectKeyIdentifier,
    },
    name::Name,
    spki::AlgorithmIdentifierOwned,
    Certificate,
};

const MAX_CHAIN_DEPTH: usize = 8;
const MAX_SEARCH_NODES: usize = 256;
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

// RFC 5280 extension OIDs
const OID_SKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.14");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const OID_SAN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_IAN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.18");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");
const OID_CRL_DP: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.31");
const OID_CERT_POLICIES: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32");
const OID_ANY_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.32.0");
const OID_POLICY_MAPPINGS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.33");
const OID_AKI: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.35");
const OID_POLICY_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.36");
const OID_EKU: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_FRESHEST_CRL: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.46");
const OID_INHIBIT_ANY_POLICY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.54");
const OID_AIA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");
const OID_QC_STATEMENTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.3");
const OID_OCSP_NOCHECK: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.5");

/// Certificate chain temporal validation model (ETSI EN 319 102-1 / EU DSS `Model`).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ValidationModel {
    /// **Shell model** (default): every certificate in the path must be valid at `at_time`.
    #[default]
    Shell,
    /// **Chain model**: leaf certificate must be valid at `at_time`, and each issuer CA
    /// must be valid at the issuance (`notBefore`) of its immediate child certificate.
    Chain,
    /// **Hybrid model**: Shell model for the end-entity certificate (valid at `at_time`),
    /// Chain model for every CA certificate above it (valid at its child's `notBefore`).
    Hybrid,
}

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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    /// A CA certificate in the path violates RFC 5280 constraints (`BasicConstraints`,
    /// `pathLenConstraint`, `KeyUsage`, `NameConstraints`, `CertificatePolicies`, or an
    /// unrecognized critical CA extension).
    ConstraintViolation,
    /// Cryptographic signature verification failed on a certificate link.
    InvalidSignature,
    /// A certificate link uses an unsupported signature algorithm.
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
/// up to `trust_anchors` at `at_time` using [`ValidationModel::Shell`].
pub fn verify_certificate_chain(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    trust_anchors: &[TrustAnchor],
    at_time: SystemTime,
) -> ChainVerification {
    verify_certificate_chain_with_model(
        leaf_der,
        intermediates_der,
        trust_anchors,
        at_time,
        ValidationModel::Shell,
    )
}

#[derive(Clone, Debug, Default)]
struct TrustAnchorPoolInner {
    entries: Vec<(TrustAnchor, Certificate)>,
    by_subject_der: HashMap<Vec<u8>, Vec<usize>>,
    by_cert_der: HashMap<Vec<u8>, usize>,
}

impl TrustAnchorPoolInner {
    fn with_capacity(cap: usize) -> Self {
        Self {
            entries: Vec::with_capacity(cap),
            by_subject_der: HashMap::with_capacity(cap),
            by_cert_der: HashMap::with_capacity(cap),
        }
    }
}

/// Pre-parsed, subject-indexed, cheaply cloneable (`Arc`-backed) pool of [`TrustAnchor`]
/// certificates for high-throughput certificate chain validation without repeatedly
/// DER-parsing thousands of TSL anchors.
///
/// Empty pools perform zero heap allocation. Cloning a `TrustAnchorPool` is O(1).
/// Mutating methods ([`Self::push`], [`Self::extend`]) use copy-on-write (`Arc::make_mut`)
/// so shared pools can be reused safely across requests without unnecessary copies.
#[derive(Clone, Debug, Default)]
pub struct TrustAnchorPool {
    inner: Option<Arc<TrustAnchorPoolInner>>,
}

impl TrustAnchorPool {
    /// Construct an empty [`TrustAnchorPool`] without allocating.
    pub const fn new() -> Self {
        Self { inner: None }
    }

    /// Parse and index all valid certificates in `trust_anchors` once in O(N).
    ///
    /// Preserves TSL qualification metadata on duplicate DER certificates via [`Self::extend`].
    pub fn from_anchors(trust_anchors: &[TrustAnchor]) -> Self {
        if trust_anchors.is_empty() {
            return Self::new();
        }
        let mut pool = Self {
            inner: Some(Arc::new(TrustAnchorPoolInner::with_capacity(
                trust_anchors.len(),
            ))),
        };
        pool.extend(trust_anchors.iter().cloned());
        pool
    }

    /// Build a pool from all granted anchors across one or more Trusted Lists at `at_time`.
    pub fn from_trusted_lists(
        trusted_lists: &[crate::TrustedListSummary],
        at_time: SystemTime,
    ) -> Self {
        let mut pool = Self::new();
        for tsl in trusted_lists {
            pool.extend(tsl.anchors_at(at_time));
        }
        pool
    }

    /// Parse and insert a single [`TrustAnchor`], skipping duplicates and invalid DER.
    pub fn push(&mut self, anchor: TrustAnchor) {
        self.extend(std::iter::once(anchor));
    }

    /// Parse and insert additional [`TrustAnchor`]s, skipping duplicates and invalid DER.
    ///
    /// If an identical DER certificate is already present without TSL qualification metadata
    /// (`qualified_service_type.is_none()`), and the incoming anchor carries qualification
    /// metadata, the existing entry is upgraded in place so Trusted List qualification is
    /// never silently shadowed by a plain root anchor.
    pub fn extend<I>(&mut self, anchors: I)
    where
        I: IntoIterator<Item = TrustAnchor>,
    {
        let iter = anchors.into_iter();
        let (lower_hint, _) = iter.size_hint();
        for anchor in iter {
            if anchor.certificate_der.is_empty()
                || anchor.certificate_der.len() > MAX_CERTIFICATE_BYTES
            {
                continue;
            }
            if let Some(existing_inner) = self.inner.as_deref() {
                if let Some(&idx) = existing_inner.by_cert_der.get(&anchor.certificate_der) {
                    let existing = &existing_inner.entries[idx].0;
                    let upgrade_qual = existing.qualified_service_type.is_none()
                        && anchor.qualified_service_type.is_some();
                    let upgrade_label = existing.label.is_none() && anchor.label.is_some();
                    if upgrade_qual || upgrade_label {
                        let inner = Arc::make_mut(
                            self.inner
                                .get_or_insert_with(|| Arc::new(TrustAnchorPoolInner::default())),
                        );
                        if upgrade_qual {
                            inner.entries[idx].0.qualified_service_type =
                                anchor.qualified_service_type;
                            if anchor.label.is_some() {
                                inner.entries[idx].0.label = anchor.label;
                            }
                        } else if upgrade_label {
                            inner.entries[idx].0.label = anchor.label;
                        }
                    }
                    continue;
                }
            }
            let Ok(cert) = Certificate::from_der(&anchor.certificate_der) else {
                continue;
            };
            let arc = self.inner.get_or_insert_with(|| {
                Arc::new(TrustAnchorPoolInner::with_capacity(lower_hint.max(1)))
            });
            let inner = Arc::make_mut(arc);
            let idx = inner.entries.len();
            if let Ok(subj_der) = cert.tbs_certificate.subject.to_der() {
                inner.by_subject_der.entry(subj_der).or_default().push(idx);
            }
            inner
                .by_cert_der
                .insert(anchor.certificate_der.clone(), idx);
            inner.entries.push((anchor, cert));
        }
    }

    /// O(1) membership check by exact certificate DER bytes.
    pub(crate) fn contains_cert_der(&self, der: &[u8]) -> bool {
        self.inner
            .as_deref()
            .is_some_and(|inner| inner.by_cert_der.contains_key(der))
    }

    /// O(1) lookup of all pre-parsed `(TrustAnchor, Certificate)` entries matching `subject_der`.
    pub(crate) fn find_by_subject_der<'a>(
        &'a self,
        subject_der: &[u8],
    ) -> impl Iterator<Item = (&'a TrustAnchor, &'a Certificate)> {
        self.inner
            .as_deref()
            .and_then(|inner| {
                inner
                    .by_subject_der
                    .get(subject_der)
                    .map(|indices| (inner, indices))
            })
            .into_iter()
            .flat_map(|(inner, indices)| {
                indices
                    .iter()
                    .map(move |&idx| (&inner.entries[idx].0, &inner.entries[idx].1))
            })
    }

    /// Iterate over all pre-parsed `(TrustAnchor, Certificate)` entries without re-parsing DER.
    pub(crate) fn iter_parsed(&self) -> impl Iterator<Item = (&TrustAnchor, &Certificate)> {
        let slice = self
            .inner
            .as_deref()
            .map_or(&[][..], |inner| inner.entries.as_slice());
        slice.iter().map(|(anchor, cert)| (anchor, cert))
    }

    /// Iterate over all indexed [`TrustAnchor`] entries in this pool.
    pub fn iter(&self) -> impl Iterator<Item = &TrustAnchor> {
        let slice = self
            .inner
            .as_deref()
            .map_or(&[][..], |inner| inner.entries.as_slice());
        slice.iter().map(|(anchor, _)| anchor)
    }

    /// Collect all indexed [`TrustAnchor`] entries into a `Vec`.
    pub fn anchors(&self) -> Vec<TrustAnchor> {
        self.iter().cloned().collect()
    }

    /// Returns `true` if any anchor in the pool carries an ETSI TS 119 612 `qualified_service_type`.
    pub fn has_qualified_anchors(&self) -> bool {
        self.iter()
            .any(|anchor| anchor.qualified_service_type.is_some())
    }

    /// Number of indexed valid trust anchors.
    pub fn len(&self) -> usize {
        self.inner.as_deref().map_or(0, |inner| inner.entries.len())
    }

    /// Returns `true` if the pool contains no valid trust anchors.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<'a> IntoIterator for &'a TrustAnchorPool {
    type Item = &'a TrustAnchor;
    type IntoIter = std::iter::Map<
        std::slice::Iter<'a, (TrustAnchor, Certificate)>,
        fn(&'a (TrustAnchor, Certificate)) -> &'a TrustAnchor,
    >;

    fn into_iter(self) -> Self::IntoIter {
        fn project(entry: &(TrustAnchor, Certificate)) -> &TrustAnchor {
            &entry.0
        }
        let slice = self
            .inner
            .as_deref()
            .map_or(&[][..], |inner| inner.entries.as_slice());
        slice
            .iter()
            .map(project as fn(&'a (TrustAnchor, Certificate)) -> &'a TrustAnchor)
    }
}

impl From<TrustAnchor> for TrustAnchorPool {
    fn from(anchor: TrustAnchor) -> Self {
        let mut pool = Self::new();
        pool.push(anchor);
        pool
    }
}

impl<const N: usize> From<[TrustAnchor; N]> for TrustAnchorPool {
    fn from(anchors: [TrustAnchor; N]) -> Self {
        if N == 0 {
            return Self::new();
        }
        let mut pool = Self::new();
        pool.extend(anchors);
        pool
    }
}

impl From<&[TrustAnchor]> for TrustAnchorPool {
    fn from(anchors: &[TrustAnchor]) -> Self {
        Self::from_anchors(anchors)
    }
}

impl From<Vec<TrustAnchor>> for TrustAnchorPool {
    fn from(anchors: Vec<TrustAnchor>) -> Self {
        if anchors.is_empty() {
            return Self::new();
        }
        let mut pool = Self::new();
        pool.extend(anchors);
        pool
    }
}

impl std::iter::Extend<TrustAnchor> for TrustAnchorPool {
    fn extend<T: IntoIterator<Item = TrustAnchor>>(&mut self, iter: T) {
        TrustAnchorPool::extend(self, iter);
    }
}

impl std::iter::FromIterator<TrustAnchor> for TrustAnchorPool {
    fn from_iter<T: IntoIterator<Item = TrustAnchor>>(iter: T) -> Self {
        let mut pool = Self::new();
        pool.extend(iter);
        pool
    }
}

/// Verify an X.509 certificate chain under an explicit [`ValidationModel`] (`Shell`, `Chain`,
/// or `Hybrid`) using backtracking path building and full RFC 5280 path validation.
pub fn verify_certificate_chain_with_model(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    trust_anchors: &[TrustAnchor],
    at_time: SystemTime,
    model: ValidationModel,
) -> ChainVerification {
    let pool = TrustAnchorPool::from_anchors(trust_anchors);
    verify_certificate_chain_with_pool(leaf_der, intermediates_der, &pool, at_time, model)
}

/// High-throughput variant of [`verify_certificate_chain_with_model`] reusing a pre-parsed,
/// subject-indexed [`TrustAnchorPool`] across multiple signatures or timestamps.
pub fn verify_certificate_chain_with_pool(
    leaf_der: &[u8],
    intermediates_der: &[Vec<u8>],
    pool: &TrustAnchorPool,
    at_time: SystemTime,
    model: ValidationModel,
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

    if !is_valid_at(&leaf, at_time) {
        return invalid(ChainStatus::ExpiredOrNotYetValid);
    }

    // Direct trust anchor match (O(1) hash lookup).
    if let Some(inner) = pool.inner.as_deref() {
        if let Some(&idx) = inner.by_cert_der.get(leaf_der) {
            let (anchor, cert) = &inner.entries[idx];
            return ChainVerification {
                status: ChainStatus::Trusted {
                    anchor_subject: cert.tbs_certificate.subject.to_string(),
                    chain_len: 1,
                },
                issuer_der: Some(anchor.certificate_der.clone()),
                matched_anchor: Some(anchor.clone()),
                verified_chain_der: vec![leaf_der.to_vec()],
            };
        }
    }

    let parsed_intermediates: Vec<(&[u8], Certificate)> = intermediates_der
        .iter()
        .filter(|d| !d.is_empty() && d.len() <= MAX_CERTIFICATE_BYTES)
        .filter_map(|d| Some((d.as_slice(), Certificate::from_der(d).ok()?)))
        .collect();

    let mut ctx = SearchContext {
        pool,
        intermediates: &parsed_intermediates,
        at_time,
        model,
        visited_nodes: 0,
        best_failure: None,
    };
    let mut path: Vec<(Vec<u8>, Certificate)> = vec![(leaf_der.to_vec(), leaf)];
    if let Some(trusted) = dfs_build_path(&mut ctx, &mut path) {
        return trusted;
    }

    ctx.best_failure.unwrap_or(ChainVerification {
        status: ChainStatus::IncompleteChain,
        issuer_der: None,
        matched_anchor: None,
        verified_chain_der: vec![leaf_der.to_vec()],
    })
}

struct SearchContext<'a> {
    pool: &'a TrustAnchorPool,
    intermediates: &'a [(&'a [u8], Certificate)],
    at_time: SystemTime,
    model: ValidationModel,
    visited_nodes: usize,
    best_failure: Option<ChainVerification>,
}

impl SearchContext<'_> {
    fn record_failure(&mut self, candidate: ChainVerification) {
        let rank = |s: &ChainStatus| -> u8 {
            match s {
                ChainStatus::Trusted { .. } => 100,
                ChainStatus::ConstraintViolation => 80,
                ChainStatus::InvalidSignature => 75,
                ChainStatus::UnsupportedAlgorithm => 70,
                ChainStatus::ExpiredOrNotYetValid => 65,
                ChainStatus::UntrustedRoot { .. } => 50,
                ChainStatus::IncompleteChain => 20,
                ChainStatus::InvalidCertificate => 10,
            }
        };
        let replace = self
            .best_failure
            .as_ref()
            .is_none_or(|prev| rank(&candidate.status) > rank(&prev.status));
        if replace {
            self.best_failure = Some(candidate);
        }
    }
}

fn issuer_check_time(
    child: &Certificate,
    at_time: SystemTime,
    model: ValidationModel,
) -> SystemTime {
    match model {
        ValidationModel::Shell => at_time,
        ValidationModel::Chain | ValidationModel::Hybrid => {
            child.tbs_certificate.validity.not_before.to_system_time()
        }
    }
}

fn dfs_build_path(
    ctx: &mut SearchContext<'_>,
    path: &mut Vec<(Vec<u8>, Certificate)>,
) -> Option<ChainVerification> {
    ctx.visited_nodes += 1;
    if ctx.visited_nodes > MAX_SEARCH_NODES {
        return None;
    }
    let depth = path.len() - 1;
    if depth >= MAX_CHAIN_DEPTH {
        ctx.record_failure(ChainVerification {
            status: ChainStatus::ConstraintViolation,
            issuer_der: path.get(1).map(|(d, _)| d.clone()),
            matched_anchor: None,
            verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
        });
        return None;
    }

    let current = path.last().unwrap().1.clone();
    let check_t = issuer_check_time(&current, ctx.at_time, ctx.model);

    // 1. Try all matching trust anchors first via O(1) subject-name lookup (ordered by SKI==AKI match).
    let issuer_der_key = current.tbs_certificate.issuer.to_der().ok();
    let anchor_candidates = match (ctx.pool.inner.as_deref(), issuer_der_key.as_deref()) {
        (Some(inner), Some(key)) => {
            let indexed_slice: &[usize] = inner.by_subject_der.get(key).map_or(&[], Vec::as_slice);
            rank_candidates(
                &current,
                indexed_slice
                    .iter()
                    .map(|&idx| (&inner.entries[idx].0, &inner.entries[idx].1)),
            )
        }
        _ => Vec::new(),
    };
    for (anchor, anchor_cert) in anchor_candidates {
        match verify_cert_link(&current, anchor_cert) {
            Ok(()) => {}
            Err(status) => {
                ctx.record_failure(ChainVerification {
                    status,
                    issuer_der: path.get(1).map(|(d, _)| d.clone()),
                    matched_anchor: None,
                    verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
                });
                continue;
            }
        }
        if !is_valid_at(anchor_cert, check_t) {
            ctx.record_failure(ChainVerification {
                status: ChainStatus::ExpiredOrNotYetValid,
                issuer_der: path.get(1).map(|(d, _)| d.clone()),
                matched_anchor: None,
                verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
            });
            continue;
        }
        path.push((anchor.certificate_der.clone(), anchor_cert.clone()));
        let path_ok = validate_full_path_constraints(path);
        if path_ok {
            let chain_der: Vec<Vec<u8>> = path.iter().map(|(d, _)| d.clone()).collect();
            let immediate_issuer = chain_der.get(1).cloned();
            return Some(ChainVerification {
                status: ChainStatus::Trusted {
                    anchor_subject: anchor_cert.tbs_certificate.subject.to_string(),
                    chain_len: chain_der.len(),
                },
                issuer_der: immediate_issuer,
                matched_anchor: Some(anchor.clone()),
                verified_chain_der: chain_der,
            });
        }
        path.pop();
        ctx.record_failure(ChainVerification {
            status: ChainStatus::ConstraintViolation,
            issuer_der: path.get(1).map(|(d, _)| d.clone()),
            matched_anchor: None,
            verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
        });
    }

    // 2. If `current` is self-issued and self-signed, record `UntrustedRoot` and backtrack.
    if current.tbs_certificate.issuer == current.tbs_certificate.subject
        && verify_cert_link(&current, &current).is_ok()
    {
        let chain_der: Vec<Vec<u8>> = path.iter().map(|(d, _)| d.clone()).collect();
        let immediate_issuer = if depth == 0 {
            Some(chain_der[0].clone())
        } else {
            chain_der.get(1).cloned()
        };
        ctx.record_failure(ChainVerification {
            status: ChainStatus::UntrustedRoot {
                chain_len: chain_der.len(),
            },
            issuer_der: immediate_issuer,
            matched_anchor: None,
            verified_chain_der: chain_der,
        });
        return None;
    }

    // 3. Backtracking DFS across all matching intermediate CA candidates not already in `path`.
    let inter_candidates = rank_candidates(
        &current,
        ctx.intermediates
            .iter()
            .filter(|(raw, _)| !path.iter().any(|(seen, _)| seen.as_slice() == *raw))
            .map(|(raw, c)| (*raw, c)),
    );
    if inter_candidates.is_empty() {
        ctx.record_failure(ChainVerification {
            status: ChainStatus::IncompleteChain,
            issuer_der: path.get(1).map(|(d, _)| d.clone()),
            matched_anchor: None,
            verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
        });
        return None;
    }

    for (issuer_raw, issuer_cert) in inter_candidates {
        if let Err(status) = verify_cert_link(&current, issuer_cert) {
            ctx.record_failure(ChainVerification {
                status,
                issuer_der: path.get(1).map(|(d, _)| d.clone()),
                matched_anchor: None,
                verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
            });
            continue;
        }
        if !is_valid_at(issuer_cert, check_t) {
            ctx.record_failure(ChainVerification {
                status: ChainStatus::ExpiredOrNotYetValid,
                issuer_der: path.get(1).map(|(d, _)| d.clone()),
                matched_anchor: None,
                verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
            });
            continue;
        }
        if !check_single_ca_basic_and_critical_extensions(issuer_cert) {
            ctx.record_failure(ChainVerification {
                status: ChainStatus::ConstraintViolation,
                issuer_der: path.get(1).map(|(d, _)| d.clone()),
                matched_anchor: None,
                verified_chain_der: path.iter().map(|(d, _)| d.clone()).collect(),
            });
            continue;
        }
        path.push((issuer_raw.to_vec(), issuer_cert.clone()));
        if let Some(trusted) = dfs_build_path(ctx, path) {
            return Some(trusted);
        }
        path.pop();
    }

    None
}

fn rank_candidates<'a, T: Copy>(
    subject: &Certificate,
    candidates: impl Iterator<Item = (T, &'a Certificate)>,
) -> Vec<(T, &'a Certificate)> {
    let subject_aki = extract_aki_key_id(subject);
    let mut matches: Vec<(T, &'a Certificate, bool)> = candidates
        .filter(|(_, cand)| cand.tbs_certificate.subject == subject.tbs_certificate.issuer)
        .map(|(tag, cand)| {
            let ski_match = match (&subject_aki, extract_ski_key_id(cand)) {
                (Some(aki), Some(ski)) => aki == &ski,
                _ => false,
            };
            (tag, cand, ski_match)
        })
        .collect();
    matches.sort_by_key(|(_, _, ski_match)| !*ski_match);
    matches
        .into_iter()
        .map(|(tag, cand, _)| (tag, cand))
        .collect()
}

/// Validate RFC 5280 §6.1 path-level constraints top-down from root (`path.last()`) to leaf (`path[0]`):
/// - `BasicConstraints` (`cA=true`, `pathLenConstraint`) & `KeyUsage` (`keyCertSign`)
/// - Unrecognized critical extensions on CA certificates
/// - `NameConstraints` (`permittedSubtrees`, `excludedSubtrees`)
/// - `CertificatePolicies`, `PolicyMappings`, `PolicyConstraints`, `InhibitAnyPolicy`
fn validate_full_path_constraints(path: &[(Vec<u8>, Certificate)]) -> bool {
    if path.len() < 2 {
        return true;
    }

    // 1. Check CA BasicConstraints, pathLenConstraint, KeyUsage, and critical CA extensions.
    // `path` is [leaf, inter_1, ..., inter_k, root].
    let mut non_self_issued_sub_cas = 0usize;
    for idx in 1..path.len() {
        let ca = &path[idx].1;
        if !check_ca_constraints(ca, non_self_issued_sub_cas) {
            return false;
        }
        if idx + 1 < path.len() && ca.tbs_certificate.issuer != ca.tbs_certificate.subject {
            non_self_issued_sub_cas += 1;
        }
    }

    // 2. Top-down NameConstraints validation (root -> ... -> leaf).
    let mut permitted: Vec<GeneralSubtree> = Vec::new();
    let mut excluded: Vec<GeneralSubtree> = Vec::new();
    for idx in (0..path.len()).rev() {
        let cert = &path[idx].1;
        let is_root = idx == path.len() - 1;
        let is_self_issued_intermediate =
            !is_root && idx > 0 && cert.tbs_certificate.issuer == cert.tbs_certificate.subject;

        // Check `cert` against accumulated ancestor NameConstraints (RFC 5280 §6.1.3(b-c)).
        if !is_root
            && !is_self_issued_intermediate
            && (!permitted.is_empty() || !excluded.is_empty())
            && !check_cert_against_name_constraints(cert, &permitted, &excluded)
        {
            return false;
        }
        // Accumulate NameConstraints from CA certificates.
        if idx > 0 {
            if let Some(nc) = parse_name_constraints(cert) {
                let Ok((perm, excl)) = nc else {
                    return false;
                };
                permitted.extend(perm);
                excluded.extend(excl);
            }
        }
    }

    // 3. Top-down RFC 5280 §6.1 CertificatePolicies / PolicyMappings / PolicyConstraints / InhibitAnyPolicy.
    validate_policy_chain(path)
}

fn check_single_ca_basic_and_critical_extensions(ca: &Certificate) -> bool {
    let Some(exts) = &ca.tbs_certificate.extensions else {
        return false;
    };
    let mut is_ca = false;
    for ext in exts {
        if ext.critical && !is_recognized_ca_extension(ext.extn_id) {
            return false;
        }
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            let Ok(bc) = BasicConstraints::from_der(ext.extn_value.as_bytes()) else {
                return false;
            };
            if !bc.ca {
                return false;
            }
            is_ca = true;
        } else if ext.extn_id == OID_KEY_USAGE {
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

fn is_recognized_ca_extension(oid: ObjectIdentifier) -> bool {
    oid == OID_BASIC_CONSTRAINTS
        || oid == OID_KEY_USAGE
        || oid == OID_EKU
        || oid == OID_SKI
        || oid == OID_AKI
        || oid == OID_NAME_CONSTRAINTS
        || oid == OID_CERT_POLICIES
        || oid == OID_POLICY_MAPPINGS
        || oid == OID_POLICY_CONSTRAINTS
        || oid == OID_INHIBIT_ANY_POLICY
        || oid == OID_SAN
        || oid == OID_IAN
        || oid == OID_CRL_DP
        || oid == OID_FRESHEST_CRL
        || oid == OID_AIA
        || oid == OID_QC_STATEMENTS
        || oid == OID_OCSP_NOCHECK
}

fn check_ca_constraints(ca: &Certificate, sub_ca_count: usize) -> bool {
    let Some(exts) = &ca.tbs_certificate.extensions else {
        return false;
    };
    let mut is_ca = false;
    for ext in exts {
        if ext.critical && !is_recognized_ca_extension(ext.extn_id) {
            return false;
        }
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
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
        } else if ext.extn_id == OID_KEY_USAGE {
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

// ---------------------------------------------------------------------------
// RFC 5280 §4.2.1.10 NameConstraints
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum GeneralSubtree {
    Rfc822(String),
    Dns(String),
    DirectoryName(Vec<u8>),
    Uri(String),
    IpAddress(Vec<u8>),
}

impl GeneralSubtree {
    fn kind_tag(&self) -> u8 {
        match self {
            Self::Rfc822(_) => 1,
            Self::Dns(_) => 2,
            Self::DirectoryName(_) => 4,
            Self::Uri(_) => 6,
            Self::IpAddress(_) => 7,
        }
    }
}

type NameConstraintsPair = (Vec<GeneralSubtree>, Vec<GeneralSubtree>);

fn parse_name_constraints(cert: &Certificate) -> Option<Result<NameConstraintsPair, ()>> {
    let ext = cert
        .tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|e| e.extn_id == OID_NAME_CONSTRAINTS)?;
    Some(decode_name_constraints(ext.extn_value.as_bytes()))
}

fn decode_name_constraints(
    der_bytes: &[u8],
) -> Result<(Vec<GeneralSubtree>, Vec<GeneralSubtree>), ()> {
    let seq = Any::from_der(der_bytes).map_err(|_| ())?;
    if seq.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(seq.value()).map_err(|_| ())?;
    let mut permitted = Vec::new();
    let mut excluded = Vec::new();
    while !reader.is_finished() {
        let field = Any::decode(&mut reader).map_err(|_| ())?;
        match field.tag() {
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 0 => {
                permitted.extend(decode_general_subtrees(field.value())?);
            }
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number.value() == 1 => {
                excluded.extend(decode_general_subtrees(field.value())?);
            }
            _ => return Err(()),
        }
    }
    Ok((permitted, excluded))
}

fn decode_general_subtrees(body: &[u8]) -> Result<Vec<GeneralSubtree>, ()> {
    let mut reader = SliceReader::new(body).map_err(|_| ())?;
    let mut out = Vec::new();
    while !reader.is_finished() && out.len() < 128 {
        let subtree = Any::decode(&mut reader).map_err(|_| ())?;
        if subtree.tag() != Tag::Sequence {
            return Err(());
        }
        let mut inner = SliceReader::new(subtree.value()).map_err(|_| ())?;
        let base = Any::decode(&mut inner).map_err(|_| ())?;
        if let Some(parsed) = decode_general_name(&base)? {
            out.push(parsed);
        }
    }
    Ok(out)
}

fn decode_general_name(gn: &Any) -> Result<Option<GeneralSubtree>, ()> {
    match gn.tag() {
        Tag::ContextSpecific {
            number,
            constructed: false,
        } if number.value() == 1 => {
            let s = std::str::from_utf8(gn.value()).map_err(|_| ())?;
            Ok(Some(GeneralSubtree::Rfc822(s.to_ascii_lowercase())))
        }
        Tag::ContextSpecific {
            number,
            constructed: false,
        } if number.value() == 2 => {
            let s = std::str::from_utf8(gn.value()).map_err(|_| ())?;
            Ok(Some(GeneralSubtree::Dns(s.to_ascii_lowercase())))
        }
        Tag::ContextSpecific {
            number,
            constructed: true,
        } if number.value() == 4 => {
            // Validate as X.509 Name and store DER bytes for prefix comparison.
            let name = Name::from_der(gn.value()).map_err(|_| ())?;
            Ok(Some(GeneralSubtree::DirectoryName(
                name.to_der().map_err(|_| ())?,
            )))
        }
        Tag::ContextSpecific {
            number,
            constructed: false,
        } if number.value() == 6 => {
            let s = std::str::from_utf8(gn.value()).map_err(|_| ())?;
            Ok(Some(GeneralSubtree::Uri(s.to_ascii_lowercase())))
        }
        Tag::ContextSpecific {
            number,
            constructed: false,
        } if number.value() == 7 => Ok(Some(GeneralSubtree::IpAddress(gn.value().to_vec()))),
        _ => Ok(None),
    }
}

fn check_cert_against_name_constraints(
    cert: &Certificate,
    permitted: &[GeneralSubtree],
    excluded: &[GeneralSubtree],
) -> bool {
    let mut names: Vec<GeneralSubtree> = Vec::new();
    // Always include Subject DN when non-empty.
    if !cert.tbs_certificate.subject.0.is_empty() {
        if let Ok(dn_der) = cert.tbs_certificate.subject.to_der() {
            names.push(GeneralSubtree::DirectoryName(dn_der));
        }
    }
    // Extract SubjectAltName entries.
    if let Some(exts) = &cert.tbs_certificate.extensions {
        if let Some(san_ext) = exts.iter().find(|e| e.extn_id == OID_SAN) {
            if let Ok(seq) = Any::from_der(san_ext.extn_value.as_bytes()) {
                if seq.tag() == Tag::Sequence {
                    if let Ok(mut reader) = SliceReader::new(seq.value()) {
                        while !reader.is_finished() {
                            let Ok(gn) = Any::decode(&mut reader) else {
                                return false;
                            };
                            let Ok(parsed) = decode_general_name(&gn) else {
                                return false;
                            };
                            if let Some(item) = parsed {
                                names.push(item);
                            }
                        }
                    }
                }
            }
        }
    }

    for name in &names {
        let kind = name.kind_tag();
        // If any excluded subtree of the same type matches, reject.
        if excluded
            .iter()
            .filter(|e| e.kind_tag() == kind)
            .any(|e| name_matches_subtree(name, e))
        {
            return false;
        }
        // If there is at least one permitted subtree of the same type, at least one must match.
        let perm_of_kind: Vec<&GeneralSubtree> =
            permitted.iter().filter(|p| p.kind_tag() == kind).collect();
        if !perm_of_kind.is_empty() && !perm_of_kind.iter().any(|p| name_matches_subtree(name, p)) {
            return false;
        }
    }
    true
}

fn name_matches_subtree(name: &GeneralSubtree, subtree: &GeneralSubtree) -> bool {
    match (name, subtree) {
        (GeneralSubtree::Dns(actual), GeneralSubtree::Dns(constraint)) => {
            dns_matches(actual, constraint)
        }
        (GeneralSubtree::Rfc822(actual), GeneralSubtree::Rfc822(constraint)) => {
            if constraint.contains('@') {
                actual == constraint
            } else if let Some((_, host)) = actual.split_once('@') {
                if let Some(dot_domain) = constraint.strip_prefix('.') {
                    host.ends_with(&format!(".{dot_domain}"))
                } else {
                    host == constraint
                }
            } else {
                false
            }
        }
        (GeneralSubtree::Uri(actual), GeneralSubtree::Uri(constraint)) => {
            let host = actual
                .split_once("://")
                .map(|(_, rest)| rest)
                .unwrap_or(actual)
                .split(['/', ':', '?'])
                .next()
                .unwrap_or("");
            if let Some(dot_domain) = constraint.strip_prefix('.') {
                host.ends_with(&format!(".{dot_domain}"))
            } else {
                host == constraint
            }
        }
        (
            GeneralSubtree::DirectoryName(actual_der),
            GeneralSubtree::DirectoryName(constraint_der),
        ) => {
            let (Ok(actual), Ok(constraint)) =
                (Name::from_der(actual_der), Name::from_der(constraint_der))
            else {
                return false;
            };
            actual.0.len() >= constraint.0.len()
                && actual.0[..constraint.0.len()] == constraint.0[..]
        }
        (GeneralSubtree::IpAddress(addr), GeneralSubtree::IpAddress(cidr)) => {
            if addr.len() == 4 && cidr.len() == 8 {
                (0..4).all(|i| (addr[i] & cidr[i + 4]) == (cidr[i] & cidr[i + 4]))
            } else if addr.len() == 16 && cidr.len() == 32 {
                (0..16).all(|i| (addr[i] & cidr[i + 16]) == (cidr[i] & cidr[i + 16]))
            } else {
                false
            }
        }
        _ => false,
    }
}

fn dns_matches(actual: &str, constraint: &str) -> bool {
    if constraint.is_empty() {
        return true;
    }
    if let Some(suffix) = constraint.strip_prefix('.') {
        actual.ends_with(&format!(".{suffix}"))
    } else {
        actual == constraint || actual.ends_with(&format!(".{constraint}"))
    }
}

// ---------------------------------------------------------------------------
// RFC 5280 §6.1 CertificatePolicies / PolicyMappings / PolicyConstraints / InhibitAnyPolicy
// ---------------------------------------------------------------------------

fn validate_policy_chain(path: &[(Vec<u8>, Certificate)]) -> bool {
    let n = path.len().saturating_sub(1); // number of certs below the root
    if n == 0 {
        return true;
    }

    // Track current valid policy set (`None` means `anyPolicy` wildcard is still active).
    let mut active_policies: Option<BTreeSet<ObjectIdentifier>> = None;
    let mut explicit_policy: usize = n + 1;
    let mut inhibit_any_policy: usize = n + 1;
    let mut policy_mapping: usize = n + 1;

    // Walk top-down from the certificate directly below the root down to the leaf.
    // Root anchor constraints (if present) initialize counters first.
    let root = &path[path.len() - 1].1;
    if !apply_ca_policy_constraints(
        root,
        &mut explicit_policy,
        &mut inhibit_any_policy,
        &mut policy_mapping,
    ) {
        return false;
    }

    for idx in (0..path.len() - 1).rev() {
        let cert = &path[idx].1;
        let is_leaf = idx == 0;
        let is_self_issued = cert.tbs_certificate.issuer == cert.tbs_certificate.subject;

        let cert_policies = match parse_certificate_policies(cert) {
            Ok(p) => p,
            Err(()) => return false,
        };

        if let Some(mut cp) = cert_policies {
            let has_any = cp.remove(&OID_ANY_POLICY);
            let allow_any = has_any && (inhibit_any_policy > 0 || (!is_leaf && is_self_issued));
            match (&mut active_policies, allow_any) {
                (None, true) => {
                    // Wildcard remains open.
                }
                (None, false) => {
                    active_policies = Some(cp);
                }
                (Some(current), true) => {
                    // Existing policy set passes through unchanged when cert asserts anyPolicy.
                    let _ = current;
                }
                (Some(current), false) => {
                    current.retain(|oid| cp.contains(oid));
                }
            }
        } else {
            // Certificate omits CertificatePolicies: valid policy tree becomes empty.
            active_policies = Some(BTreeSet::new());
        }

        if !is_leaf {
            // Apply PolicyMappings if permitted.
            match parse_policy_mappings(cert) {
                Ok(mappings) if !mappings.is_empty() => {
                    // RFC 5280 §6.1.4(a): anyPolicy cannot appear in PolicyMappings.
                    if mappings
                        .iter()
                        .any(|(iss, sub)| *iss == OID_ANY_POLICY || *sub == OID_ANY_POLICY)
                    {
                        return false;
                    }
                    if policy_mapping > 0 {
                        if let Some(current) = &mut active_policies {
                            let mut map_by_issuer: BTreeMap<
                                ObjectIdentifier,
                                Vec<ObjectIdentifier>,
                            > = BTreeMap::new();
                            for (iss, sub) in mappings {
                                map_by_issuer.entry(iss).or_default().push(sub);
                            }
                            let mut next = BTreeSet::new();
                            for oid in current.iter() {
                                if let Some(targets) = map_by_issuer.get(oid) {
                                    for t in targets {
                                        next.insert(*t);
                                    }
                                } else {
                                    next.insert(*oid);
                                }
                            }
                            *current = next;
                        }
                    } else if let Some(current) = &mut active_policies {
                        // RFC 5280 §6.1.4(b)(2): when policy_mapping == 0, delete mapped issuer policies.
                        let mapped_issuers: BTreeSet<ObjectIdentifier> =
                            mappings.into_iter().map(|(iss, _)| iss).collect();
                        current.retain(|oid| !mapped_issuers.contains(oid));
                    }
                }
                Ok(_) => {}
                Err(()) => return false,
            }

            if !is_self_issued {
                explicit_policy = explicit_policy.saturating_sub(1);
                inhibit_any_policy = inhibit_any_policy.saturating_sub(1);
                policy_mapping = policy_mapping.saturating_sub(1);
            }

            if !apply_ca_policy_constraints(
                cert,
                &mut explicit_policy,
                &mut inhibit_any_policy,
                &mut policy_mapping,
            ) {
                return false;
            }
        } else if !is_self_issued {
            explicit_policy = explicit_policy.saturating_sub(1);
        }
    }

    if explicit_policy == 0 {
        if let Some(current) = &active_policies {
            if current.is_empty() {
                return false;
            }
        }
    }
    true
}

fn apply_ca_policy_constraints(
    cert: &Certificate,
    explicit_policy: &mut usize,
    inhibit_any_policy: &mut usize,
    policy_mapping: &mut usize,
) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return true;
    };
    for ext in exts {
        if ext.extn_id == OID_POLICY_CONSTRAINTS {
            let Ok(seq) = Any::from_der(ext.extn_value.as_bytes()) else {
                return false;
            };
            if seq.tag() != Tag::Sequence {
                return false;
            }
            let Ok(mut reader) = SliceReader::new(seq.value()) else {
                return false;
            };
            while !reader.is_finished() {
                let Ok(field) = Any::decode(&mut reader) else {
                    return false;
                };
                match field.tag() {
                    Tag::ContextSpecific {
                        number,
                        constructed: false,
                    } if number.value() == 0 => {
                        let Ok(skip) = parse_non_negative_uint(field.value()) else {
                            return false;
                        };
                        *explicit_policy = (*explicit_policy).min(skip);
                    }
                    Tag::ContextSpecific {
                        number,
                        constructed: false,
                    } if number.value() == 1 => {
                        let Ok(skip) = parse_non_negative_uint(field.value()) else {
                            return false;
                        };
                        *policy_mapping = (*policy_mapping).min(skip);
                    }
                    _ => return false,
                }
            }
        } else if ext.extn_id == OID_INHIBIT_ANY_POLICY {
            let Ok(val) = u32::from_der(ext.extn_value.as_bytes()) else {
                return false;
            };
            *inhibit_any_policy = (*inhibit_any_policy).min(val as usize);
        }
    }
    true
}

fn parse_non_negative_uint(bytes: &[u8]) -> Result<usize, ()> {
    if bytes.is_empty() || bytes.len() > 4 || (bytes[0] & 0x80) != 0 {
        return Err(());
    }
    let mut acc = 0usize;
    for &b in bytes {
        acc = (acc << 8) | usize::from(b);
    }
    Ok(acc)
}

fn parse_certificate_policies(
    cert: &Certificate,
) -> Result<Option<BTreeSet<ObjectIdentifier>>, ()> {
    let Some(ext) = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == OID_CERT_POLICIES))
    else {
        return Ok(None);
    };
    let seq = Any::from_der(ext.extn_value.as_bytes()).map_err(|_| ())?;
    if seq.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(seq.value()).map_err(|_| ())?;
    let mut oids = BTreeSet::new();
    while !reader.is_finished() && oids.len() < 128 {
        let info = Any::decode(&mut reader).map_err(|_| ())?;
        if info.tag() != Tag::Sequence {
            return Err(());
        }
        let mut inner = SliceReader::new(info.value()).map_err(|_| ())?;
        let oid = ObjectIdentifier::decode(&mut inner).map_err(|_| ())?;
        oids.insert(oid);
    }
    Ok(Some(oids))
}

fn parse_policy_mappings(
    cert: &Certificate,
) -> Result<Vec<(ObjectIdentifier, ObjectIdentifier)>, ()> {
    let Some(ext) = cert
        .tbs_certificate
        .extensions
        .as_ref()
        .and_then(|exts| exts.iter().find(|e| e.extn_id == OID_POLICY_MAPPINGS))
    else {
        return Ok(Vec::new());
    };
    let seq = Any::from_der(ext.extn_value.as_bytes()).map_err(|_| ())?;
    if seq.tag() != Tag::Sequence {
        return Err(());
    }
    let mut reader = SliceReader::new(seq.value()).map_err(|_| ())?;
    let mut pairs = Vec::new();
    while !reader.is_finished() && pairs.len() < 128 {
        let pair = Any::decode(&mut reader).map_err(|_| ())?;
        if pair.tag() != Tag::Sequence {
            return Err(());
        }
        let mut inner = SliceReader::new(pair.value()).map_err(|_| ())?;
        let issuer_pol = ObjectIdentifier::decode(&mut inner).map_err(|_| ())?;
        let subject_pol = ObjectIdentifier::decode(&mut inner).map_err(|_| ())?;
        pairs.push((issuer_pol, subject_pol));
    }
    Ok(pairs)
}

// ---------------------------------------------------------------------------
// Cryptographic Signature & Extension Helpers
// ---------------------------------------------------------------------------

/// Verify an arbitrary ASN.1 `TBS` payload signature under `issuer` using
/// `signature_algorithm` and `signature_bytes` (DER ECDSA, big-endian RSA, or raw Ed25519/Ed448).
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
        oid if params_absent && firmica_signing::pqc::pqc_algorithm_from_oid(oid).is_some() => {
            VerifierAlg::Standard(
                firmica_signing::pqc::pqc_algorithm_from_oid(oid).expect("checked above"),
            )
        }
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

pub(crate) fn extract_aki_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    let ext = exts.iter().find(|e| e.extn_id == OID_AKI)?;
    let aki = AuthorityKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    aki.key_identifier.map(|id| id.as_bytes().to_vec())
}

pub(crate) fn extract_ski_key_id(cert: &Certificate) -> Option<Vec<u8>> {
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    let ext = exts.iter().find(|e| e.extn_id == OID_SKI)?;
    let ski = SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
    Some(ski.0.as_bytes().to_vec())
}

pub(crate) fn oid_to_digest(oid: ObjectIdentifier) -> Option<DigestAlgorithm> {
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
