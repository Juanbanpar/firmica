//! ETSI EN 319 102-1 offline electronic signature validation engine.
//!
//! Implements the core building blocks of ETSI EN 319 102-1 (Format Checking,
//! Identification of the Signing Certificate, Cryptographic Verification, X.509
//! Certificate Validation with revocation and historical POE / Best Signature Time,
//! Signature Acceptance Validation with ETSI TS 119 312 cryptographic constraints,
//! and ETSI TS 119 172-4 qualification via ETSI TS 119 612 Trusted Lists).
//!
//! Performs zero network I/O and zero OS trust-store access; all trust anchors,
//! Trusted Lists, extra certificates, and revocation responses are supplied explicitly
//! or extracted offline from the signed document.

use crate::{
    assessment::{assess_document_signing, QcType, Restriction},
    chain::{
        verify_certificate_chain_with_pool, ChainStatus, TrustAnchor, TrustAnchorPool,
        ValidationModel,
    },
    crypto_policy::{CryptoAlgorithmStatus, CryptoValidationPolicy},
    policy_xml::{ExtendedPolicyConstraints, MultiValueConstraint},
    qualification::{
        evaluate_certificate_qualification, evaluate_signature_qualification_with_ades,
        evaluate_timestamp_qualification, CertificateQualification, SignatureQualification,
        TimestampQualification,
    },
    revocation::{
        verify_crl_detailed_at_times, verify_ocsp_response_detailed, RevocationCheckOptions,
        RevocationDetails, RevocationSource, RevocationStatus,
    },
    time::parse_iso8601_time,
    tsl::{TrustService, TrustedListSummary, SERVICE_TYPE_QTST},
};
use der::Decode as _;
use firmica_signing::verification::{Integrity, SignatureCheck, TimestampCheck};
use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};
use x509_cert::Certificate;

/// ETSI EN 319 102-1 §5.1.2 main validation indication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ValidationIndication {
    /// Cryptographic, certificate chain, revocation, POE, and policy checks all passed.
    TotalPassed,
    /// A definitive failure was detected (e.g. broken signature, tampering, or proven prior revocation).
    TotalFailed,
    /// Validation could not reach a definitive pass/fail with available evidence (e.g. missing chain,
    /// missing revocation data, or certificate expired/revoked without a trusted POE).
    Indeterminate,
}

impl ValidationIndication {
    /// ETSI EN 319 102-1 / TS 119 102-2 canonical URN.
    pub const fn urn(self) -> &'static str {
        match self {
            Self::TotalPassed => "urn:etsi:019102:mainindication:total-passed",
            Self::TotalFailed => "urn:etsi:019102:mainindication:total-failed",
            Self::Indeterminate => "urn:etsi:019102:mainindication:indeterminate",
        }
    }

    /// Uppercase EU DSS SimpleReport indication string.
    pub const fn dss_code(self) -> &'static str {
        match self {
            Self::TotalPassed => "TOTAL_PASSED",
            Self::TotalFailed => "TOTAL_FAILED",
            Self::Indeterminate => "INDETERMINATE",
        }
    }
}

/// ETSI EN 319 102-1 §5.1.3 validation sub-indication explaining a `TotalFailed` or `Indeterminate` result.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ValidationSubIndication {
    /// Signature container or certificate format failed syntax/structure validation.
    FormatFailure,
    /// Digest mismatch over signed data or a signed reference.
    HashFailure,
    /// Cryptographic signature verification failed.
    SigCryptoFailure,
    /// Signing certificate was revoked at or before Best Signature Time.
    Revoked,
    /// Signature violates acceptance constraints (e.g. forbidden key usage, shadow modification, or expired algorithm at signing time).
    SigConstraintsFailure,
    /// Certificate chain violates RFC 5280 CA constraints (`BasicConstraints` / `pathLenConstraint` / `keyCertSign`).
    ChainConstraintsFailure,
    /// Cryptographic algorithm or key size expired without a trusted POE prior to expiration.
    CryptoConstraintsFailureNoPoe,
    /// Certificate expired at validation time.
    Expired,
    /// Certificate is not yet valid at validation or Best Signature Time.
    NotYetValid,
    /// Fresh revocation data is temporarily unavailable.
    TryLater,
    /// Signing certificate is revoked, but no trusted POE proves signing preceded revocation.
    RevokedNoPoe,
    /// An intermediate CA certificate is revoked without a trusted POE prior to revocation.
    RevokedCaNoPoe,
    /// Signing certificate is outside its validity window without a trusted POE within the window.
    OutOfBoundsNoPoe,
    /// Signing certificate is outside its validity window, confirmed not revoked after expiry, without a POE.
    OutOfBoundsNotRevoked,
    /// No valid certificate chain to a configured trust anchor was found.
    NoCertificateChainFound,
    /// No certificate chain found and no trusted POE exists.
    NoCertificateChainFoundNoPoe,
    /// Signing certificate could not be identified or extracted from the signature.
    NoSigningCertificateFound,
    /// Required Proof of Existence (POE) is missing.
    NoPoe,
    /// Timestamp ordering constraints were violated (e.g. timestamp precedes cert issuance or archive timestamp precedes signature timestamp).
    TimestampOrderFailure,
    /// Signature policy could not be processed or did not match.
    PolicyProcessingError,
    /// Detached signed data was not provided.
    SignedDataNotFound,
    /// Certificate chain validation could not complete (e.g. missing revocation data when required).
    CertificateChainGeneralFailure,
    /// Unclassified indeterminate condition.
    Generic,
}

impl ValidationSubIndication {
    /// ETSI EN 319 102-1 / TS 119 102-2 canonical URN.
    pub const fn urn(self) -> &'static str {
        match self {
            Self::FormatFailure => "urn:etsi:019102:subindication:FORMAT_FAILURE",
            Self::HashFailure => "urn:etsi:019102:subindication:HASH_FAILURE",
            Self::SigCryptoFailure => "urn:etsi:019102:subindication:SIG_CRYPTO_FAILURE",
            Self::Revoked => "urn:etsi:019102:subindication:REVOKED",
            Self::SigConstraintsFailure => "urn:etsi:019102:subindication:SIG_CONSTRAINTS_FAILURE",
            Self::ChainConstraintsFailure => {
                "urn:etsi:019102:subindication:CHAIN_CONSTRAINTS_FAILURE"
            }
            Self::CryptoConstraintsFailureNoPoe => {
                "urn:etsi:019102:subindication:CRYPTO_CONSTRAINTS_FAILURE_NO_POE"
            }
            Self::Expired => "urn:etsi:019102:subindication:EXPIRED",
            Self::NotYetValid => "urn:etsi:019102:subindication:NOT_YET_VALID",
            Self::TryLater => "urn:etsi:019102:subindication:TRY_LATER",
            Self::RevokedNoPoe => "urn:etsi:019102:subindication:REVOKED_NO_POE",
            Self::RevokedCaNoPoe => "urn:etsi:019102:subindication:REVOKED_CA_NO_POE",
            Self::OutOfBoundsNoPoe => "urn:etsi:019102:subindication:OUT_OF_BOUNDS_NO_POE",
            Self::OutOfBoundsNotRevoked => {
                "urn:etsi:019102:subindication:OUT_OF_BOUNDS_NOT_REVOKED"
            }
            Self::NoCertificateChainFound => {
                "urn:etsi:019102:subindication:NO_CERTIFICATE_CHAIN_FOUND"
            }
            Self::NoCertificateChainFoundNoPoe => {
                "urn:etsi:019102:subindication:NO_CERTIFICATE_CHAIN_FOUND_NO_POE"
            }
            Self::NoSigningCertificateFound => {
                "urn:etsi:019102:subindication:NO_SIGNING_CERTIFICATE_FOUND"
            }
            Self::NoPoe => "urn:etsi:019102:subindication:NO_POE",
            Self::TimestampOrderFailure => "urn:etsi:019102:subindication:TIMESTAMP_ORDER_FAILURE",
            Self::PolicyProcessingError => "urn:etsi:019102:subindication:POLICY_PROCESSING_ERROR",
            Self::SignedDataNotFound => "urn:etsi:019102:subindication:SIGNED_DATA_NOT_FOUND",
            Self::CertificateChainGeneralFailure => {
                "urn:etsi:019102:subindication:CERTIFICATE_CHAIN_GENERAL_FAILURE"
            }
            Self::Generic => "urn:etsi:019102:subindication:GENERIC",
        }
    }

    /// Uppercase EU DSS SimpleReport sub-indication code.
    pub const fn dss_code(self) -> &'static str {
        match self {
            Self::FormatFailure => "FORMAT_FAILURE",
            Self::HashFailure => "HASH_FAILURE",
            Self::SigCryptoFailure => "SIG_CRYPTO_FAILURE",
            Self::Revoked => "REVOKED",
            Self::SigConstraintsFailure => "SIG_CONSTRAINTS_FAILURE",
            Self::ChainConstraintsFailure => "CHAIN_CONSTRAINTS_FAILURE",
            Self::CryptoConstraintsFailureNoPoe => "CRYPTO_CONSTRAINTS_FAILURE_NO_POE",
            Self::Expired => "EXPIRED",
            Self::NotYetValid => "NOT_YET_VALID",
            Self::TryLater => "TRY_LATER",
            Self::RevokedNoPoe => "REVOKED_NO_POE",
            Self::RevokedCaNoPoe => "REVOKED_CA_NO_POE",
            Self::OutOfBoundsNoPoe => "OUT_OF_BOUNDS_NO_POE",
            Self::OutOfBoundsNotRevoked => "OUT_OF_BOUNDS_NOT_REVOKED",
            Self::NoCertificateChainFound => "NO_CERTIFICATE_CHAIN_FOUND",
            Self::NoCertificateChainFoundNoPoe => "NO_CERTIFICATE_CHAIN_FOUND_NO_POE",
            Self::NoSigningCertificateFound => "NO_SIGNING_CERTIFICATE_FOUND",
            Self::NoPoe => "NO_POE",
            Self::TimestampOrderFailure => "TIMESTAMP_ORDER_FAILURE",
            Self::PolicyProcessingError => "POLICY_PROCESSING_ERROR",
            Self::SignedDataNotFound => "SIGNED_DATA_NOT_FOUND",
            Self::CertificateChainGeneralFailure => "CERTIFICATE_CHAIN_GENERAL_FAILURE",
            Self::Generic => "GENERIC",
        }
    }
}

/// Source of a Proof of Existence (POE) in ETSI EN 319 102-1 §5.6.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PoeKind {
    /// Embedded signature time-stamp (`signature-time-stamp`, `<xades:SignatureTimeStamp>`, `sigTst`).
    SignatureTimestamp,
    /// Embedded archive time-stamp (`archive-time-stamp-v3`, `<xades141:ArchiveTimeStamp>`, `arcTst`, ASiC archive manifest).
    ArchiveTimestamp,
    /// PDF document time-stamp (`/SubFilter /ETSI.RFC3161`) covering a prior signature revision.
    DocumentTimestamp,
    /// RFC 4998 ASN.1 or RFC 6283 XML Evidence Record archive timestamp chain covering the signature.
    EvidenceRecord,
    /// Validation clock instant itself (default fallback POE when no trusted timestamp exists).
    ValidationTime,
    /// Caller-provided external POE.
    External,
}

/// A verified Proof of Existence (POE) establishing that a signature existed no later than `time`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ProofOfExistence {
    /// Proven existence instant.
    pub time: SystemTime,
    /// Mechanism that established this POE.
    pub kind: PoeKind,
    /// TSA subject claimed by the timestamp token, when applicable.
    pub tsa_subject: Option<String>,
    /// True when the timestamp's TSA certificate chained to a configured trust anchor.
    pub tsa_trusted: bool,
    /// True when the TSA chained to a granted `TSA/QTST` entry in a supplied Trusted List.
    pub tsa_qualified: bool,
}

/// Pre-extracted RFC 3161 timestamp check fed into [`validate_signature_etsi`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TimestampValidationInput {
    /// Role of this timestamp in the signature lifecycle.
    pub kind: PoeKind,
    /// Cryptographic check of the RFC 3161 token over its covered bytes.
    pub check: TimestampCheck,
}

/// Pre-extracted RFC 4998 (ASN.1) or RFC 6283 (XMLERS) Evidence Record covering a signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRecordValidationInput {
    /// Format label (e.g. `"ERS-ASN1"` or `"XMLERS"`).
    pub format_label: String,
    /// True when the evidence record's Merkle hash-tree & renewal chain verified cleanly.
    pub hash_chain_valid: bool,
    /// True when the evidence record's first archive hash tree covers the signature (or signed data).
    pub covers_signature: bool,
    /// Chronological archive timestamps from the evidence record's `ArchiveTimeStampSequence` (oldest first).
    pub archive_timestamps: Vec<TimestampCheck>,
}

/// Validation result for an individual embedded RFC 3161 timestamp.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TimestampValidationResult {
    /// Timestamp role.
    pub kind: PoeKind,
    /// Parsed `TSTInfo.genTime`, when available.
    pub gen_time: Option<SystemTime>,
    /// ETSI EN 319 102-1 indication for this timestamp.
    pub indication: ValidationIndication,
    /// Optional sub-indication when not `TotalPassed`.
    pub sub_indication: Option<ValidationSubIndication>,
    /// RFC 5280 chain verification status of the TSA certificate, when checked.
    pub tsa_chain_status: Option<ChainStatus>,
    /// True when the TSA certificate chained to a granted `TSA/QTST` service in a TSL at `genTime`.
    pub tsa_qualified: bool,
    /// eIDAS timestamp qualification (`QTSA`, `TSA`, or `NotApplicable`).
    pub timestamp_qualification: TimestampQualification,
}

/// Format-independent input for validating a single signature under ETSI EN 319 102-1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureValidationInput {
    /// Container format label (e.g. `"CAdES"`, `"PAdES"`, `"XAdES"`, `"ASiC-S"`, `"ASiC-E"`, `"JAdES"`).
    pub format_label: String,
    /// Offline cryptographic signature check.
    pub check: SignatureCheck,
    /// X.509 DER certificates embedded inside the signature container (e.g. intermediates, `/DSS /Certs`, `CertificateValues`, `xVals`).
    pub embedded_certificates_der: Vec<Vec<u8>>,
    /// RFC 5280 DER CRLs embedded inside the signature container.
    pub embedded_crls_der: Vec<Vec<u8>>,
    /// RFC 6960 DER OCSP responses embedded inside the signature container.
    pub embedded_ocsps_der: Vec<Vec<u8>>,
    /// Embedded signature, document, and archive timestamps covering this signature.
    pub timestamps: Vec<TimestampValidationInput>,
    /// Embedded or external detached RFC 4998 / RFC 6283 Evidence Records covering this signature.
    pub evidence_records: Vec<EvidenceRecordValidationInput>,
    /// True when container analysis detected unauthorized post-signature modification (e.g. PDF shadow attack).
    pub suspicious_later_modification: bool,
    /// True when the signature conforms to an AdES format (CAdES/XAdES/PAdES/JAdES/ASiC) for
    /// ETSI TS 119 172-4 Annex B `isAdES` qualification gating.
    pub is_ades: bool,
}

/// Enforcement severity for an individual ETSI EN 319 102-1 validation constraint
/// (analogous to EU DSS `constraint.xml` `FAIL`/`WARN`/`INFORM`/`IGNORE` levels).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConstraintLevel {
    /// Failing the check downgrades the signature indication (`TotalFailed` or `Indeterminate`).
    #[default]
    Fail,
    /// Failing the check records a warning without downgrading the main indication.
    Warn,
    /// Failing the check records an informational notice without downgrading the main indication.
    Inform,
    /// The check is skipped entirely.
    Ignore,
}

/// Per-constraint severity configuration for [`EtsiValidationPolicy`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ValidationConstraintLevels {
    /// Severity when no valid OCSP/CRL revocation data is available for a trusted leaf certificate.
    pub revocation_missing: ConstraintLevel,
    /// Severity for ETSI TS 119 312 cryptographic algorithm and key-size constraints.
    pub crypto_constraints: ConstraintLevel,
    /// Severity for local leaf-certificate signing constraints (`KeyUsage`, `EKU`, CA flags).
    pub signing_cert_constraints: ConstraintLevel,
    /// Severity when [`EtsiValidationPolicy::expected_signature_policy`] is configured and does not match.
    pub signature_policy: ConstraintLevel,
}

impl Default for ValidationConstraintLevels {
    fn default() -> Self {
        Self {
            revocation_missing: ConstraintLevel::Fail,
            crypto_constraints: ConstraintLevel::Fail,
            signing_cert_constraints: ConstraintLevel::Fail,
            signature_policy: ConstraintLevel::Fail,
        }
    }
}

/// Policy and offline trust context for [`validate_signature_etsi`].
#[derive(Clone, Debug)]
pub struct EtsiValidationPolicy {
    /// Reference validation clock instant (`current_time` in ETSI EN 319 102-1).
    pub validation_time: SystemTime,
    /// Explicit X.509 trust anchors (CAs and/or TSAs).
    pub trust_anchors: Vec<TrustAnchor>,
    /// Optional pre-parsed, subject-indexed [`TrustAnchorPool`] reused across requests
    /// without re-parsing explicit trust anchors on every signature or timestamp.
    pub trust_anchor_pool: Option<Arc<TrustAnchorPool>>,
    /// Optional parsed ETSI TS 119 612 Trusted Lists supplying temporal `ServiceHistory` trust
    /// anchors and ETSI TS 119 172-4 qualification metadata.
    pub trusted_lists: Vec<TrustedListSummary>,
    /// Optional additional intermediate CA or TSA DER certificates.
    pub extra_certificates_der: Vec<Vec<u8>>,
    /// Optional additional DER CRLs.
    pub extra_crls_der: Vec<Vec<u8>>,
    /// Optional additional DER OCSP responses.
    pub extra_ocsps_der: Vec<Vec<u8>>,
    /// When `true` (ETSI EN 319 102-1 default), missing revocation data is evaluated under
    /// [`ValidationConstraintLevels::revocation_missing`].
    pub require_revocation_check: bool,
    /// When `true`, only [`TrustedListSummary`] entries with `signature_verified == true`
    /// are consulted for trust anchors and legal qualification.
    pub require_trusted_list_signature: bool,
    /// ETSI TS 119 312 validation-time cryptographic algorithm & key-size policy.
    pub crypto_policy: CryptoValidationPolicy,
    /// Per-constraint severity levels (`Fail`, `Warn`, `Inform`, `Ignore`).
    pub constraint_levels: ValidationConstraintLevels,
    /// Optional expected signature policy OID or URI (ETSI EN 319 102-1 §5.2.4 VCI check).
    pub expected_signature_policy: Option<String>,
    /// Certificate path temporal validation model (`Shell`, `Chain`, or `Hybrid`).
    pub validation_model: ValidationModel,
    /// Optional maximum age (`RevocationFreshness`) of revocation `thisUpdate` relative to control time.
    pub revocation_freshness: Option<Duration>,
    /// When `true` and [`Self::revocation_freshness`] is `None`, require `nextUpdate` to be present
    /// and not yet expired at the control time (`RevocationFreshnessNextUpdate`).
    pub revocation_freshness_next_update: bool,
    /// When `true`, require revocation `thisUpdate >= best_signature_time` so pre-signing revocation
    /// responses are not accepted as post-signing proof of non-revocation.
    pub require_revocation_after_best_signature_time: bool,
    /// Enforcement level when revocation data for an intermediate CA is missing.
    pub intermediate_ca_revocation_level: ConstraintLevel,
    /// Enforcement level when revocation data for a TSA certificate is missing.
    pub tsa_revocation_level: ConstraintLevel,
    /// When `true`, gate ETSI TS 119 172-4 signature qualification on `input.is_ades` (Annex B).
    pub enforce_ades_for_qualification: bool,
    /// Full EU DSS `constraint.xml` extended constraint groups (container, signature attributes,
    /// signing/CA certificate constraints, timestamp, revocation, evidence record, and eIDAS TSL rules).
    pub extended: ExtendedPolicyConstraints,
}

impl Default for EtsiValidationPolicy {
    fn default() -> Self {
        Self {
            validation_time: crate::time::current_time(),
            trust_anchors: Vec::new(),
            trust_anchor_pool: None,
            trusted_lists: Vec::new(),
            extra_certificates_der: Vec::new(),
            extra_crls_der: Vec::new(),
            extra_ocsps_der: Vec::new(),
            require_revocation_check: true,
            require_trusted_list_signature: false,
            crypto_policy: CryptoValidationPolicy::default_etsi_119_312(),
            constraint_levels: ValidationConstraintLevels::default(),
            expected_signature_policy: None,
            validation_model: ValidationModel::Shell,
            revocation_freshness: None,
            revocation_freshness_next_update: false,
            require_revocation_after_best_signature_time: false,
            intermediate_ca_revocation_level: ConstraintLevel::Ignore,
            tsa_revocation_level: ConstraintLevel::Ignore,
            enforce_ades_for_qualification: false,
            extended: ExtendedPolicyConstraints::default(),
        }
    }
}

impl EtsiValidationPolicy {
    /// Construct an offline validation policy anchored on `trust_anchors` with
    /// `require_revocation_check: false`.
    ///
    /// Unlike [`Self::default`] (which enforces strict ETSI EN 319 102-1 revocation
    /// checking and yields `Indeterminate` when no OCSP/CRL evidence is embedded),
    /// this constructor is convenient for offline verification when only CA trust
    /// anchors are available. Any embedded or explicitly supplied OCSP/CRL responses
    /// are still verified and enforced if present.
    pub fn offline_with_anchors(trust_anchors: Vec<TrustAnchor>) -> Self {
        Self {
            trust_anchors,
            require_revocation_check: false,
            ..Self::default()
        }
    }

    /// Construct an offline validation policy anchored on ETSI TS 119 612
    /// `trusted_lists` (automatically extracting their trust anchors) with
    /// `require_revocation_check: false`.
    ///
    /// Any embedded or explicitly supplied OCSP/CRL responses are still verified and
    /// enforced if present.
    pub fn offline_with_trusted_lists(trusted_lists: Vec<TrustedListSummary>) -> Self {
        let trust_anchors = trusted_lists
            .iter()
            .flat_map(|tsl| tsl.anchors.iter().cloned())
            .collect();
        Self {
            trust_anchors,
            trusted_lists,
            require_revocation_check: false,
            ..Self::default()
        }
    }

    /// Attach a pre-parsed [`TrustAnchorPool`] to reuse across validation calls.
    pub fn with_trust_anchor_pool(mut self, pool: Arc<TrustAnchorPool>) -> Self {
        self.trust_anchor_pool = Some(pool);
        self
    }

    /// Collect all policy-accepted trust anchors (explicit `trust_anchors`, optional
    /// `trust_anchor_pool`, plus granted anchors from acceptable `trusted_lists` honoring
    /// `require_trusted_list_signature` and `extended.eidas` freshness/expiry/version rules).
    pub fn effective_anchors_at(
        &self,
        at_time: SystemTime,
        validation_time: SystemTime,
    ) -> Vec<TrustAnchor> {
        collect_anchors_at_time(self, at_time, validation_time)
    }

    /// Build or reuse a pre-parsed [`TrustAnchorPool`] containing all policy-accepted
    /// anchors at `at_time` (evaluated against TSL acceptability rules at `validation_time`).
    pub fn effective_anchor_pool_at(
        &self,
        at_time: SystemTime,
        validation_time: SystemTime,
    ) -> Arc<TrustAnchorPool> {
        build_anchor_pool_at_time(self, at_time, validation_time)
    }
}

/// Result of an individual ETSI EN 319 102-1 validation building block (FC, ISC, CV, XCV, SAV, POE).
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct BuildingBlockResult {
    /// Building block code (`"FC"`, `"ISC"`, `"CV"`, `"POE"`, `"XCV"`, `"SAV"`).
    pub name: String,
    /// Building block indication.
    pub indication: ValidationIndication,
    /// Optional sub-indication when not `TotalPassed`.
    pub sub_indication: Option<ValidationSubIndication>,
    /// Optional concise explanation (never contains PII or secrets).
    pub message: Option<String>,
}

/// Complete ETSI EN 319 102-1 + TS 119 172-4 validation outcome for one electronic signature.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct EtsiSignatureValidation {
    /// Container format label (e.g. `"CAdES"`, `"PAdES"`, `"XAdES"`, `"ASiC-S"`, `"ASiC-E"`, `"JAdES"`).
    pub format_label: String,
    /// Final ETSI EN 319 102-1 main indication.
    pub indication: ValidationIndication,
    /// Final ETSI EN 319 102-1 sub-indication (`None` when `TotalPassed`).
    pub sub_indication: Option<ValidationSubIndication>,
    /// Validation clock instant used.
    pub validation_time: SystemTime,
    /// Computed Best Signature Time (earliest trusted POE instant, or `validation_time`).
    pub best_signature_time: SystemTime,
    /// All collected POEs (trusted timestamps plus fallback `ValidationTime`).
    pub poes: Vec<ProofOfExistence>,
    /// Validation results for each embedded timestamp.
    pub timestamps: Vec<TimestampValidationResult>,
    /// RFC 5280 chain status evaluated at Best Signature Time (or validity probe), when reached.
    pub chain_status: Option<ChainStatus>,
    /// Ordered DER certificate chain `[leaf, intermediate..., anchor]`, when built.
    pub verified_chain_der: Vec<Vec<u8>>,
    /// Cryptographically verified leaf revocation status, when revocation evidence was evaluated.
    pub leaf_revocation: Option<RevocationStatus>,
    /// ETSI TS 119 172-4 certificate qualification level.
    pub certificate_qualification: CertificateQualification,
    /// ETSI TS 119 172-4 signature qualification level.
    pub signature_qualification: SignatureQualification,
    /// Per-building-block trace (useful for diagnostics and ETSI TS 119 102-2 reporting).
    pub building_blocks: Vec<BuildingBlockResult>,
    /// Non-fatal warnings observed during validation.
    pub warnings: Vec<String>,
    /// Fatal or indeterminate error summaries (never contains PII or secrets).
    pub errors: Vec<String>,
}

/// Validate a single signature according to **ETSI EN 319 102-1**, **ETSI TS 119 312**, and
/// **ETSI TS 119 172-4** using purely offline evidence at `policy.validation_time`.
pub fn validate_signature_etsi(
    input: &SignatureValidationInput,
    policy: &EtsiValidationPolicy,
) -> EtsiSignatureValidation {
    validate_signature_etsi_at(input, policy, policy.validation_time)
}

/// Validate a single signature at an explicit `validation_time` without cloning or mutating
/// a shared [`EtsiValidationPolicy`] (e.g. a server holding loaded EU TSLs across requests).
pub fn validate_signature_etsi_at(
    input: &SignatureValidationInput,
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> EtsiSignatureValidation {
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    let mut result = EtsiSignatureValidation {
        format_label: input.format_label.clone(),
        indication: ValidationIndication::Indeterminate,
        sub_indication: Some(ValidationSubIndication::Generic),
        validation_time,
        best_signature_time: validation_time,
        poes: vec![ProofOfExistence {
            time: validation_time,
            kind: PoeKind::ValidationTime,
            tsa_subject: None,
            tsa_trusted: false,
            tsa_qualified: false,
        }],
        timestamps: Vec::new(),
        chain_status: None,
        verified_chain_der: Vec::new(),
        leaf_revocation: None,
        certificate_qualification: CertificateQualification::NotApplicable,
        signature_qualification: SignatureQualification::NotApplicable,
        building_blocks: Vec::new(),
        warnings: Vec::new(),
        errors: Vec::new(),
    };

    // 1. Format Checking (FC) & Cryptographic Verification (CV)
    match input.check.status {
        Integrity::Valid => {
            blocks.push(BuildingBlockResult {
                name: "FC".into(),
                indication: ValidationIndication::TotalPassed,
                sub_indication: None,
                message: None,
            });
            blocks.push(BuildingBlockResult {
                name: "CV".into(),
                indication: ValidationIndication::TotalPassed,
                sub_indication: None,
                message: None,
            });
        }
        Integrity::Invalid => {
            let msg = "signature cryptographic value or signed digest verification failed";
            blocks.push(BuildingBlockResult {
                name: "CV".into(),
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::SigCryptoFailure),
                message: Some(msg.into()),
            });
            errors.push(msg.into());
            result.indication = ValidationIndication::TotalFailed;
            result.sub_indication = Some(ValidationSubIndication::SigCryptoFailure);
            result.building_blocks = blocks;
            result.errors = errors;
            return result;
        }
        Integrity::Unsupported => {
            let msg = "signature construction or cryptographic algorithm is unsupported";
            blocks.push(BuildingBlockResult {
                name: "FC".into(),
                indication: ValidationIndication::Indeterminate,
                sub_indication: Some(ValidationSubIndication::FormatFailure),
                message: Some(msg.into()),
            });
            errors.push(msg.into());
            result.indication = ValidationIndication::Indeterminate;
            result.sub_indication = Some(ValidationSubIndication::FormatFailure);
            result.building_blocks = blocks;
            result.errors = errors;
            return result;
        }
    }

    // 1b. Extended Format & Container Constraints (FC)
    if policy.extended.signature.acceptable_formats.is_active() {
        let fmt_norm = normalize_format_token(&input.format_label);
        let fmt_ok = policy
            .extended
            .signature
            .acceptable_formats
            .values
            .iter()
            .any(|allowed| {
                let a = normalize_format_token(allowed);
                a == "*" || fmt_norm == a || fmt_norm.starts_with(&a) || a.starts_with(&fmt_norm)
            });
        if !fmt_ok {
            let msg = format!(
                "signature format '{}' is not in policy AcceptableFormats",
                input.format_label
            );
            match policy.extended.signature.acceptable_formats.level {
                ConstraintLevel::Fail => {
                    blocks.push(BuildingBlockResult {
                        name: "FC".into(),
                        indication: ValidationIndication::TotalFailed,
                        sub_indication: Some(ValidationSubIndication::FormatFailure),
                        message: Some(msg.clone()),
                    });
                    errors.push(msg);
                    result.indication = ValidationIndication::TotalFailed;
                    result.sub_indication = Some(ValidationSubIndication::FormatFailure);
                    result.building_blocks = blocks;
                    result.warnings = warnings;
                    result.errors = errors;
                    return result;
                }
                ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg),
                ConstraintLevel::Ignore => {}
            }
        }
    }
    if input.format_label.to_ascii_uppercase().starts_with("ASIC")
        && policy
            .extended
            .container
            .acceptable_container_types
            .is_active()
    {
        let fmt_upper = input.format_label.to_ascii_uppercase();
        let ok = policy
            .extended
            .container
            .acceptable_container_types
            .values
            .iter()
            .any(|v| {
                let vu = v.to_ascii_uppercase();
                vu == "*" || fmt_upper.starts_with(&vu)
            });
        if !ok {
            let msg = format!(
                "ASiC container '{}' is not in policy AcceptableContainerTypes",
                input.format_label
            );
            match policy.extended.container.acceptable_container_types.level {
                ConstraintLevel::Fail => {
                    blocks.push(BuildingBlockResult {
                        name: "FC".into(),
                        indication: ValidationIndication::TotalFailed,
                        sub_indication: Some(ValidationSubIndication::FormatFailure),
                        message: Some(msg.clone()),
                    });
                    errors.push(msg);
                    result.indication = ValidationIndication::TotalFailed;
                    result.sub_indication = Some(ValidationSubIndication::FormatFailure);
                    result.building_blocks = blocks;
                    result.warnings = warnings;
                    result.errors = errors;
                    return result;
                }
                ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg),
                ConstraintLevel::Ignore => {}
            }
        }
    }

    // 2. Identification of the Signing Certificate (ISC)
    let Some(leaf_der) = input.check.certificate_der.as_deref() else {
        let msg = "signing certificate could not be identified";
        blocks.push(BuildingBlockResult {
            name: "ISC".into(),
            indication: ValidationIndication::Indeterminate,
            sub_indication: Some(ValidationSubIndication::NoSigningCertificateFound),
            message: Some(msg.into()),
        });
        errors.push(msg.into());
        result.indication = ValidationIndication::Indeterminate;
        result.sub_indication = Some(ValidationSubIndication::NoSigningCertificateFound);
        result.building_blocks = blocks;
        result.errors = errors;
        return result;
    };

    let Ok(leaf_assessment_at_val) = assess_document_signing(leaf_der, validation_time) else {
        let msg = "signing certificate DER is malformed";
        blocks.push(BuildingBlockResult {
            name: "ISC".into(),
            indication: ValidationIndication::TotalFailed,
            sub_indication: Some(ValidationSubIndication::FormatFailure),
            message: Some(msg.into()),
        });
        errors.push(msg.into());
        result.indication = ValidationIndication::TotalFailed;
        result.sub_indication = Some(ValidationSubIndication::FormatFailure);
        result.building_blocks = blocks;
        result.errors = errors;
        return result;
    };
    blocks.push(BuildingBlockResult {
        name: "ISC".into(),
        indication: ValidationIndication::TotalPassed,
        sub_indication: None,
        message: None,
    });

    // Merge embedded and caller-supplied certificates, CRLs, and OCSP responses.
    let all_certs = merge_blobs(
        &input.embedded_certificates_der,
        &policy.extra_certificates_der,
    );
    let all_crls = merge_blobs(&input.embedded_crls_der, &policy.extra_crls_der);
    let all_ocsps = merge_blobs(&input.embedded_ocsps_der, &policy.extra_ocsps_der);

    // 3. Timestamp Validation & Proof of Existence (POE) collection
    let mut trusted_poes: Vec<ProofOfExistence> = Vec::new();
    let mut earliest_sig_ts: Option<SystemTime> = None;
    let mut earliest_arc_ts: Option<SystemTime> = None;

    for ts_in in &input.timestamps {
        let ts_res = validate_timestamp_at(
            ts_in,
            &all_certs,
            &all_crls,
            &all_ocsps,
            policy,
            validation_time,
        );
        if ts_res.indication == ValidationIndication::TotalPassed {
            if let Some(gen_time) = ts_res.gen_time {
                let poe = ProofOfExistence {
                    time: gen_time,
                    kind: ts_in.kind,
                    tsa_subject: ts_in.check.tsa_subject.clone(),
                    tsa_trusted: true,
                    tsa_qualified: ts_res.tsa_qualified,
                };
                if ts_in.kind == PoeKind::SignatureTimestamp {
                    earliest_sig_ts = Some(match earliest_sig_ts {
                        Some(prev) => prev.min(gen_time),
                        None => gen_time,
                    });
                } else if matches!(
                    ts_in.kind,
                    PoeKind::ArchiveTimestamp | PoeKind::DocumentTimestamp
                ) {
                    earliest_arc_ts = Some(match earliest_arc_ts {
                        Some(prev) => prev.min(gen_time),
                        None => gen_time,
                    });
                }
                trusted_poes.push(poe.clone());
                result.poes.push(poe);
            }
        } else if ts_in.check.status == Integrity::Invalid {
            warnings.push(format!(
                "embedded {:?} failed cryptographic integrity check",
                ts_in.kind
            ));
        } else {
            warnings.push(format!(
                "embedded {:?} could not be established as a trusted POE ({:?})",
                ts_in.kind, ts_res.sub_indication
            ));
        }
        result.timestamps.push(ts_res);
    }

    // 3b. Evidence Record (RFC 4998 ASN.1 / RFC 6283 XMLERS) POE chain integration.
    // Per RFC 4998 §5.3, validate archive timestamps newest-to-oldest so each newer trusted ER
    // archive timestamp provides a covering POE that preserves older ER timestamps even if their
    // hash algorithm later reached sunset.
    for er in &input.evidence_records {
        if !er.hash_chain_valid || !er.covers_signature || er.archive_timestamps.is_empty() {
            warnings.push(format!(
                "evidence record ({}) failed hash-chain or coverage check and did not establish POE",
                er.format_label
            ));
            continue;
        }
        let mut covering_poe: Option<SystemTime> = None;
        let mut er_results_rev: Vec<TimestampValidationResult> =
            Vec::with_capacity(er.archive_timestamps.len());
        let mut er_poes_rev: Vec<ProofOfExistence> = Vec::new();
        for ts_check in er.archive_timestamps.iter().rev() {
            let ts_in = TimestampValidationInput {
                kind: PoeKind::EvidenceRecord,
                check: ts_check.clone(),
            };
            let ts_res = validate_timestamp_with_poe_at(
                &ts_in,
                &all_certs,
                &all_crls,
                &all_ocsps,
                policy,
                validation_time,
                covering_poe,
            );
            if ts_res.indication == ValidationIndication::TotalPassed {
                if let Some(gen_time) = ts_res.gen_time {
                    covering_poe = Some(match covering_poe {
                        Some(prev) => prev.min(gen_time),
                        None => gen_time,
                    });
                    er_poes_rev.push(ProofOfExistence {
                        time: gen_time,
                        kind: PoeKind::EvidenceRecord,
                        tsa_subject: ts_check.tsa_subject.clone(),
                        tsa_trusted: true,
                        tsa_qualified: ts_res.tsa_qualified,
                    });
                }
            } else {
                warnings.push(format!(
                    "evidence record ({}) archive timestamp failed validation ({:?})",
                    er.format_label, ts_res.sub_indication
                ));
                er_results_rev.push(ts_res);
                break;
            }
            er_results_rev.push(ts_res);
        }
        for res in er_results_rev.into_iter().rev() {
            result.timestamps.push(res);
        }
        for poe in er_poes_rev.into_iter().rev() {
            earliest_arc_ts = Some(match earliest_arc_ts {
                Some(prev) => prev.min(poe.time),
                None => poe.time,
            });
            trusted_poes.push(poe.clone());
            result.poes.push(poe);
        }
    }

    // Sort POEs chronologically earliest-first.
    result.poes.sort_by_key(|p| p.time);

    let has_trusted_poe = !trusted_poes.is_empty();
    let best_signature_time = trusted_poes
        .iter()
        .map(|p| p.time)
        .min()
        .unwrap_or(validation_time);
    result.best_signature_time = best_signature_time;

    // Timestamp ordering checks (ETSI EN 319 102-1 §5.6.3.4) & TimestampDelay.
    if policy.extended.timestamp.coherence != ConstraintLevel::Ignore {
        if let (Some(sig_t), Some(arc_t)) = (earliest_sig_ts, earliest_arc_ts) {
            if arc_t < sig_t {
                let msg = "archive/document timestamp precedes signature timestamp";
                match policy.extended.timestamp.coherence {
                    ConstraintLevel::Fail => {
                        blocks.push(BuildingBlockResult {
                            name: "POE".into(),
                            indication: ValidationIndication::Indeterminate,
                            sub_indication: Some(ValidationSubIndication::TimestampOrderFailure),
                            message: Some(msg.into()),
                        });
                        errors.push(msg.into());
                        result.indication = ValidationIndication::Indeterminate;
                        result.sub_indication =
                            Some(ValidationSubIndication::TimestampOrderFailure);
                        result.building_blocks = blocks;
                        result.warnings = warnings;
                        result.errors = errors;
                        return result;
                    }
                    ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg.into()),
                    ConstraintLevel::Ignore => {}
                }
            }
        }
    }
    if let (Some(max_delay), Some(sig_ts)) =
        (policy.extended.timestamp.timestamp_delay, earliest_sig_ts)
    {
        if policy.extended.timestamp.timestamp_delay_level != ConstraintLevel::Ignore {
            if let Some(claimed_t) = input
                .check
                .claimed_signing_time
                .as_deref()
                .and_then(parse_iso8601_time)
            {
                let delay_exceeded = sig_ts
                    .duration_since(claimed_t)
                    .is_ok_and(|delta| delta > max_delay);
                if delay_exceeded {
                    let msg = "signature timestamp exceeds configured TimestampDelay";
                    match policy.extended.timestamp.timestamp_delay_level {
                        ConstraintLevel::Fail => {
                            blocks.push(BuildingBlockResult {
                                name: "POE".into(),
                                indication: ValidationIndication::Indeterminate,
                                sub_indication: Some(
                                    ValidationSubIndication::TimestampOrderFailure,
                                ),
                                message: Some(msg.into()),
                            });
                            errors.push(msg.into());
                            result.indication = ValidationIndication::Indeterminate;
                            result.sub_indication =
                                Some(ValidationSubIndication::TimestampOrderFailure);
                            result.building_blocks = blocks;
                            result.warnings = warnings;
                            result.errors = errors;
                            return result;
                        }
                        ConstraintLevel::Warn | ConstraintLevel::Inform => {
                            warnings.push(msg.into())
                        }
                        ConstraintLevel::Ignore => {}
                    }
                }
            }
        }
    }
    if has_trusted_poe && best_signature_time < leaf_assessment_at_val.not_before() {
        let msg = "trusted timestamp precedes signing certificate notBefore";
        blocks.push(BuildingBlockResult {
            name: "POE".into(),
            indication: ValidationIndication::Indeterminate,
            sub_indication: Some(ValidationSubIndication::TimestampOrderFailure),
            message: Some(msg.into()),
        });
        errors.push(msg.into());
        result.indication = ValidationIndication::Indeterminate;
        result.sub_indication = Some(ValidationSubIndication::TimestampOrderFailure);
        result.building_blocks = blocks;
        result.warnings = warnings;
        result.errors = errors;
        return result;
    }
    blocks.push(BuildingBlockResult {
        name: "POE".into(),
        indication: ValidationIndication::TotalPassed,
        sub_indication: None,
        message: if has_trusted_poe {
            Some("trusted timestamp POE established Best Signature Time".into())
        } else {
            Some("no trusted timestamp POE; using validation time".into())
        },
    });

    // 4. Signature Acceptance Constraints (PDF shadow attack & leaf key-usage restrictions)
    if input.suspicious_later_modification {
        let msg = "document contains unauthorized post-signature content modifications";
        blocks.push(BuildingBlockResult {
            name: "SAV".into(),
            indication: ValidationIndication::TotalFailed,
            sub_indication: Some(ValidationSubIndication::SigConstraintsFailure),
            message: Some(msg.into()),
        });
        errors.push(msg.into());
        result.indication = ValidationIndication::TotalFailed;
        result.sub_indication = Some(ValidationSubIndication::SigConstraintsFailure);
        result.building_blocks = blocks;
        result.warnings = warnings;
        result.errors = errors;
        return result;
    }

    let leaf_at_bst =
        assess_document_signing(leaf_der, best_signature_time).unwrap_or(leaf_assessment_at_val);
    let has_non_time_restriction = leaf_at_bst.restrictions().iter().any(|r| {
        matches!(
            r,
            Restriction::CertificateAuthority
                | Restriction::KeyUsage
                | Restriction::ExtendedKeyUsage
                | Restriction::UnhandledCriticalExtension
        )
    });
    if has_non_time_restriction
        && policy.constraint_levels.signing_cert_constraints != ConstraintLevel::Ignore
    {
        let msg = "signing certificate violates local signing key-usage or extension constraints";
        match policy.constraint_levels.signing_cert_constraints {
            ConstraintLevel::Fail => {
                blocks.push(BuildingBlockResult {
                    name: "SAV".into(),
                    indication: ValidationIndication::TotalFailed,
                    sub_indication: Some(ValidationSubIndication::SigConstraintsFailure),
                    message: Some(msg.into()),
                });
                errors.push(msg.into());
                result.indication = ValidationIndication::TotalFailed;
                result.sub_indication = Some(ValidationSubIndication::SigConstraintsFailure);
                result.building_blocks = blocks;
                result.warnings = warnings;
                result.errors = errors;
                return result;
            }
            ConstraintLevel::Warn | ConstraintLevel::Inform => {
                warnings.push(msg.into());
            }
            ConstraintLevel::Ignore => {}
        }
    }

    // 4b. Validation Context Initialization (VCI — §5.2.4) signature policy check (single or full list)
    let has_policy_list = policy.extended.signature.acceptable_policies.is_active();
    if (policy.expected_signature_policy.is_some() || has_policy_list)
        && policy.constraint_levels.signature_policy != ConstraintLevel::Ignore
    {
        fn norm_policy(s: &str) -> &str {
            let t = s.trim();
            t.strip_prefix("urn:oid:").unwrap_or(t)
        }
        let matched = if has_policy_list {
            let list = &policy.extended.signature.acceptable_policies.values;
            let allows_any = list.iter().any(|p| p == "ANY_POLICY" || p == "*");
            let allows_no_policy = list.iter().any(|p| p == "NO_POLICY");
            match input.check.policy.as_deref() {
                Some(actual) => {
                    allows_any
                        || list
                            .iter()
                            .any(|expected| norm_policy(actual) == norm_policy(expected))
                }
                None => allows_no_policy,
            }
        } else if let Some(expected_policy) = policy.expected_signature_policy.as_deref() {
            input
                .check
                .policy
                .as_deref()
                .is_some_and(|actual| norm_policy(actual) == norm_policy(expected_policy))
        } else {
            true
        };
        if !matched {
            let msg = "signature policy identifier does not match required validation policy";
            match policy.constraint_levels.signature_policy {
                ConstraintLevel::Fail => {
                    blocks.push(BuildingBlockResult {
                        name: "VCI".into(),
                        indication: ValidationIndication::Indeterminate,
                        sub_indication: Some(ValidationSubIndication::PolicyProcessingError),
                        message: Some(msg.into()),
                    });
                    errors.push(msg.into());
                    result.indication = ValidationIndication::Indeterminate;
                    result.sub_indication = Some(ValidationSubIndication::PolicyProcessingError);
                    result.building_blocks = blocks;
                    result.warnings = warnings;
                    result.errors = errors;
                    return result;
                }
                ConstraintLevel::Warn | ConstraintLevel::Inform => {
                    warnings.push(msg.into());
                }
                ConstraintLevel::Ignore => {}
            }
        } else {
            blocks.push(BuildingBlockResult {
                name: "VCI".into(),
                indication: ValidationIndication::TotalPassed,
                sub_indication: None,
                message: None,
            });
        }
    }

    // 4c. Extended SignedAttributes & SigningCertificate constraints from constraint.xml
    if let Err((ind, sub, msg)) = check_extended_signed_attributes_and_cert(
        &input.check,
        &leaf_at_bst,
        leaf_der,
        policy,
        &mut warnings,
    ) {
        blocks.push(BuildingBlockResult {
            name: "SAV".into(),
            indication: ind,
            sub_indication: Some(sub),
            message: Some(msg.clone()),
        });
        errors.push(msg);
        result.indication = ind;
        result.sub_indication = Some(sub);
        result.building_blocks = blocks;
        result.warnings = warnings;
        result.errors = errors;
        return result;
    }

    // 5. X.509 Certificate Validation (XCV) at Best Signature Time
    let pool_at_bst = build_anchor_pool_at_time(policy, best_signature_time, validation_time);
    let chain = verify_certificate_chain_with_pool(
        leaf_der,
        &all_certs,
        &pool_at_bst,
        best_signature_time,
        policy.validation_model,
    );
    result.chain_status = Some(chain.status.clone());
    result.verified_chain_der = chain.verified_chain_der.clone();

    // Candidate instants at which revocation evidence may be cryptographically evaluated.
    let mut rev_probe_times: Vec<SystemTime> = vec![validation_time, best_signature_time];
    for poe in &trusted_poes {
        if !rev_probe_times.contains(&poe.time) {
            rev_probe_times.push(poe.time);
        }
    }

    let enforce_rev_crypto = policy.constraint_levels.crypto_constraints != ConstraintLevel::Ignore;
    let rev_opts = build_revocation_options_with_pool(
        &all_certs,
        &all_ocsps,
        &all_crls,
        Arc::clone(&pool_at_bst),
        policy,
    );

    let (mut final_indication, mut final_sub_indication, matched_anchor) = match &chain.status {
        ChainStatus::Trusted { .. } => {
            // Check CA max_path_length constraint if configured in constraint.xml.
            let mut path_len_failed = None;
            if let Some(max_len) = policy.extended.signature.ca_certificate.max_path_length {
                let inter_count = chain.verified_chain_der.len().saturating_sub(2) as u32;
                if inter_count > max_len {
                    let msg = format!(
                        "intermediate CA chain length {inter_count} exceeds policy MaxPathLength {max_len}"
                    );
                    match policy
                        .extended
                        .signature
                        .ca_certificate
                        .max_path_length_level
                    {
                        ConstraintLevel::Fail => {
                            errors.push(msg);
                            path_len_failed = Some((
                                ValidationIndication::TotalFailed,
                                Some(ValidationSubIndication::ChainConstraintsFailure),
                            ));
                        }
                        ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg),
                        ConstraintLevel::Ignore => {}
                    }
                }
            }

            // Check leaf revocation with freshness, post-BST, and smart selector (or RevocationDataSkip).
            let skip_rev = should_skip_revocation_for_cert(&leaf_at_bst, leaf_der, policy);
            let (leaf_rev, leaf_rev_crypto_fail) = if skip_rev {
                (None, None)
            } else {
                chain
                    .issuer_der
                    .as_deref()
                    .map(|issuer_der| {
                        evaluate_cert_revocation(
                            leaf_der,
                            issuer_der,
                            &all_ocsps,
                            &all_crls,
                            &rev_probe_times,
                            &rev_opts,
                            policy,
                            best_signature_time,
                            enforce_rev_crypto,
                        )
                    })
                    .unwrap_or((None, None))
            };
            result.leaf_revocation = leaf_rev.clone();

            let effective_rev_level = if skip_rev || !policy.require_revocation_check {
                ConstraintLevel::Ignore
            } else {
                policy.constraint_levels.revocation_missing
            };
            let xcv_outcome = if let Some(fail) = path_len_failed {
                fail
            } else {
                evaluate_revocation_outcome(
                    leaf_rev.as_ref(),
                    leaf_rev_crypto_fail.as_ref(),
                    best_signature_time,
                    has_trusted_poe,
                    effective_rev_level,
                    false,
                    &mut warnings,
                    &mut errors,
                )
            };

            // If leaf passed, also check intermediate CA revocation per `intermediate_ca_revocation_level`.
            let xcv_outcome = if xcv_outcome.0 == ValidationIndication::TotalPassed {
                check_intermediate_revocation(
                    &chain.verified_chain_der,
                    &all_ocsps,
                    &all_crls,
                    &rev_probe_times,
                    &rev_opts,
                    policy,
                    enforce_rev_crypto,
                    best_signature_time,
                    has_trusted_poe,
                    &mut warnings,
                    &mut errors,
                )
            } else {
                xcv_outcome
            };

            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: xcv_outcome.0,
                sub_indication: xcv_outcome.1,
                message: None,
            });
            (xcv_outcome.0, xcv_outcome.1, chain.matched_anchor.clone())
        }
        ChainStatus::ExpiredOrNotYetValid => {
            // Probe chain at leaf `notBefore` to distinguish untrusted chain from out-of-bounds.
            let probe_time = leaf_at_bst.not_before();
            let probe_pool = build_anchor_pool_at_time(policy, probe_time, validation_time);
            let probe_chain = verify_certificate_chain_with_pool(
                leaf_der,
                &all_certs,
                &probe_pool,
                probe_time,
                policy.validation_model,
            );
            let probe_matched = probe_chain.matched_anchor.clone();
            if !probe_chain.verified_chain_der.is_empty() {
                result.verified_chain_der = probe_chain.verified_chain_der.clone();
            }

            let (ind, sub, msg) = if !matches!(probe_chain.status, ChainStatus::Trusted { .. }) {
                (
                    ValidationIndication::Indeterminate,
                    Some(ValidationSubIndication::NoCertificateChainFound),
                    "signing certificate expired and no trusted certification path was found",
                )
            } else if best_signature_time < leaf_at_bst.not_before() {
                (
                    ValidationIndication::Indeterminate,
                    Some(ValidationSubIndication::NotYetValid),
                    "signing certificate is not yet valid at validation time",
                )
            } else {
                // Check revocation even when expired (ETSI EN 319 102-1 §5.2.6.4 + ECRI):
                // revoked without POE -> REVOKED_NO_POE; confirmed not revoked after expiry
                // (or covered by TSL ExpiredCertsRevocationInfo) -> OUT_OF_BOUNDS_NOT_REVOKED;
                // otherwise -> OUT_OF_BOUNDS_NO_POE.
                let mut expired_probe_times = rev_probe_times.clone();
                expired_probe_times.push(leaf_at_bst.not_after());
                let probe_rev_opts = build_revocation_options_with_pool(
                    &all_certs, &all_ocsps, &all_crls, probe_pool, policy,
                );
                let leaf_rev = probe_chain.issuer_der.as_deref().and_then(|issuer_der| {
                    evaluate_cert_revocation(
                        leaf_der,
                        issuer_der,
                        &all_ocsps,
                        &all_crls,
                        &expired_probe_times,
                        &probe_rev_opts,
                        policy,
                        leaf_at_bst.not_after(),
                        enforce_rev_crypto,
                    )
                    .0
                });
                let has_ecri_continuity = probe_matched.as_ref().is_some_and(|anchor| {
                    find_tsl_service_at(policy, &anchor.certificate_der, validation_time)
                        .is_some_and(|svc| {
                            svc.interval_at(leaf_at_bst.not_after())
                                .and_then(|iv| iv.expired_certs_revocation_info)
                                .is_some_and(|ecri| ecri <= leaf_at_bst.not_after())
                        })
                });
                result.leaf_revocation = leaf_rev.clone();
                match leaf_rev {
                    Some(RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. }) => (
                        ValidationIndication::Indeterminate,
                        Some(ValidationSubIndication::RevokedNoPoe),
                        "signing certificate is expired and revoked with no trusted POE",
                    ),
                    Some(RevocationStatus::Good {
                        ref this_update, ..
                    }) if this_update
                        .as_deref()
                        .and_then(parse_iso8601_time)
                        .is_some_and(|tu| tu >= leaf_at_bst.not_after()) =>
                    {
                        if has_ecri_continuity {
                            warnings.push(
                                "CA declares ExpiredCertsRevocationInfo covering post-expiry check"
                                    .into(),
                            );
                        }
                        (
                            ValidationIndication::Indeterminate,
                            Some(ValidationSubIndication::OutOfBoundsNotRevoked),
                            "signing certificate expired without POE but confirmed not revoked after expiry",
                        )
                    }
                    _ => (
                        ValidationIndication::Indeterminate,
                        Some(ValidationSubIndication::OutOfBoundsNoPoe),
                        "signing certificate is expired and no trusted POE within its validity window exists",
                    ),
                }
            };
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ind,
                sub_indication: sub,
                message: Some(msg.into()),
            });
            (ind, sub, probe_matched)
        }
        ChainStatus::UntrustedRoot { .. } | ChainStatus::IncompleteChain => {
            let msg = "certificate chain does not terminate at a trusted anchor";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::Indeterminate,
                sub_indication: Some(ValidationSubIndication::NoCertificateChainFound),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::Indeterminate,
                Some(ValidationSubIndication::NoCertificateChainFound),
                None,
            )
        }
        ChainStatus::ConstraintViolation => {
            let msg = "certificate chain violates RFC 5280 CA constraints";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::ChainConstraintsFailure),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::TotalFailed,
                Some(ValidationSubIndication::ChainConstraintsFailure),
                None,
            )
        }
        ChainStatus::InvalidSignature => {
            let msg = "certificate link signature verification failed";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::SigCryptoFailure),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::TotalFailed,
                Some(ValidationSubIndication::SigCryptoFailure),
                None,
            )
        }
        ChainStatus::UnsupportedAlgorithm => {
            let msg = "certificate link uses an unsupported signature algorithm";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::Indeterminate,
                sub_indication: Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::Indeterminate,
                Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe),
                None,
            )
        }
        ChainStatus::InvalidCertificate => {
            let msg = "certificate DER encoding is invalid";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::FormatFailure),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::TotalFailed,
                Some(ValidationSubIndication::FormatFailure),
                None,
            )
        }
    };

    // 6. Signature Acceptance Validation (SAV) — ETSI TS 119 312 cryptographic constraints at Best Signature Time
    if final_indication == ValidationIndication::TotalPassed
        && policy.constraint_levels.crypto_constraints != ConstraintLevel::Ignore
    {
        let sig_crypto = policy
            .extended
            .signature
            .crypto_policy
            .as_ref()
            .unwrap_or(&policy.crypto_policy);
        let ca_crypto = policy
            .extended
            .signature
            .ca_crypto_policy
            .as_ref()
            .unwrap_or(sig_crypto);
        let crypto_outcome = check_all_crypto_constraints_split(
            input.check.algorithm,
            &leaf_at_bst,
            leaf_der,
            &result.verified_chain_der,
            best_signature_time,
            has_trusted_poe,
            sig_crypto,
            ca_crypto,
        );
        match crypto_outcome {
            Ok(()) => {
                blocks.push(BuildingBlockResult {
                    name: "SAV".into(),
                    indication: ValidationIndication::TotalPassed,
                    sub_indication: None,
                    message: None,
                });
            }
            Err((ind, sub, msg)) => match policy.constraint_levels.crypto_constraints {
                ConstraintLevel::Fail => {
                    errors.push(msg.clone());
                    blocks.push(BuildingBlockResult {
                        name: "SAV".into(),
                        indication: ind,
                        sub_indication: Some(sub),
                        message: Some(msg),
                    });
                    final_indication = ind;
                    final_sub_indication = Some(sub);
                }
                ConstraintLevel::Warn | ConstraintLevel::Inform => {
                    warnings.push(msg.clone());
                    blocks.push(BuildingBlockResult {
                        name: "SAV".into(),
                        indication: ValidationIndication::TotalPassed,
                        sub_indication: None,
                        message: Some(msg),
                    });
                }
                ConstraintLevel::Ignore => {}
            },
        }
    }

    // 7. ETSI TS 119 172-4 Certificate & Signature Qualification (with optional Annex B isAdES gating)
    let matched_service = matched_anchor
        .as_ref()
        .and_then(|anchor| find_tsl_service_at(policy, &anchor.certificate_der, validation_time));
    let cert_qual =
        evaluate_certificate_qualification(&leaf_at_bst, matched_service, leaf_at_bst.not_before());

    // Enforce SigningCertificate Qualification / QSCD / NaturalOrLegalPerson constraints from constraint.xml
    if final_indication == ValidationIndication::TotalPassed {
        let sc = &policy.extended.signature.signing_certificate;
        if sc.qualification != ConstraintLevel::Ignore && !cert_qual.is_qualified() {
            let msg = "signing certificate is not qualified under supplied Trusted Lists";
            match sc.qualification {
                ConstraintLevel::Fail => {
                    errors.push(msg.into());
                    final_indication = ValidationIndication::TotalFailed;
                    final_sub_indication = Some(ValidationSubIndication::SigConstraintsFailure);
                }
                ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg.into()),
                ConstraintLevel::Ignore => {}
            }
        }
        if final_indication == ValidationIndication::TotalPassed
            && sc.qscd != ConstraintLevel::Ignore
        {
            let has_qscd = cert_qual.is_qscd() || leaf_at_bst.is_qscd();
            if !has_qscd {
                let msg = "signing certificate is not supported by a QSCD";
                match sc.qscd {
                    ConstraintLevel::Fail => {
                        errors.push(msg.into());
                        final_indication = ValidationIndication::TotalFailed;
                        final_sub_indication = Some(ValidationSubIndication::SigConstraintsFailure);
                    }
                    ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg.into()),
                    ConstraintLevel::Ignore => {}
                }
            }
        }
        if final_indication == ValidationIndication::TotalPassed
            && sc.natural_or_legal_person.is_active()
        {
            let wants_natural = sc
                .natural_or_legal_person
                .values
                .iter()
                .any(|v| v.eq_ignore_ascii_case("NATURAL_PERSON"));
            let wants_legal = sc
                .natural_or_legal_person
                .values
                .iter()
                .any(|v| v.eq_ignore_ascii_case("LEGAL_PERSON"));
            let is_natural = matches!(
                cert_qual,
                CertificateQualification::CertForEsigQualifiedWithQscd
                    | CertificateQualification::CertForEsigQualified
                    | CertificateQualification::CertForEsigNonQualified
            ) || leaf_at_bst.qc_types().contains(&QcType::Esign);
            let is_legal = matches!(
                cert_qual,
                CertificateQualification::CertForEsealQualifiedWithQscd
                    | CertificateQualification::CertForEsealQualified
                    | CertificateQualification::CertForEsealNonQualified
            ) || leaf_at_bst.qc_types().contains(&QcType::Eseal);
            let ok = (wants_natural && is_natural) || (wants_legal && is_legal);
            if !ok {
                let msg = "signing certificate natural/legal person type violates policy";
                match sc.natural_or_legal_person.level {
                    ConstraintLevel::Fail => {
                        errors.push(msg.into());
                        final_indication = ValidationIndication::TotalFailed;
                        final_sub_indication = Some(ValidationSubIndication::SigConstraintsFailure);
                    }
                    ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg.into()),
                    ConstraintLevel::Ignore => {}
                }
            }
        }
    }

    let is_ades_ok = !policy.enforce_ades_for_qualification || input.is_ades;
    let sig_qual =
        evaluate_signature_qualification_with_ades(final_indication, cert_qual, is_ades_ok);

    result.indication = final_indication;
    result.sub_indication = final_sub_indication;
    result.certificate_qualification = cert_qual;
    result.signature_qualification = sig_qual;
    result.building_blocks = blocks;
    result.warnings = warnings;
    result.errors = errors;
    result
}

fn validate_timestamp_at(
    ts: &TimestampValidationInput,
    all_certs: &[Vec<u8>],
    all_crls: &[Vec<u8>],
    all_ocsps: &[Vec<u8>],
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> TimestampValidationResult {
    validate_timestamp_with_poe_at(
        ts,
        all_certs,
        all_crls,
        all_ocsps,
        policy,
        validation_time,
        None,
    )
}

pub(crate) fn validate_timestamp_with_poe_at(
    ts: &TimestampValidationInput,
    all_certs: &[Vec<u8>],
    all_crls: &[Vec<u8>],
    all_ocsps: &[Vec<u8>],
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
    covering_poe: Option<SystemTime>,
) -> TimestampValidationResult {
    let gen_time = ts.check.gen_time.as_deref().and_then(parse_iso8601_time);
    if ts.check.status != Integrity::Valid {
        let sub = if ts.check.status == Integrity::Invalid {
            ValidationSubIndication::SigCryptoFailure
        } else {
            ValidationSubIndication::FormatFailure
        };
        return TimestampValidationResult {
            kind: ts.kind,
            gen_time,
            indication: if ts.check.status == Integrity::Invalid {
                ValidationIndication::TotalFailed
            } else {
                ValidationIndication::Indeterminate
            },
            sub_indication: Some(sub),
            tsa_chain_status: None,
            tsa_qualified: false,
            timestamp_qualification: TimestampQualification::NotApplicable,
        };
    }

    let (Some(gen_t), Some(tsa_cert_der)) = (gen_time, ts.check.certificate_der.as_deref()) else {
        return TimestampValidationResult {
            kind: ts.kind,
            gen_time,
            indication: ValidationIndication::Indeterminate,
            sub_indication: Some(ValidationSubIndication::NoSigningCertificateFound),
            tsa_chain_status: None,
            tsa_qualified: false,
            timestamp_qualification: TimestampQualification::NotApplicable,
        };
    };

    // Crypto evaluation instant: when a newer ER/archive POE protects this timestamp (RFC 4998 §5.3),
    // evaluate crypto constraints at the earliest covering POE or genTime.
    let crypto_eval_time = match covering_poe {
        Some(poe_t) => poe_t.min(validation_time),
        None => gen_t,
    };

    if policy.constraint_levels.crypto_constraints != ConstraintLevel::Ignore {
        let ts_crypto = policy
            .extended
            .timestamp
            .crypto_policy
            .as_ref()
            .unwrap_or(&policy.crypto_policy);
        if let Some(hash_alg) = ts.check.hash_algorithm {
            if ts_crypto.check_digest_algorithm(hash_alg, crypto_eval_time)
                != CryptoAlgorithmStatus::Accepted
            {
                return TimestampValidationResult {
                    kind: ts.kind,
                    gen_time: Some(gen_t),
                    indication: ValidationIndication::Indeterminate,
                    sub_indication: Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe),
                    tsa_chain_status: None,
                    tsa_qualified: false,
                    timestamp_qualification: TimestampQualification::NotApplicable,
                };
            }
        }
        if ts_crypto.check_certificate_crypto(tsa_cert_der, crypto_eval_time)
            != CryptoAlgorithmStatus::Accepted
        {
            return TimestampValidationResult {
                kind: ts.kind,
                gen_time: Some(gen_t),
                indication: ValidationIndication::Indeterminate,
                sub_indication: Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe),
                tsa_chain_status: None,
                tsa_qualified: false,
                timestamp_qualification: TimestampQualification::NotApplicable,
            };
        }
    }

    let pool_at_gen = build_anchor_pool_at_time(policy, gen_t, validation_time);
    let tsa_chain = verify_certificate_chain_with_pool(
        tsa_cert_der,
        all_certs,
        &pool_at_gen,
        gen_t,
        policy.validation_model,
    );
    let ChainStatus::Trusted { .. } = &tsa_chain.status else {
        let sub = match tsa_chain.status {
            ChainStatus::ExpiredOrNotYetValid => ValidationSubIndication::OutOfBoundsNoPoe,
            ChainStatus::ConstraintViolation => ValidationSubIndication::ChainConstraintsFailure,
            ChainStatus::InvalidSignature => ValidationSubIndication::SigCryptoFailure,
            _ => ValidationSubIndication::NoCertificateChainFound,
        };
        return TimestampValidationResult {
            kind: ts.kind,
            gen_time: Some(gen_t),
            indication: ValidationIndication::Indeterminate,
            sub_indication: Some(sub),
            tsa_chain_status: Some(tsa_chain.status),
            tsa_qualified: false,
            timestamp_qualification: TimestampQualification::NotApplicable,
        };
    };

    // Check TSA certificate revocation (mandatory revocation check when `policy.tsa_revocation_level == Fail`).
    if let Some(issuer_der) = tsa_chain.issuer_der.as_deref() {
        let probe = [validation_time, gen_t];
        let enforce_rev_crypto =
            policy.constraint_levels.crypto_constraints != ConstraintLevel::Ignore;
        let tsa_rev_opts =
            build_revocation_options_with_pool(all_certs, all_ocsps, all_crls, pool_at_gen, policy);
        let (tsa_rev, _) = evaluate_cert_revocation(
            tsa_cert_der,
            issuer_der,
            all_ocsps,
            all_crls,
            &probe,
            &tsa_rev_opts,
            policy,
            gen_t,
            enforce_rev_crypto,
        );
        match tsa_rev {
            Some(RevocationStatus::Revoked {
                revocation_time, ..
            }) if parse_iso8601_time(&revocation_time).is_none_or(|rev_t| rev_t <= gen_t) => {
                return TimestampValidationResult {
                    kind: ts.kind,
                    gen_time: Some(gen_t),
                    indication: ValidationIndication::TotalFailed,
                    sub_indication: Some(ValidationSubIndication::Revoked),
                    tsa_chain_status: Some(tsa_chain.status),
                    tsa_qualified: false,
                    timestamp_qualification: TimestampQualification::NotApplicable,
                };
            }
            Some(RevocationStatus::OnHold { .. }) => {
                return TimestampValidationResult {
                    kind: ts.kind,
                    gen_time: Some(gen_t),
                    indication: ValidationIndication::Indeterminate,
                    sub_indication: Some(ValidationSubIndication::TryLater),
                    tsa_chain_status: Some(tsa_chain.status),
                    tsa_qualified: false,
                    timestamp_qualification: TimestampQualification::NotApplicable,
                };
            }
            Some(RevocationStatus::Good { .. }) => {}
            _ if policy.tsa_revocation_level == ConstraintLevel::Fail => {
                return TimestampValidationResult {
                    kind: ts.kind,
                    gen_time: Some(gen_t),
                    indication: ValidationIndication::Indeterminate,
                    sub_indication: Some(ValidationSubIndication::CertificateChainGeneralFailure),
                    tsa_chain_status: Some(tsa_chain.status),
                    tsa_qualified: false,
                    timestamp_qualification: TimestampQualification::NotApplicable,
                };
            }
            _ => {}
        }
    }

    let matched_tsl_svc = tsa_chain.matched_anchor.as_ref().and_then(|anchor| {
        find_tsl_service_of_type_at(
            policy,
            &anchor.certificate_der,
            SERVICE_TYPE_QTST,
            validation_time,
        )
        .or_else(|| find_tsl_service_at(policy, &anchor.certificate_der, validation_time))
    });
    let mut timestamp_qualification = evaluate_timestamp_qualification(matched_tsl_svc, gen_t);
    if timestamp_qualification == TimestampQualification::NotApplicable
        && tsa_chain
            .matched_anchor
            .as_ref()
            .is_some_and(|a| a.qualified_service_type.as_deref() == Some(SERVICE_TYPE_QTST))
    {
        timestamp_qualification = TimestampQualification::Qtsa;
    }
    let tsa_qualified = timestamp_qualification == TimestampQualification::Qtsa;

    TimestampValidationResult {
        kind: ts.kind,
        gen_time: Some(gen_t),
        indication: ValidationIndication::TotalPassed,
        sub_indication: None,
        tsa_chain_status: Some(tsa_chain.status),
        tsa_qualified,
        timestamp_qualification,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_all_crypto_constraints_split(
    sig_alg: Option<firmica_signing::SignatureAlgorithm>,
    leaf_assessment: &crate::assessment::CertificateAssessment,
    leaf_der: &[u8],
    verified_chain_der: &[Vec<u8>],
    best_signature_time: SystemTime,
    has_trusted_poe: bool,
    sig_crypto_policy: &CryptoValidationPolicy,
    ca_crypto_policy: &CryptoValidationPolicy,
) -> Result<(), (ValidationIndication, ValidationSubIndication, String)> {
    let check_status = |status: CryptoAlgorithmStatus| match status {
        CryptoAlgorithmStatus::Accepted => Ok(()),
        CryptoAlgorithmStatus::Rejected(reason) => Err((
            ValidationIndication::TotalFailed,
            ValidationSubIndication::SigConstraintsFailure,
            reason,
        )),
        CryptoAlgorithmStatus::ExpiredAt { expired_at, reason } => {
            if has_trusted_poe && best_signature_time >= expired_at {
                Err((
                    ValidationIndication::TotalFailed,
                    ValidationSubIndication::SigConstraintsFailure,
                    reason,
                ))
            } else {
                Err((
                    ValidationIndication::Indeterminate,
                    ValidationSubIndication::CryptoConstraintsFailureNoPoe,
                    reason,
                ))
            }
        }
    };

    if let Some(alg) = sig_alg {
        check_status(sig_crypto_policy.check_signature_algorithm(
            alg,
            leaf_assessment.rsa_modulus_bits(),
            best_signature_time,
        ))?;
    }
    check_status(sig_crypto_policy.check_certificate_crypto(leaf_der, best_signature_time))?;

    // Check intermediate CA certificates (all links except the self-trusted root anchor at the end).
    if verified_chain_der.len() > 2 {
        for inter_der in &verified_chain_der[1..verified_chain_der.len() - 1] {
            check_status(
                ca_crypto_policy.check_certificate_crypto(inter_der, best_signature_time),
            )?;
        }
    }
    Ok(())
}

pub(crate) fn build_revocation_options_with_pool(
    all_certs: &[Vec<u8>],
    all_ocsps: &[Vec<u8>],
    all_crls: &[Vec<u8>],
    pool: Arc<TrustAnchorPool>,
    policy: &EtsiValidationPolicy,
) -> RevocationCheckOptions {
    let mut opts = RevocationCheckOptions {
        extra_certs_der: all_certs.to_vec(),
        trust_anchors: Vec::new(),
        trust_anchor_pool: Some(pool),
        responder_ocsps_der: all_ocsps.to_vec(),
        responder_crls_der: all_crls.to_vec(),
        delta_crls_der: all_crls.to_vec(),
        trusted_crl_issuers_der: all_certs.to_vec(),
        ..RevocationCheckOptions::default()
    };
    if policy.extended.revocation.ocsp_cert_hash_present == ConstraintLevel::Fail
        || policy.extended.revocation.ocsp_cert_hash_match == ConstraintLevel::Fail
    {
        opts.require_cert_hash = true;
    }
    opts
}

pub(crate) fn build_anchor_pool_at_time(
    policy: &EtsiValidationPolicy,
    at_time: SystemTime,
    validation_time: SystemTime,
) -> Arc<TrustAnchorPool> {
    if let Some(base) = &policy.trust_anchor_pool {
        if policy.trust_anchors.is_empty() && policy.trusted_lists.is_empty() {
            return Arc::clone(base);
        }
        let mut pool = (**base).clone();
        if !policy.trust_anchors.is_empty() {
            pool.extend(policy.trust_anchors.iter().cloned());
        }
        for tsl in &policy.trusted_lists {
            if is_tsl_acceptable(tsl, policy, validation_time) {
                pool.extend(tsl.anchors_at(at_time));
            }
        }
        return Arc::new(pool);
    }
    let anchors = collect_anchors_at_time(policy, at_time, validation_time);
    Arc::new(TrustAnchorPool::from_anchors(&anchors))
}

/// Smart revocation selector (ETSI EN 319 102-1 §5.2.5.4): evaluates OCSP & CRL artifacts,
/// checks crypto policy, freshness, nextUpdate, and post-BST proof, immediately returns
/// definitive `Revoked`/`OnHold`, and otherwise selects the freshest valid `Good` evidence
/// (preferring post-BST over pre-BST and OCSP over CRL at equal freshness).
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_cert_revocation(
    cert_der: &[u8],
    issuer_der: &[u8],
    ocsps: &[Vec<u8>],
    crls: &[Vec<u8>],
    probe_times: &[SystemTime],
    rev_opts: &RevocationCheckOptions,
    policy: &EtsiValidationPolicy,
    best_signature_time: SystemTime,
    enforce_crypto: bool,
) -> (Option<RevocationStatus>, Option<CryptoAlgorithmStatus>) {
    if ocsps.is_empty() && crls.is_empty() {
        return (None, None);
    }
    let rev_crypto = policy
        .extended
        .revocation
        .crypto_policy
        .as_ref()
        .unwrap_or(&policy.crypto_policy);
    let mut best_good: Option<(RevocationDetails, bool)> = None;
    let mut best_on_hold: Option<RevocationStatus> = None;
    let mut fallback: Option<RevocationStatus> = None;
    let mut crypto_failure: Option<CryptoAlgorithmStatus> = None;

    let check_freshness = |details: &RevocationDetails, control_time: SystemTime| -> bool {
        let Some(this_up) = details.this_update else {
            return true;
        };
        if policy.require_revocation_after_best_signature_time && this_up < best_signature_time {
            return false;
        }
        if let Some(max_age) = policy.revocation_freshness {
            if control_time > this_up + max_age {
                return false;
            }
        } else if policy.revocation_freshness_next_update {
            let Some(next_up) = details.next_update else {
                return false;
            };
            if control_time > next_up {
                return false;
            }
        }
        true
    };

    let consider_good = |best: &mut Option<(RevocationDetails, bool)>,
                         details: RevocationDetails| {
        let post_bst = details
            .this_update
            .is_some_and(|tu| tu >= best_signature_time);
        let replace = match best {
            None => true,
            Some((prev, prev_post)) => {
                if post_bst != *prev_post {
                    post_bst
                } else {
                    let prev_t = prev.this_update.unwrap_or(SystemTime::UNIX_EPOCH);
                    let cur_t = details.this_update.unwrap_or(SystemTime::UNIX_EPOCH);
                    if cur_t != prev_t {
                        cur_t > prev_t
                    } else {
                        matches!(
                            details.status,
                            RevocationStatus::Good {
                                source: RevocationSource::Ocsp,
                                ..
                            }
                        )
                    }
                }
            }
        };
        if replace {
            *best = Some((details, post_bst));
        }
    };

    // Evaluate OCSP responses first across probe times.
    for &t in probe_times {
        for ocsp in ocsps {
            if enforce_crypto {
                let status = rev_crypto.check_ocsp_crypto(ocsp, t);
                if status != CryptoAlgorithmStatus::Accepted {
                    if crypto_failure.is_none() {
                        crypto_failure = Some(status);
                    }
                    if fallback.is_none() {
                        fallback = Some(RevocationStatus::Invalid);
                    }
                    continue;
                }
            }
            let details = verify_ocsp_response_detailed(ocsp, cert_der, issuer_der, t, rev_opts);
            match &details.status {
                RevocationStatus::Revoked { .. } => return (Some(details.status), None),
                RevocationStatus::OnHold { .. } => {
                    if best_on_hold.is_none() {
                        best_on_hold = Some(details.status);
                    }
                }
                RevocationStatus::Good { .. } => {
                    if check_freshness(&details, t) {
                        consider_good(&mut best_good, details);
                    } else if fallback.is_none() {
                        fallback = Some(RevocationStatus::Invalid);
                    }
                }
                _ => {
                    if fallback.is_none() {
                        fallback = Some(details.status);
                    }
                }
            }
        }
    }

    // Parse and cryptographically verify each CRL ONCE across all probe times (avoiding
    // repeated multi-MiB DER parses and signature verifications per control time).
    for crl in crls {
        let mut eligible_times: Vec<SystemTime> = Vec::with_capacity(probe_times.len());
        for &t in probe_times {
            if enforce_crypto {
                let status = rev_crypto.check_crl_crypto(crl, t);
                if status != CryptoAlgorithmStatus::Accepted {
                    if crypto_failure.is_none() {
                        crypto_failure = Some(status);
                    }
                    if fallback.is_none() {
                        fallback = Some(RevocationStatus::Invalid);
                    }
                    continue;
                }
            }
            eligible_times.push(t);
        }
        if eligible_times.is_empty() {
            continue;
        }
        for (t, details) in
            verify_crl_detailed_at_times(crl, cert_der, issuer_der, &eligible_times, rev_opts)
        {
            match &details.status {
                RevocationStatus::Revoked { .. } => return (Some(details.status), None),
                RevocationStatus::OnHold { .. } => {
                    if best_on_hold.is_none() {
                        best_on_hold = Some(details.status);
                    }
                }
                RevocationStatus::Good { .. } => {
                    if check_freshness(&details, t) {
                        consider_good(&mut best_good, details);
                    } else if fallback.is_none() {
                        fallback = Some(RevocationStatus::Invalid);
                    }
                }
                _ => {
                    if fallback.is_none() {
                        fallback = Some(details.status);
                    }
                }
            }
        }
    }

    if let Some(on_hold) = best_on_hold {
        return (Some(on_hold), None);
    }
    if let Some((details, _)) = best_good {
        return (Some(details.status), None);
    }
    (fallback, crypto_failure)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_revocation_outcome(
    status: Option<&RevocationStatus>,
    rev_crypto_failure: Option<&CryptoAlgorithmStatus>,
    best_signature_time: SystemTime,
    has_trusted_poe: bool,
    missing_revocation_level: ConstraintLevel,
    is_ca: bool,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> (ValidationIndication, Option<ValidationSubIndication>) {
    match status {
        Some(RevocationStatus::Good { .. }) => (ValidationIndication::TotalPassed, None),
        Some(RevocationStatus::OnHold {
            revocation_time, ..
        }) => {
            let rev_t = parse_iso8601_time(revocation_time);
            if has_trusted_poe && rev_t.is_some_and(|rt| rt > best_signature_time) {
                (ValidationIndication::TotalPassed, None)
            } else {
                errors.push("certificate is currently on hold (certificateHold)".into());
                (
                    ValidationIndication::Indeterminate,
                    Some(ValidationSubIndication::TryLater),
                )
            }
        }
        Some(RevocationStatus::Revoked {
            revocation_time, ..
        }) => {
            let rev_t = parse_iso8601_time(revocation_time);
            if has_trusted_poe {
                if rev_t.is_some_and(|rt| rt > best_signature_time) {
                    // Revocation happened strictly after a trusted POE: signature was valid when made.
                    return (ValidationIndication::TotalPassed, None);
                }
                errors.push(if is_ca {
                    "intermediate CA was revoked at or before Best Signature Time".into()
                } else {
                    "signing certificate was revoked at or before Best Signature Time".into()
                });
                (
                    ValidationIndication::TotalFailed,
                    Some(ValidationSubIndication::Revoked),
                )
            } else {
                errors.push(if is_ca {
                    "intermediate CA is revoked with no trusted POE prior to revocation".into()
                } else {
                    "signing certificate is revoked with no trusted POE prior to revocation".into()
                });
                (
                    ValidationIndication::Indeterminate,
                    Some(if is_ca {
                        ValidationSubIndication::RevokedCaNoPoe
                    } else {
                        ValidationSubIndication::RevokedNoPoe
                    }),
                )
            }
        }
        Some(RevocationStatus::Unknown | RevocationStatus::Invalid) | None => {
            match missing_revocation_level {
                ConstraintLevel::Fail => {
                    if let Some(crypto_fail) = rev_crypto_failure {
                        match crypto_fail {
                            CryptoAlgorithmStatus::ExpiredAt { expired_at, reason } => {
                                errors.push(reason.clone());
                                if has_trusted_poe && best_signature_time >= *expired_at {
                                    return (
                                        ValidationIndication::TotalFailed,
                                        Some(ValidationSubIndication::SigConstraintsFailure),
                                    );
                                }
                                return (
                                    ValidationIndication::Indeterminate,
                                    Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe),
                                );
                            }
                            CryptoAlgorithmStatus::Rejected(reason) => {
                                errors.push(reason.clone());
                                return (
                                    ValidationIndication::TotalFailed,
                                    Some(ValidationSubIndication::SigConstraintsFailure),
                                );
                            }
                            CryptoAlgorithmStatus::Accepted => {}
                        }
                    }
                    errors.push(if is_ca {
                        "no valid revocation evidence available for intermediate CA certificate"
                            .into()
                    } else {
                        "no valid revocation evidence available for signing certificate".into()
                    });
                    (
                        ValidationIndication::Indeterminate,
                        Some(ValidationSubIndication::CertificateChainGeneralFailure),
                    )
                }
                ConstraintLevel::Warn | ConstraintLevel::Inform => {
                    warnings.push(if is_ca {
                        "no valid revocation evidence available for intermediate CA certificate"
                            .into()
                    } else {
                        "no valid revocation evidence available for signing certificate".into()
                    });
                    (ValidationIndication::TotalPassed, None)
                }
                ConstraintLevel::Ignore => (ValidationIndication::TotalPassed, None),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_intermediate_revocation(
    verified_chain_der: &[Vec<u8>],
    ocsps: &[Vec<u8>],
    crls: &[Vec<u8>],
    probe_times: &[SystemTime],
    rev_opts: &RevocationCheckOptions,
    policy: &EtsiValidationPolicy,
    enforce_crypto: bool,
    best_signature_time: SystemTime,
    has_trusted_poe: bool,
    warnings: &mut Vec<String>,
    errors: &mut Vec<String>,
) -> (ValidationIndication, Option<ValidationSubIndication>) {
    if verified_chain_der.len() <= 2 {
        return (ValidationIndication::TotalPassed, None);
    }
    for idx in 1..verified_chain_der.len() - 1 {
        let cert_der = &verified_chain_der[idx];
        let issuer_der = &verified_chain_der[idx + 1];
        let (status, crypto_fail) = evaluate_cert_revocation(
            cert_der,
            issuer_der,
            ocsps,
            crls,
            probe_times,
            rev_opts,
            policy,
            best_signature_time,
            enforce_crypto,
        );
        let outcome = evaluate_revocation_outcome(
            status.as_ref(),
            crypto_fail.as_ref(),
            best_signature_time,
            has_trusted_poe,
            policy.intermediate_ca_revocation_level,
            true,
            warnings,
            errors,
        );
        if outcome.0 != ValidationIndication::TotalPassed {
            return outcome;
        }
    }
    (ValidationIndication::TotalPassed, None)
}

fn is_tsl_acceptable(
    tsl: &TrustedListSummary,
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> bool {
    if policy.require_trusted_list_signature && !tsl.signature_verified {
        return false;
    }
    let eidas = &policy.extended.eidas;
    if eidas.tl_not_expired == ConstraintLevel::Fail {
        if let Some(nu) = tsl.next_update.as_deref().and_then(parse_iso8601_time) {
            if validation_time > nu {
                return false;
            }
        }
    }
    if eidas.tl_freshness_level == ConstraintLevel::Fail {
        if let (Some(max_age), Some(issued)) = (eidas.tl_freshness, tsl.list_issue_time) {
            if validation_time > issued + max_age {
                return false;
            }
        }
    }
    if eidas.tl_version_level == ConstraintLevel::Fail && !eidas.tl_version.is_empty() {
        if let Some(ver) = tsl.tsl_version_identifier {
            if !eidas.tl_version.contains(&ver) {
                return false;
            }
        }
    }
    true
}

#[allow(dead_code)]
pub(crate) fn collect_anchors_at(
    policy: &EtsiValidationPolicy,
    at_time: SystemTime,
) -> Vec<TrustAnchor> {
    collect_anchors_at_time(policy, at_time, policy.validation_time)
}

pub(crate) fn collect_anchors_at_time(
    policy: &EtsiValidationPolicy,
    at_time: SystemTime,
    validation_time: SystemTime,
) -> Vec<TrustAnchor> {
    let mut anchors: Vec<TrustAnchor> = Vec::new();
    let mut index_by_der: std::collections::HashMap<Vec<u8>, usize> =
        std::collections::HashMap::new();
    let mut push_or_upgrade = |anchor: TrustAnchor| {
        if let Some(&idx) = index_by_der.get(&anchor.certificate_der) {
            if anchors[idx].qualified_service_type.is_none()
                && anchor.qualified_service_type.is_some()
            {
                anchors[idx].qualified_service_type = anchor.qualified_service_type;
                if anchor.label.is_some() {
                    anchors[idx].label = anchor.label;
                }
            } else if anchors[idx].label.is_none() && anchor.label.is_some() {
                anchors[idx].label = anchor.label;
            }
        } else {
            let idx = anchors.len();
            index_by_der.insert(anchor.certificate_der.clone(), idx);
            anchors.push(anchor);
        }
    };
    for anchor in &policy.trust_anchors {
        push_or_upgrade(anchor.clone());
    }
    if let Some(pool) = &policy.trust_anchor_pool {
        for anchor in pool.iter() {
            push_or_upgrade(anchor.clone());
        }
    }
    for tsl in &policy.trusted_lists {
        if !is_tsl_acceptable(tsl, policy, validation_time) {
            continue;
        }
        for anchor in tsl.anchors_at(at_time) {
            push_or_upgrade(anchor);
        }
    }
    anchors
}

pub(crate) fn find_tsl_service_at<'a>(
    policy: &'a EtsiValidationPolicy,
    anchor_der: &[u8],
    validation_time: SystemTime,
) -> Option<&'a TrustService> {
    for tsl in &policy.trusted_lists {
        if !is_tsl_acceptable(tsl, policy, validation_time) {
            continue;
        }
        if let Some(svc) = tsl.find_service_for_anchor(anchor_der) {
            return Some(svc);
        }
    }
    None
}

pub(crate) fn find_tsl_service_of_type_at<'a>(
    policy: &'a EtsiValidationPolicy,
    anchor_der: &[u8],
    service_type: &str,
    validation_time: SystemTime,
) -> Option<&'a TrustService> {
    for tsl in &policy.trusted_lists {
        if !is_tsl_acceptable(tsl, policy, validation_time) {
            continue;
        }
        if let Some(svc) = tsl.services.iter().find(|s| {
            s.matches_certificate_der(anchor_der)
                && (s.current.service_type == service_type
                    || s.history.iter().any(|h| h.service_type == service_type))
        }) {
            return Some(svc);
        }
    }
    None
}

#[allow(dead_code)]
pub(crate) fn find_tsl_service<'a>(
    policy: &'a EtsiValidationPolicy,
    anchor_der: &[u8],
) -> Option<&'a TrustService> {
    find_tsl_service_at(policy, anchor_der, policy.validation_time)
}

#[allow(dead_code)]
pub(crate) fn find_tsl_service_of_type<'a>(
    policy: &'a EtsiValidationPolicy,
    anchor_der: &[u8],
    service_type: &str,
) -> Option<&'a TrustService> {
    find_tsl_service_of_type_at(policy, anchor_der, service_type, policy.validation_time)
}

fn normalize_format_token(raw: &str) -> String {
    raw.trim().to_ascii_uppercase().replace(['_', ' '], "-")
}

fn apply_level_check(
    ok: bool,
    level: ConstraintLevel,
    msg: &str,
    warnings: &mut Vec<String>,
) -> Result<(), (ValidationIndication, ValidationSubIndication, String)> {
    if ok {
        return Ok(());
    }
    match level {
        ConstraintLevel::Fail => Err((
            ValidationIndication::TotalFailed,
            ValidationSubIndication::SigConstraintsFailure,
            msg.to_owned(),
        )),
        ConstraintLevel::Warn | ConstraintLevel::Inform => {
            warnings.push(msg.to_owned());
            Ok(())
        }
        ConstraintLevel::Ignore => Ok(()),
    }
}

fn matches_mvc(mvc: &MultiValueConstraint, candidates: &[&str]) -> bool {
    if !mvc.is_active() {
        return true;
    }
    mvc.values.iter().any(|allowed| {
        let a = allowed.trim();
        a == "*" || candidates.iter().any(|c| c.trim().eq_ignore_ascii_case(a))
    })
}

fn should_skip_revocation_for_cert(
    leaf: &crate::assessment::CertificateAssessment,
    leaf_der: &[u8],
    policy: &EtsiValidationPolicy,
) -> bool {
    let sc_skip = &policy
        .extended
        .signature
        .signing_certificate
        .revocation_data_skip;
    let rev_skip = &policy.extended.revocation.revocation_skip;
    if !sc_skip.is_active() && !rev_skip.is_active() {
        return false;
    }
    let ext_oids = extract_cert_extension_oids(leaf_der);
    let mut all_oids: Vec<&str> = leaf.policy_oids().iter().map(String::as_str).collect();
    for oid in &ext_oids {
        all_oids.push(oid.as_str());
    }
    (sc_skip.is_active() && matches_mvc(sc_skip, &all_oids))
        || (rev_skip.is_active() && matches_mvc(rev_skip, &all_oids))
}

fn extract_cert_extension_oids(cert_der: &[u8]) -> Vec<String> {
    let Ok(cert) = Certificate::from_der(cert_der) else {
        return Vec::new();
    };
    cert.tbs_certificate
        .extensions
        .as_ref()
        .map(|exts| exts.iter().map(|e| e.extn_id.to_string()).collect())
        .unwrap_or_default()
}

fn check_extended_signed_attributes_and_cert(
    check: &SignatureCheck,
    leaf: &crate::assessment::CertificateAssessment,
    leaf_der: &[u8],
    policy: &EtsiValidationPolicy,
    warnings: &mut Vec<String>,
) -> Result<(), (ValidationIndication, ValidationSubIndication, String)> {
    let sa = &policy.extended.signature.signed_attributes;
    if sa.signing_time != ConstraintLevel::Ignore {
        apply_level_check(
            check.claimed_signing_time.is_some(),
            sa.signing_time,
            "required SigningTime signed attribute is absent",
            warnings,
        )?;
    }
    if sa.signer_location != ConstraintLevel::Ignore {
        apply_level_check(
            check.production_place.is_some(),
            sa.signer_location,
            "required SignerLocation / production place attribute is absent",
            warnings,
        )?;
    }
    if sa.claimed_roles.is_active() {
        let refs: Vec<&str> = check.claimed_roles.iter().map(String::as_str).collect();
        apply_level_check(
            matches_mvc(&sa.claimed_roles, &refs),
            sa.claimed_roles.level,
            "claimed signer role does not satisfy policy ClaimedRoles",
            warnings,
        )?;
    }
    if sa.signing_certificate_present != ConstraintLevel::Ignore {
        apply_level_check(
            check.certificate_der.is_some(),
            sa.signing_certificate_present,
            "required SigningCertificate attribute is absent",
            warnings,
        )?;
    }

    let sc = &policy.extended.signature.signing_certificate;
    if sc.qc_statements != ConstraintLevel::Ignore {
        apply_level_check(
            leaf.is_qualified(),
            sc.qc_statements,
            "signing certificate lacks required QCStatements qualification claim",
            warnings,
        )?;
    }
    if sc.extended_key_usage.is_active() {
        let ekus: Vec<&str> = leaf
            .extended_key_usages()
            .iter()
            .map(String::as_str)
            .collect();
        apply_level_check(
            matches_mvc(&sc.extended_key_usage, &ekus),
            sc.extended_key_usage.level,
            "signing certificate ExtendedKeyUsage does not satisfy policy",
            warnings,
        )?;
    }
    if sc.policy_ids.is_active() {
        let oids: Vec<&str> = leaf.policy_oids().iter().map(String::as_str).collect();
        apply_level_check(
            matches_mvc(&sc.policy_ids, &oids),
            sc.policy_ids.level,
            "signing certificate does not contain an acceptable CertificatePolicies OID",
            warnings,
        )?;
    }
    if sc.forbidden_extensions.is_active() {
        let ext_oids = extract_cert_extension_oids(leaf_der);
        let has_forbidden = sc.forbidden_extensions.values.iter().any(|forb| {
            ext_oids
                .iter()
                .any(|present| present.eq_ignore_ascii_case(forb.trim()))
        });
        apply_level_check(
            !has_forbidden,
            sc.forbidden_extensions.level,
            "signing certificate contains a policy-forbidden X.509 extension",
            warnings,
        )?;
    }
    if sc.key_usage.is_active() {
        let mut present = Vec::new();
        if let Some(ku) = leaf.key_usage() {
            if ku.digital_signature {
                present.push("digitalSignature");
            }
            if ku.non_repudiation {
                present.push("nonRepudiation");
                present.push("contentCommitment");
            }
            if ku.key_encipherment {
                present.push("keyEncipherment");
            }
            if ku.data_encipherment {
                present.push("dataEncipherment");
            }
            if ku.key_agreement {
                present.push("keyAgreement");
            }
            if ku.key_cert_sign {
                present.push("keyCertSign");
            }
            if ku.crl_sign {
                present.push("cRLSign");
            }
        }
        apply_level_check(
            matches_mvc(&sc.key_usage, &present),
            sc.key_usage.level,
            "signing certificate KeyUsage does not satisfy policy",
            warnings,
        )?;
    }
    let attrs = leaf.subject_attributes();
    let check_dn =
        |mvc: &MultiValueConstraint, oid: &str, label: &str, warnings: &mut Vec<String>| {
            if !mvc.is_active() {
                return Ok(());
            }
            let vals: Vec<&str> = attrs
                .iter()
                .filter(|(k, _)| k == oid)
                .map(|(_, v)| v.as_str())
                .collect();
            apply_level_check(
                matches_mvc(mvc, &vals),
                mvc.level,
                &format!("signing certificate Subject DN {label} does not satisfy policy"),
                warnings,
            )
        };
    check_dn(&sc.common_name, "2.5.4.3", "CN", warnings)?;
    check_dn(&sc.organization_name, "2.5.4.10", "O", warnings)?;
    check_dn(&sc.organizational_unit, "2.5.4.11", "OU", warnings)?;
    check_dn(&sc.country, "2.5.4.6", "C", warnings)?;
    if sc.serial_number_present != ConstraintLevel::Ignore {
        let has_sn = attrs
            .iter()
            .any(|(k, v)| k == "2.5.4.5" && !v.trim().is_empty());
        apply_level_check(
            has_sn,
            sc.serial_number_present,
            "signing certificate Subject DN lacks required serialNumber",
            warnings,
        )?;
    }
    Ok(())
}

fn merge_blobs(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    for item in a.iter().chain(b.iter()) {
        if !out.iter().any(|existing: &Vec<u8>| existing == item) {
            out.push(item.clone());
        }
    }
    out
}
