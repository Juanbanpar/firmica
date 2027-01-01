//! Pure-Rust multi-format ETSI electronic signature engine.
//!
//! `firmica-engine` provides a unified, sans-IO API for signing, verifying, and
//! upgrading electronic signatures across **CAdES**, **PAdES**, **XAdES** (including
//! Spanish FacturaE 3.0–3.2.2), **ASiC-S/E**, **JAdES**, **CB-AdES** (`COSE_Sign1`),
//! and **eIDAS 2.0 EAA** (SD-JWT / mdoc / Token Status List), together with RFC 5280
//! certificate path validation, RFC 6960 OCSP / RFC 5280 CRL verification, ETSI TS 119 612
//! EU eIDAS Trusted List (TSL) parsing, and offline LTV (B-LT / B-LTA) upgrades.
//!
//! ## Cargo features
//!
//! Default features enable `cades`, `pades`, `xades`, `asic`, `jades`, `cbades`, `eaa`,
//! and `validation`, and each can be toggled individually:
//! - `cades`: CAdES-B/EPES/T/LT/LTA CMS signatures and RFC 3161 timestamps.
//! - `pades`: PAdES-B/EPES/T/LT/LTA PDF signatures, visible marks, `/DSS`, and shadow-attack classification (implies `cades`).
//! - `xades`: XAdES-B/EPES/T/LT/LTA XML signatures and FacturaE 3.0–3.2.2.
//! - `asic`: ETSI EN 319 162-1 ASiC-S and ASiC-E containers across B-B/T/LT/LTA (implies `cades` and `xades`).
//! - `jades`: ETSI TS 119 182-1 JAdES-B/T/LT/LTA signatures (implies `cades`).
//! - `cbades`: ETSI TS 119 152-1 CB-AdES (`COSE_Sign1`) signatures (implies `cades`).
//! - `eaa`: eIDAS 2.0 SD-JWT VC, ISO 18013-5 mdoc, and Token Status List verification.
//! - `validation`: Unified signature verification, ETSI EN 319 102-1 validation, LTV upgrades, and Evidence Records.
//! - `software-key`: Opt-in pure-Rust PKCS#8 PEM/DER `SoftwareKey` implementation (off by default; zero OpenSSL).
//! - `pkcs12`: Opt-in pure-Rust PKCS#12 (`.p12`/`.pfx`) parser + `SoftwareKey` (off by default; zero OpenSSL).
//! - `serde`: Enables `Serialize`/`Deserialize` on options, verification/validation reports, and `PreparedExternalSignature`.
//!
//! ## Security model
//!
//! - Offline by default: performs no network I/O, filesystem access, or OS trust-store reads.
//! - Any key backend (HSM, PKCS#11, Cloud KMS, OS keychain, or `SoftwareKey`) plugs in via [`SigningKey`].
//! - Offline verification checks cryptographic signature integrity, embedded RFC 3161 timestamps,
//!   and leaf-certificate constraints; chain trust, revocation, and TSL qualification run only when
//!   callers supply trust anchors and/or revocation evidence via `verification::verify_with_trust`
//!   (requires the `validation` feature).
//!
//! ## Example
//!
//! ```
//! # #[cfg(all(feature = "xades", feature = "validation"))]
//! # {
//! use firmica_engine::{detect_format, verification::{verify, Verification}};
//!
//! let xml = b"<document><title>Hello</title></document>";
//! assert!(detect_format(xml).is_some());
//! assert_eq!(verify(xml, None), Verification::Unsigned);
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod detect;
#[cfg(feature = "validation")]
pub mod ers;
#[cfg(feature = "validation")]
pub mod etsi_validation;
#[cfg(feature = "validation")]
pub mod ltv;
#[cfg(all(feature = "eaa", feature = "validation"))]
mod oid4vp_trust;
pub mod signing;
#[cfg(feature = "validation")]
pub mod verification;

pub use detect::detect_format;
#[cfg(feature = "validation")]
pub use ers::{
    verify_embedded_evidence_records, verify_evidence_record, ErsError, EvidenceRecordFormat,
    EvidenceRecordVerification,
};
#[cfg(all(feature = "cades", feature = "validation"))]
pub use etsi_validation::validate_timestamp_token;
#[cfg(feature = "validation")]
pub use etsi_validation::{
    extract_embedded_certificates, extract_embedded_certificates_for_verified,
    validate_certificate, validate_document, validate_document_at,
    validate_document_with_evidence_records, validate_document_with_evidence_records_at,
    validate_document_with_password, validate_evidence_record_standalone,
    validate_verified_document, CollectedValidationEvidence, DocumentValidationReport,
    SignedReportError,
};
#[cfg(feature = "cbades")]
pub use firmica_cbades as cbades;
#[cfg(feature = "eaa")]
pub use firmica_eaa as eaa;
#[cfg(feature = "jades")]
pub use firmica_jades::{
    sign_tls_certificate_binding, verify_tls_certificate_binding, TlsCertificateBinding,
    MAX_BOUND_TLS_CERTS, MAX_TLS_BINDING_BYTES, QWAC2_TLS_BINDING_CTY,
};
#[cfg(feature = "pades")]
pub use firmica_pades::{
    audit_pdfa, audit_pdfa_against, audit_pdfa_with_password, inspect_pdfa,
    inspect_pdfa_with_password, pdfa_audit_summary_fields, NormalizedBox, PdfAAuditReport,
    PdfACategory, PdfAConformance, PdfAFinding, PdfAFlavor, PdfAProfile, PdfASeverity,
    PdfPlacementBlueprint, PlacementBuild,
};
#[cfg(feature = "pkcs12")]
pub use firmica_signing::pkcs12;
#[cfg(any(feature = "software-key", feature = "pkcs12"))]
pub use firmica_signing::software_key::{SoftwareKey, SoftwareKeyError};
#[cfg(feature = "validation")]
pub use firmica_signing::verification::{Integrity, SignatureCheck, TimestampCheck};
pub use firmica_signing::{
    agility::{CryptoAgilityPolicy, RsaPaddingPreference},
    format, limits, CertificateIdentity, DigestAlgorithm, InputKind, Signature, SignatureAlgorithm,
    SignatureEncoding, SigningCapability, SigningError, SigningInput, SigningKey,
};
#[cfg(feature = "validation")]
pub use firmica_validation::eaa::{
    export_dss_eaa_report_json, export_dss_eaa_report_xml, validate_eaa_qualification,
    AttestationQualification, AttestationStatus, EaaFormat, EaaQualificationInput,
    EaaValidationReport, OID_QCT_PID, OID_QCT_WAL, SERVICE_TYPE_EAA_Q,
};
#[cfg(feature = "validation")]
pub use firmica_validation::lote::{
    export_dss_lote_analysis_json, export_dss_lote_analysis_xml, match_trusted_entity_at_time,
    parse_lote, parse_lote_json, parse_lote_xml, parse_verified_lote,
    parse_verified_lote_with_policy, LoTEAnalysisRecord, LoTEDigitalIdentity, LoTEEntityService,
    LoTEError, LoTEFormat, LoTEMatchResult, LoTEOtherPointer, LoTEServiceHistoryEntry,
    LoTEServiceStatus, LoTEServiceType, LoTESummary, LoTETrustedEntity, LoTEType,
    LoTEVerificationPolicy, LOTE_SVC_STATUS_NOTIFIED, LOTE_SVC_STATUS_WITHDRAWN,
    LOTE_SVC_TYPE_PID_ISSUANCE, LOTE_SVC_TYPE_PID_REVOCATION, LOTE_SVC_TYPE_PUB_EAA_ISSUANCE,
    LOTE_SVC_TYPE_PUB_EAA_REVOCATION, LOTE_SVC_TYPE_REGISTER, LOTE_SVC_TYPE_WALLET_ISSUANCE,
    LOTE_SVC_TYPE_WALLET_REVOCATION, LOTE_SVC_TYPE_WRPAC_ISSUANCE, LOTE_SVC_TYPE_WRPAC_REVOCATION,
    LOTE_SVC_TYPE_WRPRC_ISSUANCE, LOTE_SVC_TYPE_WRPRC_REVOCATION, LOTE_TYPE_EU_PID_PROVIDERS,
    LOTE_TYPE_EU_PUB_EAA_PROVIDERS, LOTE_TYPE_EU_REGISTRARS_AND_REGISTERS,
    LOTE_TYPE_EU_WALLET_PROVIDERS, LOTE_TYPE_EU_WRPAC_PROVIDERS, LOTE_TYPE_EU_WRPRC_PROVIDERS,
    MAX_LOTE_BYTES,
};
#[cfg(feature = "validation")]
pub use firmica_validation::qwac::{
    dns_name_matches, export_dss_qwac_report_json, export_dss_qwac_report_xml, extract_hostname,
    validate_qwac, QwacBindingCheck, QwacProfile, QwacValidationInput, QwacValidationReport,
    OID_EKU_SERVER_AUTH, OID_EKU_TLS_BINDING, OID_POLICY_QCP_WEB, OID_POLICY_QNCP_WEB,
    OID_POLICY_QNCP_WEB_GEN, OID_QCT_WEB,
};
#[cfg(feature = "validation")]
pub use firmica_validation::{
    apply_mra_equivalence, build_ocsp_request, build_ocsp_request_sha1,
    build_ocsp_request_with_nonce, evaluate_certificate_qualification,
    evaluate_signature_qualification, evaluate_signature_qualification_with_ades,
    evaluate_timestamp_qualification, export_dss_detailed_report_json,
    export_dss_detailed_report_xml, export_dss_diagnostic_data_json,
    export_dss_diagnostic_data_xml, export_dss_simple_certificate_report_json,
    export_dss_simple_certificate_report_xml, export_dss_simple_report_json,
    export_dss_simple_report_xml, export_etsi_validation_report_json,
    export_etsi_validation_report_with_context_json,
    export_etsi_validation_report_with_context_xml, export_etsi_validation_report_xml,
    parse_crypto_suite_json, parse_crypto_suite_xml, parse_trusted_list,
    parse_validation_policy_xml, parse_verified_trusted_list,
    parse_verified_trusted_list_with_policy, validate_certificate_etsi,
    validate_certificate_etsi_at, validate_evidence_record_etsi, validate_evidence_record_etsi_at,
    validate_signature_etsi, validate_signature_etsi_at, validate_timestamp_etsi,
    validate_timestamp_etsi_at, verify_certificate_chain, verify_certificate_chain_with_model,
    verify_certificate_chain_with_pool, verify_crl, verify_crl_detailed, verify_ocsp_response,
    verify_ocsp_response_detailed, BuildingBlockResult, CaCertificateConstraints,
    CertificateQualification, CertificateValidationInput, CertificateValidationReport, ChainStatus,
    ChainVerification, ConstraintLevel, ContainerConstraints, CounterSignatureConstraints,
    CriteriaAssert, CriteriaList, CryptoAlgorithmStatus, CryptoSuiteError, CryptoValidationPolicy,
    CryptographicSuiteCatalog, CryptographicSuiteEntry, DssReportContext, EidasConstraints,
    EtsiSignatureValidation, EtsiValidationPolicy, EvidenceRecordConstraints,
    EvidenceRecordValidationInput, ExtendedPolicyConstraints, KeyUsageCriterion,
    MultiValueConstraint, MutualRecognitionAgreement, OtherTslPointer, ParsedValidationPolicy,
    PdfAConstraints, PoeKind, ProofOfExistence, QualificationElement, QualifierMapping,
    ReportError, ReportExportOptions, RevocationCheckOptions, RevocationConstraints,
    RevocationDetails, RevocationError, RevocationSource, RevocationStatus, RsaKeySizeRule,
    ServiceStatusInterval, ServiceStatusMapping, ServiceTypeMapping, SignaturePolicyConstraints,
    SignatureQualification, SignatureValidationInput, SignedAttributesConstraints,
    SigningCertificateConstraints, StandaloneEvidenceRecordInput, StandaloneEvidenceRecordReport,
    StandaloneTimestampValidationInput, StandaloneTimestampValidationReport,
    SuitabilityRecommendation, TimestampConstraints, TimestampQualification,
    TimestampValidationInput, TimestampValidationResult, TrustAnchor, TrustAnchorPool,
    TrustService, TrustServiceEquivalence, TrustedListSummary, TslError, TslVerificationPolicy,
    UnsignedAttributesConstraints, ValidationConstraintLevels, ValidationIndication,
    ValidationModel, ValidationPolicyXmlError, ValidationReportContext, ValidationSubIndication,
    ASI_FOR_ESEALS, ASI_FOR_ESIGNATURES, ASI_FOR_WSA, DSSC_XML_NS, DSS_DETAILED_REPORT_NS,
    DSS_DIAGNOSTIC_DATA_NS, DSS_POLICY_NS, DSS_SIMPLE_CERTIFICATE_REPORT_NS, DSS_SIMPLE_REPORT_NS,
    ETSI_19322_NS, ETSI_VALIDATION_REPORT_NS, MAX_CRYPTO_SUITE_BYTES, MRA_EQUIVALENCE_ENACTED,
    OBJECT_TYPE_CERTIFICATE, OBJECT_TYPE_CRL, OBJECT_TYPE_EVIDENCE_RECORD, OBJECT_TYPE_OCSP,
    OBJECT_TYPE_PUBLIC_KEY, OBJECT_TYPE_SIGNED_DATA, OBJECT_TYPE_TIMESTAMP,
    QUALIFIER_NOT_QUALIFIED, QUALIFIER_QC_FOR_ESEAL, QUALIFIER_QC_FOR_ESIG, QUALIFIER_QC_FOR_WSA,
    QUALIFIER_QC_NO_QSCD, QUALIFIER_QC_NO_SSCD, QUALIFIER_QC_QSCD_MANAGED_ON_BEHALF,
    QUALIFIER_QC_QSCD_STATUS_AS_IN_CERT, QUALIFIER_QC_STATEMENT, QUALIFIER_QC_WITH_QSCD,
    QUALIFIER_QC_WITH_SSCD, SERVICE_STATUS_DEPRECATED, SERVICE_STATUS_GRANTED,
    SERVICE_STATUS_RECOGNISED, SERVICE_STATUS_WITHDRAWN, SERVICE_TYPE_CA_QC, SERVICE_TYPE_CRL_QC,
    SERVICE_TYPE_OCSP_QC, SERVICE_TYPE_QTST, TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LOTL,
};
pub use firmica_validation::{
    assess_document_signing, format_iso8601_time, parse_iso8601_time, AssessmentError,
    CertificateAssessment, KeyUsageFlags, QcType, Restriction, UncheckedCheck,
};
#[cfg(all(feature = "eaa", feature = "validation"))]
pub use oid4vp_trust::{verify_vp_request_with_trust, VpVerifierTrustInput, VpVerifierTrustReport};
