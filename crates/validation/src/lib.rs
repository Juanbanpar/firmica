//! Offline X.509 leaf constraints, RFC 5280 chain validation, RFC 6960 OCSP / RFC 5280 CRL
//! verification, eIDAS Art. 14 MRA equivalence, and ETSI TS 119 612 EU eIDAS Trusted List
//! (TSL & LOTL) parsing and XMLDSig verification.
//!
//! Pure offline assessment: accesses no files, network, native crypto
//! libraries, or system trust stores, and does not authorize private-key use.
//!
//! # Example
//! ```
//! # #[cfg(feature = "full")]
//! # {
//! use firmica_validation::EtsiValidationPolicy;
//!
//! let policy = EtsiValidationPolicy::offline_with_anchors(Vec::new());
//! assert!(!policy.require_revocation_check);
//! # }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod assessment;
#[cfg(feature = "full")]
mod chain;
#[cfg(feature = "full")]
mod crypto_policy;
#[cfg(feature = "full")]
mod crypto_suite;
#[cfg(feature = "full")]
mod dss_reports;
#[cfg(feature = "full")]
pub mod eaa;
#[cfg(feature = "full")]
mod etsi_engine;
#[cfg(feature = "full")]
pub mod lote;
#[cfg(feature = "full")]
mod mra;
#[cfg(feature = "full")]
mod policy_xml;
#[cfg(feature = "full")]
mod qualification;
#[cfg(feature = "full")]
pub mod qwac;
#[cfg(feature = "full")]
mod report;
mod restrictions;
#[cfg(feature = "full")]
mod revocation;
mod time;
#[cfg(feature = "full")]
mod tsl;
#[cfg(feature = "full")]
mod tsl_sig;
#[cfg(feature = "full")]
mod validators;

pub use assessment::{
    assess_document_signing, AssessmentError, CertificateAssessment, KeyUsageFlags, QcType,
    Restriction, UncheckedCheck,
};
#[cfg(feature = "full")]
pub use chain::{
    verify_certificate_chain, verify_certificate_chain_with_model,
    verify_certificate_chain_with_pool, ChainStatus, ChainVerification, TrustAnchor,
    TrustAnchorPool, ValidationModel,
};
#[cfg(feature = "full")]
pub use crypto_policy::{CryptoAlgorithmStatus, CryptoValidationPolicy, RsaKeySizeRule};
#[cfg(feature = "full")]
pub use crypto_suite::{
    parse_crypto_suite_json, parse_crypto_suite_xml, CryptoSuiteError, CryptographicSuiteCatalog,
    CryptographicSuiteEntry, SuitabilityRecommendation, DSSC_XML_NS, ETSI_19322_NS,
    MAX_CRYPTO_SUITE_BYTES,
};
#[cfg(feature = "full")]
pub use dss_reports::{
    export_dss_detailed_report_json, export_dss_detailed_report_xml,
    export_dss_diagnostic_data_json, export_dss_diagnostic_data_xml,
    export_dss_simple_certificate_report_json, export_dss_simple_certificate_report_xml,
    export_dss_simple_report_json, export_dss_simple_report_xml, DssReportContext,
    DSS_DETAILED_REPORT_NS, DSS_DIAGNOSTIC_DATA_NS, DSS_SIMPLE_CERTIFICATE_REPORT_NS,
    DSS_SIMPLE_REPORT_NS,
};
#[cfg(feature = "full")]
pub use eaa::{
    export_dss_eaa_report_json, export_dss_eaa_report_xml, validate_eaa_qualification,
    AttestationQualification, AttestationStatus, EaaFormat, EaaQualificationInput,
    EaaValidationReport, OID_QCT_PID, OID_QCT_WAL, SERVICE_TYPE_EAA_Q,
};
#[cfg(feature = "full")]
pub use etsi_engine::{
    validate_signature_etsi, validate_signature_etsi_at, BuildingBlockResult, ConstraintLevel,
    EtsiSignatureValidation, EtsiValidationPolicy, EvidenceRecordValidationInput, PoeKind,
    ProofOfExistence, SignatureValidationInput, TimestampValidationInput,
    TimestampValidationResult, ValidationConstraintLevels, ValidationIndication,
    ValidationSubIndication,
};
#[cfg(feature = "full")]
pub use lote::{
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
#[cfg(feature = "full")]
pub use mra::{
    apply_mra_equivalence, MutualRecognitionAgreement, QualifierMapping, ServiceStatusMapping,
    ServiceTypeMapping, TrustServiceEquivalence, MRA_EQUIVALENCE_ENACTED,
};
#[cfg(feature = "full")]
pub use policy_xml::{
    parse_validation_policy_xml, CaCertificateConstraints, ContainerConstraints,
    CounterSignatureConstraints, EidasConstraints, EvidenceRecordConstraints,
    ExtendedPolicyConstraints, MultiValueConstraint, ParsedValidationPolicy, PdfAConstraints,
    RevocationConstraints, SignaturePolicyConstraints, SignedAttributesConstraints,
    SigningCertificateConstraints, TimestampConstraints, UnsignedAttributesConstraints,
    ValidationPolicyXmlError, DSS_POLICY_NS, MAX_POLICY_XML_BYTES,
};
#[cfg(feature = "full")]
pub use qualification::{
    evaluate_certificate_qualification, evaluate_signature_qualification,
    evaluate_signature_qualification_with_ades, evaluate_timestamp_qualification,
    CertificateQualification, SignatureQualification, TimestampQualification,
};
#[cfg(feature = "full")]
pub use qwac::{
    dns_name_matches, export_dss_qwac_report_json, export_dss_qwac_report_xml, extract_hostname,
    validate_qwac, QwacBindingCheck, QwacProfile, QwacValidationInput, QwacValidationReport,
    OID_EKU_SERVER_AUTH, OID_EKU_TLS_BINDING, OID_POLICY_QCP_WEB, OID_POLICY_QNCP_WEB,
    OID_POLICY_QNCP_WEB_GEN, OID_QCT_WEB,
};
#[cfg(feature = "full")]
pub use report::{
    export_etsi_validation_report_json, export_etsi_validation_report_with_context_json,
    export_etsi_validation_report_with_context_xml, export_etsi_validation_report_xml, ReportError,
    ReportExportOptions, ValidationReportContext, ETSI_VALIDATION_REPORT_NS,
    OBJECT_TYPE_CERTIFICATE, OBJECT_TYPE_CRL, OBJECT_TYPE_EVIDENCE_RECORD, OBJECT_TYPE_OCSP,
    OBJECT_TYPE_PUBLIC_KEY, OBJECT_TYPE_SIGNED_DATA, OBJECT_TYPE_TIMESTAMP,
};
#[cfg(feature = "full")]
pub use revocation::{
    build_ocsp_request, build_ocsp_request_sha1, build_ocsp_request_with_nonce,
    peek_crl_cache_next_update, peek_ocsp_cache_next_update, verify_crl, verify_crl_detailed,
    verify_ocsp_response, verify_ocsp_response_detailed, RevocationCheckOptions, RevocationDetails,
    RevocationError, RevocationSource, RevocationStatus,
};
pub use time::current_time;
pub use time::{format_iso8601_time, parse_iso8601_time};
#[cfg(feature = "full")]
pub use tsl::{
    parse_trusted_list, CriteriaAssert, CriteriaList, KeyUsageCriterion, OtherTslPointer,
    QualificationElement, ServiceStatusInterval, TrustService, TrustedListSummary, TslError,
    ASI_FOR_ESEALS, ASI_FOR_ESIGNATURES, ASI_FOR_WSA, QUALIFIER_NOT_QUALIFIED,
    QUALIFIER_QC_FOR_ESEAL, QUALIFIER_QC_FOR_ESIG, QUALIFIER_QC_FOR_WSA, QUALIFIER_QC_NO_QSCD,
    QUALIFIER_QC_NO_SSCD, QUALIFIER_QC_QSCD_MANAGED_ON_BEHALF, QUALIFIER_QC_QSCD_STATUS_AS_IN_CERT,
    QUALIFIER_QC_STATEMENT, QUALIFIER_QC_WITH_QSCD, QUALIFIER_QC_WITH_SSCD,
    SERVICE_STATUS_DEPRECATED, SERVICE_STATUS_GRANTED, SERVICE_STATUS_RECOGNISED,
    SERVICE_STATUS_WITHDRAWN, SERVICE_TYPE_CA_QC, SERVICE_TYPE_CRL_QC, SERVICE_TYPE_OCSP_QC,
    SERVICE_TYPE_QTST, TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LOTL,
};
#[cfg(feature = "full")]
pub use tsl_sig::{
    parse_verified_trusted_list, parse_verified_trusted_list_with_policy, TslVerificationPolicy,
};
#[cfg(feature = "full")]
pub use validators::{
    validate_certificate_etsi, validate_certificate_etsi_at, validate_evidence_record_etsi,
    validate_evidence_record_etsi_at, validate_timestamp_etsi, validate_timestamp_etsi_at,
    CertificateValidationInput, CertificateValidationReport, StandaloneEvidenceRecordInput,
    StandaloneEvidenceRecordReport, StandaloneTimestampValidationInput,
    StandaloneTimestampValidationReport,
};
