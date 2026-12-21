//! Format dispatch for offline, read-only document signature verification.
//!
//! Re-exported from [`firmica_engine`].

pub use firmica_engine::verification::{
    evaluate_signature_trust, parse_trusted_list, verify, verify_with_trust, CertificateSummary,
    ChainStatus, DocumentSignature, PdfLaterRevisionKind, QualifiedTrustStatus, RevocationSource,
    RevocationStatus, SignatureFormat, TrustAnchor, TrustEvaluation, TrustVerificationOptions,
    TrustedListSummary, Verification, MAX_ORIGINAL_BYTES, MAX_SIGNED_DOCUMENT_BYTES,
    SERVICE_TYPE_CA_QC, SERVICE_TYPE_QTST,
};
pub use firmica_engine::{
    export_dss_detailed_report_json, export_dss_detailed_report_xml,
    export_dss_diagnostic_data_json, export_dss_diagnostic_data_xml,
    export_dss_simple_certificate_report_json, export_dss_simple_certificate_report_xml,
    export_dss_simple_report_json, export_dss_simple_report_xml,
    export_etsi_validation_report_json, export_etsi_validation_report_with_context_json,
    export_etsi_validation_report_with_context_xml, export_etsi_validation_report_xml,
    extract_embedded_certificates, format_iso8601_time, parse_validation_policy_xml,
    parse_verified_trusted_list, validate_certificate, validate_document,
    validate_document_with_evidence_records, validate_evidence_record_standalone,
    validate_timestamp_token, CertificateValidationReport, DocumentValidationReport,
    DssReportContext, EtsiSignatureValidation, EtsiValidationPolicy, ParsedValidationPolicy,
    ReportExportOptions, SignatureQualification, StandaloneEvidenceRecordReport,
    StandaloneTimestampValidationReport, TimestampQualification, TslVerificationPolicy,
    ValidationIndication, ValidationModel, ValidationPolicyXmlError, ValidationReportContext,
    ValidationSubIndication,
};
