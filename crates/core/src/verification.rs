//! Format dispatch for offline, read-only document signature verification.
//!
//! Re-exported from [`firmica_engine`].

pub use firmica_engine::verification::{
    evaluate_signature_trust, parse_trusted_list, verify, verify_with_options, verify_with_trust,
    CertificateSummary, ChainStatus, DocumentSignature, PdfLaterRevisionKind, QualifiedTrustStatus,
    RevocationSource, RevocationStatus, SignatureFormat, TrustAnchor, TrustAnchorPool,
    TrustEvaluation, TrustVerificationOptions, TrustedListSummary, Verification, VerifyOptions,
    MAX_ORIGINAL_BYTES, MAX_SIGNED_DOCUMENT_BYTES, SERVICE_TYPE_CA_QC, SERVICE_TYPE_QTST,
};
pub use firmica_engine::{
    audit_pdfa, audit_pdfa_against, audit_pdfa_with_password, cbades, eaa,
    export_dss_detailed_report_json, export_dss_detailed_report_xml,
    export_dss_diagnostic_data_json, export_dss_diagnostic_data_xml, export_dss_eaa_report_json,
    export_dss_eaa_report_xml, export_dss_lote_analysis_json, export_dss_lote_analysis_xml,
    export_dss_qwac_report_json, export_dss_qwac_report_xml,
    export_dss_simple_certificate_report_json, export_dss_simple_certificate_report_xml,
    export_dss_simple_report_json, export_dss_simple_report_xml,
    export_etsi_validation_report_json, export_etsi_validation_report_with_context_json,
    export_etsi_validation_report_with_context_xml, export_etsi_validation_report_xml,
    extract_embedded_certificates, format_iso8601_time, inspect_pdfa, inspect_pdfa_with_password,
    parse_crypto_suite_json, parse_crypto_suite_xml, parse_lote, parse_validation_policy_xml,
    parse_verified_lote, parse_verified_trusted_list, sign_tls_certificate_binding,
    validate_certificate, validate_document, validate_document_with_options,
    validate_eaa_qualification, validate_evidence_record_standalone, validate_qwac,
    validate_timestamp_token, verify_tls_certificate_binding, verify_vp_request_with_trust,
    AttestationQualification, AttestationStatus, CertificateValidationReport,
    DocumentValidationOptions, DocumentValidationReport, DssReportContext, EaaFormat,
    EaaQualificationInput, EaaValidationReport, EtsiSignatureValidation, EtsiValidationPolicy,
    LoTEAnalysisRecord, LoTEFormat, LoTESummary, LoTEType, LoTEVerificationPolicy,
    ParsedValidationPolicy, PdfAAuditReport, PdfACategory, PdfAConformance, PdfAConstraints,
    PdfAFinding, PdfAFlavor, PdfAProfile, PdfASeverity, QwacProfile, QwacValidationInput,
    QwacValidationReport, ReportExportOptions, SignatureQualification,
    StandaloneEvidenceRecordReport, StandaloneTimestampValidationReport, TimestampQualification,
    TslVerificationPolicy, ValidationIndication, ValidationModel, ValidationPolicyXmlError,
    ValidationReportContext, ValidationSubIndication, VpVerifierTrustInput, VpVerifierTrustReport,
};
