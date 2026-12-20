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
    export_etsi_validation_report_json, export_etsi_validation_report_xml,
    extract_embedded_certificates, format_iso8601_time, parse_validation_policy_xml,
    parse_verified_trusted_list, validate_document, DocumentValidationReport,
    EtsiSignatureValidation, EtsiValidationPolicy, ParsedValidationPolicy, ReportExportOptions,
    SignatureQualification, TslVerificationPolicy, ValidationIndication, ValidationPolicyXmlError,
    ValidationSubIndication,
};
