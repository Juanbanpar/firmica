//! Unified ETSI EN 319 102-1, ETSI TS 119 312, and ETSI TS 119 172-4 offline document
//! signature validation across CAdES, PAdES, XAdES, ASiC-S/E, and JAdES.
//!
//! Automatically extracts embedded certificates, CRLs, OCSP responses, signature
//! timestamps, PDF `/DocTimeStamp` revisions, and archive timestamps from the signed
//! container before running the ETSI EN 319 102-1 building blocks.

use crate::verification::{
    verify, DocumentSignature, PdfLaterRevisionKind, SignatureFormat, Verification,
};
use firmica_signing::verification::{Integrity, TimestampCheck};
use firmica_validation::{
    export_dss_detailed_report_json, export_dss_detailed_report_xml,
    export_dss_diagnostic_data_json, export_dss_diagnostic_data_xml, export_dss_simple_report_json,
    export_dss_simple_report_xml, export_etsi_validation_report_json,
    export_etsi_validation_report_with_context_json,
    export_etsi_validation_report_with_context_xml, export_etsi_validation_report_xml,
    validate_certificate_etsi, validate_evidence_record_etsi, validate_signature_etsi_at,
    CertificateValidationInput, CertificateValidationReport, DssReportContext,
    EtsiSignatureValidation, EtsiValidationPolicy, EvidenceRecordValidationInput, PoeKind,
    ReportError, ReportExportOptions, SignatureValidationInput, StandaloneEvidenceRecordInput,
    StandaloneEvidenceRecordReport, TimestampValidationInput, ValidationReportContext,
};
#[cfg(feature = "cades")]
use firmica_validation::{
    validate_timestamp_etsi, StandaloneTimestampValidationInput,
    StandaloneTimestampValidationReport,
};
use std::time::SystemTime;

/// Raw DER validation evidence extracted from a signed container (and any caller-supplied
/// policy extras) during document validation, ready to feed into [`ValidationReportContext`]
/// for full ETSI TS 119 102-2 `<vr:SignatureValidationObjects>` serialization.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CollectedValidationEvidence {
    /// DER-encoded X.509 certificates extracted from the container.
    pub certificates_der: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 CRLs extracted from the container.
    pub crls_der: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 OCSP responses extracted from the container.
    pub ocsps_der: Vec<Vec<u8>>,
}

/// Complete ETSI EN 319 102-1 offline validation report for a document.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DocumentValidationReport {
    /// Detected signature container format, when signatures were found.
    pub format: Option<SignatureFormat>,
    /// Validation reference clock instant used.
    pub validation_time: SystemTime,
    /// Per-signature ETSI EN 319 102-1 + TS 119 172-4 validation results.
    pub signatures: Vec<EtsiSignatureValidation>,
    /// Embedded certificates, CRLs, and OCSP responses extracted from the container.
    #[cfg_attr(feature = "serde", serde(default))]
    pub evidence: CollectedValidationEvidence,
    /// True when the input is a valid unsigned PDF or XML document.
    pub unsigned: bool,
    /// True when the input is a detached signature requiring the original document bytes.
    pub needs_original: bool,
    /// True when the input container was malformed or unsupported.
    pub invalid_or_unsupported: bool,
}

impl DocumentValidationReport {
    /// Build a [`ValidationReportContext`] pre-populated with this report's extracted
    /// CRL and OCSP DER blobs (merged with optional policy extras) for exporting full
    /// ETSI TS 119 102-2 `<vr:SignatureValidationObjects>`.
    pub fn validation_report_context(
        &self,
        document_name: Option<String>,
        document_sha256: Option<[u8; 32]>,
        policy_identifier: Option<String>,
    ) -> ValidationReportContext {
        ValidationReportContext {
            document_name,
            document_sha256,
            policy_identifier,
            validation_time: Some(self.validation_time),
            crls_der: self.evidence.crls_der.clone(),
            ocsps_der: self.evidence.ocsps_der.clone(),
            ..ValidationReportContext::default()
        }
    }
    /// Look up the [`EtsiSignatureValidation`] corresponding to raw index `raw_idx`
    /// in a [`Verification::Signatures`] slice, correctly accounting for skipped
    /// PDF `/DocTimeStamp` entries (which return `None`).
    pub fn signature_for_verification_index(
        &self,
        checks: &[DocumentSignature],
        raw_idx: usize,
    ) -> Option<&EtsiSignatureValidation> {
        let target = checks.get(raw_idx)?;
        if target.check.is_document_timestamp {
            return None;
        }
        let non_ts_ordinal = checks[..raw_idx]
            .iter()
            .filter(|s| !s.check.is_document_timestamp)
            .count();
        self.signatures.get(non_ts_ordinal)
    }

    /// Export this report as an **ETSI TS 119 102-2 V1.4.1** schema-conformant XML document.
    pub fn to_etsi_xml(&self, options: &ReportExportOptions) -> Result<String, ReportError> {
        export_etsi_validation_report_xml(&self.signatures, options)
    }

    /// Export this report as structured ETSI TS 119 102-2 aligned JSON.
    pub fn to_etsi_json(&self, options: &ReportExportOptions) -> Result<String, ReportError> {
        export_etsi_validation_report_json(&self.signatures, options)
    }

    /// Export this report (including 0-signature documents and full validation objects) as
    /// **ETSI TS 119 102-2 V1.4.1** XML.
    pub fn to_etsi_xml_with_context(
        &self,
        context: &ValidationReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_etsi_validation_report_with_context_xml(&self.signatures, context, options)
    }

    /// Export this report (including 0-signature documents and full validation objects) as
    /// ETSI TS 119 102-2 aligned JSON.
    pub fn to_etsi_json_with_context(
        &self,
        context: &ValidationReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_etsi_validation_report_with_context_json(&self.signatures, context, options)
    }

    /// Export this report as an EU DSS-aligned `DiagnosticData` XML document.
    pub fn to_dss_diagnostic_xml(
        &self,
        context: &DssReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_dss_diagnostic_data_xml(&self.signatures, context, options)
    }

    /// Export this report as EU DSS-aligned `DiagnosticData` JSON.
    pub fn to_dss_diagnostic_json(
        &self,
        context: &DssReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_dss_diagnostic_data_json(&self.signatures, context, options)
    }

    /// Export this report as an EU DSS-aligned `DetailedReport` XML document.
    pub fn to_dss_detailed_xml(
        &self,
        context: &DssReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_dss_detailed_report_xml(&self.signatures, context, options)
    }

    /// Export this report as EU DSS-aligned `DetailedReport` JSON.
    pub fn to_dss_detailed_json(
        &self,
        context: &DssReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_dss_detailed_report_json(&self.signatures, context, options)
    }

    /// Export this report as an EU DSS-aligned `SimpleReport` XML document.
    pub fn to_dss_simple_xml(
        &self,
        context: &DssReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_dss_simple_report_xml(&self.signatures, context, options)
    }

    /// Export this report as EU DSS-aligned `SimpleReport` JSON.
    pub fn to_dss_simple_json(
        &self,
        context: &DssReportContext,
        options: &ReportExportOptions,
    ) -> Result<String, ReportError> {
        export_dss_simple_report_json(&self.signatures, context, options)
    }

    /// Export this report as an **ETSI TS 119 102-2 V1.4.1** XML document wrapped with an
    /// enveloped XAdES-B-B `<ds:Signature>` (matching `<xs:element ref="ds:Signature" minOccurs="0"/>`
    /// in the official ETSI TS 119 102-2 XSD).
    #[cfg(feature = "xades")]
    pub fn to_signed_etsi_xml(
        &self,
        key: &mut dyn firmica_signing::SigningKey,
        algorithm: firmica_signing::SignatureAlgorithm,
        options: &ReportExportOptions,
        signing_time: SystemTime,
    ) -> Result<Vec<u8>, SignedReportError> {
        let xml = self
            .to_etsi_xml(options)
            .map_err(SignedReportError::Report)?;
        firmica_xades::sign(
            key,
            xml.as_bytes(),
            algorithm,
            firmica_xades::XmlMode::Enveloped,
            signing_time,
        )
        .map_err(|_| SignedReportError::Signing)
    }
}

/// Failure to export and sign an ETSI TS 119 102-2 XML validation report.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum SignedReportError {
    /// Exporting the underlying ETSI TS 119 102-2 XML report failed.
    #[error("validation report export failed: {0}")]
    Report(#[from] ReportError),
    /// Signing the exported XML report failed.
    #[error("failed to sign ETSI TS 119 102-2 XML report")]
    Signing,
}

#[derive(Default)]
struct ExtractedContainerEvidence {
    certificates: Vec<Vec<u8>>,
    crls: Vec<Vec<u8>>,
    ocsps: Vec<Vec<u8>>,
    /// Container-wide archive timestamps (e.g., ASiC-E `ASiCArchiveManifest`).
    container_archive_timestamps: Vec<TimestampCheck>,
    /// Optional per-signature archive timestamps aligned with non-DocTimeStamp signatures.
    per_signature_archive_timestamps: Option<Vec<Vec<TimestampCheck>>>,
    /// Optional per-signature extra timestamps (multiple sigTst, legacy CAdES-X) aligned with top-level signatures.
    per_signature_extra_timestamps: Option<Vec<Vec<TimestampValidationInput>>>,
    /// Embedded RFC 4998 / RFC 6283 Evidence Records extracted from the container.
    embedded_evidence_records: Vec<EvidenceRecordValidationInput>,
}

/// Extract all embedded DER X.509 certificates (signer chains, intermediates, DSS `/Certs`,
/// XAdES `CertificateValues`, JAdES `x5c`/`xVals`, ASiC entries) from a signed document
/// offline without performing network I/O.
pub fn extract_embedded_certificates(bytes: &[u8], original: Option<&[u8]>) -> Vec<Vec<u8>> {
    let Verification::Signatures(sigs) = verify(bytes, original) else {
        return Vec::new();
    };
    extract_embedded_certificates_for_verified(&sigs, bytes, original, None)
}

/// Extract all embedded DER X.509 certificates reusing an already-computed
/// [`DocumentSignature`] slice without re-verifying timestamps or Evidence Records.
pub fn extract_embedded_certificates_for_verified(
    sigs: &[DocumentSignature],
    bytes: &[u8],
    original: Option<&[u8]>,
    pdf_password: Option<&secrecy::SecretString>,
) -> Vec<Vec<u8>> {
    let _ = (bytes, original, pdf_password);
    let Some(format) = sigs.first().map(|s| s.format) else {
        return Vec::new();
    };
    let mut certs = match format {
        #[cfg(feature = "cades")]
        SignatureFormat::Cades => {
            firmica_cades::extract_embedded_certificates(bytes).unwrap_or_default()
        }
        #[cfg(feature = "pades")]
        SignatureFormat::Pades => firmica_pades::extract_dss_with_password(bytes, pdf_password)
            .map(|dss| dss.certificates)
            .unwrap_or_default(),
        #[cfg(feature = "xades")]
        SignatureFormat::Xades => firmica_xades::extract_validation_data(bytes)
            .map(|(data, _)| data.certificates)
            .unwrap_or_default(),
        #[cfg(feature = "jades")]
        SignatureFormat::Jades => firmica_jades::extract_validation_data(bytes)
            .map(|(data, _)| data.certificates)
            .unwrap_or_default(),
        #[cfg(feature = "cbades")]
        SignatureFormat::Cbades => firmica_cbades::extract_validation_data(bytes, original)
            .map(|data| data.certificates)
            .unwrap_or_default(),
        #[cfg(feature = "asic")]
        SignatureFormat::AsicS | SignatureFormat::AsicE => {
            firmica_asic::extract_validation_data(bytes)
                .map(|(data, _)| data.certificates)
                .unwrap_or_default()
        }
        #[allow(unreachable_patterns)]
        _ => Vec::new(),
    };
    for sig in sigs {
        if let Some(cert_der) = &sig.check.certificate_der {
            if !certs.contains(cert_der) {
                certs.push(cert_der.clone());
            }
        }
        if let Some(ts_cert) = sig
            .check
            .timestamp
            .as_ref()
            .and_then(|t| t.certificate_der.as_ref())
        {
            if !certs.contains(ts_cert) {
                certs.push(ts_cert.clone());
            }
        }
    }
    certs
}

/// Validate a standalone X.509 certificate (DER or PEM) offline under RFC 5280,
/// ETSI EN 319 102-1, ETSI TS 119 312, and ETSI TS 119 172-4.
pub fn validate_certificate(
    cert_bytes: &[u8],
    extra_certs_der: &[Vec<u8>],
    crls_der: &[Vec<u8>],
    ocsps_der: &[Vec<u8>],
    policy: &EtsiValidationPolicy,
) -> CertificateValidationReport {
    let cert_der = decode_single_cert_der(cert_bytes).unwrap_or_else(|| cert_bytes.to_vec());
    validate_certificate_etsi(
        &CertificateValidationInput {
            certificate_der: cert_der,
            extra_certificates_der: extra_certs_der.to_vec(),
            crls_der: crls_der.to_vec(),
            ocsps_der: ocsps_der.to_vec(),
        },
        policy,
    )
}

/// Validate a standalone RFC 3161 `TimeStampResp` (`.tsr`) or `TimeStampToken` (`.tst`)
/// offline against optional covered `data` bytes under ETSI EN 319 102-1 and eIDAS `QTSA`/`TSA`.
#[cfg(feature = "cades")]
pub fn validate_timestamp_token(
    token_or_resp_der: &[u8],
    data: Option<&[u8]>,
    policy: &EtsiValidationPolicy,
) -> StandaloneTimestampValidationReport {
    let check = firmica_cades::verify_standalone_timestamp_token(token_or_resp_der, data);
    validate_timestamp_etsi(
        &StandaloneTimestampValidationInput {
            check,
            extra_certificates_der: Vec::new(),
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            kind: PoeKind::External,
        },
        policy,
    )
}

/// Validate a standalone RFC 4998 (ASN.1) or RFC 6283 (XMLERS) Evidence Record offline
/// against the covered `data_objects` under ETSI EN 319 102-1 & RFC 4998 §5.3.
pub fn validate_evidence_record_standalone(
    er_bytes: &[u8],
    data_objects: &[&[u8]],
    policy: &EtsiValidationPolicy,
) -> StandaloneEvidenceRecordReport {
    let input = match crate::ers::verify_evidence_record(er_bytes, data_objects) {
        Ok(ver) => {
            let label = match ver.format {
                crate::ers::EvidenceRecordFormat::Asn1Ers => "ERS-ASN1",
                crate::ers::EvidenceRecordFormat::XmlErs => "XMLERS",
            };
            EvidenceRecordValidationInput {
                format_label: label.to_owned(),
                hash_chain_valid: ver.status == Integrity::Valid,
                covers_signature: ver.status == Integrity::Valid,
                archive_timestamps: ver.timestamps,
            }
        }
        Err(_) => EvidenceRecordValidationInput {
            format_label: "ERS".to_owned(),
            hash_chain_valid: false,
            covers_signature: false,
            archive_timestamps: Vec::new(),
        },
    };
    validate_evidence_record_etsi(
        &StandaloneEvidenceRecordInput {
            evidence_record: input,
            extra_certificates_der: Vec::new(),
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
        },
        policy,
    )
}

fn decode_single_cert_der(raw: &[u8]) -> Option<Vec<u8>> {
    firmica_validation::TrustAnchor::from_pem_bundle(raw)
        .into_iter()
        .next()
        .map(|a| a.certificate_der)
}

/// Validate a signed document offline according to **ETSI EN 319 102-1**,
/// **ETSI TS 119 312**, and **ETSI TS 119 172-4**.
///
/// Automatically extracts embedded certificates, CRLs, OCSP responses, and signature/archive
/// timestamps from CAdES, PAdES (`/DSS` + `/DocTimeStamp`), XAdES (`CertificateValues` /
/// `RevocationValues` / `ArchiveTimeStamp`), ASiC-S/E (`ASiCArchiveManifest` / nested
/// CAdES & XAdES), and JAdES (`x5c` / `xVals` / `rVals` / `arcTst`), then merges them with
/// caller-supplied trust anchors, Trusted Lists, and extra evidence in `policy`.
///
/// Performs zero network I/O and accesses no OS trust stores.
pub fn validate_document(
    bytes: &[u8],
    original: Option<&[u8]>,
    policy: &EtsiValidationPolicy,
) -> DocumentValidationReport {
    validate_document_with_evidence_records_at(
        bytes,
        original,
        &[],
        policy,
        policy.validation_time,
        None,
    )
}

/// Validate a signed document at an explicit `validation_time` without mutating or
/// cloning a shared [`EtsiValidationPolicy`] (e.g. a server holding 27+ loaded TSLs).
pub fn validate_document_at(
    bytes: &[u8],
    original: Option<&[u8]>,
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> DocumentValidationReport {
    validate_document_with_evidence_records_at(bytes, original, &[], policy, validation_time, None)
}

/// Password-aware variant of [`validate_document`] supporting user-password-encrypted PDFs.
pub fn validate_document_with_password(
    bytes: &[u8],
    original: Option<&[u8]>,
    policy: &EtsiValidationPolicy,
    pdf_password: Option<&secrecy::SecretString>,
) -> DocumentValidationReport {
    validate_document_with_evidence_records_at(
        bytes,
        original,
        &[],
        policy,
        policy.validation_time,
        pdf_password,
    )
}

/// Validate a signed document offline according to **ETSI EN 319 102-1**, **ETSI TS 119 312**,
/// and **ETSI TS 119 172-4**, integrating both embedded AND caller-supplied external detached
/// RFC 4998 (ASN.1) or RFC 6283 (XMLERS) Evidence Records as Proofs of Existence (POEs).
pub fn validate_document_with_evidence_records(
    bytes: &[u8],
    original: Option<&[u8]>,
    external_evidence_records: &[&[u8]],
    policy: &EtsiValidationPolicy,
) -> DocumentValidationReport {
    validate_document_with_evidence_records_at(
        bytes,
        original,
        external_evidence_records,
        policy,
        policy.validation_time,
        None,
    )
}

/// Full-featured offline document validation accepting an explicit `validation_time`,
/// external detached Evidence Records, and an optional PDF password.
pub fn validate_document_with_evidence_records_at(
    bytes: &[u8],
    original: Option<&[u8]>,
    external_evidence_records: &[&[u8]],
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
    pdf_password: Option<&secrecy::SecretString>,
) -> DocumentValidationReport {
    let verification = crate::verification::verify_at_with_password(
        bytes,
        original,
        validation_time,
        pdf_password,
    );
    validate_verified_document(
        verification,
        bytes,
        original,
        external_evidence_records,
        policy,
        validation_time,
        pdf_password,
    )
}

/// Run ETSI EN 319 102-1 document validation reusing an already-computed [`Verification`]
/// so callers that also inspect raw [`DocumentSignature`]s (such as `firmica-net::ltv`)
/// verify the document cryptographically only once.
pub fn validate_verified_document(
    verification: Verification,
    bytes: &[u8],
    original: Option<&[u8]>,
    external_evidence_records: &[&[u8]],
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
    pdf_password: Option<&secrecy::SecretString>,
) -> DocumentValidationReport {
    let mut report = DocumentValidationReport {
        format: None,
        validation_time,
        signatures: Vec::new(),
        evidence: CollectedValidationEvidence::default(),
        unsigned: false,
        needs_original: false,
        invalid_or_unsupported: false,
    };

    let sigs = match verification {
        Verification::Unsigned => {
            report.unsigned = true;
            return report;
        }
        Verification::NeedsOriginal => {
            report.needs_original = true;
            return report;
        }
        Verification::Invalid | Verification::Unsupported => {
            report.invalid_or_unsupported = true;
            return report;
        }
        Verification::Signatures(sigs) => sigs,
    };

    let format = sigs.first().map(|s| s.format);
    report.format = format;

    let evidence = format
        .map(|fmt| extract_container_evidence(fmt, bytes, original, pdf_password))
        .unwrap_or_default();
    report.evidence = CollectedValidationEvidence {
        certificates_der: evidence.certificates.clone(),
        crls_der: evidence.crls.clone(),
        ocsps_der: evidence.ocsps.clone(),
    };

    // Verify any external detached RFC 4998 / RFC 6283 Evidence Records covering `bytes`
    // (and `original`, if detached) and convert them into ETSI EN 319 102-1 POE inputs.
    let mut external_er_inputs: Vec<EvidenceRecordValidationInput> = Vec::new();
    if !external_evidence_records.is_empty() {
        let mut targets: Vec<&[u8]> = vec![bytes];
        if let Some(orig) = original {
            targets.push(orig);
        }
        for er_bytes in external_evidence_records {
            if let Ok(er_ver) = crate::ers::verify_evidence_record(er_bytes, &targets) {
                let label = match er_ver.format {
                    crate::ers::EvidenceRecordFormat::Asn1Ers => "ERS-ASN1",
                    crate::ers::EvidenceRecordFormat::XmlErs => "XMLERS",
                };
                external_er_inputs.push(EvidenceRecordValidationInput {
                    format_label: label.to_owned(),
                    hash_chain_valid: er_ver.status == Integrity::Valid,
                    covers_signature: er_ver.status == Integrity::Valid,
                    archive_timestamps: er_ver.timestamps,
                });
            }
        }
    }

    // For PAdES, `firmica_pades::verify` returns revisions newest-first (descending `%%EOF`),
    // so any `/DocTimeStamp` appended *after* a signature appears at a strictly smaller index
    // (`*ts_idx < idx`) and provides a `DocumentTimestamp` POE for that preceding signature.
    let doc_timestamps: Vec<(usize, TimestampCheck)> = sigs
        .iter()
        .enumerate()
        .filter_map(|(idx, s)| {
            if s.check.is_document_timestamp {
                s.check.timestamp.clone().map(|ts| (idx, ts))
            } else {
                None
            }
        })
        .collect();

    let mut sig_ordinal = 0usize;
    for (idx, doc_sig) in sigs.into_iter().enumerate() {
        if doc_sig.check.is_document_timestamp {
            continue;
        }
        let current_ordinal = sig_ordinal;
        sig_ordinal += 1;

        let mut timestamps = Vec::new();
        if let Some(sig_ts) = doc_sig.check.timestamp.clone() {
            timestamps.push(TimestampValidationInput {
                kind: PoeKind::SignatureTimestamp,
                check: sig_ts,
            });
        }
        for (ts_idx, doc_ts) in &doc_timestamps {
            if *ts_idx < idx {
                timestamps.push(TimestampValidationInput {
                    kind: PoeKind::DocumentTimestamp,
                    check: doc_ts.clone(),
                });
            }
        }
        if let Some(per_sig_extra) = &evidence.per_signature_extra_timestamps {
            if let Some(extra_list) = per_sig_extra.get(current_ordinal) {
                timestamps.extend(extra_list.iter().cloned());
            }
        }
        if let Some(per_sig) = &evidence.per_signature_archive_timestamps {
            if let Some(own_ats) = per_sig.get(current_ordinal) {
                for arc_ts in own_ats {
                    timestamps.push(TimestampValidationInput {
                        kind: PoeKind::ArchiveTimestamp,
                        check: arc_ts.clone(),
                    });
                }
            }
        }
        for arc_ts in &evidence.container_archive_timestamps {
            timestamps.push(TimestampValidationInput {
                kind: PoeKind::ArchiveTimestamp,
                check: arc_ts.clone(),
            });
        }

        let mut evidence_records = evidence.embedded_evidence_records.clone();
        evidence_records.extend(external_er_inputs.iter().cloned());

        let suspicious_later_modification = matches!(
            doc_sig.pdf_later_revision_kind,
            Some(PdfLaterRevisionKind::SuspiciousContentChange)
        );

        let input = SignatureValidationInput {
            format_label: doc_sig.format.label().to_owned(),
            check: doc_sig.check,
            embedded_certificates_der: evidence.certificates.clone(),
            embedded_crls_der: evidence.crls.clone(),
            embedded_ocsps_der: evidence.ocsps.clone(),
            timestamps,
            evidence_records,
            suspicious_later_modification,
            is_ades: true,
        };

        report
            .signatures
            .push(validate_signature_etsi_at(&input, policy, validation_time));
    }

    report
}

fn extract_embedded_ers_inputs(
    bytes: &[u8],
    original: Option<&[u8]>,
) -> Vec<EvidenceRecordValidationInput> {
    let Ok(list) = crate::ers::verify_embedded_evidence_records(bytes, original) else {
        return Vec::new();
    };
    list.into_iter()
        .map(|er| {
            let label = match er.format {
                crate::ers::EvidenceRecordFormat::Asn1Ers => "ERS-ASN1",
                crate::ers::EvidenceRecordFormat::XmlErs => "XMLERS",
            };
            EvidenceRecordValidationInput {
                format_label: label.to_owned(),
                hash_chain_valid: er.status == Integrity::Valid,
                covers_signature: er.status == Integrity::Valid,
                archive_timestamps: er.timestamps,
            }
        })
        .collect()
}

fn extract_container_evidence(
    format: SignatureFormat,
    bytes: &[u8],
    original: Option<&[u8]>,
    pdf_password: Option<&secrecy::SecretString>,
) -> ExtractedContainerEvidence {
    let _ = (bytes, original, pdf_password);
    let embedded_evidence_records = extract_embedded_ers_inputs(bytes, original);
    let mut ev = match format {
        #[cfg(feature = "cades")]
        SignatureFormat::Cades => {
            let per_sig_extra = firmica_cades::extract_all_timestamps(bytes, original)
                .ok()
                .map(|all| {
                    all.into_iter()
                        .map(|ts| {
                            let mut extra = Vec::new();
                            for sig_ts in ts.signature_timestamps.into_iter().skip(1) {
                                extra.push(TimestampValidationInput {
                                    kind: PoeKind::SignatureTimestamp,
                                    check: sig_ts,
                                });
                            }
                            for x_ts in ts.legacy_x_timestamps {
                                extra.push(TimestampValidationInput {
                                    kind: PoeKind::SignatureTimestamp,
                                    check: x_ts,
                                });
                            }
                            extra
                        })
                        .collect()
                });
            firmica_cades::extract_validation_data_per_signer(bytes, original)
                .map(|(data, per_signer_ats)| ExtractedContainerEvidence {
                    certificates: data.certificates,
                    crls: data.crls,
                    ocsps: data.ocsps,
                    container_archive_timestamps: Vec::new(),
                    per_signature_archive_timestamps: Some(per_signer_ats),
                    per_signature_extra_timestamps: per_sig_extra,
                    embedded_evidence_records: Vec::new(),
                })
                .unwrap_or_default()
        }
        #[cfg(feature = "pades")]
        SignatureFormat::Pades => firmica_pades::extract_dss_with_password(bytes, pdf_password)
            .map(|dss| ExtractedContainerEvidence {
                certificates: dss.certificates,
                crls: dss.crls,
                ocsps: dss.ocsps,
                container_archive_timestamps: Vec::new(),
                per_signature_archive_timestamps: None,
                per_signature_extra_timestamps: None,
                embedded_evidence_records: Vec::new(),
            })
            .unwrap_or_default(),
        #[cfg(feature = "xades")]
        SignatureFormat::Xades => firmica_xades::extract_validation_data(bytes)
            .map(|(data, raw_ats)| {
                #[cfg(feature = "cades")]
                let archive_timestamps = raw_ats
                    .into_iter()
                    .map(|ts| {
                        firmica_cades::verify_timestamp_token(&ts.token_der, &[&ts.target_bytes])
                    })
                    .collect();
                #[cfg(not(feature = "cades"))]
                let archive_timestamps = {
                    let _ = raw_ats;
                    Vec::new()
                };
                #[cfg(feature = "cades")]
                let per_signature_extra_timestamps =
                    firmica_xades::extract_signature_details(bytes, &[])
                        .ok()
                        .map(|all| {
                            all.into_iter()
                                .map(|details| {
                                    let mut extra = Vec::new();
                                    for ts in details.signature_timestamps.into_iter().skip(1) {
                                        extra.push(TimestampValidationInput {
                                            kind: PoeKind::SignatureTimestamp,
                                            check: firmica_cades::verify_timestamp_token(
                                                &ts.token_der,
                                                &[&ts.target_bytes],
                                            ),
                                        });
                                    }
                                    for ts in details.legacy.xades_x_timestamps {
                                        extra.push(TimestampValidationInput {
                                            kind: PoeKind::SignatureTimestamp,
                                            check: firmica_cades::verify_timestamp_token(
                                                &ts.token_der,
                                                &[&ts.target_bytes],
                                            ),
                                        });
                                    }
                                    extra
                                })
                                .collect()
                        });
                #[cfg(not(feature = "cades"))]
                let per_signature_extra_timestamps = None;
                ExtractedContainerEvidence {
                    certificates: data.certificates,
                    crls: data.crls,
                    ocsps: data.ocsps,
                    container_archive_timestamps: archive_timestamps,
                    per_signature_archive_timestamps: None,
                    per_signature_extra_timestamps,
                    embedded_evidence_records: Vec::new(),
                }
            })
            .unwrap_or_default(),
        #[cfg(feature = "asic")]
        SignatureFormat::AsicS | SignatureFormat::AsicE => {
            firmica_asic::extract_validation_data(bytes)
                .map(|(data, archive_timestamps)| ExtractedContainerEvidence {
                    certificates: data.certificates,
                    crls: data.crls,
                    ocsps: data.ocsps,
                    container_archive_timestamps: archive_timestamps,
                    per_signature_archive_timestamps: None,
                    per_signature_extra_timestamps: None,
                    embedded_evidence_records: Vec::new(),
                })
                .unwrap_or_default()
        }
        #[cfg(feature = "jades")]
        SignatureFormat::Jades => firmica_jades::extract_validation_data(bytes)
            .map(|(data, archive_timestamps)| {
                let per_signature_extra_timestamps =
                    firmica_jades::extract_signature_details(bytes)
                        .ok()
                        .map(|all| {
                            all.into_iter()
                                .map(|details| {
                                    let mut extra = Vec::new();
                                    for ts in details.signature_timestamps.into_iter().skip(1) {
                                        extra.push(TimestampValidationInput {
                                            kind: PoeKind::SignatureTimestamp,
                                            check: ts,
                                        });
                                    }
                                    for ts in details.legacy.x_timestamps {
                                        extra.push(TimestampValidationInput {
                                            kind: PoeKind::SignatureTimestamp,
                                            check: ts,
                                        });
                                    }
                                    extra
                                })
                                .collect()
                        });
                ExtractedContainerEvidence {
                    certificates: data.certificates,
                    crls: data.crls,
                    ocsps: data.ocsps,
                    container_archive_timestamps: archive_timestamps,
                    per_signature_archive_timestamps: None,
                    per_signature_extra_timestamps,
                    embedded_evidence_records: Vec::new(),
                }
            })
            .unwrap_or_default(),
        #[cfg(feature = "cbades")]
        SignatureFormat::Cbades => firmica_cbades::extract_signature_details(bytes, original)
            .map(|all| {
                let mut certificates = Vec::new();
                let mut crls = Vec::new();
                let mut ocsps = Vec::new();
                let mut per_sig_arc = Vec::new();
                let mut per_sig_extra = Vec::new();
                for details in all {
                    for c in details
                        .certificate_chain_der
                        .into_iter()
                        .chain(details.validation_data.certificates)
                    {
                        if !certificates.contains(&c) {
                            certificates.push(c);
                        }
                    }
                    for crl in details.validation_data.crls {
                        if !crls.contains(&crl) {
                            crls.push(crl);
                        }
                    }
                    for ocsp in details.validation_data.ocsps {
                        if !ocsps.contains(&ocsp) {
                            ocsps.push(ocsp);
                        }
                    }
                    per_sig_arc.push(details.archive_timestamps);
                    let extra: Vec<TimestampValidationInput> = details
                        .signature_timestamps
                        .into_iter()
                        .skip(1)
                        .map(|check| TimestampValidationInput {
                            kind: PoeKind::SignatureTimestamp,
                            check,
                        })
                        .collect();
                    per_sig_extra.push(extra);
                }
                ExtractedContainerEvidence {
                    certificates,
                    crls,
                    ocsps,
                    container_archive_timestamps: Vec::new(),
                    per_signature_archive_timestamps: Some(per_sig_arc),
                    per_signature_extra_timestamps: Some(per_sig_extra),
                    embedded_evidence_records: Vec::new(),
                }
            })
            .unwrap_or_default(),
        #[allow(unreachable_patterns)]
        _ => ExtractedContainerEvidence::default(),
    };
    ev.embedded_evidence_records = embedded_evidence_records;
    ev
}
