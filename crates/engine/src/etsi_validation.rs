//! Unified ETSI EN 319 102-1, ETSI TS 119 312, and ETSI TS 119 172-4 offline document
//! signature validation across CAdES, PAdES, XAdES, ASiC-S/E, and JAdES.
//!
//! Automatically extracts embedded certificates, CRLs, OCSP responses, signature
//! timestamps, PDF `/DocTimeStamp` revisions, and archive timestamps from the signed
//! container before running the ETSI EN 319 102-1 building blocks.

use crate::verification::{verify, PdfLaterRevisionKind, SignatureFormat, Verification};
use firmica_signing::verification::TimestampCheck;
use firmica_validation::{
    export_etsi_validation_report_json, export_etsi_validation_report_xml, validate_signature_etsi,
    EtsiSignatureValidation, EtsiValidationPolicy, PoeKind, ReportError, ReportExportOptions,
    SignatureValidationInput, TimestampValidationInput,
};
use std::time::SystemTime;

/// Complete ETSI EN 319 102-1 offline validation report for a document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DocumentValidationReport {
    /// Detected signature container format, when signatures were found.
    pub format: Option<SignatureFormat>,
    /// Validation reference clock instant used.
    pub validation_time: SystemTime,
    /// Per-signature ETSI EN 319 102-1 + TS 119 172-4 validation results.
    pub signatures: Vec<EtsiSignatureValidation>,
    /// True when the input is a valid unsigned PDF or XML document.
    pub unsigned: bool,
    /// True when the input is a detached signature requiring the original document bytes.
    pub needs_original: bool,
    /// True when the input container was malformed or unsupported.
    pub invalid_or_unsupported: bool,
}

impl DocumentValidationReport {
    /// Export this report as an **ETSI TS 119 102-2 V1.4.1** schema-conformant XML document.
    pub fn to_etsi_xml(&self, options: &ReportExportOptions) -> Result<String, ReportError> {
        export_etsi_validation_report_xml(&self.signatures, options)
    }

    /// Export this report as structured ETSI TS 119 102-2 aligned JSON.
    pub fn to_etsi_json(&self, options: &ReportExportOptions) -> Result<String, ReportError> {
        export_etsi_validation_report_json(&self.signatures, options)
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
    archive_timestamps: Vec<TimestampCheck>,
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
    let mut report = DocumentValidationReport {
        format: None,
        validation_time: policy.validation_time,
        signatures: Vec::new(),
        unsigned: false,
        needs_original: false,
        invalid_or_unsupported: false,
    };

    let verification = verify(bytes, original);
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
        .map(|fmt| extract_container_evidence(fmt, bytes, original))
        .unwrap_or_default();

    // For PAdES, collect `/DocTimeStamp` revisions (in order) so each preceding signature
    // receives all later `/DocTimeStamp` revisions as `DocumentTimestamp` POEs.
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

    for (idx, doc_sig) in sigs.into_iter().enumerate() {
        if doc_sig.check.is_document_timestamp {
            continue;
        }

        let mut timestamps = Vec::new();
        if let Some(sig_ts) = doc_sig.check.timestamp.clone() {
            timestamps.push(TimestampValidationInput {
                kind: PoeKind::SignatureTimestamp,
                check: sig_ts,
            });
        }
        for (ts_idx, doc_ts) in &doc_timestamps {
            if *ts_idx > idx {
                timestamps.push(TimestampValidationInput {
                    kind: PoeKind::DocumentTimestamp,
                    check: doc_ts.clone(),
                });
            }
        }
        for arc_ts in &evidence.archive_timestamps {
            timestamps.push(TimestampValidationInput {
                kind: PoeKind::ArchiveTimestamp,
                check: arc_ts.clone(),
            });
        }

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
            suspicious_later_modification,
        };

        report
            .signatures
            .push(validate_signature_etsi(&input, policy));
    }

    report
}

fn extract_container_evidence(
    format: SignatureFormat,
    bytes: &[u8],
    original: Option<&[u8]>,
) -> ExtractedContainerEvidence {
    let _ = (bytes, original);
    match format {
        #[cfg(feature = "cades")]
        SignatureFormat::Cades => firmica_cades::extract_validation_data(bytes, original)
            .map(|(data, archive_timestamps)| ExtractedContainerEvidence {
                certificates: data.certificates,
                crls: data.crls,
                ocsps: data.ocsps,
                archive_timestamps,
            })
            .unwrap_or_default(),
        #[cfg(feature = "pades")]
        SignatureFormat::Pades => firmica_pades::extract_dss(bytes)
            .map(|dss| ExtractedContainerEvidence {
                certificates: dss.certificates,
                crls: dss.crls,
                ocsps: dss.ocsps,
                archive_timestamps: Vec::new(),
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
                ExtractedContainerEvidence {
                    certificates: data.certificates,
                    crls: data.crls,
                    ocsps: data.ocsps,
                    archive_timestamps,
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
                    archive_timestamps,
                })
                .unwrap_or_default()
        }
        #[cfg(feature = "jades")]
        SignatureFormat::Jades => firmica_jades::extract_validation_data(bytes)
            .map(|(data, archive_timestamps)| ExtractedContainerEvidence {
                certificates: data.certificates,
                crls: data.crls,
                ocsps: data.ocsps,
                archive_timestamps,
            })
            .unwrap_or_default(),
        #[allow(unreachable_patterns)]
        _ => ExtractedContainerEvidence::default(),
    }
}
