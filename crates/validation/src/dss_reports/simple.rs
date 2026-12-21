//! EU DSS `SimpleReport` and `SimpleCertificateReport` exporters (both XML and JSON).

use super::diagnostic::DssReportContext;
use crate::{
    assessment::assess_document_signing,
    etsi_engine::{EtsiSignatureValidation, ValidationIndication},
    report::{escape_xml, vo_id, ReportError, ReportExportOptions},
    time::format_iso8601_time,
    validators::CertificateValidationReport,
};
use serde::Serialize;
use std::time::SystemTime;

/// Official EU DSS SimpleReport XML namespace URI.
pub const DSS_SIMPLE_REPORT_NS: &str = "http://dss.esig.europa.eu/validation/simple-report";

/// Official EU DSS SimpleCertificateReport XML namespace URI.
pub const DSS_SIMPLE_CERTIFICATE_REPORT_NS: &str =
    "http://dss.esig.europa.eu/validation/simple-certificate-report";

/// Export an EU DSS-aligned `SimpleReport` XML document (`<SimpleReport>`).
pub fn export_dss_simple_report_xml(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_simple_model(signatures, context);
    let nl = if options.pretty { "\n" } else { "" };
    let ind = |d: usize| -> String {
        if options.pretty {
            "  ".repeat(d)
        } else {
            String::new()
        }
    };

    let mut xml = String::with_capacity(2048);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(nl);
    xml.push_str(&format!(
        "<SimpleReport xmlns=\"{DSS_SIMPLE_REPORT_NS}\">{nl}"
    ));
    xml.push_str(&format!("{}<ValidationPolicy>{nl}", ind(1)));
    xml.push_str(&format!(
        "{}<PolicyName>{}</PolicyName>{nl}",
        ind(2),
        escape_xml(&model.policy_name)
    ));
    if let Some(ref desc) = model.policy_description {
        xml.push_str(&format!(
            "{}<PolicyDescription>{}</PolicyDescription>{nl}",
            ind(2),
            escape_xml(desc)
        ));
    }
    xml.push_str(&format!("{}</ValidationPolicy>{nl}", ind(1)));
    if let Some(ref name) = model.document_name {
        xml.push_str(&format!(
            "{}<DocumentName>{}</DocumentName>{nl}",
            ind(1),
            escape_xml(name)
        ));
    }
    xml.push_str(&format!(
        "{}<ValidSignaturesCount>{}</ValidSignaturesCount>{nl}",
        ind(1),
        model.valid_signatures_count
    ));
    xml.push_str(&format!(
        "{}<SignaturesCount>{}</SignaturesCount>{nl}",
        ind(1),
        model.signatures_count
    ));
    xml.push_str(&format!(
        "{}<ValidationTime>{}</ValidationTime>{nl}",
        ind(1),
        escape_xml(&model.validation_time)
    ));

    for sig in &model.signatures {
        xml.push_str(&format!(
            "{}<Signature Id=\"{}\" SignatureFormat=\"{}\">{nl}",
            ind(1),
            escape_xml(&sig.id),
            escape_xml(&sig.signature_format)
        ));
        xml.push_str(&format!(
            "{}<BestSignatureTime>{}</BestSignatureTime>{nl}",
            ind(2),
            escape_xml(&sig.best_signature_time)
        ));
        if let Some(ref by) = sig.signed_by {
            xml.push_str(&format!(
                "{}<SignedBy>{}</SignedBy>{nl}",
                ind(2),
                escape_xml(by)
            ));
        }
        xml.push_str(&format!(
            "{}<SignatureLevel>{}</SignatureLevel>{nl}",
            ind(2),
            escape_xml(&sig.signature_level)
        ));
        xml.push_str(&format!(
            "{}<Indication>{}</Indication>{nl}",
            ind(2),
            escape_xml(&sig.indication)
        ));
        if let Some(ref sub) = sig.sub_indication {
            xml.push_str(&format!(
                "{}<SubIndication>{}</SubIndication>{nl}",
                ind(2),
                escape_xml(sub)
            ));
        }
        if !sig.errors.is_empty() || !sig.warnings.is_empty() {
            xml.push_str(&format!("{}<AdESValidationDetails>{nl}", ind(2)));
            for e in &sig.errors {
                xml.push_str(&format!("{}<Error>{}</Error>{nl}", ind(3), escape_xml(e)));
            }
            for w in &sig.warnings {
                xml.push_str(&format!(
                    "{}<Warning>{}</Warning>{nl}",
                    ind(3),
                    escape_xml(w)
                ));
            }
            xml.push_str(&format!("{}</AdESValidationDetails>{nl}", ind(2)));
        }
        if !sig.certificate_chain.is_empty() {
            xml.push_str(&format!("{}<CertificateChain>{nl}", ind(2)));
            for c in &sig.certificate_chain {
                xml.push_str(&format!(
                    "{}<Certificate><id>{}</id><qualifiedName>{}</qualifiedName></Certificate>{nl}",
                    ind(3),
                    escape_xml(&c.id),
                    escape_xml(&c.qualified_name)
                ));
            }
            xml.push_str(&format!("{}</CertificateChain>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</Signature>{nl}", ind(1)));
    }

    for ts in &model.timestamps {
        xml.push_str(&format!(
            "{}<Timestamp Id=\"{}\">{nl}",
            ind(1),
            escape_xml(&ts.id)
        ));
        if let Some(ref pt) = ts.production_time {
            xml.push_str(&format!(
                "{}<ProductionTime>{}</ProductionTime>{nl}",
                ind(2),
                escape_xml(pt)
            ));
        }
        xml.push_str(&format!(
            "{}<TimestampLevel>{}</TimestampLevel>{nl}",
            ind(2),
            escape_xml(&ts.timestamp_level)
        ));
        xml.push_str(&format!(
            "{}<Indication>{}</Indication>{nl}",
            ind(2),
            escape_xml(&ts.indication)
        ));
        if let Some(ref sub) = ts.sub_indication {
            xml.push_str(&format!(
                "{}<SubIndication>{}</SubIndication>{nl}",
                ind(2),
                escape_xml(sub)
            ));
        }
        xml.push_str(&format!("{}</Timestamp>{nl}", ind(1)));
    }

    for er in &model.evidence_records {
        xml.push_str(&format!(
            "{}<EvidenceRecord Id=\"{}\">{nl}",
            ind(1),
            escape_xml(&er.id)
        ));
        if let Some(ref poe) = er.lowest_poe {
            xml.push_str(&format!(
                "{}<LowestPOE>{}</LowestPOE>{nl}",
                ind(2),
                escape_xml(poe)
            ));
        }
        xml.push_str(&format!(
            "{}<Indication>{}</Indication>{nl}",
            ind(2),
            escape_xml(&er.indication)
        ));
        if let Some(ref sub) = er.sub_indication {
            xml.push_str(&format!(
                "{}<SubIndication>{}</SubIndication>{nl}",
                ind(2),
                escape_xml(sub)
            ));
        }
        xml.push_str(&format!("{}</EvidenceRecord>{nl}", ind(1)));
    }

    xml.push_str("</SimpleReport>");
    xml.push_str(nl);
    Ok(xml)
}

/// Export an EU DSS-aligned `SimpleReport` as JSON.
pub fn export_dss_simple_report_json(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_simple_model(signatures, context);
    if options.pretty {
        serde_json::to_string_pretty(&model).map_err(|_| ReportError::Serialization)
    } else {
        serde_json::to_string(&model).map_err(|_| ReportError::Serialization)
    }
}

/// Export an EU DSS-aligned `SimpleCertificateReport` XML document (`<SimpleCertificateReport>`).
pub fn export_dss_simple_certificate_report_xml(
    report: &CertificateValidationReport,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_simple_cert_model(report);
    let nl = if options.pretty { "\n" } else { "" };
    let ind = |d: usize| -> String {
        if options.pretty {
            "  ".repeat(d)
        } else {
            String::new()
        }
    };

    let mut xml = String::with_capacity(2048);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(nl);
    xml.push_str(&format!(
        "<SimpleCertificateReport xmlns=\"{DSS_SIMPLE_CERTIFICATE_REPORT_NS}\" ValidationTime=\"{}\">{nl}",
        escape_xml(&model.validation_time)
    ));
    xml.push_str(&format!("{}<Chain>{nl}", ind(1)));
    for item in &model.chain {
        xml.push_str(&format!(
            "{}<ChainItem id=\"{}\">{nl}",
            ind(2),
            escape_xml(&item.id)
        ));
        xml.push_str(&format!(
            "{}<subject><commonName>{}</commonName></subject>{nl}",
            ind(3),
            escape_xml(&item.subject)
        ));
        xml.push_str(&format!(
            "{}<issuerId>{}</issuerId>{nl}",
            ind(3),
            escape_xml(&item.issuer)
        ));
        if let Some(ref nb) = item.not_before {
            xml.push_str(&format!(
                "{}<notBefore>{}</notBefore>{nl}",
                ind(3),
                escape_xml(nb)
            ));
        }
        if let Some(ref na) = item.not_after {
            xml.push_str(&format!(
                "{}<notAfter>{}</notAfter>{nl}",
                ind(3),
                escape_xml(na)
            ));
        }
        if !item.key_usages.is_empty() {
            xml.push_str(&format!("{}<keyUsages>{nl}", ind(3)));
            for ku in &item.key_usages {
                xml.push_str(&format!(
                    "{}<keyUsage>{}</keyUsage>{nl}",
                    ind(4),
                    escape_xml(ku)
                ));
            }
            xml.push_str(&format!("{}</keyUsages>{nl}", ind(3)));
        }
        if !item.ocsp_urls.is_empty() {
            xml.push_str(&format!("{}<ocspUrls>{nl}", ind(3)));
            for u in &item.ocsp_urls {
                xml.push_str(&format!(
                    "{}<ocspUrl>{}</ocspUrl>{nl}",
                    ind(4),
                    escape_xml(u)
                ));
            }
            xml.push_str(&format!("{}</ocspUrls>{nl}", ind(3)));
        }
        if !item.crl_urls.is_empty() {
            xml.push_str(&format!("{}<crlUrls>{nl}", ind(3)));
            for u in &item.crl_urls {
                xml.push_str(&format!("{}<crlUrl>{}</crlUrl>{nl}", ind(4), escape_xml(u)));
            }
            xml.push_str(&format!("{}</crlUrls>{nl}", ind(3)));
        }
        xml.push_str(&format!(
            "{}<qualificationAtIssuance>{}</qualificationAtIssuance>{nl}",
            ind(3),
            escape_xml(&item.qualification_at_issuance)
        ));
        xml.push_str(&format!(
            "{}<qualificationAtValidation>{}</qualificationAtValidation>{nl}",
            ind(3),
            escape_xml(&item.qualification_at_validation)
        ));
        xml.push_str(&format!(
            "{}<Indication>{}</Indication>{nl}",
            ind(3),
            escape_xml(&item.indication)
        ));
        if let Some(ref sub) = item.sub_indication {
            xml.push_str(&format!(
                "{}<SubIndication>{}</SubIndication>{nl}",
                ind(3),
                escape_xml(sub)
            ));
        }
        xml.push_str(&format!("{}</ChainItem>{nl}", ind(2)));
    }
    xml.push_str(&format!("{}</Chain>{nl}", ind(1)));
    xml.push_str("</SimpleCertificateReport>");
    xml.push_str(nl);
    Ok(xml)
}

/// Export an EU DSS-aligned `SimpleCertificateReport` as JSON.
pub fn export_dss_simple_certificate_report_json(
    report: &CertificateValidationReport,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_simple_cert_model(report);
    if options.pretty {
        serde_json::to_string_pretty(&model).map_err(|_| ReportError::Serialization)
    } else {
        serde_json::to_string(&model).map_err(|_| ReportError::Serialization)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleModel {
    policy_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_name: Option<String>,
    valid_signatures_count: usize,
    signatures_count: usize,
    validation_time: String,
    signatures: Vec<SimpleSignature>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    timestamps: Vec<SimpleTimestamp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    evidence_records: Vec<SimpleEvidenceRecord>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleSignature {
    id: String,
    signature_format: String,
    best_signature_time: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_by: Option<String>,
    signature_level: String,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    certificate_chain: Vec<SimpleCertRef>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleCertRef {
    id: String,
    qualified_name: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleTimestamp {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    production_time: Option<String>,
    timestamp_level: String,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleEvidenceRecord {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    lowest_poe: Option<String>,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleCertModel {
    validation_time: String,
    chain: Vec<SimpleCertChainItem>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SimpleCertChainItem {
    id: String,
    subject: String,
    issuer: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_before: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_after: Option<String>,
    key_usages: Vec<String>,
    extended_key_usages: Vec<String>,
    ocsp_urls: Vec<String>,
    crl_urls: Vec<String>,
    qualification_at_issuance: String,
    qualification_at_validation: String,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
}

fn build_simple_model(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
) -> SimpleModel {
    let val_time = context
        .validation_time
        .or_else(|| signatures.first().map(|s| s.validation_time))
        .unwrap_or_else(SystemTime::now);

    let valid_count = signatures
        .iter()
        .filter(|s| s.indication == ValidationIndication::TotalPassed)
        .count();

    let simple_sigs: Vec<SimpleSignature> = signatures
        .iter()
        .enumerate()
        .map(|(idx, sig)| {
            let mut chain_refs = Vec::new();
            let mut signed_by = None;
            for (c_idx, der) in sig.verified_chain_der.iter().enumerate() {
                let name = assess_document_signing(der, sig.validation_time)
                    .ok()
                    .map(|a| a.subject_name().unwrap_or_else(|| a.subject()).to_owned())
                    .unwrap_or_else(|| vo_id("C-", der));
                if c_idx == 0 {
                    signed_by = Some(name.clone());
                }
                chain_refs.push(SimpleCertRef {
                    id: vo_id("C-", der),
                    qualified_name: name,
                });
            }
            SimpleSignature {
                id: format!("S-{}", idx + 1),
                signature_format: sig.format_label.clone(),
                best_signature_time: format_iso8601_time(sig.best_signature_time),
                signed_by,
                signature_level: sig.signature_qualification.short_code().to_owned(),
                indication: sig.indication.dss_code().to_owned(),
                sub_indication: sig.sub_indication.map(|s| s.dss_code().to_owned()),
                certificate_chain: chain_refs,
                errors: sig.errors.clone(),
                warnings: sig.warnings.clone(),
            }
        })
        .collect();

    let simple_ts: Vec<SimpleTimestamp> = context
        .standalone_timestamps
        .iter()
        .enumerate()
        .map(|(i, ts)| SimpleTimestamp {
            id: format!("TS-{}", i + 1),
            production_time: ts.gen_time.map(format_iso8601_time),
            timestamp_level: ts.timestamp_qualification.short_code().to_owned(),
            indication: ts.indication.dss_code().to_owned(),
            sub_indication: ts.sub_indication.map(|s| s.dss_code().to_owned()),
        })
        .collect();

    let simple_ers: Vec<SimpleEvidenceRecord> = context
        .standalone_evidence_records
        .iter()
        .enumerate()
        .map(|(i, er)| SimpleEvidenceRecord {
            id: format!("ER-{}", i + 1),
            lowest_poe: er.lowest_poe.map(format_iso8601_time),
            indication: er.indication.dss_code().to_owned(),
            sub_indication: er.sub_indication.map(|s| s.dss_code().to_owned()),
        })
        .collect();

    SimpleModel {
        policy_name: context
            .policy_name
            .clone()
            .unwrap_or_else(|| "Firmica ETSI EN 319 102-1 Default Policy".into()),
        policy_description: context.policy_description.clone(),
        document_name: context.document_name.clone(),
        valid_signatures_count: valid_count,
        signatures_count: signatures.len(),
        validation_time: format_iso8601_time(val_time),
        signatures: simple_sigs,
        timestamps: simple_ts,
        evidence_records: simple_ers,
    }
}

fn build_simple_cert_model(report: &CertificateValidationReport) -> SimpleCertModel {
    let mut chain = Vec::new();
    if report.verified_chain_der.is_empty() {
        chain.push(SimpleCertChainItem {
            id: "C-TARGET".into(),
            subject: report.subject.clone().unwrap_or_default(),
            issuer: report.issuer.clone().unwrap_or_default(),
            not_before: report.not_before.map(format_iso8601_time),
            not_after: report.not_after.map(format_iso8601_time),
            key_usages: report.key_usages.clone(),
            extended_key_usages: report.extended_key_usages.clone(),
            ocsp_urls: report.ocsp_urls.clone(),
            crl_urls: report.crl_urls.clone(),
            qualification_at_issuance: report.qualification_at_issuance.label().to_owned(),
            qualification_at_validation: report.qualification_at_validation.label().to_owned(),
            indication: report.indication.dss_code().to_owned(),
            sub_indication: report.sub_indication.map(|s| s.dss_code().to_owned()),
        });
    } else {
        for (idx, der) in report.verified_chain_der.iter().enumerate() {
            let id = vo_id("C-", der);
            if idx == 0 {
                chain.push(SimpleCertChainItem {
                    id,
                    subject: report.subject.clone().unwrap_or_default(),
                    issuer: report.issuer.clone().unwrap_or_default(),
                    not_before: report.not_before.map(format_iso8601_time),
                    not_after: report.not_after.map(format_iso8601_time),
                    key_usages: report.key_usages.clone(),
                    extended_key_usages: report.extended_key_usages.clone(),
                    ocsp_urls: report.ocsp_urls.clone(),
                    crl_urls: report.crl_urls.clone(),
                    qualification_at_issuance: report.qualification_at_issuance.label().to_owned(),
                    qualification_at_validation: report
                        .qualification_at_validation
                        .label()
                        .to_owned(),
                    indication: report.indication.dss_code().to_owned(),
                    sub_indication: report.sub_indication.map(|s| s.dss_code().to_owned()),
                });
            } else if let Ok(a) = assess_document_signing(der, report.validation_time) {
                chain.push(SimpleCertChainItem {
                    id,
                    subject: a.subject().to_owned(),
                    issuer: a.issuer().to_owned(),
                    not_before: Some(format_iso8601_time(a.not_before())),
                    not_after: Some(format_iso8601_time(a.not_after())),
                    key_usages: Vec::new(),
                    extended_key_usages: a.extended_key_usages().to_vec(),
                    ocsp_urls: a.ocsp_urls().to_vec(),
                    crl_urls: a.crl_urls().to_vec(),
                    qualification_at_issuance: "N/A".into(),
                    qualification_at_validation: "N/A".into(),
                    indication: "PASSED".into(),
                    sub_indication: None,
                });
            }
        }
    }
    SimpleCertModel {
        validation_time: format_iso8601_time(report.validation_time),
        chain,
    }
}
