//! EU DSS `DetailedReport` exporter (XML and JSON) tracing `BasicBuildingBlocks`,
//! `SubXCV`, `RFC`, `ValidationProcessBasicSignature`, `ValidationProcessLongTermData`,
//! `ValidationProcessArchivalData`, and `ValidationSignatureQualification`.

use super::diagnostic::DssReportContext;
use crate::{
    etsi_engine::{EtsiSignatureValidation, PoeKind, ValidationIndication},
    report::{escape_xml, vo_id, ReportError, ReportExportOptions},
    time::format_iso8601_time,
};
use serde::Serialize;
use std::time::SystemTime;

/// Official EU DSS DetailedReport XML namespace URI.
pub const DSS_DETAILED_REPORT_NS: &str = "http://dss.esig.europa.eu/validation/detailed-report";

/// Export an EU DSS-aligned `DetailedReport` XML document (`<DetailedReport>`).
pub fn export_dss_detailed_report_xml(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_detailed_model(signatures, context);
    let nl = if options.pretty { "\n" } else { "" };
    let ind = |d: usize| -> String {
        if options.pretty {
            "  ".repeat(d)
        } else {
            String::new()
        }
    };

    let mut xml = String::with_capacity(4096);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(nl);
    xml.push_str(&format!(
        "<DetailedReport xmlns=\"{DSS_DETAILED_REPORT_NS}\" ValidationTime=\"{}\">{nl}",
        escape_xml(&model.validation_time)
    ));

    for sig in &model.signatures {
        xml.push_str(&format!(
            "{}<Signature Id=\"{}\">{nl}",
            ind(1),
            escape_xml(&sig.id)
        ));
        write_process_xml(
            &mut xml,
            &ind(2),
            &ind(3),
            nl,
            "ValidationProcessBasicSignature",
            &sig.validation_process_basic,
        );
        if let Some(ref ltv) = sig.validation_process_long_term {
            write_process_xml(
                &mut xml,
                &ind(2),
                &ind(3),
                nl,
                "ValidationProcessLongTermData",
                ltv,
            );
        }
        if let Some(ref arc) = sig.validation_process_archival {
            write_process_xml(
                &mut xml,
                &ind(2),
                &ind(3),
                nl,
                "ValidationProcessArchivalData",
                arc,
            );
        }
        xml.push_str(&format!(
            "{}<ValidationSignatureQualification SignatureQualification=\"{}\">{nl}",
            ind(2),
            escape_xml(&sig.signature_qualification)
        ));
        xml.push_str(&format!(
            "{}<CertificateQualification>{}</CertificateQualification>{nl}",
            ind(3),
            escape_xml(&sig.certificate_qualification)
        ));
        xml.push_str(&format!(
            "{}</ValidationSignatureQualification>{nl}",
            ind(2)
        ));
        xml.push_str(&format!("{}</Signature>{nl}", ind(1)));
    }

    for ts in &model.timestamps {
        xml.push_str(&format!(
            "{}<Timestamp Id=\"{}\">{nl}",
            ind(1),
            escape_xml(&ts.id)
        ));
        write_process_xml(
            &mut xml,
            &ind(2),
            &ind(3),
            nl,
            "ValidationProcessTimestamp",
            &ts.process,
        );
        xml.push_str(&format!(
            "{}<ValidationTimestampQualification TimestampQualification=\"{}\"/>{nl}",
            ind(2),
            escape_xml(&ts.qualification)
        ));
        xml.push_str(&format!("{}</Timestamp>{nl}", ind(1)));
    }

    for er in &model.evidence_records {
        xml.push_str(&format!(
            "{}<EvidenceRecord Id=\"{}\">{nl}",
            ind(1),
            escape_xml(&er.id)
        ));
        write_process_xml(
            &mut xml,
            &ind(2),
            &ind(3),
            nl,
            "ValidationProcessEvidenceRecord",
            &er.process,
        );
        xml.push_str(&format!("{}</EvidenceRecord>{nl}", ind(1)));
    }

    for bbb in &model.basic_building_blocks {
        xml.push_str(&format!(
            "{}<BasicBuildingBlocks Id=\"{}\" Type=\"{}\">{nl}",
            ind(1),
            escape_xml(&bbb.id),
            escape_xml(&bbb.block_type)
        ));
        for block in &bbb.blocks {
            xml.push_str(&format!(
                "{}<{} Title=\"{}\">{nl}",
                ind(2),
                escape_xml(&block.code),
                escape_xml(&block.code)
            ));
            xml.push_str(&format!("{}<Conclusion>{nl}", ind(3)));
            xml.push_str(&format!(
                "{}<Indication>{}</Indication>{nl}",
                ind(4),
                escape_xml(&block.indication)
            ));
            if let Some(ref sub) = block.sub_indication {
                xml.push_str(&format!(
                    "{}<SubIndication>{}</SubIndication>{nl}",
                    ind(4),
                    escape_xml(sub)
                ));
            }
            if let Some(ref msg) = block.message {
                xml.push_str(&format!("{}<Error>{}</Error>{nl}", ind(4), escape_xml(msg)));
            }
            xml.push_str(&format!("{}</Conclusion>{nl}", ind(3)));
            if block.code == "XCV" && !bbb.sub_xcvs.is_empty() {
                for sx in &bbb.sub_xcvs {
                    xml.push_str(&format!(
                        "{}<SubXCV Id=\"{}\" TrustAnchor=\"{}\">{nl}",
                        ind(3),
                        escape_xml(&sx.certificate_id),
                        sx.trust_anchor
                    ));
                    if let Some(ref rfc) = sx.rfc_status {
                        xml.push_str(&format!(
                            "{}<RFC><Conclusion><Indication>{}</Indication></Conclusion></RFC>{nl}",
                            ind(4),
                            escape_xml(rfc)
                        ));
                    }
                    xml.push_str(&format!("{}</SubXCV>{nl}", ind(3)));
                }
            }
            xml.push_str(&format!("{}</{}>{nl}", ind(2), escape_xml(&block.code)));
        }
        xml.push_str(&format!("{}<Conclusion>{nl}", ind(2)));
        xml.push_str(&format!(
            "{}<Indication>{}</Indication>{nl}",
            ind(3),
            escape_xml(&bbb.conclusion_indication)
        ));
        if let Some(ref sub) = bbb.conclusion_sub_indication {
            xml.push_str(&format!(
                "{}<SubIndication>{}</SubIndication>{nl}",
                ind(3),
                escape_xml(sub)
            ));
        }
        xml.push_str(&format!("{}</Conclusion>{nl}", ind(2)));
        xml.push_str(&format!("{}</BasicBuildingBlocks>{nl}", ind(1)));
    }

    xml.push_str("</DetailedReport>");
    xml.push_str(nl);
    Ok(xml)
}

/// Export an EU DSS-aligned `DetailedReport` as JSON.
pub fn export_dss_detailed_report_json(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_detailed_model(signatures, context);
    if options.pretty {
        serde_json::to_string_pretty(&model).map_err(|_| ReportError::Serialization)
    } else {
        serde_json::to_string(&model).map_err(|_| ReportError::Serialization)
    }
}

fn write_process_xml(
    xml: &mut String,
    ind_outer: &str,
    ind_inner: &str,
    nl: &str,
    tag: &str,
    proc: &ProcessConclusion,
) {
    xml.push_str(&format!(
        "{ind_outer}<{tag} BestSignatureTime=\"{}\">{nl}",
        escape_xml(&proc.best_signature_time)
    ));
    xml.push_str(&format!("{ind_inner}<Conclusion>{nl}"));
    xml.push_str(&format!(
        "{ind_inner}  <Indication>{}</Indication>{nl}",
        escape_xml(&proc.indication)
    ));
    if let Some(ref sub) = proc.sub_indication {
        xml.push_str(&format!(
            "{ind_inner}  <SubIndication>{}</SubIndication>{nl}",
            escape_xml(sub)
        ));
    }
    for err in &proc.errors {
        xml.push_str(&format!(
            "{ind_inner}  <Error>{}</Error>{nl}",
            escape_xml(err)
        ));
    }
    for warn in &proc.warnings {
        xml.push_str(&format!(
            "{ind_inner}  <Warning>{}</Warning>{nl}",
            escape_xml(warn)
        ));
    }
    xml.push_str(&format!("{ind_inner}</Conclusion>{nl}"));
    xml.push_str(&format!("{ind_outer}</{tag}>{nl}"));
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailedModel {
    validation_time: String,
    signatures: Vec<DetailedSignature>,
    timestamps: Vec<DetailedTimestamp>,
    evidence_records: Vec<DetailedEvidenceRecord>,
    basic_building_blocks: Vec<DetailedBbb>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ProcessConclusion {
    best_signature_time: String,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailedSignature {
    id: String,
    validation_process_basic: ProcessConclusion,
    #[serde(skip_serializing_if = "Option::is_none")]
    validation_process_long_term: Option<ProcessConclusion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    validation_process_archival: Option<ProcessConclusion>,
    certificate_qualification: String,
    signature_qualification: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailedTimestamp {
    id: String,
    process: ProcessConclusion,
    qualification: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailedEvidenceRecord {
    id: String,
    process: ProcessConclusion,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailedBbb {
    id: String,
    block_type: String,
    blocks: Vec<DetailedBlockEntry>,
    sub_xcvs: Vec<SubXcvEntry>,
    conclusion_indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    conclusion_sub_indication: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DetailedBlockEntry {
    code: String,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SubXcvEntry {
    certificate_id: String,
    trust_anchor: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rfc_status: Option<String>,
}

fn build_detailed_model(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
) -> DetailedModel {
    let val_time = context
        .validation_time
        .or_else(|| signatures.first().map(|s| s.validation_time))
        .unwrap_or_else(SystemTime::now);

    let mut det_sigs = Vec::new();
    let mut det_ts = Vec::new();
    let mut det_ers = Vec::new();
    let mut bbbs = Vec::new();

    for (idx, sig) in signatures.iter().enumerate() {
        let sig_id = format!("S-{}", idx + 1);
        let bst = format_iso8601_time(sig.best_signature_time);
        let conclusion = ProcessConclusion {
            best_signature_time: bst.clone(),
            indication: sig.indication.dss_code().to_owned(),
            sub_indication: sig.sub_indication.map(|s| s.dss_code().to_owned()),
            errors: sig.errors.clone(),
            warnings: sig.warnings.clone(),
        };
        let has_ltv = !sig.timestamps.is_empty() || sig.leaf_revocation.is_some();
        let has_arc = sig.timestamps.iter().any(|t| {
            matches!(
                t.kind,
                PoeKind::ArchiveTimestamp | PoeKind::DocumentTimestamp | PoeKind::EvidenceRecord
            )
        });
        det_sigs.push(DetailedSignature {
            id: sig_id.clone(),
            validation_process_basic: ProcessConclusion {
                best_signature_time: bst.clone(),
                indication: sig.indication.dss_code().to_owned(),
                sub_indication: sig.sub_indication.map(|s| s.dss_code().to_owned()),
                errors: sig.errors.clone(),
                warnings: sig.warnings.clone(),
            },
            validation_process_long_term: has_ltv.then(|| ProcessConclusion {
                best_signature_time: bst.clone(),
                indication: sig.indication.dss_code().to_owned(),
                sub_indication: sig.sub_indication.map(|s| s.dss_code().to_owned()),
                errors: Vec::new(),
                warnings: Vec::new(),
            }),
            validation_process_archival: has_arc.then_some(conclusion),
            certificate_qualification: sig.certificate_qualification.label().to_owned(),
            signature_qualification: sig.signature_qualification.short_code().to_owned(),
        });

        let sub_xcvs: Vec<SubXcvEntry> = sig
            .verified_chain_der
            .iter()
            .enumerate()
            .map(|(c_idx, der)| {
                let is_anchor = c_idx + 1 == sig.verified_chain_der.len();
                let rfc_status = if c_idx == 0 {
                    sig.leaf_revocation.as_ref().map(|r| format!("{r:?}"))
                } else {
                    None
                };
                SubXcvEntry {
                    certificate_id: vo_id("C-", der),
                    trust_anchor: is_anchor,
                    rfc_status,
                }
            })
            .collect();

        bbbs.push(DetailedBbb {
            id: sig_id,
            block_type: "SIGNATURE".into(),
            blocks: sig
                .building_blocks
                .iter()
                .map(|b| DetailedBlockEntry {
                    code: b.name.clone(),
                    indication: b.indication.dss_code().to_owned(),
                    sub_indication: b.sub_indication.map(|s| s.dss_code().to_owned()),
                    message: b.message.clone(),
                })
                .collect(),
            sub_xcvs,
            conclusion_indication: sig.indication.dss_code().to_owned(),
            conclusion_sub_indication: sig.sub_indication.map(|s| s.dss_code().to_owned()),
        });

        for (t_idx, ts) in sig.timestamps.iter().enumerate() {
            let tid = format!("T-{}-{}", idx + 1, t_idx + 1);
            det_ts.push(DetailedTimestamp {
                id: tid.clone(),
                process: ProcessConclusion {
                    best_signature_time: ts
                        .gen_time
                        .map(format_iso8601_time)
                        .unwrap_or_else(|| bst.clone()),
                    indication: ts.indication.dss_code().to_owned(),
                    sub_indication: ts.sub_indication.map(|s| s.dss_code().to_owned()),
                    errors: Vec::new(),
                    warnings: Vec::new(),
                },
                qualification: ts.timestamp_qualification.short_code().to_owned(),
            });
            bbbs.push(DetailedBbb {
                id: tid,
                block_type: "TIMESTAMP".into(),
                blocks: vec![DetailedBlockEntry {
                    code: "TSV".into(),
                    indication: ts.indication.dss_code().to_owned(),
                    sub_indication: ts.sub_indication.map(|s| s.dss_code().to_owned()),
                    message: None,
                }],
                sub_xcvs: Vec::new(),
                conclusion_indication: ts.indication.dss_code().to_owned(),
                conclusion_sub_indication: ts.sub_indication.map(|s| s.dss_code().to_owned()),
            });
        }
    }

    for (idx, st) in context.standalone_timestamps.iter().enumerate() {
        let tid = format!("TS-STANDALONE-{}", idx + 1);
        det_ts.push(DetailedTimestamp {
            id: tid,
            process: ProcessConclusion {
                best_signature_time: st
                    .gen_time
                    .map(format_iso8601_time)
                    .unwrap_or_else(|| format_iso8601_time(st.validation_time)),
                indication: st.indication.dss_code().to_owned(),
                sub_indication: st.sub_indication.map(|s| s.dss_code().to_owned()),
                errors: st.errors.clone(),
                warnings: st.warnings.clone(),
            },
            qualification: st.timestamp_qualification.short_code().to_owned(),
        });
    }

    for (idx, er) in context.standalone_evidence_records.iter().enumerate() {
        let eid = format!("ER-{}", idx + 1);
        det_ers.push(DetailedEvidenceRecord {
            id: eid,
            process: ProcessConclusion {
                best_signature_time: er
                    .lowest_poe
                    .map(format_iso8601_time)
                    .unwrap_or_else(|| format_iso8601_time(er.validation_time)),
                indication: er.indication.dss_code().to_owned(),
                sub_indication: er.sub_indication.map(|s| s.dss_code().to_owned()),
                errors: er.errors.clone(),
                warnings: er.warnings.clone(),
            },
        });
    }

    let _ = ValidationIndication::TotalPassed;
    DetailedModel {
        validation_time: format_iso8601_time(val_time),
        signatures: det_sigs,
        timestamps: det_ts,
        evidence_records: det_ers,
        basic_building_blocks: bbbs,
    }
}
