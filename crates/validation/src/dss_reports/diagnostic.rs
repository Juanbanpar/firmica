//! EU DSS `DiagnosticData` report exporter (XML and JSON).

use crate::{
    assessment::assess_document_signing,
    chain::ChainStatus,
    etsi_engine::{EtsiSignatureValidation, PoeKind, ValidationIndication},
    report::{escape_xml, vo_id, ReportError, ReportExportOptions},
    revocation::{RevocationSource, RevocationStatus},
    time::format_iso8601_time,
    tsl::TrustedListSummary,
    validators::{StandaloneEvidenceRecordReport, StandaloneTimestampValidationReport},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::DigestAlgorithm;
use serde::Serialize;
use std::{collections::BTreeMap, time::SystemTime};

/// Official EU DSS DiagnosticData XML namespace URI.
pub const DSS_DIAGNOSTIC_DATA_NS: &str = "http://dss.esig.europa.eu/validation/diagnostic";

/// Context passed into EU DSS report exporters (`DiagnosticData`, `DetailedReport`, `SimpleReport`).
#[derive(Clone, Debug, Default)]
pub struct DssReportContext {
    /// Optional document name shown in reports.
    pub document_name: Option<String>,
    /// Optional validation policy name (from `<ConstraintsParameters Name="...">`).
    pub policy_name: Option<String>,
    /// Optional validation policy description.
    pub policy_description: Option<String>,
    /// Validation clock instant used (defaults to first signature's `validation_time` or `SystemTime::now()`).
    pub validation_time: Option<SystemTime>,
    /// Trusted Lists consulted during validation.
    pub trusted_lists: Vec<TrustedListSummary>,
    /// Optional standalone RFC 3161 timestamp validation reports.
    pub standalone_timestamps: Vec<StandaloneTimestampValidationReport>,
    /// Optional standalone Evidence Record validation reports.
    pub standalone_evidence_records: Vec<StandaloneEvidenceRecordReport>,
}

/// Export an EU DSS-aligned `DiagnosticData` XML document (`<DiagnosticData>`).
pub fn export_dss_diagnostic_data_xml(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_diagnostic_model(signatures, context);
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
        "<DiagnosticData xmlns=\"{DSS_DIAGNOSTIC_DATA_NS}\">{nl}"
    ));
    if let Some(ref name) = model.document_name {
        xml.push_str(&format!(
            "{}<DocumentName>{}</DocumentName>{nl}",
            ind(1),
            escape_xml(name)
        ));
    }
    xml.push_str(&format!(
        "{}<ValidationDate>{}</ValidationDate>{nl}",
        ind(1),
        escape_xml(&model.validation_date)
    ));

    if !model.signatures.is_empty() {
        xml.push_str(&format!("{}<Signatures>{nl}", ind(1)));
        for sig in &model.signatures {
            xml.push_str(&format!(
                "{}<Signature Id=\"{}\">{nl}",
                ind(2),
                escape_xml(&sig.id)
            ));
            xml.push_str(&format!(
                "{}<SignatureFormat>{}</SignatureFormat>{nl}",
                ind(3),
                escape_xml(&sig.signature_format)
            ));
            xml.push_str(&format!(
                "{}<BestSignatureTime>{}</BestSignatureTime>{nl}",
                ind(3),
                escape_xml(&sig.best_signature_time)
            ));
            xml.push_str(&format!(
                "{}<BasicSignature><SignatureIntact>{}</SignatureIntact><SignatureValid>{}</SignatureValid></BasicSignature>{nl}",
                ind(3),
                sig.signature_intact,
                sig.signature_valid
            ));
            if let Some(ref leaf) = sig.signing_certificate_id {
                xml.push_str(&format!(
                    "{}<SigningCertificate Certificate=\"{}\"/>{nl}",
                    ind(3),
                    escape_xml(leaf)
                ));
            }
            if !sig.certificate_chain_ids.is_empty() {
                xml.push_str(&format!("{}<CertificateChain>{nl}", ind(3)));
                for cid in &sig.certificate_chain_ids {
                    xml.push_str(&format!(
                        "{}<ChainItem Certificate=\"{}\"/>{nl}",
                        ind(4),
                        escape_xml(cid)
                    ));
                }
                xml.push_str(&format!("{}</CertificateChain>{nl}", ind(3)));
            }
            if !sig.found_timestamps.is_empty() {
                xml.push_str(&format!("{}<FoundTimestamps>{nl}", ind(3)));
                for ts in &sig.found_timestamps {
                    xml.push_str(&format!(
                        "{}<FoundTimestamp Timestamp=\"{}\"/>{nl}",
                        ind(4),
                        escape_xml(ts)
                    ));
                }
                xml.push_str(&format!("{}</FoundTimestamps>{nl}", ind(3)));
            }
            xml.push_str(&format!("{}</Signature>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</Signatures>{nl}", ind(1)));
    }

    if !model.used_certificates.is_empty() {
        xml.push_str(&format!("{}<UsedCertificates>{nl}", ind(1)));
        for cert in &model.used_certificates {
            xml.push_str(&format!(
                "{}<Certificate Id=\"{}\">{nl}",
                ind(2),
                escape_xml(&cert.id)
            ));
            xml.push_str(&format!(
                "{}<SubjectDistinguishedName Format=\"RFC2253\">{}</SubjectDistinguishedName>{nl}",
                ind(3),
                escape_xml(&cert.subject_dn)
            ));
            xml.push_str(&format!(
                "{}<IssuerDistinguishedName Format=\"RFC2253\">{}</IssuerDistinguishedName>{nl}",
                ind(3),
                escape_xml(&cert.issuer_dn)
            ));
            xml.push_str(&format!(
                "{}<SerialNumber>{}</SerialNumber>{nl}",
                ind(3),
                escape_xml(&cert.serial_number_hex)
            ));
            xml.push_str(&format!(
                "{}<NotAfter>{}</NotAfter>{nl}",
                ind(3),
                escape_xml(&cert.not_after)
            ));
            xml.push_str(&format!(
                "{}<NotBefore>{}</NotBefore>{nl}",
                ind(3),
                escape_xml(&cert.not_before)
            ));
            if let Some(bits) = cert.public_key_size {
                xml.push_str(&format!(
                    "{}<PublicKeySize>{bits}</PublicKeySize>{nl}",
                    ind(3)
                ));
            }
            xml.push_str(&format!(
                "{}<Trusted>{}</Trusted>{nl}",
                ind(3),
                cert.trusted
            ));
            xml.push_str(&format!(
                "{}<SelfSigned>{}</SelfSigned>{nl}",
                ind(3),
                cert.self_signed
            ));
            if !cert.key_usages.is_empty() {
                xml.push_str(&format!("{}<KeyUsages>{nl}", ind(3)));
                for ku in &cert.key_usages {
                    xml.push_str(&format!(
                        "{}<keyUsageBit>{}</keyUsageBit>{nl}",
                        ind(4),
                        escape_xml(ku)
                    ));
                }
                xml.push_str(&format!("{}</KeyUsages>{nl}", ind(3)));
            }
            if !cert.extended_key_usages.is_empty() {
                xml.push_str(&format!("{}<ExtendedKeyUsages>{nl}", ind(3)));
                for eku in &cert.extended_key_usages {
                    xml.push_str(&format!(
                        "{}<extendedKeyUsagesOid>{}</extendedKeyUsagesOid>{nl}",
                        ind(4),
                        escape_xml(eku)
                    ));
                }
                xml.push_str(&format!("{}</ExtendedKeyUsages>{nl}", ind(3)));
            }
            xml.push_str(&format!(
                "{}<DigestAlgoAndValue><DigestMethod>SHA256</DigestMethod><DigestValue>{}</DigestValue></DigestAlgoAndValue>{nl}",
                ind(3),
                escape_xml(&cert.sha256_base64)
            ));
            xml.push_str(&format!("{}</Certificate>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</UsedCertificates>{nl}", ind(1)));
    }

    if !model.used_revocations.is_empty() {
        xml.push_str(&format!("{}<UsedRevocations>{nl}", ind(1)));
        for rev in &model.used_revocations {
            xml.push_str(&format!(
                "{}<Revocation Id=\"{}\">{nl}",
                ind(2),
                escape_xml(&rev.id)
            ));
            xml.push_str(&format!(
                "{}<Type>{}</Type>{nl}",
                ind(3),
                escape_xml(&rev.revocation_type)
            ));
            xml.push_str(&format!(
                "{}<Status>{}</Status>{nl}",
                ind(3),
                escape_xml(&rev.status)
            ));
            if let Some(ref tu) = rev.this_update {
                xml.push_str(&format!(
                    "{}<ThisUpdate>{}</ThisUpdate>{nl}",
                    ind(3),
                    escape_xml(tu)
                ));
            }
            if let Some(ref nu) = rev.next_update {
                xml.push_str(&format!(
                    "{}<NextUpdate>{}</NextUpdate>{nl}",
                    ind(3),
                    escape_xml(nu)
                ));
            }
            if let Some(ref rt) = rev.revocation_time {
                xml.push_str(&format!(
                    "{}<RevocationDate>{}</RevocationDate>{nl}",
                    ind(3),
                    escape_xml(rt)
                ));
            }
            if let Some(ref reason) = rev.reason {
                xml.push_str(&format!(
                    "{}<Reason>{}</Reason>{nl}",
                    ind(3),
                    escape_xml(reason)
                ));
            }
            xml.push_str(&format!("{}</Revocation>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</UsedRevocations>{nl}", ind(1)));
    }

    if !model.used_timestamps.is_empty() {
        xml.push_str(&format!("{}<UsedTimestamps>{nl}", ind(1)));
        for ts in &model.used_timestamps {
            xml.push_str(&format!(
                "{}<Timestamp Id=\"{}\" Type=\"{}\">{nl}",
                ind(2),
                escape_xml(&ts.id),
                escape_xml(&ts.timestamp_type)
            ));
            if let Some(ref pt) = ts.production_time {
                xml.push_str(&format!(
                    "{}<ProductionTime>{}</ProductionTime>{nl}",
                    ind(3),
                    escape_xml(pt)
                ));
            }
            xml.push_str(&format!(
                "{}<Qualification>{}</Qualification>{nl}",
                ind(3),
                escape_xml(&ts.qualification)
            ));
            xml.push_str(&format!("{}<Valid>{}</Valid>{nl}", ind(3), ts.valid));
            xml.push_str(&format!("{}</Timestamp>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</UsedTimestamps>{nl}", ind(1)));
    }

    if !model.used_evidence_records.is_empty() {
        xml.push_str(&format!("{}<UsedEvidenceRecords>{nl}", ind(1)));
        for er in &model.used_evidence_records {
            xml.push_str(&format!(
                "{}<EvidenceRecord Id=\"{}\">{nl}",
                ind(2),
                escape_xml(&er.id)
            ));
            xml.push_str(&format!(
                "{}<Format>{}</Format>{nl}",
                ind(3),
                escape_xml(&er.format)
            ));
            if let Some(ref poe) = er.lowest_poe {
                xml.push_str(&format!(
                    "{}<LowestPOE>{}</LowestPOE>{nl}",
                    ind(3),
                    escape_xml(poe)
                ));
            }
            xml.push_str(&format!(
                "{}<Indication>{}</Indication>{nl}",
                ind(3),
                escape_xml(&er.indication)
            ));
            xml.push_str(&format!("{}</EvidenceRecord>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</UsedEvidenceRecords>{nl}", ind(1)));
    }

    if !model.trusted_lists.is_empty() {
        xml.push_str(&format!("{}<TrustedLists>{nl}", ind(1)));
        for tl in &model.trusted_lists {
            xml.push_str(&format!(
                "{}<TrustedList Id=\"{}\" LOTL=\"{}\">{nl}",
                ind(2),
                escape_xml(&tl.id),
                tl.lotl
            ));
            if let Some(ref cc) = tl.country_code {
                xml.push_str(&format!(
                    "{}<CountryCode>{}</CountryCode>{nl}",
                    ind(3),
                    escape_xml(cc)
                ));
            }
            if let Some(seq) = tl.sequence_number {
                xml.push_str(&format!(
                    "{}<SequenceNumber>{seq}</SequenceNumber>{nl}",
                    ind(3)
                ));
            }
            if let Some(ver) = tl.version {
                xml.push_str(&format!("{}<Version>{ver}</Version>{nl}", ind(3)));
            }
            if let Some(ref issue) = tl.issue_date {
                xml.push_str(&format!(
                    "{}<IssueDate>{}</IssueDate>{nl}",
                    ind(3),
                    escape_xml(issue)
                ));
            }
            if let Some(ref nu) = tl.next_update {
                xml.push_str(&format!(
                    "{}<NextUpdate>{}</NextUpdate>{nl}",
                    ind(3),
                    escape_xml(nu)
                ));
            }
            xml.push_str(&format!(
                "{}<WellSigned>{}</WellSigned>{nl}",
                ind(3),
                tl.well_signed
            ));
            xml.push_str(&format!("{}<MRA>{}</MRA>{nl}", ind(3), tl.mra));
            xml.push_str(&format!("{}</TrustedList>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</TrustedLists>{nl}", ind(1)));
    }

    xml.push_str("</DiagnosticData>");
    xml.push_str(nl);
    Ok(xml)
}

/// Export an EU DSS-aligned `DiagnosticData` document as JSON.
pub fn export_dss_diagnostic_data_json(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let model = build_diagnostic_model(signatures, context);
    if options.pretty {
        serde_json::to_string_pretty(&model).map_err(|_| ReportError::Serialization)
    } else {
        serde_json::to_string(&model).map_err(|_| ReportError::Serialization)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagnosticModel {
    #[serde(skip_serializing_if = "Option::is_none")]
    document_name: Option<String>,
    validation_date: String,
    signatures: Vec<DiagSignature>,
    used_certificates: Vec<DiagCertificate>,
    used_revocations: Vec<DiagRevocation>,
    used_timestamps: Vec<DiagTimestamp>,
    used_evidence_records: Vec<DiagEvidenceRecord>,
    trusted_lists: Vec<DiagTrustedList>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagSignature {
    id: String,
    signature_format: String,
    best_signature_time: String,
    signature_intact: bool,
    signature_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_certificate_id: Option<String>,
    certificate_chain_ids: Vec<String>,
    found_timestamps: Vec<String>,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    signature_qualification: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagCertificate {
    id: String,
    subject_dn: String,
    issuer_dn: String,
    serial_number_hex: String,
    not_before: String,
    not_after: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_key_size: Option<u32>,
    trusted: bool,
    self_signed: bool,
    key_usages: Vec<String>,
    extended_key_usages: Vec<String>,
    qc_compliance: bool,
    qc_sscd: bool,
    sha256_base64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagRevocation {
    id: String,
    revocation_type: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    this_update: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_update: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagTimestamp {
    id: String,
    timestamp_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    production_time: Option<String>,
    valid: bool,
    qualification: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagEvidenceRecord {
    id: String,
    format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    lowest_poe: Option<String>,
    indication: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DiagTrustedList {
    id: String,
    lotl: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    country_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sequence_number: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issue_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_update: Option<String>,
    well_signed: bool,
    mra: bool,
}

fn build_diagnostic_model(
    signatures: &[EtsiSignatureValidation],
    context: &DssReportContext,
) -> DiagnosticModel {
    let val_time = context
        .validation_time
        .or_else(|| signatures.first().map(|s| s.validation_time))
        .unwrap_or_else(crate::time::current_time);

    let mut certs: BTreeMap<String, DiagCertificate> = BTreeMap::new();
    let mut revocations: Vec<DiagRevocation> = Vec::new();
    let mut timestamps: Vec<DiagTimestamp> = Vec::new();
    let mut diag_sigs: Vec<DiagSignature> = Vec::new();

    for (idx, sig) in signatures.iter().enumerate() {
        let sig_id = format!("S-{}", idx + 1);
        let is_trusted_chain = matches!(sig.chain_status, Some(ChainStatus::Trusted { .. }));
        let chain_len = sig.verified_chain_der.len();
        let mut chain_ids = Vec::with_capacity(chain_len);
        for (c_idx, der) in sig.verified_chain_der.iter().enumerate() {
            let cid = vo_id("C-", der);
            chain_ids.push(cid.clone());
            let is_anchor = is_trusted_chain && c_idx + 1 == chain_len;
            certs
                .entry(cid.clone())
                .or_insert_with(|| build_diag_cert(cid, der, is_anchor, sig.validation_time));
        }

        let mut sig_ts_ids = Vec::new();
        for (t_idx, ts) in sig.timestamps.iter().enumerate() {
            let tid = format!("T-{}-{}", idx + 1, t_idx + 1);
            sig_ts_ids.push(tid.clone());
            timestamps.push(DiagTimestamp {
                id: tid,
                timestamp_type: poe_kind_dss_type(ts.kind).to_owned(),
                production_time: ts.gen_time.map(format_iso8601_time),
                valid: ts.indication == ValidationIndication::TotalPassed,
                qualification: ts.timestamp_qualification.short_code().to_owned(),
            });
        }

        if let Some(ref rev) = sig.leaf_revocation {
            revocations.push(build_diag_rev(format!("R-{}", idx + 1), rev));
        }

        let intact = sig
            .building_blocks
            .iter()
            .find(|b| b.name == "CV")
            .is_some_and(|b| b.indication == ValidationIndication::TotalPassed);

        diag_sigs.push(DiagSignature {
            id: sig_id,
            signature_format: sig.format_label.clone(),
            best_signature_time: format_iso8601_time(sig.best_signature_time),
            signature_intact: intact,
            signature_valid: intact,
            signing_certificate_id: chain_ids.first().cloned(),
            certificate_chain_ids: chain_ids,
            found_timestamps: sig_ts_ids,
            indication: sig.indication.dss_code().to_owned(),
            sub_indication: sig.sub_indication.map(|s| s.dss_code().to_owned()),
            signature_qualification: sig.signature_qualification.short_code().to_owned(),
        });
    }

    for (idx, st) in context.standalone_timestamps.iter().enumerate() {
        timestamps.push(DiagTimestamp {
            id: format!("TS-STANDALONE-{}", idx + 1),
            timestamp_type: "STANDALONE_TIMESTAMP".into(),
            production_time: st.gen_time.map(format_iso8601_time),
            valid: st.indication == ValidationIndication::TotalPassed,
            qualification: st.timestamp_qualification.short_code().to_owned(),
        });
        for (c_idx, der) in st.verified_chain_der.iter().enumerate() {
            let cid = vo_id("C-", der);
            let is_anchor = c_idx + 1 == st.verified_chain_der.len();
            certs
                .entry(cid.clone())
                .or_insert_with(|| build_diag_cert(cid, der, is_anchor, st.validation_time));
        }
    }

    let evidence_records: Vec<DiagEvidenceRecord> = context
        .standalone_evidence_records
        .iter()
        .enumerate()
        .map(|(idx, er)| DiagEvidenceRecord {
            id: format!("ER-{}", idx + 1),
            format: er.format_label.clone(),
            lowest_poe: er.lowest_poe.map(format_iso8601_time),
            indication: er.indication.dss_code().to_owned(),
        })
        .collect();

    let trusted_lists: Vec<DiagTrustedList> = context
        .trusted_lists
        .iter()
        .enumerate()
        .map(|(idx, tl)| DiagTrustedList {
            id: format!("TL-{}", idx + 1),
            lotl: tl
                .tsl_type
                .as_deref()
                .is_some_and(|t| t.contains("EUlistofthelists")),
            country_code: tl.scheme_territory.clone(),
            sequence_number: tl.sequence_number,
            version: tl.tsl_version_identifier,
            issue_date: tl.list_issue_time.map(format_iso8601_time),
            next_update: tl.next_update.clone(),
            well_signed: tl.signature_verified,
            mra: tl.pointers.iter().any(|p| p.mra.is_some()),
        })
        .collect();

    DiagnosticModel {
        document_name: context.document_name.clone(),
        validation_date: format_iso8601_time(val_time),
        signatures: diag_sigs,
        used_certificates: certs.into_values().collect(),
        used_revocations: revocations,
        used_timestamps: timestamps,
        used_evidence_records: evidence_records,
        trusted_lists,
    }
}

fn build_diag_cert(id: String, der: &[u8], trusted: bool, at_time: SystemTime) -> DiagCertificate {
    let sha256_base64 = B64.encode(DigestAlgorithm::Sha256.digest(der));
    if let Ok(a) = assess_document_signing(der, at_time) {
        let mut key_usages = Vec::new();
        if let Some(ku) = a.key_usage() {
            if ku.digital_signature {
                key_usages.push("digitalSignature".into());
            }
            if ku.non_repudiation {
                key_usages.push("nonRepudiation".into());
            }
            if ku.key_cert_sign {
                key_usages.push("keyCertSign".into());
            }
            if ku.crl_sign {
                key_usages.push("cRLSign".into());
            }
        }
        let mut serial_hex = String::with_capacity(a.serial().len() * 2);
        for b in a.serial() {
            use std::fmt::Write as _;
            let _ = write!(serial_hex, "{b:02X}");
        }
        DiagCertificate {
            id,
            subject_dn: a.subject().to_owned(),
            issuer_dn: a.issuer().to_owned(),
            serial_number_hex: serial_hex,
            not_before: format_iso8601_time(a.not_before()),
            not_after: format_iso8601_time(a.not_after()),
            public_key_size: a.rsa_modulus_bits(),
            trusted,
            self_signed: a.subject() == a.issuer(),
            key_usages,
            extended_key_usages: a.extended_key_usages().to_vec(),
            qc_compliance: a.is_qualified(),
            qc_sscd: a.is_qscd(),
            sha256_base64,
        }
    } else {
        DiagCertificate {
            id,
            subject_dn: String::new(),
            issuer_dn: String::new(),
            serial_number_hex: String::new(),
            not_before: String::new(),
            not_after: String::new(),
            public_key_size: None,
            trusted,
            self_signed: false,
            key_usages: Vec::new(),
            extended_key_usages: Vec::new(),
            qc_compliance: false,
            qc_sscd: false,
            sha256_base64,
        }
    }
}

fn build_diag_rev(id: String, rev: &RevocationStatus) -> DiagRevocation {
    let src = |s: RevocationSource| match s {
        RevocationSource::Ocsp => "OCSP".to_owned(),
        RevocationSource::Crl => "CRL".to_owned(),
    };
    match rev {
        RevocationStatus::Good {
            source,
            this_update,
            next_update,
        } => DiagRevocation {
            id,
            revocation_type: src(*source),
            status: "GOOD".into(),
            this_update: this_update.clone(),
            next_update: next_update.clone(),
            revocation_time: None,
            reason: None,
        },
        RevocationStatus::Revoked {
            source,
            revocation_time,
            reason,
        } => DiagRevocation {
            id,
            revocation_type: src(*source),
            status: "REVOKED".into(),
            this_update: None,
            next_update: None,
            revocation_time: Some(revocation_time.clone()),
            reason: reason.clone(),
        },
        RevocationStatus::OnHold {
            source,
            revocation_time,
        } => DiagRevocation {
            id,
            revocation_type: src(*source),
            status: "ON_HOLD".into(),
            this_update: None,
            next_update: None,
            revocation_time: Some(revocation_time.clone()),
            reason: Some("certificateHold".into()),
        },
        RevocationStatus::Unknown => DiagRevocation {
            id,
            revocation_type: "UNKNOWN".into(),
            status: "UNKNOWN".into(),
            this_update: None,
            next_update: None,
            revocation_time: None,
            reason: None,
        },
        RevocationStatus::Invalid => DiagRevocation {
            id,
            revocation_type: "UNKNOWN".into(),
            status: "INVALID".into(),
            this_update: None,
            next_update: None,
            revocation_time: None,
            reason: None,
        },
    }
}

fn poe_kind_dss_type(kind: PoeKind) -> &'static str {
    match kind {
        PoeKind::SignatureTimestamp => "SIGNATURE_TIMESTAMP",
        PoeKind::ArchiveTimestamp => "ARCHIVE_TIMESTAMP",
        PoeKind::DocumentTimestamp => "DOCUMENT_TIMESTAMP",
        PoeKind::EvidenceRecord => "EVIDENCE_RECORD_TIMESTAMP",
        PoeKind::ValidationTime => "VALIDATION_TIME",
        PoeKind::External => "EXTERNAL_TIMESTAMP",
    }
}
