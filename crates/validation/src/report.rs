//! ETSI TS 119 102-2 V1.4.1 standardized Validation Report serialization (XML and JSON).
//!
//! Exports [`EtsiSignatureValidation`] outcomes produced by [`crate::validate_signature_etsi`]
//! into schema-conformant **ETSI TS 119 102-2** XML (`http://uri.etsi.org/19102/v1.4.1#`)
//! and structured JSON without network access or private key material.

use crate::{
    chain::ChainStatus,
    etsi_engine::{EtsiSignatureValidation, PoeKind},
    revocation::{RevocationSource, RevocationStatus},
    time::format_iso8601_time,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::DigestAlgorithm;
use serde::Serialize;
use std::collections::BTreeMap;

/// ETSI TS 119 102-2 V1.4.1 XML namespace (`http://uri.etsi.org/19102/v1.4.1#`).
pub const ETSI_VALIDATION_REPORT_NS: &str = "http://uri.etsi.org/19102/v1.4.1#";

const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES_NS: &str = "http://uri.etsi.org/01903/v1.3.2#";
const SHA256_XML_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const CONSTRAINT_STATUS_APPLIED: &str = "urn:etsi:019102:constraintStatus:applied";
const OBJECT_TYPE_CERTIFICATE: &str = "urn:etsi:019102:validationObject:certificate";
const POE_TYPE_VALIDATION: &str = "urn:etsi:019102:poetype:validation";
const POE_TYPE_PROVIDED: &str = "urn:etsi:019102:poetype:provided";
const PROCESS_BASIC: &str = "urn:etsi:019102:validationprocess:Basic";
const PROCESS_LTVM: &str = "urn:etsi:019102:validationprocess:LTVM";
const PROCESS_LTA: &str = "urn:etsi:019102:validationprocess:LTA";

/// Controls ETSI TS 119 102-2 XML and JSON validation report serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportExportOptions {
    /// When `true` (default), embed Base64-encoded DER certificates in
    /// `<vr:ValidationObjectRepresentation><vr:base64>`; when `false`, emit only their
    /// SHA-256 `<vr:DigestAlgAndValue>`.
    pub include_raw_objects: bool,
    /// When `true` (default), include `<vr:ValidationConstraintsEvaluationReport>` listing
    /// each ETSI EN 319 102-1 building block (`FC`, `ISC`, `CV`, `POE`, `XCV`, `SAV`).
    pub include_building_blocks: bool,
    /// Pretty-print XML/JSON with indentation and newlines.
    pub pretty: bool,
}

impl Default for ReportExportOptions {
    fn default() -> Self {
        Self {
            include_raw_objects: true,
            include_building_blocks: true,
            pretty: true,
        }
    }
}

/// Failure to serialize an ETSI TS 119 102-2 validation report.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ReportError {
    /// ETSI TS 119 102-2 requires at least one `SignatureValidationReport` element.
    #[error("cannot export an ETSI TS 119 102-2 report with zero signatures")]
    EmptyReport,
    /// JSON serialization failed unexpectedly.
    #[error("failed to serialize validation report")]
    Serialization,
}

/// Export one or more [`EtsiSignatureValidation`] outcomes as an **ETSI TS 119 102-2 V1.4.1**
/// schema-conformant XML document (`<vr:ValidationReport xmlns:vr="http://uri.etsi.org/19102/v1.4.1#">`).
pub fn export_etsi_validation_report_xml(
    signatures: &[EtsiSignatureValidation],
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    if signatures.is_empty() {
        return Err(ReportError::EmptyReport);
    }

    // Deduplicate all referenced X.509 certificates into xs:ID-safe `C-<SHA256>` objects.
    let mut cert_objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for sig in signatures {
        for cert_der in &sig.verified_chain_der {
            let id = cert_vo_id(cert_der);
            cert_objects.entry(id).or_insert_with(|| cert_der.clone());
        }
    }

    let nl = if options.pretty { "\n" } else { "" };
    let ind = |depth: usize| -> String {
        if options.pretty {
            "  ".repeat(depth)
        } else {
            String::new()
        }
    };

    let mut xml = String::with_capacity(2048);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(nl);
    xml.push_str(&format!(
        "<vr:ValidationReport xmlns:vr=\"{ETSI_VALIDATION_REPORT_NS}\" xmlns:ds=\"{DS_NS}\" xmlns:xades=\"{XADES_NS}\">{nl}"
    ));

    for (idx, sig) in signatures.iter().enumerate() {
        let sig_id = format!("S-{}", idx + 1);
        xml.push_str(&format!("{}<vr:SignatureValidationReport>{nl}", ind(1)));

        // 1. SignatureIdentifier
        xml.push_str(&format!(
            "{}<vr:SignatureIdentifier id=\"{sig_id}\">{nl}",
            ind(2)
        ));
        xml.push_str(&format!("{}<vr:HashOnly>false</vr:HashOnly>{nl}", ind(3)));
        xml.push_str(&format!(
            "{}<vr:DocHashOnly>false</vr:DocHashOnly>{nl}",
            ind(3)
        ));
        xml.push_str(&format!("{}</vr:SignatureIdentifier>{nl}", ind(2)));

        // 2. ValidationConstraintsEvaluationReport (building blocks)
        if options.include_building_blocks && !sig.building_blocks.is_empty() {
            xml.push_str(&format!(
                "{}<vr:ValidationConstraintsEvaluationReport>{nl}",
                ind(2)
            ));
            for bb in &sig.building_blocks {
                xml.push_str(&format!("{}<vr:ValidationConstraint>{nl}", ind(3)));
                xml.push_str(&format!(
                    "{}<vr:ValidationConstraintIdentifier>urn:firmica:etsi:319102-1:bb:{}</vr:ValidationConstraintIdentifier>{nl}",
                    ind(4),
                    escape_xml(&bb.name)
                ));
                xml.push_str(&format!("{}<vr:ConstraintStatus>{nl}", ind(4)));
                xml.push_str(&format!(
                    "{}<vr:Status>{CONSTRAINT_STATUS_APPLIED}</vr:Status>{nl}",
                    ind(5)
                ));
                xml.push_str(&format!("{}</vr:ConstraintStatus>{nl}", ind(4)));
                xml.push_str(&format!("{}<vr:ValidationStatus>{nl}", ind(4)));
                xml.push_str(&format!(
                    "{}<vr:MainIndication>{}</vr:MainIndication>{nl}",
                    ind(5),
                    bb.indication.urn()
                ));
                if let Some(sub) = bb.sub_indication {
                    xml.push_str(&format!(
                        "{}<vr:SubIndication>{}</vr:SubIndication>{nl}",
                        ind(5),
                        sub.urn()
                    ));
                }
                xml.push_str(&format!("{}</vr:ValidationStatus>{nl}", ind(4)));
                xml.push_str(&format!("{}</vr:ValidationConstraint>{nl}", ind(3)));
            }
            xml.push_str(&format!(
                "{}</vr:ValidationConstraintsEvaluationReport>{nl}",
                ind(2)
            ));
        }

        // 3. ValidationTimeInfo
        let has_trusted_poe = sig
            .poes
            .iter()
            .any(|p| p.tsa_trusted && p.kind != PoeKind::ValidationTime);
        let poe_type_urn = if has_trusted_poe {
            POE_TYPE_PROVIDED
        } else {
            POE_TYPE_VALIDATION
        };
        xml.push_str(&format!("{}<vr:ValidationTimeInfo>{nl}", ind(2)));
        xml.push_str(&format!(
            "{}<vr:ValidationTime>{}</vr:ValidationTime>{nl}",
            ind(3),
            format_iso8601_time(sig.validation_time)
        ));
        xml.push_str(&format!("{}<vr:BestSignatureTime>{nl}", ind(3)));
        xml.push_str(&format!(
            "{}<vr:POETime>{}</vr:POETime>{nl}",
            ind(4),
            format_iso8601_time(sig.best_signature_time)
        ));
        xml.push_str(&format!(
            "{}<vr:TypeOfProof>{poe_type_urn}</vr:TypeOfProof>{nl}",
            ind(4)
        ));
        xml.push_str(&format!("{}</vr:BestSignatureTime>{nl}", ind(3)));
        xml.push_str(&format!("{}</vr:ValidationTimeInfo>{nl}", ind(2)));

        // 4. SignerInformation (when signing certificate is present)
        if let Some(leaf_der) = sig.verified_chain_der.first() {
            let leaf_id = cert_vo_id(leaf_der);
            xml.push_str(&format!("{}<vr:SignerInformation>{nl}", ind(2)));
            xml.push_str(&format!(
                "{}<vr:SignerCertificate VOReference=\"{leaf_id}\"/>{nl}",
                ind(3)
            ));
            xml.push_str(&format!("{}</vr:SignerInformation>{nl}", ind(2)));
        }

        // 5. SignatureQuality (ETSI TS 119 172-4 qualification URN, when applicable)
        if let Some(qual_urn) = sig.signature_qualification.urn() {
            xml.push_str(&format!("{}<vr:SignatureQuality>{nl}", ind(2)));
            xml.push_str(&format!(
                "{}<vr:SignatureQualityInformation>{qual_urn}</vr:SignatureQualityInformation>{nl}",
                ind(3)
            ));
            xml.push_str(&format!("{}</vr:SignatureQuality>{nl}", ind(2)));
        }

        // 6. SignatureValidationProcess
        let process_urn = validation_process_urn(sig);
        xml.push_str(&format!("{}<vr:SignatureValidationProcess>{nl}", ind(2)));
        xml.push_str(&format!(
            "{}<vr:SignatureValidationProcessID>{process_urn}</vr:SignatureValidationProcessID>{nl}",
            ind(3)
        ));
        xml.push_str(&format!("{}</vr:SignatureValidationProcess>{nl}", ind(2)));

        // 7. SignatureValidationStatus (mandatory in XSD)
        xml.push_str(&format!("{}<vr:SignatureValidationStatus>{nl}", ind(2)));
        xml.push_str(&format!(
            "{}<vr:MainIndication>{}</vr:MainIndication>{nl}",
            ind(3),
            sig.indication.urn()
        ));
        if let Some(sub) = sig.sub_indication {
            xml.push_str(&format!(
                "{}<vr:SubIndication>{}</vr:SubIndication>{nl}",
                ind(3),
                sub.urn()
            ));
        }

        // AssociatedValidationReportData
        let is_trusted_chain = matches!(sig.chain_status, Some(ChainStatus::Trusted { .. }));
        let trust_anchor_id = if is_trusted_chain {
            sig.verified_chain_der.last().map(|d| cert_vo_id(d))
        } else {
            None
        };

        xml.push_str(&format!(
            "{}<vr:AssociatedValidationReportData>{nl}",
            ind(3)
        ));
        if let Some(ref ta_id) = trust_anchor_id {
            xml.push_str(&format!(
                "{}<vr:TrustAnchor VOReference=\"{ta_id}\"/>{nl}",
                ind(4)
            ));
        }
        if let Some(leaf_der) = sig.verified_chain_der.first() {
            let leaf_id = cert_vo_id(leaf_der);
            xml.push_str(&format!("{}<vr:CertificateChain>{nl}", ind(4)));
            xml.push_str(&format!(
                "{}<vr:SigningCertificate VOReference=\"{leaf_id}\"/>{nl}",
                ind(5)
            ));
            if sig.verified_chain_der.len() > 1 {
                let end_idx = if trust_anchor_id.is_some() {
                    sig.verified_chain_der.len() - 1
                } else {
                    sig.verified_chain_der.len()
                };
                for inter_der in &sig.verified_chain_der[1..end_idx] {
                    let inter_id = cert_vo_id(inter_der);
                    xml.push_str(&format!(
                        "{}<vr:IntermediateCertificate VOReference=\"{inter_id}\"/>{nl}",
                        ind(5)
                    ));
                }
            }
            if let Some(ref ta_id) = trust_anchor_id {
                xml.push_str(&format!(
                    "{}<vr:TrustAnchor VOReference=\"{ta_id}\"/>{nl}",
                    ind(5)
                ));
            }
            xml.push_str(&format!("{}</vr:CertificateChain>{nl}", ind(4)));
        }

        xml.push_str(&format!(
            "{}<vr:AdditionalValidationReportData>{nl}",
            ind(4)
        ));
        write_report_data(
            &mut xml,
            &ind(5),
            &ind(6),
            nl,
            "urn:firmica:report:format",
            &sig.format_label,
        );
        write_report_data(
            &mut xml,
            &ind(5),
            &ind(6),
            nl,
            "urn:firmica:report:certificate-qualification",
            sig.certificate_qualification.label(),
        );
        write_report_data(
            &mut xml,
            &ind(5),
            &ind(6),
            nl,
            "urn:firmica:report:signature-qualification",
            sig.signature_qualification.short_code(),
        );
        for err in &sig.errors {
            write_report_data(
                &mut xml,
                &ind(5),
                &ind(6),
                nl,
                "urn:firmica:report:error",
                err,
            );
        }
        for warn in &sig.warnings {
            write_report_data(
                &mut xml,
                &ind(5),
                &ind(6),
                nl,
                "urn:firmica:report:warning",
                warn,
            );
        }
        xml.push_str(&format!(
            "{}</vr:AdditionalValidationReportData>{nl}",
            ind(4)
        ));
        xml.push_str(&format!(
            "{}</vr:AssociatedValidationReportData>{nl}",
            ind(3)
        ));
        xml.push_str(&format!("{}</vr:SignatureValidationStatus>{nl}", ind(2)));

        xml.push_str(&format!("{}</vr:SignatureValidationReport>{nl}", ind(1)));
    }

    // SignatureValidationObjects
    if !cert_objects.is_empty() {
        xml.push_str(&format!("{}<vr:SignatureValidationObjects>{nl}", ind(1)));
        for (id, der) in &cert_objects {
            xml.push_str(&format!("{}<vr:ValidationObject id=\"{id}\">{nl}", ind(2)));
            xml.push_str(&format!(
                "{}<vr:ObjectType>{OBJECT_TYPE_CERTIFICATE}</vr:ObjectType>{nl}",
                ind(3)
            ));
            xml.push_str(&format!(
                "{}<vr:ValidationObjectRepresentation>{nl}",
                ind(3)
            ));
            if options.include_raw_objects {
                xml.push_str(&format!(
                    "{}<vr:base64>{}</vr:base64>{nl}",
                    ind(4),
                    B64.encode(der)
                ));
            } else {
                let digest = B64.encode(DigestAlgorithm::Sha256.digest(der));
                xml.push_str(&format!("{}<vr:DigestAlgAndValue>{nl}", ind(4)));
                xml.push_str(&format!(
                    "{}<ds:DigestMethod Algorithm=\"{SHA256_XML_URI}\"/>{nl}",
                    ind(5)
                ));
                xml.push_str(&format!(
                    "{}<ds:DigestValue>{digest}</ds:DigestValue>{nl}",
                    ind(5)
                ));
                xml.push_str(&format!("{}</vr:DigestAlgAndValue>{nl}", ind(4)));
            }
            xml.push_str(&format!(
                "{}</vr:ValidationObjectRepresentation>{nl}",
                ind(3)
            ));
            xml.push_str(&format!("{}</vr:ValidationObject>{nl}", ind(2)));
        }
        xml.push_str(&format!("{}</vr:SignatureValidationObjects>{nl}", ind(1)));
    }

    xml.push_str("</vr:ValidationReport>");
    xml.push_str(nl);
    Ok(xml)
}

/// Export one or more [`EtsiSignatureValidation`] outcomes as structured ETSI TS 119 102-2
/// aligned JSON.
pub fn export_etsi_validation_report_json(
    signatures: &[EtsiSignatureValidation],
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    if signatures.is_empty() {
        return Err(ReportError::EmptyReport);
    }

    let mut cert_objects: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for sig in signatures {
        for cert_der in &sig.verified_chain_der {
            let id = cert_vo_id(cert_der);
            cert_objects.entry(id).or_insert_with(|| cert_der.clone());
        }
    }

    let json_sigs: Vec<JsonSignatureReport> = signatures
        .iter()
        .enumerate()
        .map(|(idx, sig)| JsonSignatureReport {
            id: format!("S-{}", idx + 1),
            format: sig.format_label.clone(),
            validation_process: validation_process_urn(sig).to_owned(),
            main_indication: sig.indication.dss_code().to_owned(),
            main_indication_urn: sig.indication.urn().to_owned(),
            sub_indication: sig.sub_indication.map(|s| s.dss_code().to_owned()),
            sub_indication_urn: sig.sub_indication.map(|s| s.urn().to_owned()),
            validation_time: format_iso8601_time(sig.validation_time),
            best_signature_time: format_iso8601_time(sig.best_signature_time),
            certificate_qualification: sig.certificate_qualification.label().to_owned(),
            signature_qualification: sig.signature_qualification.short_code().to_owned(),
            signature_qualification_urn: sig.signature_qualification.urn().map(ToOwned::to_owned),
            certificate_chain_ids: sig
                .verified_chain_der
                .iter()
                .map(|d| cert_vo_id(d))
                .collect(),
            leaf_revocation: sig.leaf_revocation.as_ref().map(JsonRevocation::from),
            poes: sig
                .poes
                .iter()
                .map(|p| JsonPoe {
                    time: format_iso8601_time(p.time),
                    kind: format!("{:?}", p.kind),
                    tsa_trusted: p.tsa_trusted,
                    tsa_qualified: p.tsa_qualified,
                })
                .collect(),
            timestamps: sig
                .timestamps
                .iter()
                .map(|t| JsonTimestamp {
                    kind: format!("{:?}", t.kind),
                    gen_time: t.gen_time.map(format_iso8601_time),
                    indication: t.indication.dss_code().to_owned(),
                    sub_indication: t.sub_indication.map(|s| s.dss_code().to_owned()),
                    tsa_qualified: t.tsa_qualified,
                })
                .collect(),
            building_blocks: if options.include_building_blocks {
                sig.building_blocks
                    .iter()
                    .map(|bb| JsonBuildingBlock {
                        name: bb.name.clone(),
                        indication: bb.indication.dss_code().to_owned(),
                        sub_indication: bb.sub_indication.map(|s| s.dss_code().to_owned()),
                        message: bb.message.clone(),
                    })
                    .collect()
            } else {
                Vec::new()
            },
            warnings: sig.warnings.clone(),
            errors: sig.errors.clone(),
        })
        .collect();

    let validation_objects: Vec<JsonValidationObject> = cert_objects
        .iter()
        .map(|(id, der)| JsonValidationObject {
            id: id.clone(),
            object_type: OBJECT_TYPE_CERTIFICATE.to_owned(),
            sha256_base64: B64.encode(DigestAlgorithm::Sha256.digest(der)),
            base64: options.include_raw_objects.then(|| B64.encode(der)),
        })
        .collect();

    let payload = JsonValidationReport {
        schema: ETSI_VALIDATION_REPORT_NS.to_owned(),
        signatures: json_sigs,
        validation_objects,
    };

    if options.pretty {
        serde_json::to_string_pretty(&payload).map_err(|_| ReportError::Serialization)
    } else {
        serde_json::to_string(&payload).map_err(|_| ReportError::Serialization)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonValidationReport {
    schema: String,
    signatures: Vec<JsonSignatureReport>,
    validation_objects: Vec<JsonValidationObject>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonSignatureReport {
    id: String,
    format: String,
    validation_process: String,
    main_indication: String,
    main_indication_urn: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication_urn: Option<String>,
    validation_time: String,
    best_signature_time: String,
    certificate_qualification: String,
    signature_qualification: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_qualification_urn: Option<String>,
    certificate_chain_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    leaf_revocation: Option<JsonRevocation>,
    poes: Vec<JsonPoe>,
    timestamps: Vec<JsonTimestamp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    building_blocks: Vec<JsonBuildingBlock>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    errors: Vec<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonRevocation {
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    this_update: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_update: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    revocation_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

impl From<&RevocationStatus> for JsonRevocation {
    fn from(status: &RevocationStatus) -> Self {
        let src_str = |s: RevocationSource| match s {
            RevocationSource::Ocsp => "OCSP".to_owned(),
            RevocationSource::Crl => "CRL".to_owned(),
        };
        match status {
            RevocationStatus::Good {
                source,
                this_update,
                next_update,
            } => Self {
                status: "GOOD".into(),
                source: Some(src_str(*source)),
                this_update: this_update.clone(),
                next_update: next_update.clone(),
                revocation_time: None,
                reason: None,
            },
            RevocationStatus::Revoked {
                source,
                revocation_time,
                reason,
            } => Self {
                status: "REVOKED".into(),
                source: Some(src_str(*source)),
                this_update: None,
                next_update: None,
                revocation_time: Some(revocation_time.clone()),
                reason: reason.clone(),
            },
            RevocationStatus::OnHold {
                source,
                revocation_time,
            } => Self {
                status: "ON_HOLD".into(),
                source: Some(src_str(*source)),
                this_update: None,
                next_update: None,
                revocation_time: Some(revocation_time.clone()),
                reason: Some("certificateHold".into()),
            },
            RevocationStatus::Unknown => Self {
                status: "UNKNOWN".into(),
                source: None,
                this_update: None,
                next_update: None,
                revocation_time: None,
                reason: None,
            },
            RevocationStatus::Invalid => Self {
                status: "INVALID".into(),
                source: None,
                this_update: None,
                next_update: None,
                revocation_time: None,
                reason: None,
            },
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonPoe {
    time: String,
    kind: String,
    tsa_trusted: bool,
    tsa_qualified: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonTimestamp {
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gen_time: Option<String>,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    tsa_qualified: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonBuildingBlock {
    name: String,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonValidationObject {
    id: String,
    object_type: String,
    sha256_base64: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    base64: Option<String>,
}

fn validation_process_urn(sig: &EtsiSignatureValidation) -> &'static str {
    let has_archive = sig.timestamps.iter().any(|t| {
        matches!(
            t.kind,
            PoeKind::ArchiveTimestamp | PoeKind::DocumentTimestamp | PoeKind::EvidenceRecord
        )
    });
    if has_archive {
        PROCESS_LTA
    } else if !sig.timestamps.is_empty() || sig.leaf_revocation.is_some() {
        PROCESS_LTVM
    } else {
        PROCESS_BASIC
    }
}

fn cert_vo_id(cert_der: &[u8]) -> String {
    let digest = DigestAlgorithm::Sha256.digest(cert_der);
    let mut out = String::with_capacity(2 + digest.len() * 2);
    out.push_str("C-");
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02X}");
    }
    out
}

fn write_report_data(
    xml: &mut String,
    indent_outer: &str,
    indent_inner: &str,
    nl: &str,
    data_type: &str,
    value: &str,
) {
    xml.push_str(&format!("{indent_outer}<vr:ReportData>{nl}"));
    xml.push_str(&format!(
        "{indent_inner}<vr:Type>{}</vr:Type>{nl}",
        escape_xml(data_type)
    ));
    xml.push_str(&format!(
        "{indent_inner}<vr:Value>{}</vr:Value>{nl}",
        escape_xml(value)
    ));
    xml.push_str(&format!("{indent_outer}</vr:ReportData>{nl}"));
}

fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c if c.is_control() && !matches!(c, '\n' | '\r' | '\t') => {}
            c => out.push(c),
        }
    }
    out
}
