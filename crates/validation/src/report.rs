//! ETSI TS 119 102-2 V1.4.1 standardized Validation Report serialization (XML and JSON).
//!
//! Exports [`EtsiSignatureValidation`] outcomes produced by [`crate::validate_signature_etsi`],
//! as well as 0-signature documents, standalone RFC 3161 timestamps, and RFC 4998 / RFC 6283
//! Evidence Records into schema-conformant **ETSI TS 119 102-2** XML
//! (`http://uri.etsi.org/19102/v1.4.1#`) and structured JSON without network access or
//! private key material.

use crate::{
    assessment::assess_document_signing,
    chain::ChainStatus,
    etsi_engine::{
        EtsiSignatureValidation, PoeKind, ValidationIndication, ValidationSubIndication,
    },
    revocation::{RevocationSource, RevocationStatus},
    time::format_iso8601_time,
    validators::{StandaloneEvidenceRecordReport, StandaloneTimestampValidationReport},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::DigestAlgorithm;
use serde::Serialize;
use std::{collections::BTreeMap, time::SystemTime};

/// ETSI TS 119 102-2 V1.4.1 XML namespace (`http://uri.etsi.org/19102/v1.4.1#`).
pub const ETSI_VALIDATION_REPORT_NS: &str = "http://uri.etsi.org/19102/v1.4.1#";

const DS_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES_NS: &str = "http://uri.etsi.org/01903/v1.3.2#";
const SHA256_XML_URI: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const CONSTRAINT_STATUS_APPLIED: &str = "urn:etsi:019102:constraintStatus:applied";

/// ETSI TS 119 102-2 ValidationObject `ObjectType` URI for X.509 certificates.
pub const OBJECT_TYPE_CERTIFICATE: &str = "urn:etsi:019102:validationObject:certificate";
/// ETSI TS 119 102-2 ValidationObject `ObjectType` URI for RFC 5280 CRLs.
pub const OBJECT_TYPE_CRL: &str = "urn:etsi:019102:validationObject:CRL";
/// ETSI TS 119 102-2 ValidationObject `ObjectType` URI for RFC 6960 OCSP responses.
pub const OBJECT_TYPE_OCSP: &str = "urn:etsi:019102:validationObject:OCSPResponse";
/// ETSI TS 119 102-2 ValidationObject `ObjectType` URI for RFC 3161 timestamps.
pub const OBJECT_TYPE_TIMESTAMP: &str = "urn:etsi:019102:validationObject:timestamp";
/// ETSI TS 119 102-2 ValidationObject `ObjectType` URI for RFC 4998 / RFC 6283 Evidence Records.
pub const OBJECT_TYPE_EVIDENCE_RECORD: &str = "urn:etsi:019102:validationObject:evidencerecord";
/// ETSI TS 119 102-2 ValidationObject `ObjectType` URI for public keys.
pub const OBJECT_TYPE_PUBLIC_KEY: &str = "urn:etsi:019102:validationObject:publicKey";
/// ETSI TS 119 102-2 ValidationObject `ObjectType` URI for signed data objects.
pub const OBJECT_TYPE_SIGNED_DATA: &str = "urn:etsi:019102:validationObject:signedData";

const POE_TYPE_VALIDATION: &str = "urn:etsi:019102:poetype:validation";
const POE_TYPE_PROVIDED: &str = "urn:etsi:019102:poetype:provided";
const PROCESS_BASIC: &str = "urn:etsi:019102:validationprocess:Basic";
const PROCESS_LTVM: &str = "urn:etsi:019102:validationprocess:LTVM";
const PROCESS_LTA: &str = "urn:etsi:019102:validationprocess:LTA";

/// Controls ETSI TS 119 102-2 XML and JSON validation report serialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReportExportOptions {
    /// When `true` (default), embed Base64-encoded validation objects in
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

/// Optional rich validation context supplying all 6 ETSI TS 119 102-2 validation object types,
/// policy metadata, signer document digest, and standalone timestamps / evidence records.
#[derive(Clone, Debug, Default)]
pub struct ValidationReportContext {
    /// Optional document filename (used for metadata and signed-data object labeling).
    pub document_name: Option<String>,
    /// Optional SHA-256 digest of the signed document (for `<vr:SignersDocument>` and `signedData` VO).
    pub document_sha256: Option<[u8; 32]>,
    /// Optional validation policy identifier / name (for `<vr:ValidationPolicy>`).
    pub policy_identifier: Option<String>,
    /// Optional raw CRL DER blobs collected during validation.
    pub crls_der: Vec<Vec<u8>>,
    /// Optional raw OCSP response DER blobs collected during validation.
    pub ocsps_der: Vec<Vec<u8>>,
    /// Optional raw RFC 3161 timestamp DER blobs collected during validation.
    pub timestamps_der: Vec<Vec<u8>>,
    /// Optional raw Evidence Record (ASN.1 DER or XMLERS) blobs collected during validation.
    pub evidence_records_raw: Vec<Vec<u8>>,
    /// Optional raw signed data blobs (when emitting `signedData` validation objects).
    pub signed_data_blobs: Vec<Vec<u8>>,
    /// Optional raw public key SPKI DER blobs (when emitting `publicKey` validation objects).
    pub public_keys_der: Vec<Vec<u8>>,
    /// Optional standalone RFC 3161 timestamp validation reports (for 0-signature / timestamp-only reports).
    pub standalone_timestamps: Vec<StandaloneTimestampValidationReport>,
    /// Optional standalone Evidence Record validation reports (for 0-signature / ER-only reports).
    pub standalone_evidence_records: Vec<StandaloneEvidenceRecordReport>,
    /// Validation clock instant used when exporting a 0-signature document report.
    pub validation_time: Option<SystemTime>,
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

#[derive(Clone)]
struct ValidationObjectEntry {
    id: String,
    object_type: &'static str,
    bytes: Vec<u8>,
    poe_provisioning_time: Option<SystemTime>,
    poe_covered_ids: Vec<String>,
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
    export_etsi_validation_report_with_context_xml(
        signatures,
        &ValidationReportContext::default(),
        options,
    )
}

/// Export signatures, 0-signature documents, standalone timestamps, or standalone Evidence
/// Records with full ETSI TS 119 102-2 V1.4.1 `<vr:SignatureValidationObjects>` (certificates,
/// CRLs, OCSP responses, timestamps, evidence records, signed data, and public keys) as XML.
pub fn export_etsi_validation_report_with_context_xml(
    signatures: &[EtsiSignatureValidation],
    context: &ValidationReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let mut objects: BTreeMap<String, ValidationObjectEntry> = BTreeMap::new();
    let mut cert_ids_all: Vec<String> = Vec::new();

    for sig in signatures {
        for cert_der in &sig.verified_chain_der {
            let id = vo_id("C-", cert_der);
            cert_ids_all.push(id.clone());
            objects
                .entry(id.clone())
                .or_insert_with(|| ValidationObjectEntry {
                    id,
                    object_type: OBJECT_TYPE_CERTIFICATE,
                    bytes: cert_der.clone(),
                    poe_provisioning_time: None,
                    poe_covered_ids: Vec::new(),
                });
        }
    }
    for st in &context.standalone_timestamps {
        for cert_der in &st.verified_chain_der {
            let id = vo_id("C-", cert_der);
            objects
                .entry(id.clone())
                .or_insert_with(|| ValidationObjectEntry {
                    id,
                    object_type: OBJECT_TYPE_CERTIFICATE,
                    bytes: cert_der.clone(),
                    poe_provisioning_time: None,
                    poe_covered_ids: Vec::new(),
                });
        }
    }
    for crl in &context.crls_der {
        let id = vo_id("R-CRL-", crl);
        objects
            .entry(id.clone())
            .or_insert_with(|| ValidationObjectEntry {
                id,
                object_type: OBJECT_TYPE_CRL,
                bytes: crl.clone(),
                poe_provisioning_time: None,
                poe_covered_ids: Vec::new(),
            });
    }
    for ocsp in &context.ocsps_der {
        let id = vo_id("R-OCSP-", ocsp);
        objects
            .entry(id.clone())
            .or_insert_with(|| ValidationObjectEntry {
                id,
                object_type: OBJECT_TYPE_OCSP,
                bytes: ocsp.clone(),
                poe_provisioning_time: None,
                poe_covered_ids: Vec::new(),
            });
    }
    let first_poe_time = signatures
        .first()
        .map(|s| s.best_signature_time)
        .or_else(|| {
            context
                .standalone_timestamps
                .first()
                .and_then(|t| t.gen_time)
        })
        .or_else(|| {
            context
                .standalone_evidence_records
                .first()
                .and_then(|e| e.lowest_poe)
        });
    let mut first_ts_vo_id: Option<String> = None;
    for ts in &context.timestamps_der {
        let id = vo_id("T-", ts);
        if first_ts_vo_id.is_none() {
            first_ts_vo_id = Some(id.clone());
        }
        objects
            .entry(id.clone())
            .or_insert_with(|| ValidationObjectEntry {
                id,
                object_type: OBJECT_TYPE_TIMESTAMP,
                bytes: ts.clone(),
                poe_provisioning_time: first_poe_time,
                poe_covered_ids: cert_ids_all.first().cloned().into_iter().collect(),
            });
    }
    let mut first_er_vo_id: Option<String> = None;
    for er in &context.evidence_records_raw {
        let id = vo_id("ER-", er);
        if first_er_vo_id.is_none() {
            first_er_vo_id = Some(id.clone());
        }
        objects
            .entry(id.clone())
            .or_insert_with(|| ValidationObjectEntry {
                id,
                object_type: OBJECT_TYPE_EVIDENCE_RECORD,
                bytes: er.clone(),
                poe_provisioning_time: first_poe_time,
                poe_covered_ids: cert_ids_all.first().cloned().into_iter().collect(),
            });
    }
    let mut first_sd_vo_id: Option<String> = None;
    for sd in &context.signed_data_blobs {
        let id = vo_id("D-", sd);
        if first_sd_vo_id.is_none() {
            first_sd_vo_id = Some(id.clone());
        }
        objects
            .entry(id.clone())
            .or_insert_with(|| ValidationObjectEntry {
                id,
                object_type: OBJECT_TYPE_SIGNED_DATA,
                bytes: sd.clone(),
                poe_provisioning_time: None,
                poe_covered_ids: Vec::new(),
            });
    }
    for pk in &context.public_keys_der {
        let id = vo_id("PK-", pk);
        objects
            .entry(id.clone())
            .or_insert_with(|| ValidationObjectEntry {
                id,
                object_type: OBJECT_TYPE_PUBLIC_KEY,
                bytes: pk.clone(),
                poe_provisioning_time: None,
                poe_covered_ids: Vec::new(),
            });
    }

    let first_rev_vo_id = objects
        .values()
        .find(|o| o.object_type == OBJECT_TYPE_OCSP || o.object_type == OBJECT_TYPE_CRL)
        .map(|o| o.id.clone());

    let nl = if options.pretty { "\n" } else { "" };
    let ind = |depth: usize| -> String {
        if options.pretty {
            "  ".repeat(depth)
        } else {
            String::new()
        }
    };

    let mut xml = String::with_capacity(4096);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(nl);
    xml.push_str(&format!(
        "<vr:ValidationReport xmlns:vr=\"{ETSI_VALIDATION_REPORT_NS}\" xmlns:ds=\"{DS_NS}\" xmlns:xades=\"{XADES_NS}\">{nl}"
    ));

    if signatures.is_empty() {
        // 0-signature document, standalone timestamp, or standalone evidence record report.
        // Emit one XSD-compliant <vr:SignatureValidationReport> capturing the overall outcome.
        let val_time = context
            .validation_time
            .or_else(|| {
                context
                    .standalone_timestamps
                    .first()
                    .map(|t| t.validation_time)
            })
            .or_else(|| {
                context
                    .standalone_evidence_records
                    .first()
                    .map(|e| e.validation_time)
            })
            .unwrap_or_else(crate::time::current_time);

        let (main_ind, sub_ind, best_time, kind_label) =
            if let Some(ts) = context.standalone_timestamps.first() {
                (
                    ts.indication,
                    ts.sub_indication,
                    ts.gen_time.unwrap_or(val_time),
                    "StandaloneTimestamp",
                )
            } else if let Some(er) = context.standalone_evidence_records.first() {
                (
                    er.indication,
                    er.sub_indication,
                    er.lowest_poe.unwrap_or(val_time),
                    "StandaloneEvidenceRecord",
                )
            } else {
                (
                    ValidationIndication::Indeterminate,
                    Some(ValidationSubIndication::NoSigningCertificateFound),
                    val_time,
                    "UnsignedDocument",
                )
            };

        xml.push_str(&format!("{}<vr:SignatureValidationReport>{nl}", ind(1)));
        xml.push_str(&format!(
            "{}<vr:SignatureIdentifier id=\"S-0\">{nl}",
            ind(2)
        ));
        xml.push_str(&format!("{}<vr:HashOnly>false</vr:HashOnly>{nl}", ind(3)));
        xml.push_str(&format!(
            "{}<vr:DocHashOnly>false</vr:DocHashOnly>{nl}",
            ind(3)
        ));
        xml.push_str(&format!("{}</vr:SignatureIdentifier>{nl}", ind(2)));
        xml.push_str(&format!("{}<vr:ValidationTimeInfo>{nl}", ind(2)));
        xml.push_str(&format!(
            "{}<vr:ValidationTime>{}</vr:ValidationTime>{nl}",
            ind(3),
            format_iso8601_time(val_time)
        ));
        xml.push_str(&format!("{}<vr:BestSignatureTime>{nl}", ind(3)));
        xml.push_str(&format!(
            "{}<vr:POETime>{}</vr:POETime>{nl}",
            ind(4),
            format_iso8601_time(best_time)
        ));
        xml.push_str(&format!(
            "{}<vr:TypeOfProof>{POE_TYPE_VALIDATION}</vr:TypeOfProof>{nl}",
            ind(4)
        ));
        if let Some(ref poe_ref) = first_ts_vo_id.as_ref().or(first_er_vo_id.as_ref()) {
            xml.push_str(&format!(
                "{}<vr:POEObject VOReference=\"{poe_ref}\"/>{nl}",
                ind(4)
            ));
        }
        xml.push_str(&format!("{}</vr:BestSignatureTime>{nl}", ind(3)));
        xml.push_str(&format!("{}</vr:ValidationTimeInfo>{nl}", ind(2)));
        xml.push_str(&format!("{}<vr:SignatureValidationStatus>{nl}", ind(2)));
        xml.push_str(&format!(
            "{}<vr:MainIndication>{}</vr:MainIndication>{nl}",
            ind(3),
            main_ind.urn()
        ));
        if let Some(sub) = sub_ind {
            xml.push_str(&format!(
                "{}<vr:SubIndication>{}</vr:SubIndication>{nl}",
                ind(3),
                sub.urn()
            ));
        }
        xml.push_str(&format!(
            "{}<vr:AssociatedValidationReportData>{nl}",
            ind(3)
        ));
        xml.push_str(&format!(
            "{}<vr:AdditionalValidationReportData>{nl}",
            ind(4)
        ));
        write_report_data(
            &mut xml,
            &ind(5),
            &ind(6),
            nl,
            "urn:firmica:report:kind",
            kind_label,
        );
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

    for (idx, sig) in signatures.iter().enumerate() {
        let sig_id = format!("S-{}", idx + 1);
        xml.push_str(&format!("{}<vr:SignatureValidationReport>{nl}", ind(1)));

        // 1. SignatureIdentifier
        xml.push_str(&format!(
            "{}<vr:SignatureIdentifier id=\"{sig_id}\">{nl}",
            ind(2)
        ));
        if let Some(doc_sha256) = context.document_sha256 {
            xml.push_str(&format!("{}<vr:DigestAlgAndValue>{nl}", ind(3)));
            xml.push_str(&format!(
                "{}<ds:DigestMethod Algorithm=\"{SHA256_XML_URI}\"/>{nl}",
                ind(4)
            ));
            xml.push_str(&format!(
                "{}<ds:DigestValue>{}</ds:DigestValue>{nl}",
                ind(4),
                B64.encode(doc_sha256)
            ));
            xml.push_str(&format!("{}</vr:DigestAlgAndValue>{nl}", ind(3)));
        }
        xml.push_str(&format!("{}<vr:HashOnly>false</vr:HashOnly>{nl}", ind(3)));
        xml.push_str(&format!(
            "{}<vr:DocHashOnly>false</vr:DocHashOnly>{nl}",
            ind(3)
        ));
        xml.push_str(&format!("{}</vr:SignatureIdentifier>{nl}", ind(2)));

        // 2. ValidationConstraintsEvaluationReport (policy + building blocks)
        if options.include_building_blocks
            && (!sig.building_blocks.is_empty() || context.policy_identifier.is_some())
        {
            xml.push_str(&format!(
                "{}<vr:ValidationConstraintsEvaluationReport>{nl}",
                ind(2)
            ));
            if let Some(ref pol_id) = context.policy_identifier {
                xml.push_str(&format!("{}<vr:ValidationPolicy>{nl}", ind(3)));
                xml.push_str(&format!("{}<vr:ValidationPolicyIdentifier>{nl}", ind(4)));
                xml.push_str(&format!(
                    "{}<xades:Identifier>{}</xades:Identifier>{nl}",
                    ind(5),
                    escape_xml(pol_id)
                ));
                xml.push_str(&format!("{}</vr:ValidationPolicyIdentifier>{nl}", ind(4)));
                xml.push_str(&format!("{}</vr:ValidationPolicy>{nl}", ind(3)));
            }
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
        if has_trusted_poe {
            if let Some(ref poe_ref) = first_ts_vo_id.as_ref().or(first_er_vo_id.as_ref()) {
                xml.push_str(&format!(
                    "{}<vr:POEObject VOReference=\"{poe_ref}\"/>{nl}",
                    ind(4)
                ));
            }
        }
        xml.push_str(&format!("{}</vr:BestSignatureTime>{nl}", ind(3)));
        xml.push_str(&format!("{}</vr:ValidationTimeInfo>{nl}", ind(2)));

        // 4. SignersDocument (optional, when signed data digest or object is supplied)
        if let Some(ref sd_id) = first_sd_vo_id {
            xml.push_str(&format!("{}<vr:SignersDocument>{nl}", ind(2)));
            xml.push_str(&format!(
                "{}<vr:SignersDocumentRepresentation VOReference=\"{sd_id}\"/>{nl}",
                ind(3)
            ));
            xml.push_str(&format!("{}</vr:SignersDocument>{nl}", ind(2)));
        } else if let Some(doc_sha256) = context.document_sha256 {
            xml.push_str(&format!("{}<vr:SignersDocument>{nl}", ind(2)));
            xml.push_str(&format!("{}<vr:DigestAlgAndValue>{nl}", ind(3)));
            xml.push_str(&format!(
                "{}<ds:DigestMethod Algorithm=\"{SHA256_XML_URI}\"/>{nl}",
                ind(4)
            ));
            xml.push_str(&format!(
                "{}<ds:DigestValue>{}</ds:DigestValue>{nl}",
                ind(4),
                B64.encode(doc_sha256)
            ));
            xml.push_str(&format!("{}</vr:DigestAlgAndValue>{nl}", ind(3)));
            xml.push_str(&format!("{}</vr:SignersDocument>{nl}", ind(2)));
        }

        // 5. SignerInformation (when signing certificate is present)
        if let Some(leaf_der) = sig.verified_chain_der.first() {
            let leaf_id = vo_id("C-", leaf_der);
            let signer_name = assess_document_signing(leaf_der, sig.best_signature_time)
                .ok()
                .map(|a| a.subject().to_owned());
            xml.push_str(&format!(
                "{}<vr:SignerInformation Pseudonym=\"false\">{nl}",
                ind(2)
            ));
            xml.push_str(&format!(
                "{}<vr:SignerCertificate VOReference=\"{leaf_id}\"/>{nl}",
                ind(3)
            ));
            if let Some(ref name) = signer_name {
                xml.push_str(&format!(
                    "{}<vr:Signer>{}</vr:Signer>{nl}",
                    ind(3),
                    escape_xml(name)
                ));
            }
            xml.push_str(&format!("{}</vr:SignerInformation>{nl}", ind(2)));
        }

        // 6. SignatureQuality (ETSI TS 119 172-4 qualification URN, when applicable)
        if let Some(qual_urn) = sig.signature_qualification.urn() {
            xml.push_str(&format!("{}<vr:SignatureQuality>{nl}", ind(2)));
            xml.push_str(&format!(
                "{}<vr:SignatureQualityInformation>{qual_urn}</vr:SignatureQualityInformation>{nl}",
                ind(3)
            ));
            xml.push_str(&format!("{}</vr:SignatureQuality>{nl}", ind(2)));
        }

        // 7. SignatureValidationProcess
        let process_urn = validation_process_urn(sig);
        xml.push_str(&format!("{}<vr:SignatureValidationProcess>{nl}", ind(2)));
        xml.push_str(&format!(
            "{}<vr:SignatureValidationProcessID>{process_urn}</vr:SignatureValidationProcessID>{nl}",
            ind(3)
        ));
        xml.push_str(&format!("{}</vr:SignatureValidationProcess>{nl}", ind(2)));

        // 8. SignatureValidationStatus (mandatory in XSD)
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

        // AssociatedValidationReportData (strict ETSI TS 119 102-2 ValidationReportDataType sequence:
        // TrustAnchor -> CertificateChain -> RevocationStatusInformation -> CryptoInformation -> AdditionalValidationReportData)
        let is_trusted_chain = matches!(sig.chain_status, Some(ChainStatus::Trusted { .. }));
        let trust_anchor_id = if is_trusted_chain {
            sig.verified_chain_der.last().map(|d| vo_id("C-", d))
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
            let leaf_id = vo_id("C-", leaf_der);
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
                    let inter_id = vo_id("C-", inter_der);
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

            // RevocationStatusInformation (emitted when signing certificate is revoked/on-hold)
            if let Some(RevocationStatus::Revoked {
                revocation_time,
                reason,
                ..
            }) = &sig.leaf_revocation
            {
                xml.push_str(&format!("{}<vr:RevocationStatusInformation>{nl}", ind(4)));
                xml.push_str(&format!(
                    "{}<vr:ValidationObjectId VOReference=\"{leaf_id}\"/>{nl}",
                    ind(5)
                ));
                xml.push_str(&format!(
                    "{}<vr:RevocationTime>{}</vr:RevocationTime>{nl}",
                    ind(5),
                    escape_xml(revocation_time)
                ));
                if let Some(ref rev_id) = first_rev_vo_id {
                    xml.push_str(&format!(
                        "{}<vr:RevocationObject VOReference=\"{rev_id}\"/>{nl}",
                        ind(5)
                    ));
                }
                if let Some(reason_uri) = revocation_reason_uri(reason.as_deref()) {
                    xml.push_str(&format!(
                        "{}<vr:RevocationReason>{reason_uri}</vr:RevocationReason>{nl}",
                        ind(5)
                    ));
                }
                xml.push_str(&format!("{}</vr:RevocationStatusInformation>{nl}", ind(4)));
            }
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
        for poe in &sig.poes {
            write_report_data(
                &mut xml,
                &ind(5),
                &ind(6),
                nl,
                "urn:firmica:report:poe",
                &format!(
                    "{:?}@{} (trusted={}, qualified={})",
                    poe.kind,
                    format_iso8601_time(poe.time),
                    poe.tsa_trusted,
                    poe.tsa_qualified
                ),
            );
        }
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

    // Complete <vr:SignatureValidationObjects> (all 6 ETSI TS 119 102-2 object types + POEProvisioning)
    if !objects.is_empty() {
        xml.push_str(&format!("{}<vr:SignatureValidationObjects>{nl}", ind(1)));
        for entry in objects.values() {
            xml.push_str(&format!(
                "{}<vr:ValidationObject id=\"{}\">{nl}",
                ind(2),
                entry.id
            ));
            xml.push_str(&format!(
                "{}<vr:ObjectType>{}</vr:ObjectType>{nl}",
                ind(3),
                entry.object_type
            ));
            xml.push_str(&format!(
                "{}<vr:ValidationObjectRepresentation>{nl}",
                ind(3)
            ));
            if options.include_raw_objects {
                xml.push_str(&format!(
                    "{}<vr:base64>{}</vr:base64>{nl}",
                    ind(4),
                    B64.encode(&entry.bytes)
                ));
            } else {
                let digest = B64.encode(DigestAlgorithm::Sha256.digest(&entry.bytes));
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
            if let Some(poe_t) = entry.poe_provisioning_time {
                xml.push_str(&format!("{}<vr:POEProvisioning>{nl}", ind(3)));
                xml.push_str(&format!(
                    "{}<vr:POETime>{}</vr:POETime>{nl}",
                    ind(4),
                    format_iso8601_time(poe_t)
                ));
                for covered in &entry.poe_covered_ids {
                    xml.push_str(&format!(
                        "{}<vr:ValidationObject VOReference=\"{covered}\"/>{nl}",
                        ind(4)
                    ));
                }
                xml.push_str(&format!("{}</vr:POEProvisioning>{nl}", ind(3)));
            }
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
    export_etsi_validation_report_with_context_json(
        signatures,
        &ValidationReportContext::default(),
        options,
    )
}

/// Export signatures, 0-signature documents, standalone timestamps, or standalone Evidence
/// Records with full ETSI TS 119 102-2 validation objects as structured JSON.
pub fn export_etsi_validation_report_with_context_json(
    signatures: &[EtsiSignatureValidation],
    context: &ValidationReportContext,
    options: &ReportExportOptions,
) -> Result<String, ReportError> {
    let mut objects: BTreeMap<String, (&'static str, Vec<u8>)> = BTreeMap::new();
    for sig in signatures {
        for cert_der in &sig.verified_chain_der {
            objects
                .entry(vo_id("C-", cert_der))
                .or_insert((OBJECT_TYPE_CERTIFICATE, cert_der.clone()));
        }
    }
    for st in &context.standalone_timestamps {
        for cert_der in &st.verified_chain_der {
            objects
                .entry(vo_id("C-", cert_der))
                .or_insert((OBJECT_TYPE_CERTIFICATE, cert_der.clone()));
        }
    }
    for crl in &context.crls_der {
        objects
            .entry(vo_id("R-CRL-", crl))
            .or_insert((OBJECT_TYPE_CRL, crl.clone()));
    }
    for ocsp in &context.ocsps_der {
        objects
            .entry(vo_id("R-OCSP-", ocsp))
            .or_insert((OBJECT_TYPE_OCSP, ocsp.clone()));
    }
    for ts in &context.timestamps_der {
        objects
            .entry(vo_id("T-", ts))
            .or_insert((OBJECT_TYPE_TIMESTAMP, ts.clone()));
    }
    for er in &context.evidence_records_raw {
        objects
            .entry(vo_id("ER-", er))
            .or_insert((OBJECT_TYPE_EVIDENCE_RECORD, er.clone()));
    }
    for sd in &context.signed_data_blobs {
        objects
            .entry(vo_id("D-", sd))
            .or_insert((OBJECT_TYPE_SIGNED_DATA, sd.clone()));
    }
    for pk in &context.public_keys_der {
        objects
            .entry(vo_id("PK-", pk))
            .or_insert((OBJECT_TYPE_PUBLIC_KEY, pk.clone()));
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
                .map(|d| vo_id("C-", d))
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
                    timestamp_qualification: t.timestamp_qualification.short_code().to_owned(),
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

    let standalone_timestamps: Vec<JsonStandaloneTimestamp> = context
        .standalone_timestamps
        .iter()
        .enumerate()
        .map(|(i, t)| JsonStandaloneTimestamp {
            id: format!("TS-{}", i + 1),
            gen_time: t.gen_time.map(format_iso8601_time),
            indication: t.indication.dss_code().to_owned(),
            sub_indication: t.sub_indication.map(|s| s.dss_code().to_owned()),
            tsa_qualified: t.tsa_qualified,
            timestamp_qualification: t.timestamp_qualification.short_code().to_owned(),
        })
        .collect();

    let standalone_evidence_records: Vec<JsonStandaloneEvidenceRecord> = context
        .standalone_evidence_records
        .iter()
        .enumerate()
        .map(|(i, e)| JsonStandaloneEvidenceRecord {
            id: format!("ER-{}", i + 1),
            format: e.format_label.clone(),
            lowest_poe: e.lowest_poe.map(format_iso8601_time),
            indication: e.indication.dss_code().to_owned(),
            sub_indication: e.sub_indication.map(|s| s.dss_code().to_owned()),
            timestamp_count: e.timestamps.len(),
        })
        .collect();

    let validation_objects: Vec<JsonValidationObject> = objects
        .iter()
        .map(|(id, (obj_type, der))| JsonValidationObject {
            id: id.clone(),
            object_type: (*obj_type).to_owned(),
            sha256_base64: B64.encode(DigestAlgorithm::Sha256.digest(der)),
            base64: options.include_raw_objects.then(|| B64.encode(der)),
        })
        .collect();

    let payload = JsonValidationReport {
        schema: ETSI_VALIDATION_REPORT_NS.to_owned(),
        policy_identifier: context.policy_identifier.clone(),
        document_name: context.document_name.clone(),
        signatures: json_sigs,
        standalone_timestamps,
        standalone_evidence_records,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    policy_identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    document_name: Option<String>,
    signatures: Vec<JsonSignatureReport>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    standalone_timestamps: Vec<JsonStandaloneTimestamp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    standalone_evidence_records: Vec<JsonStandaloneEvidenceRecord>,
    validation_objects: Vec<JsonValidationObject>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonStandaloneTimestamp {
    id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gen_time: Option<String>,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    tsa_qualified: bool,
    timestamp_qualification: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct JsonStandaloneEvidenceRecord {
    id: String,
    format: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    lowest_poe: Option<String>,
    indication: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_indication: Option<String>,
    timestamp_count: usize,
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
    timestamp_qualification: String,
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

fn revocation_reason_uri(reason: Option<&str>) -> Option<&'static str> {
    let r = reason?.trim().to_ascii_lowercase();
    match r.as_str() {
        "unspecified" => Some("urn:etsi:019102:revocationReason:unspecified"),
        "keycompromise" => Some("urn:etsi:019102:revocationReason:keyCompromise"),
        "cacompromise" => Some("urn:etsi:019102:revocationReason:cACompromise"),
        "affiliationchanged" => Some("urn:etsi:019102:revocationReason:affiliationChanged"),
        "superseded" => Some("urn:etsi:019102:revocationReason:superseded"),
        "cessationofoperation" => Some("urn:etsi:019102:revocationReason:cessationOfOperation"),
        "certificatehold" => Some("urn:etsi:019102:revocationReason:certificateHold"),
        "removefromcrl" => Some("urn:etsi:019102:revocationReason:removeFromCRL"),
        "privilegewithdrawn" => Some("urn:etsi:019102:revocationReason:privilegeWithdrawn"),
        "aacompromise" => Some("urn:etsi:019102:revocationReason:aACompromise"),
        _ => None,
    }
}

pub(crate) fn vo_id(prefix: &str, bytes: &[u8]) -> String {
    let digest = DigestAlgorithm::Sha256.digest(bytes);
    let mut out = String::with_capacity(prefix.len() + digest.len() * 2);
    out.push_str(prefix);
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

pub(crate) fn escape_xml(input: &str) -> String {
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
