//! Offline ETSI TS 119 612 EU eIDAS Trusted List (TSL) & List of the Lists (LOTL) parser.
//!
//! Parses trust-service providers, current and historical service status intervals
//! (`ServiceHistory`), ETSI TS 119 612 `ServiceInformationExtensions`
//! (`AdditionalServiceInformation` and `Qualifications` / `CriteriaList` overrules),
//! and `PointersToOtherTSL` (for two-step EU LOTL → Member State TSL trust bootstrapping).
//!
//! Use [`crate::parse_verified_trusted_list`] whenever validating a signed EU LOTL or
//! Member State TSL against pinned signing certificates; [`parse_trusted_list`] parses
//! caller-supplied TSL XML without checking its XMLDSig signature.

use crate::{
    assessment::{CertificateAssessment, KeyUsageFlags},
    chain::TrustAnchor,
    mra::{apply_mra_equivalence, parse_mra_from_node, MutualRecognitionAgreement},
    time::parse_iso8601_time,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::limits::MAX_CERTIFICATE_BYTES;
use roxmltree::{Document, Node, ParsingOptions};
use std::{collections::BTreeMap, time::SystemTime};

pub(crate) const MAX_TSL_BYTES: usize = 16 * 1024 * 1024;
const MAX_TSL_ANCHORS: usize = 2048;
const MAX_TSL_POINTERS: usize = 256;
const MAX_TSL_SERVICES: usize = 2048;
const MAX_HISTORY_INSTANCES: usize = 128;
const MAX_CRITERIA_DEPTH: usize = 8;

/// ETSI TS 119 612 service type URI for Qualified Certificate Authorities (`CA/QC`).
pub const SERVICE_TYPE_CA_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC";

/// ETSI TS 119 612 service type URI for Qualified Time-Stamping Authorities (`TSA/QTST`).
pub const SERVICE_TYPE_QTST: &str = "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST";

/// ETSI TS 119 612 service type URI for Qualified OCSP responders (`Certstatus/OCSP/QC`).
pub const SERVICE_TYPE_OCSP_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/Certstatus/OCSP/QC";

/// ETSI TS 119 612 service type URI for Qualified CRL issuers (`Certstatus/CRL/QC`).
pub const SERVICE_TYPE_CRL_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/Certstatus/CRL/QC";

/// ETSI TS 119 612 service status URI for currently granted (active) trust services.
pub const SERVICE_STATUS_GRANTED: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted";

/// ETSI TS 119 612 service status URI for withdrawn trust services.
pub const SERVICE_STATUS_WITHDRAWN: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn";

/// Legacy ETSI TS 119 612 pre-eIDAS status URI still encountered in historical TSL entries.
pub const SERVICE_STATUS_RECOGNISED: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/recognisedatnationallevel";

/// Legacy ETSI TS 119 612 pre-eIDAS status URI for deprecated trust services.
pub const SERVICE_STATUS_DEPRECATED: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/deprecatedatnationallevel";

/// ETSI TS 119 612 TSL type URI for the European Union List of Trusted Lists (LOTL).
pub const TSL_TYPE_EU_LOTL: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";

/// ETSI TS 119 612 TSL type URI for a Member State generic Trusted List.
pub const TSL_TYPE_EU_GENERIC: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";

/// ETSI TS 119 612 `AdditionalServiceInformation` URI: qualified certificates for electronic signatures.
pub const ASI_FOR_ESIGNATURES: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures";

/// ETSI TS 119 612 `AdditionalServiceInformation` URI: qualified certificates for electronic seals.
pub const ASI_FOR_ESEALS: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSeals";

/// ETSI TS 119 612 `AdditionalServiceInformation` URI: qualified certificates for website authentication.
pub const ASI_FOR_WSA: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForWebSiteAuthentication";

/// ETSI TS 119 612 qualifier URI: certificate is qualified (overrides or confirms `QcCompliance`).
pub const QUALIFIER_QC_STATEMENT: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCStatement";

/// ETSI TS 119 612 qualifier URI: private key resides in a QSCD.
pub const QUALIFIER_QC_WITH_QSCD: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD";

/// Legacy ETSI TS 119 612 qualifier URI: private key resides in an SSCD (pre-eIDAS synonym for QSCD).
pub const QUALIFIER_QC_WITH_SSCD: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithSSCD";

/// ETSI TS 119 612 qualifier URI: private key does **not** reside in a QSCD.
pub const QUALIFIER_QC_NO_QSCD: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCNoQSCD";

/// Legacy ETSI TS 119 612 qualifier URI: private key does **not** reside in an SSCD.
pub const QUALIFIER_QC_NO_SSCD: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCNoSSCD";

/// ETSI TS 119 612 qualifier URI: qualified certificate is for electronic signatures.
pub const QUALIFIER_QC_FOR_ESIG: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESig";

/// ETSI TS 119 612 qualifier URI: qualified certificate is for electronic seals.
pub const QUALIFIER_QC_FOR_ESEAL: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForESeal";

/// ETSI TS 119 612 qualifier URI: qualified certificate is for website authentication.
pub const QUALIFIER_QC_FOR_WSA: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCForWSA";

/// ETSI TS 119 612 qualifier URI: private key resides in a QSCD managed on behalf of the signer.
pub const QUALIFIER_QC_QSCD_MANAGED_ON_BEHALF: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCQSCDManagedOnBehalf";

/// ETSI TS 119 612 qualifier URI: QSCD status is taken strictly from the certificate's QCStatement.
pub const QUALIFIER_QC_QSCD_STATUS_AS_IN_CERT: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCQSCDStatusAsInCert";

/// ETSI TS 119 612 qualifier URI: matching certificates are **not** qualified.
pub const QUALIFIER_NOT_QUALIFIED: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/NotQualified";

/// A pointer to another Trusted List (`OtherTSLPointer`), typically found in the EU LOTL.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OtherTslPointer {
    /// Target Trusted List URL (`TSLLocation`).
    pub tsl_location: String,
    /// Two-letter scheme territory code (e.g. `"ES"`), when present.
    pub scheme_territory: Option<String>,
    /// Target `TSLType` URI, when present.
    pub tsl_type: Option<String>,
    /// Target MIME type (e.g. `"application/vnd.etsi.tsl+xml"`), when present.
    pub mime_type: Option<String>,
    /// Pinned X.509 certificates authorized to sign the pointed-to Trusted List.
    pub signing_certificates: Vec<TrustAnchor>,
    /// Optional eIDAS Article 14 Mutual Recognition Agreement equivalence mappings.
    pub mra: Option<MutualRecognitionAgreement>,
}

/// Logical combination rule for an ETSI TS 119 612 `CriteriaList`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CriteriaAssert {
    /// Every criterion in the list must match (`assert="all"`).
    #[default]
    All,
    /// At least one criterion in the list must match (`assert="atLeastOne"`).
    AtLeastOne,
    /// No criterion in the list may match (`assert="none"`).
    None,
}

/// Single X.509 `KeyUsage` bit constraint inside an ETSI TS 119 612 `CriteriaList`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyUsageCriterion {
    /// ETSI XML `KeyUsageBit` name (e.g. `"digitalSignature"`, `"nonRepudiation"`).
    pub bit: String,
    /// Required boolean value of the bit.
    pub required: bool,
}

/// ETSI TS 119 612 §5.5.9.2.2 `CriteriaList` condition over leaf certificate attributes.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CriteriaList {
    /// Logical combinator (`all`, `atLeastOne`, or `none`).
    pub assert: CriteriaAssert,
    /// Key-usage sets; each set matches when all its `KeyUsageCriterion` items hold.
    pub key_usage_sets: Vec<Vec<KeyUsageCriterion>>,
    /// Policy sets; each set matches when the certificate carries every listed policy OID.
    pub policy_sets: Vec<Vec<String>>,
    /// Extended key usage sets; each set matches when the certificate carries every listed EKU OID.
    pub extended_key_usage_sets: Vec<Vec<String>>,
    /// `OtherCriteriaList/CertSubjectDNAttribute` OID sets; each set matches when the certificate's
    /// subject DN contains every listed attribute OID.
    pub cert_subject_dn_attributes: Vec<Vec<String>>,
    /// Nested child `CriteriaList` expressions.
    pub sub_criteria: Vec<CriteriaList>,
}

impl CriteriaList {
    /// Evaluate whether `cert` satisfies this ETSI TS 119 612 `CriteriaList`.
    pub fn matches_certificate(&self, cert: &CertificateAssessment) -> bool {
        let mut results = Vec::new();
        for ku_set in &self.key_usage_sets {
            let matched = cert.key_usage().is_some_and(|flags| {
                ku_set
                    .iter()
                    .all(|crit| key_usage_bit_matches(flags, &crit.bit, crit.required))
            });
            results.push(matched);
        }
        for policy_set in &self.policy_sets {
            let matched = !policy_set.is_empty()
                && policy_set
                    .iter()
                    .all(|oid| cert.policy_oids().iter().any(|p| p == oid));
            results.push(matched);
        }
        for eku_set in &self.extended_key_usage_sets {
            let matched = !eku_set.is_empty()
                && eku_set
                    .iter()
                    .all(|oid| cert.extended_key_usages().iter().any(|e| e == oid));
            results.push(matched);
        }
        for dn_attr_set in &self.cert_subject_dn_attributes {
            let matched = !dn_attr_set.is_empty()
                && dn_attr_set.iter().all(|oid| {
                    cert.subject_attributes()
                        .iter()
                        .any(|(attr_oid, _)| attr_oid == oid)
                });
            results.push(matched);
        }
        for sub in &self.sub_criteria {
            results.push(sub.matches_certificate(cert));
        }
        if results.is_empty() {
            return false;
        }
        match self.assert {
            CriteriaAssert::All => results.into_iter().all(|b| b),
            CriteriaAssert::AtLeastOne => results.into_iter().any(|b| b),
            CriteriaAssert::None => results.into_iter().all(|b| !b),
        }
    }
}

/// ETSI TS 119 612 `QualificationElement` mapping a [`CriteriaList`] to qualifier URIs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QualificationElement {
    /// Qualifier URIs applied when `criteria` matches a leaf certificate.
    pub qualifiers: Vec<String>,
    /// Selection condition over the leaf certificate.
    pub criteria: CriteriaList,
}

/// Effective trust-service status and extensions during a half-open time interval
/// `[start_time, end_time)`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServiceStatusInterval {
    /// ETSI TS 119 612 `ServiceTypeIdentifier` URI (e.g. `CA/QC`, `TSA/QTST`).
    pub service_type: String,
    /// ETSI TS 119 612 `ServiceStatus` URI (e.g. `granted`, `withdrawn`).
    pub status: String,
    /// Inclusive starting instant of this status interval (`StatusStartingTime`), when parsed.
    pub start_time: Option<SystemTime>,
    /// Exclusive ending instant of this interval (`None` for the current active status).
    pub end_time: Option<SystemTime>,
    /// `AdditionalServiceInformation` URIs (e.g. `ForeSignatures`, `ForeSeals`).
    pub additional_service_info: Vec<String>,
    /// `QualificationElement` overrules active during this interval.
    pub qualifications: Vec<QualificationElement>,
    /// Optional ETSI TS 119 612 `ExpiredCertsRevocationInfo` (ECRI) instant from which
    /// this CA continues publishing revocation status for expired certificates.
    pub expired_certs_revocation_info: Option<SystemTime>,
}

impl ServiceStatusInterval {
    /// Whether this interval grants qualified/recognized trust-service status.
    pub fn is_granted(&self) -> bool {
        self.status == SERVICE_STATUS_GRANTED || self.status == SERVICE_STATUS_RECOGNISED
    }

    /// Whether `at_time` falls within `[start_time, end_time)`.
    pub fn contains(&self, at_time: SystemTime) -> bool {
        let after_start = self.start_time.is_none_or(|start| at_time >= start);
        let before_end = self.end_time.is_none_or(|end| at_time < end);
        after_start && before_end
    }
}

/// A parsed trust service entry from an ETSI TS 119 612 Trusted List, including its
/// current status and chronological [`ServiceStatusInterval`] history.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustService {
    /// Trust Service Provider name (`TSPName`), when present.
    pub provider_name: Option<String>,
    /// Trust Service name (`ServiceName`), when present.
    pub service_name: Option<String>,
    /// DER-encoded X.509 certificates identifying this trust service.
    pub certificates_der: Vec<Vec<u8>>,
    /// Current status and extensions from `ServiceInformation`.
    pub current: ServiceStatusInterval,
    /// Historical intervals from `ServiceHistory`, sorted chronologically oldest-first.
    pub history: Vec<ServiceStatusInterval>,
    /// Multi-language `TSPTradeName` map (`lang -> name`).
    pub tsp_trade_name: BTreeMap<String, String>,
    /// Formatted TSP postal/electronic address summary, when present.
    pub tsp_address: Option<String>,
    /// `TSPInformationURI` endpoints.
    pub tsp_information_uris: Vec<String>,
    /// `ServiceSupplyPoints` URLs.
    pub service_supply_points: Vec<String>,
    /// Decoded `X509SKI` digital identities.
    pub x509_skis: Vec<Vec<u8>>,
    /// Decoded `X509SubjectName` digital identities.
    pub x509_subject_names: Vec<String>,
    /// True when the service declares a `<ds:KeyValue>` digital identity.
    pub has_key_value_identity: bool,
}

impl TrustService {
    /// Return the [`ServiceStatusInterval`] in force at `at_time`, consulting both
    /// `current` and `history`.
    pub fn interval_at(&self, at_time: SystemTime) -> Option<&ServiceStatusInterval> {
        if self.current.contains(at_time) {
            return Some(&self.current);
        }
        self.history
            .iter()
            .rev()
            .find(|interval| interval.contains(at_time))
    }

    /// Return whether `cert_der` matches any `X509Certificate` digital identity of this service.
    pub fn matches_certificate_der(&self, cert_der: &[u8]) -> bool {
        self.certificates_der
            .iter()
            .any(|der| der.as_slice() == cert_der)
    }

    /// Preferred display label (`service_name`, falling back to `provider_name`).
    pub fn display_label(&self) -> Option<&str> {
        self.service_name
            .as_deref()
            .or(self.provider_name.as_deref())
    }
}

/// Summary, pointers, full service history, and extracted trust anchors from an
/// ETSI TS 119 612 Trusted List XML document.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustedListSummary {
    /// Two-letter scheme territory code (e.g. `"ES"`, `"EU"`), when present.
    pub scheme_territory: Option<String>,
    /// Monotonic TSL sequence number, when present.
    pub sequence_number: Option<u64>,
    /// TSL `NextUpdate` ISO-8601 timestamp string, when present.
    pub next_update: Option<String>,
    /// Currently granted trust-service certificates extracted as [`TrustAnchor`]s.
    pub anchors: Vec<TrustAnchor>,
    /// TSL type URI (`TSLType`), e.g. [`TSL_TYPE_EU_LOTL`] or [`TSL_TYPE_EU_GENERIC`].
    pub tsl_type: Option<String>,
    /// Parsed `ListIssueDateTime`, when present and valid ISO-8601.
    pub list_issue_time: Option<SystemTime>,
    /// Parsed `NextUpdate` instant, when present and valid ISO-8601.
    pub next_update_time: Option<SystemTime>,
    /// `PointersToOtherTSL` entries (used by EU LOTL to delegate trust to Member State TSLs).
    pub pointers: Vec<OtherTslPointer>,
    /// All parsed `TSPService` entries (including withdrawn services with historical intervals).
    pub services: Vec<TrustService>,
    /// True only when parsed via [`crate::parse_verified_trusted_list`] and the TSL XMLDSig
    /// signature verified against a caller-supplied trusted signer certificate.
    pub signature_verified: bool,
    /// `TSLVersionIdentifier` (e.g. `5` or `6`), when present.
    pub tsl_version_identifier: Option<u32>,
    /// Multi-language `SchemeOperatorName` map (`lang -> name`).
    pub scheme_operator_name: BTreeMap<String, String>,
    /// Formatted `SchemeOperatorAddress` summary, when present.
    pub scheme_operator_address: Option<String>,
    /// Multi-language `SchemeName` map (`lang -> name`).
    pub scheme_name: BTreeMap<String, String>,
    /// `SchemeInformationURI` URLs (including EU LOTL pivot XML references).
    pub scheme_information_uris: Vec<String>,
    /// `StatusDeterminationApproach` URI, when present.
    pub status_determination_approach: Option<String>,
    /// `SchemeTypeCommunityRules` URIs.
    pub scheme_type_community_rules: Vec<String>,
    /// Multi-language `PolicyOrLegalNotice` map (`lang -> text`).
    pub policy_or_legal_notice: BTreeMap<String, String>,
    /// `HistoricalInformationPeriod` (in days), when present.
    pub historical_information_period: Option<u32>,
    /// `DistributionPoints` URLs.
    pub distribution_points: Vec<String>,
}

impl TrustedListSummary {
    /// Translate all services in this third-country Trusted List using an enacted eIDAS Art. 14
    /// [`MutualRecognitionAgreement`] at `at_time`, returning an EU-equivalent [`TrustedListSummary`].
    pub fn apply_mra(
        &self,
        mra: &MutualRecognitionAgreement,
        at_time: SystemTime,
    ) -> TrustedListSummary {
        let mut translated = self.clone();
        translated.services = self
            .services
            .iter()
            .filter_map(|svc| apply_mra_equivalence(mra, svc, at_time))
            .collect();
        translated.anchors = translated.anchors_at(at_time);
        translated
    }
    /// Locate the first [`TrustService`] matching `anchor_der`.
    pub fn find_service_for_anchor(&self, anchor_der: &[u8]) -> Option<&TrustService> {
        self.services
            .iter()
            .find(|svc| svc.matches_certificate_der(anchor_der))
    }

    /// Extract [`TrustAnchor`]s whose trust service held a granted status at `at_time`
    /// (including historical services that were later withdrawn after `at_time`).
    pub fn anchors_at(&self, at_time: SystemTime) -> Vec<TrustAnchor> {
        let mut anchors = Vec::new();
        for svc in &self.services {
            let Some(interval) = svc.interval_at(at_time) else {
                continue;
            };
            if !interval.is_granted() {
                continue;
            }
            for der in &svc.certificates_der {
                if anchors
                    .iter()
                    .any(|a: &TrustAnchor| &a.certificate_der == der)
                {
                    continue;
                }
                if let Some(mut anchor) = TrustAnchor::from_der(der.clone()) {
                    anchor.label = svc.display_label().map(ToOwned::to_owned);
                    anchor.qualified_service_type = Some(interval.service_type.clone());
                    anchors.push(anchor);
                    if anchors.len() >= MAX_TSL_ANCHORS {
                        return anchors;
                    }
                }
            }
        }
        anchors
    }

    /// Find the `OtherTslPointer` for a two-letter Member State territory code (case-insensitive).
    pub fn pointer_for_territory(&self, territory: &str) -> Option<&OtherTslPointer> {
        self.pointers.iter().find(|p| {
            p.scheme_territory
                .as_deref()
                .is_some_and(|t| t.eq_ignore_ascii_case(territory))
        })
    }
}

/// Failure to parse or verify an ETSI TS 119 612 Trusted List XML document.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TslError {
    /// Input exceeds size bounds or contains disallowed XML constructs.
    #[error("unsupported or oversized Trusted List XML")]
    Unsupported,
    /// Input is not valid UTF-8, contains a DTD, or does not contain a `TrustServiceStatusList` root.
    #[error("invalid Trusted List XML")]
    Invalid,
    /// Verified parsing was requested, but the Trusted List carries no enveloped XMLDSig signature.
    #[error("Trusted List XML is not signed")]
    Unsigned,
    /// The TSL XMLDSig signing certificate does not match any caller-supplied trusted signer.
    #[error("Trusted List signer is not trusted")]
    UntrustedSigner,
    /// The TSL XMLDSig signing certificate is outside its validity window at the verification time.
    #[error("Trusted List signing certificate is expired or not yet valid")]
    SignerExpired,
    /// The TSL XMLDSig signature or one of its reference digests failed verification.
    #[error("Trusted List XMLDSig signature verification failed")]
    InvalidSignature,
    /// The Trusted List's `NextUpdate` instant has passed at the verification time.
    #[error("Trusted List has expired past its NextUpdate")]
    Expired,
    /// The Trusted List exceeds the configured `TLFreshness` window since `ListIssueDateTime`.
    #[error("Trusted List exceeds maximum freshness age")]
    Stale,
    /// The Trusted List signing certificate was confirmed revoked.
    #[error("Trusted List signing certificate is revoked")]
    SignerRevoked,
}

/// Parse an offline ETSI TS 119 612 Trusted List XML document without verifying its
/// XMLDSig signature.
///
/// Extracts currently granted [`TrustAnchor`]s into [`TrustedListSummary::anchors`],
/// full service history into [`TrustedListSummary::services`], and LOTL pointers into
/// [`TrustedListSummary::pointers`]. [`TrustedListSummary::signature_verified`] is
/// always `false`; use [`crate::parse_verified_trusted_list`] when cryptographic
/// signature verification is required.
pub fn parse_trusted_list(xml_bytes: &[u8]) -> Result<TrustedListSummary, TslError> {
    if xml_bytes.is_empty() || xml_bytes.len() > MAX_TSL_BYTES {
        return Err(TslError::Unsupported);
    }
    let text = std::str::from_utf8(xml_bytes).map_err(|_| TslError::Invalid)?;
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 500_000,
            ..Default::default()
        },
    )
    .map_err(|_| TslError::Invalid)?;

    parse_trusted_list_doc(&doc)
}

pub(crate) fn parse_trusted_list_doc(doc: &Document<'_>) -> Result<TrustedListSummary, TslError> {
    let root = doc.root_element();
    if root.tag_name().name() != "TrustServiceStatusList" {
        return Err(TslError::Invalid);
    }

    let mut summary = TrustedListSummary::default();

    if let Some(info) = find_child(root, "SchemeInformation") {
        summary.tsl_version_identifier =
            child_text(info, "TSLVersionIdentifier", 16).and_then(|s| s.parse::<u32>().ok());
        summary.tsl_type = child_text(info, "TSLType", 256);
        summary.scheme_territory = child_text(info, "SchemeTerritory", 16);
        summary.sequence_number =
            child_text(info, "TSLSequenceNumber", 24).and_then(|s| s.parse::<u64>().ok());
        summary.list_issue_time =
            child_text(info, "ListIssueDateTime", 64).and_then(|s| parse_iso8601_time(&s));
        summary.next_update =
            find_child(info, "NextUpdate").and_then(|nu| child_text(nu, "dateTime", 64));
        summary.next_update_time = summary.next_update.as_deref().and_then(parse_iso8601_time);
        summary.scheme_operator_name = find_child(info, "SchemeOperatorName")
            .map(|n| parse_multi_lang_map(n, "Name", 256))
            .unwrap_or_default();
        summary.scheme_operator_address =
            find_child(info, "SchemeOperatorAddress").and_then(parse_address_summary);
        summary.scheme_name = find_child(info, "SchemeName")
            .map(|n| parse_multi_lang_map(n, "Name", 256))
            .unwrap_or_default();
        summary.scheme_information_uris = find_child(info, "SchemeInformationURI")
            .map(|n| collect_child_texts(n, "URI", 1024))
            .unwrap_or_default();
        summary.status_determination_approach =
            child_text(info, "StatusDeterminationApproach", 256);
        summary.scheme_type_community_rules = find_child(info, "SchemeTypeCommunityRules")
            .map(|n| collect_child_texts(n, "URI", 256))
            .unwrap_or_default();
        summary.policy_or_legal_notice = find_child(info, "PolicyOrLegalNotice")
            .map(|n| parse_multi_lang_map(n, "TSLLegalNotice", 1024))
            .unwrap_or_default();
        summary.historical_information_period =
            child_text(info, "HistoricalInformationPeriod", 16).and_then(|s| s.parse::<u32>().ok());
        summary.distribution_points = find_child(info, "DistributionPoints")
            .map(|n| collect_child_texts(n, "URI", 1024))
            .unwrap_or_default();

        if let Some(pointers_node) = find_child(info, "PointersToOtherTSL") {
            summary.pointers = parse_pointers(pointers_node);
        }
    }

    let Some(tsp_list) = find_child(root, "TrustServiceProviderList") else {
        return Ok(summary);
    };

    for tsp in tsp_list
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "TrustServiceProvider")
    {
        let tsp_info = find_child(tsp, "TSPInformation");
        let provider_name = tsp_info
            .and_then(|info| find_child(info, "TSPName"))
            .and_then(|name| child_text(name, "Name", 160));
        let tsp_trade_name = tsp_info
            .and_then(|info| find_child(info, "TSPTradeName"))
            .map(|n| parse_multi_lang_map(n, "Name", 160))
            .unwrap_or_default();
        let tsp_address = tsp_info
            .and_then(|info| find_child(info, "TSPAddress"))
            .and_then(parse_address_summary);
        let tsp_information_uris = tsp_info
            .and_then(|info| find_child(info, "TSPInformationURI"))
            .map(|n| collect_child_texts(n, "URI", 512))
            .unwrap_or_default();

        let Some(services_node) = find_child(tsp, "TSPServices") else {
            continue;
        };

        for svc_node in services_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "TSPService")
        {
            if summary.services.len() >= MAX_TSL_SERVICES {
                break;
            }
            let Some(mut service) = parse_trust_service(svc_node, provider_name.as_deref()) else {
                continue;
            };
            service.tsp_trade_name = tsp_trade_name.clone();
            service.tsp_address = tsp_address.clone();
            service.tsp_information_uris = tsp_information_uris.clone();
            if service.current.is_granted() {
                for der in &service.certificates_der {
                    if summary.anchors.len() >= MAX_TSL_ANCHORS {
                        break;
                    }
                    if summary
                        .anchors
                        .iter()
                        .any(|a| a.certificate_der.as_slice() == der.as_slice())
                    {
                        continue;
                    }
                    if let Some(mut anchor) = TrustAnchor::from_der(der.clone()) {
                        anchor.label = service.display_label().map(ToOwned::to_owned);
                        anchor.qualified_service_type = Some(service.current.service_type.clone());
                        summary.anchors.push(anchor);
                    }
                }
            }
            summary.services.push(service);
        }
    }

    Ok(summary)
}

fn parse_pointers(pointers_node: Node<'_, '_>) -> Vec<OtherTslPointer> {
    let mut pointers = Vec::new();
    for ptr in pointers_node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "OtherTSLPointer")
    {
        if pointers.len() >= MAX_TSL_POINTERS {
            break;
        }
        let Some(location) = child_text(ptr, "TSLLocation", 1024) else {
            continue;
        };
        let mut signing_certificates = Vec::new();
        if let Some(sdis) = find_child(ptr, "ServiceDigitalIdentities") {
            for sdi in sdis
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "ServiceDigitalIdentity")
            {
                for der in extract_x509_certs(sdi) {
                    if signing_certificates
                        .iter()
                        .any(|a: &TrustAnchor| a.certificate_der == der)
                    {
                        continue;
                    }
                    if let Some(anchor) = TrustAnchor::from_der(der) {
                        signing_certificates.push(anchor);
                    }
                }
            }
        }

        let mut scheme_territory = None;
        let mut tsl_type = None;
        let mut mime_type = None;
        let mut mra = None;
        if let Some(add_info) = find_child(ptr, "AdditionalInformation") {
            for other in add_info
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "OtherInformation")
            {
                if scheme_territory.is_none() {
                    scheme_territory = child_text(other, "SchemeTerritory", 16);
                }
                if tsl_type.is_none() {
                    tsl_type = child_text(other, "TSLType", 256);
                }
                if mime_type.is_none() {
                    mime_type = child_text(other, "MimeType", 128);
                }
                if mra.is_none() {
                    mra = parse_mra_from_node(other);
                }
            }
        }

        pointers.push(OtherTslPointer {
            tsl_location: location,
            scheme_territory,
            tsl_type,
            mime_type,
            signing_certificates,
            mra,
        });
    }
    pointers
}

fn parse_trust_service(
    svc_node: Node<'_, '_>,
    provider_name: Option<&str>,
) -> Option<TrustService> {
    let svc_info = find_child(svc_node, "ServiceInformation")?;
    let service_type = child_text(svc_info, "ServiceTypeIdentifier", 256)?;
    let status = child_text(svc_info, "ServiceStatus", 256)?;
    let start_time =
        child_text(svc_info, "StatusStartingTime", 64).and_then(|s| parse_iso8601_time(&s));
    let service_name =
        find_child(svc_info, "ServiceName").and_then(|sn| child_text(sn, "Name", 160));
    let sdi_node = find_child(svc_info, "ServiceDigitalIdentity");
    let mut certificates_der = sdi_node.map(extract_x509_certs).unwrap_or_default();
    let (x509_skis, x509_subject_names, has_key_value_identity) =
        sdi_node.map(extract_extra_digital_ids).unwrap_or_default();
    let service_supply_points = find_child(svc_info, "ServiceSupplyPoints")
        .map(|n| collect_child_texts(n, "ServiceSupplyPoint", 512))
        .unwrap_or_default();

    let (additional_service_info, qualifications, expired_certs_revocation_info) =
        find_child(svc_info, "ServiceInformationExtensions")
            .map(parse_service_extensions)
            .unwrap_or_default();

    let current = ServiceStatusInterval {
        service_type,
        status,
        start_time,
        end_time: None,
        additional_service_info,
        qualifications,
        expired_certs_revocation_info,
    };

    let mut history = Vec::new();
    if let Some(hist_node) = find_child(svc_node, "ServiceHistory") {
        for inst in hist_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "ServiceHistoryInstance")
            .take(MAX_HISTORY_INSTANCES)
        {
            let Some(h_type) = child_text(inst, "ServiceTypeIdentifier", 256) else {
                continue;
            };
            let Some(h_status) = child_text(inst, "ServiceStatus", 256) else {
                continue;
            };
            let h_start =
                child_text(inst, "StatusStartingTime", 64).and_then(|s| parse_iso8601_time(&s));
            if let Some(h_sdi) = find_child(inst, "ServiceDigitalIdentity") {
                for der in extract_x509_certs(h_sdi) {
                    if !certificates_der.contains(&der) {
                        certificates_der.push(der);
                    }
                }
            }
            let (h_asi, h_quals, h_ecri) = find_child(inst, "ServiceInformationExtensions")
                .map(parse_service_extensions)
                .unwrap_or_default();
            history.push(ServiceStatusInterval {
                service_type: h_type,
                status: h_status,
                start_time: h_start,
                end_time: None,
                additional_service_info: h_asi,
                qualifications: h_quals,
                expired_certs_revocation_info: h_ecri,
            });
        }
    }

    // Sort historical intervals oldest-first and wire each interval's exclusive `end_time`
    // to the next interval's `start_time` (or `current.start_time` for the most recent).
    history.sort_by_key(|interval| interval.start_time);
    for idx in 0..history.len() {
        let next_start = if idx + 1 < history.len() {
            history[idx + 1].start_time
        } else {
            current.start_time
        };
        history[idx].end_time = next_start;
    }

    Some(TrustService {
        provider_name: provider_name.map(ToOwned::to_owned),
        service_name,
        certificates_der,
        current,
        history,
        tsp_trade_name: BTreeMap::new(),
        tsp_address: None,
        tsp_information_uris: Vec::new(),
        service_supply_points,
        x509_skis,
        x509_subject_names,
        has_key_value_identity,
    })
}

fn parse_service_extensions(
    extensions_node: Node<'_, '_>,
) -> (Vec<String>, Vec<QualificationElement>, Option<SystemTime>) {
    let mut asi = Vec::new();
    let mut qualifications = Vec::new();
    let mut ecri: Option<SystemTime> = None;
    for ext in extensions_node
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Extension")
    {
        for child in ext.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "AdditionalServiceInformation" => {
                    if let Some(uri) = child_text(child, "URI", 256) {
                        if !asi.contains(&uri) {
                            asi.push(uri);
                        }
                    }
                }
                "Qualifications" => {
                    for qe in child
                        .children()
                        .filter(|n| n.is_element() && n.tag_name().name() == "QualificationElement")
                    {
                        if let Some(parsed) = parse_qualification_element(qe) {
                            qualifications.push(parsed);
                        }
                    }
                }
                "ExpiredCertsRevocationInfo" if ecri.is_none() => {
                    ecri = child.text().map(str::trim).and_then(parse_iso8601_time);
                }
                _ => {}
            }
        }
    }
    (asi, qualifications, ecri)
}

fn parse_qualification_element(qe: Node<'_, '_>) -> Option<QualificationElement> {
    let mut qualifiers = Vec::new();
    if let Some(q_node) = find_child(qe, "Qualifiers") {
        for q in q_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Qualifier")
        {
            if let Some(uri) = q.attribute("uri") {
                let clean = uri.trim();
                if !clean.is_empty() && !qualifiers.iter().any(|u| u == clean) {
                    qualifiers.push(clean.to_owned());
                }
            }
        }
    }
    let criteria_node = find_child(qe, "CriteriaList")?;
    let criteria = parse_criteria_list(criteria_node, 0)?;
    (!qualifiers.is_empty()).then_some(QualificationElement {
        qualifiers,
        criteria,
    })
}

fn parse_criteria_list(node: Node<'_, '_>, depth: usize) -> Option<CriteriaList> {
    if depth >= MAX_CRITERIA_DEPTH {
        return None;
    }
    let assert = match node.attribute("assert").unwrap_or("all") {
        "all" => CriteriaAssert::All,
        "atLeastOne" => CriteriaAssert::AtLeastOne,
        "none" => CriteriaAssert::None,
        _ => return None,
    };
    let mut list = CriteriaList {
        assert,
        ..CriteriaList::default()
    };
    for child in node.children().filter(Node::is_element) {
        match child.tag_name().name() {
            "KeyUsage" => {
                let mut set = Vec::new();
                for bit_node in child
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "KeyUsageBit")
                {
                    let Some(bit) = bit_node.attribute("name") else {
                        continue;
                    };
                    let required = match bit_node.text().map(str::trim) {
                        Some("true" | "1") => true,
                        Some("false" | "0") => false,
                        _ => continue,
                    };
                    set.push(KeyUsageCriterion {
                        bit: bit.to_owned(),
                        required,
                    });
                }
                if !set.is_empty() {
                    list.key_usage_sets.push(set);
                }
            }
            "PolicySet" => {
                let mut oids = Vec::new();
                for p in child
                    .children()
                    .filter(|n| n.is_element() && n.tag_name().name() == "PolicyIdentifier")
                {
                    if let Some(id) = child_text(p, "Identifier", 128) {
                        oids.push(strip_urn_oid(&id));
                    }
                }
                if !oids.is_empty() {
                    list.policy_sets.push(oids);
                }
            }
            "OtherCriteriaList" => {
                for other in child.children().filter(Node::is_element) {
                    if other.tag_name().name() == "ExtendedKeyUsage" {
                        let mut oids = Vec::new();
                        for kp in other
                            .children()
                            .filter(|n| n.is_element() && n.tag_name().name() == "KeyPurposeId")
                        {
                            if let Some(id) = child_text(kp, "Identifier", 128) {
                                oids.push(strip_urn_oid(&id));
                            }
                        }
                        if !oids.is_empty() {
                            list.extended_key_usage_sets.push(oids);
                        }
                    } else if other.tag_name().name() == "CertSubjectDNAttribute" {
                        let mut oids = Vec::new();
                        for attr_id in other
                            .children()
                            .filter(|n| n.is_element() && n.tag_name().name() == "AttributeOID")
                        {
                            if let Some(id) = child_text(attr_id, "Identifier", 128) {
                                oids.push(strip_urn_oid(&id));
                            }
                        }
                        if !oids.is_empty() {
                            list.cert_subject_dn_attributes.push(oids);
                        }
                    }
                }
            }
            "CriteriaList" => {
                if let Some(sub) = parse_criteria_list(child, depth + 1) {
                    list.sub_criteria.push(sub);
                }
            }
            _ => {}
        }
    }
    Some(list)
}

fn strip_urn_oid(raw: &str) -> String {
    raw.strip_prefix("urn:oid:").unwrap_or(raw).to_owned()
}

fn key_usage_bit_matches(flags: KeyUsageFlags, bit_name: &str, required: bool) -> bool {
    let actual = match bit_name {
        "digitalSignature" => flags.digital_signature,
        "nonRepudiation" | "contentCommitment" => flags.non_repudiation,
        "keyEncipherment" => flags.key_encipherment,
        "dataEncipherment" => flags.data_encipherment,
        "keyAgreement" => flags.key_agreement,
        "keyCertSign" => flags.key_cert_sign,
        "crlSign" | "cRLSign" => flags.crl_sign,
        "encipherOnly" => flags.encipher_only,
        "decipherOnly" => flags.decipher_only,
        _ => return false,
    };
    actual == required
}

fn extract_x509_certs(sdi: Node<'_, '_>) -> Vec<Vec<u8>> {
    let mut certs = Vec::new();
    for did in sdi
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "DigitalId")
    {
        for cert_node in did
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "X509Certificate")
        {
            let Some(raw_text) = cert_node.text() else {
                continue;
            };
            let b64: String = raw_text.chars().filter(|c| !c.is_whitespace()).collect();
            let Ok(der) = B64.decode(&b64) else {
                continue;
            };
            if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
                continue;
            }
            if !certs.contains(&der) {
                certs.push(der);
            }
        }
    }
    certs
}

fn extract_extra_digital_ids(sdi: Node<'_, '_>) -> (Vec<Vec<u8>>, Vec<String>, bool) {
    let mut skis = Vec::new();
    let mut subjects = Vec::new();
    let mut has_kv = false;
    for did in sdi
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "DigitalId")
    {
        for child in did.children().filter(Node::is_element) {
            match child.tag_name().name() {
                "X509SKI" => {
                    if let Some(raw) = child.text() {
                        let b64: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
                        if let Ok(bytes) = B64.decode(&b64) {
                            if !bytes.is_empty() && bytes.len() <= 256 && !skis.contains(&bytes) {
                                skis.push(bytes);
                            }
                        }
                    }
                }
                "X509SubjectName" => {
                    if let Some(raw) = child.text() {
                        let clean: String = raw
                            .trim()
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(256)
                            .collect();
                        if !clean.is_empty() && !subjects.contains(&clean) {
                            subjects.push(clean);
                        }
                    }
                }
                "KeyValue" => {
                    has_kv = true;
                }
                _ => {}
            }
        }
    }
    (skis, subjects, has_kv)
}

fn parse_multi_lang_map(
    parent: Node<'_, '_>,
    child_name: &str,
    max_chars: usize,
) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for child in parent
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == child_name)
    {
        let lang = child
            .attribute(("http://www.w3.org/XML/1998/namespace", "lang"))
            .or_else(|| child.attribute("lang"))
            .unwrap_or("und")
            .trim()
            .to_owned();
        if let Some(raw) = child.text() {
            let clean: String = raw
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(max_chars)
                .collect();
            if !clean.is_empty() {
                map.entry(lang).or_insert(clean);
            }
        }
    }
    map
}

fn collect_child_texts(parent: Node<'_, '_>, child_name: &str, max_chars: usize) -> Vec<String> {
    let mut out = Vec::new();
    for child in parent
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == child_name)
    {
        if let Some(raw) = child.text() {
            let clean: String = raw
                .trim()
                .chars()
                .filter(|c| !c.is_control())
                .take(max_chars)
                .collect();
            if !clean.is_empty() && !out.contains(&clean) {
                out.push(clean);
            }
        }
    }
    out
}

fn parse_address_summary(addr_node: Node<'_, '_>) -> Option<String> {
    let mut parts = Vec::new();
    if let Some(postal) = find_child(addr_node, "PostalAddresses") {
        if let Some(first) = find_child(postal, "PostalAddress") {
            for field in ["StreetAddress", "Locality", "PostalCode", "CountryName"] {
                if let Some(v) = child_text(first, field, 128) {
                    parts.push(v);
                }
            }
        }
    }
    if parts.is_empty() {
        if let Some(elec) = find_child(addr_node, "ElectronicAddress") {
            if let Some(uri) = child_text(elec, "URI", 256) {
                parts.push(uri);
            }
        }
    }
    (!parts.is_empty()).then(|| parts.join(", "))
}

fn find_child<'a, 'i>(parent: Node<'a, 'i>, local_name: &str) -> Option<Node<'a, 'i>> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == local_name)
}

fn child_text(parent: Node<'_, '_>, local_name: &str, max_chars: usize) -> Option<String> {
    let raw = find_child(parent, local_name)?.text()?;
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    (!clean.is_empty()).then_some(clean)
}
