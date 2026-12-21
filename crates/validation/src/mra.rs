//! eIDAS Article 14 Mutual Recognition Agreements (`MRA`) parsing and third-country
//! trust-service equivalence translation (ETSI TS 119 612 / EU LOTL MRA schema).

use crate::{
    time::parse_iso8601_time,
    tsl::{QualificationElement, ServiceStatusInterval, TrustService},
};
use roxmltree::Node;
use std::time::SystemTime;

/// Status URI indicating an active/enacted MRA trust-service equivalence mapping.
pub const MRA_EQUIVALENCE_ENACTED: &str =
    "http://ec.europa.eu/tools/lotl/mra/equivalence-status/enacted";

/// Mapping from a third-country trust service type (+ optional ASI) to an equivalent EU
/// trust service type (+ optional ASI).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServiceTypeMapping {
    /// Third-country `ServiceTypeIdentifier` URI.
    pub third_country_service_type: String,
    /// Optional third-country `AdditionalServiceInformation` URI.
    pub third_country_asi: Option<String>,
    /// Equivalent EU `ServiceTypeIdentifier` URI (e.g. `CA/QC` or `TSA/QTST`).
    pub eu_service_type: String,
    /// Optional equivalent EU `AdditionalServiceInformation` URI (e.g. `ForeSignatures`).
    pub eu_asi: Option<String>,
}

/// Mapping from a third-country `ServiceStatus` URI to an equivalent EU `ServiceStatus` URI.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ServiceStatusMapping {
    /// Third-country `ServiceStatus` URI.
    pub third_country_status: String,
    /// Equivalent EU `ServiceStatus` URI (e.g. `granted`, `withdrawn`).
    pub eu_status: String,
}

/// Mapping from a third-country qualifier URI to an equivalent EU qualifier URI.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct QualifierMapping {
    /// Third-country qualifier URI.
    pub third_country_qualifier: String,
    /// Equivalent EU qualifier URI (e.g. `QCWithQSCD`, `QCForESig`).
    pub eu_qualifier: String,
}

/// One `<mra:TrustServiceEquivalenceInformation>` rule inside a [`MutualRecognitionAgreement`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustServiceEquivalence {
    /// Legal identifier of this equivalence rule (`TrustServiceLegalIdentifier`), if present.
    pub legal_identifier: Option<String>,
    /// Equivalence status URI (`TrustServiceEquivalenceStatus`, e.g. [`MRA_EQUIVALENCE_ENACTED`]).
    pub status: String,
    /// Inclusive starting instant of this equivalence rule (`TrustServiceEquivalenceStatusStartingTime`).
    pub starting_time: Option<SystemTime>,
    /// Service type (+ ASI) translation mappings.
    pub type_mappings: Vec<ServiceTypeMapping>,
    /// Service status translation mappings.
    pub status_mappings: Vec<ServiceStatusMapping>,
    /// Qualifier URI translation mappings.
    pub qualifier_mappings: Vec<QualifierMapping>,
}

impl TrustServiceEquivalence {
    /// Whether this equivalence rule is enacted and active at `at_time`.
    pub fn is_enacted_at(&self, at_time: SystemTime) -> bool {
        let enacted = self.status.eq_ignore_ascii_case(MRA_EQUIVALENCE_ENACTED)
            || self.status.ends_with("/enacted");
        enacted && self.starting_time.is_none_or(|start| at_time >= start)
    }
}

/// Parsed `<mra:MutualRecognitionAgreementInformation>` attached to an EU LOTL `OtherTSLPointer`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MutualRecognitionAgreement {
    /// Pointing contract / EU party identifier (`PointingContractingPartyLegislation`), if present.
    pub pointing_legislation: Option<String>,
    /// Pointed-to third-country party legislation (`PointedContractingPartyLegislation`), if present.
    pub pointed_legislation: Option<String>,
    /// Ordered list of trust-service equivalence rules.
    pub equivalences: Vec<TrustServiceEquivalence>,
}

/// Parse `<MutualRecognitionAgreementInformation>` from an `OtherTSLPointer/AdditionalInformation` node.
pub(crate) fn parse_mra_from_node(node: Node<'_, '_>) -> Option<MutualRecognitionAgreement> {
    let mra_node = node.descendants().find(|n| {
        n.is_element() && n.tag_name().name() == "MutualRecognitionAgreementInformation"
    })?;

    let mut mra = MutualRecognitionAgreement {
        pointing_legislation: child_text(mra_node, "PointingContractingPartyLegislation"),
        pointed_legislation: child_text(mra_node, "PointedContractingPartyLegislation"),
        equivalences: Vec::new(),
    };

    for eq_node in mra_node
        .descendants()
        .filter(|n| n.is_element() && n.tag_name().name() == "TrustServiceEquivalenceInformation")
    {
        let status = child_text(eq_node, "TrustServiceEquivalenceStatus").unwrap_or_default();
        let starting_time = child_text(eq_node, "TrustServiceEquivalenceStatusStartingTime")
            .and_then(|s| parse_iso8601_time(&s));
        let legal_identifier = child_text(eq_node, "TrustServiceLegalIdentifier");

        let mut eq = TrustServiceEquivalence {
            legal_identifier,
            status,
            starting_time,
            type_mappings: Vec::new(),
            status_mappings: Vec::new(),
            qualifier_mappings: Vec::new(),
        };

        // Parse ServiceTypeIdentifier + AdditionalServiceInformation pairs.
        for pair in eq_node.descendants().filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "TrustServiceTSLTypeEquivalence" | "TrustServiceTSLTypeList"
                )
        }) {
            if let Some((eu_type, eu_asi, tc_type, tc_asi)) = extract_type_pair(pair) {
                eq.type_mappings.push(ServiceTypeMapping {
                    third_country_service_type: tc_type,
                    third_country_asi: tc_asi,
                    eu_service_type: eu_type,
                    eu_asi,
                });
            }
        }
        // Also support flat <TrustServiceTSLStatusEquivalenceList> / <TrustServiceTSLStatusList>
        for pair in eq_node.descendants().filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "TrustServiceTSLStatusEquivalence" | "TrustServiceTSLStatus"
                )
        }) {
            if let (Some(eu_st), Some(tc_st)) = (
                descendant_text_in(pair, "TrustServiceStatusPointingParty", "ServiceStatus")
                    .or_else(|| child_text(pair, "PointingPartyStatus")),
                descendant_text_in(pair, "TrustServiceStatusPointedParty", "ServiceStatus")
                    .or_else(|| child_text(pair, "PointedPartyStatus")),
            ) {
                eq.status_mappings.push(ServiceStatusMapping {
                    third_country_status: tc_st,
                    eu_status: eu_st,
                });
            }
        }

        for pair in eq_node.descendants().filter(|n| {
            n.is_element()
                && matches!(
                    n.tag_name().name(),
                    "TrustServiceTSLQualificationExtensionEquivalence" | "QualifierEquivalence"
                )
        }) {
            if let (Some(eu_q), Some(tc_q)) = (
                child_text(pair, "QualifierPointingParty")
                    .or_else(|| child_attr(pair, "QualifierPointingParty", "uri")),
                child_text(pair, "QualifierPointedParty")
                    .or_else(|| child_attr(pair, "QualifierPointedParty", "uri")),
            ) {
                eq.qualifier_mappings.push(QualifierMapping {
                    third_country_qualifier: tc_q,
                    eu_qualifier: eu_q,
                });
            }
        }

        mra.equivalences.push(eq);
    }

    Some(mra)
}

/// Translate a third-country [`TrustService`] into an equivalent EU [`TrustService`]
/// according to an enacted [`MutualRecognitionAgreement`] at `at_time`.
///
/// Returns `None` if no enacted MRA equivalence rule covers `third_country_service` at `at_time`.
pub fn apply_mra_equivalence(
    mra: &MutualRecognitionAgreement,
    third_country_service: &TrustService,
    at_time: SystemTime,
) -> Option<TrustService> {
    let enacted_rules: Vec<&TrustServiceEquivalence> = mra
        .equivalences
        .iter()
        .filter(|eq| eq.is_enacted_at(at_time))
        .collect();
    if enacted_rules.is_empty() {
        return None;
    }

    let translated_current = translate_interval(&third_country_service.current, &enacted_rules)?;
    let mut translated_history = Vec::with_capacity(third_country_service.history.len());
    for hist in &third_country_service.history {
        if let Some(mapped) = translate_interval(hist, &enacted_rules) {
            translated_history.push(mapped);
        }
    }

    Some(TrustService {
        provider_name: third_country_service.provider_name.clone(),
        service_name: third_country_service.service_name.clone(),
        certificates_der: third_country_service.certificates_der.clone(),
        current: translated_current,
        history: translated_history,
        tsp_trade_name: third_country_service.tsp_trade_name.clone(),
        tsp_address: third_country_service.tsp_address.clone(),
        tsp_information_uris: third_country_service.tsp_information_uris.clone(),
        service_supply_points: third_country_service.service_supply_points.clone(),
        x509_skis: third_country_service.x509_skis.clone(),
        x509_subject_names: third_country_service.x509_subject_names.clone(),
        has_key_value_identity: third_country_service.has_key_value_identity,
    })
}

fn translate_interval(
    interval: &ServiceStatusInterval,
    rules: &[&TrustServiceEquivalence],
) -> Option<ServiceStatusInterval> {
    for rule in rules {
        let Some(type_map) = rule.type_mappings.iter().find(|m| {
            m.third_country_service_type == interval.service_type
                && m.third_country_asi.as_deref().is_none_or(|req_asi| {
                    interval
                        .additional_service_info
                        .iter()
                        .any(|a| a == req_asi)
                })
        }) else {
            continue;
        };
        let Some(status_map) = rule
            .status_mappings
            .iter()
            .find(|m| m.third_country_status == interval.status)
        else {
            continue;
        };

        let mut eu_asi = Vec::new();
        if let Some(asi) = &type_map.eu_asi {
            eu_asi.push(asi.clone());
        }
        let translated_quals: Vec<QualificationElement> = interval
            .qualifications
            .iter()
            .map(|qe| {
                let qualifiers = qe
                    .qualifiers
                    .iter()
                    .map(|q| {
                        rule.qualifier_mappings
                            .iter()
                            .find(|qm| qm.third_country_qualifier == *q)
                            .map_or_else(|| q.clone(), |qm| qm.eu_qualifier.clone())
                    })
                    .collect();
                QualificationElement {
                    qualifiers,
                    criteria: qe.criteria.clone(),
                }
            })
            .collect();

        return Some(ServiceStatusInterval {
            service_type: type_map.eu_service_type.clone(),
            status: status_map.eu_status.clone(),
            start_time: interval.start_time,
            end_time: interval.end_time,
            additional_service_info: eu_asi,
            qualifications: translated_quals,
            expired_certs_revocation_info: interval.expired_certs_revocation_info,
        });
    }
    None
}

fn extract_type_pair(
    node: Node<'_, '_>,
) -> Option<(String, Option<String>, String, Option<String>)> {
    let pointing = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "TrustServiceTSLTypePointingParty")?;
    let pointed = node
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "TrustServiceTSLTypePointedParty")?;
    let eu_type = descendant_text(pointing, "ServiceTypeIdentifier")?;
    let eu_asi = descendant_text(pointing, "URI");
    let tc_type = descendant_text(pointed, "ServiceTypeIdentifier")?;
    let tc_asi = descendant_text(pointed, "URI");
    Some((eu_type, eu_asi, tc_type, tc_asi))
}

fn child_text(parent: Node<'_, '_>, local_name: &str) -> Option<String> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == local_name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn child_attr(parent: Node<'_, '_>, local_name: &str, attr: &str) -> Option<String> {
    parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == local_name)
        .and_then(|n| n.attribute(attr))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn descendant_text(parent: Node<'_, '_>, local_name: &str) -> Option<String> {
    parent
        .descendants()
        .find(|n| n.is_element() && n.tag_name().name() == local_name)
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn descendant_text_in(parent: Node<'_, '_>, wrapper: &str, leaf: &str) -> Option<String> {
    let wrap = parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == wrapper)?;
    descendant_text(wrap, leaf)
}
