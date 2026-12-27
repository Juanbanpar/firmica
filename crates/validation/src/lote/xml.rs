//! ETSI TS 119 602 XML binding (`specs-lote-xml`) parser.

use super::model::{
    LoTEDigitalIdentity, LoTEEntityService, LoTEError, LoTEFormat, LoTEOtherPointer,
    LoTEServiceHistoryEntry, LoTEServiceStatus, LoTEServiceType, LoTESummary, LoTETrustedEntity,
    LoTEType, MAX_LOTE_BYTES,
};
use crate::time::parse_iso8601_time;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::limits::MAX_CERTIFICATE_BYTES;
use roxmltree::{Document, Node, ParsingOptions};

/// Parse an unsigned (or enveloped-signature-carrying) ETSI TS 119 602 XML LoTE/LoLoTE document.
///
/// Rejects DTDs/entities and sets [`LoTESummary::signature_verified`] to `false`.
/// For XAdES/XMLDSig verification against scheme-operator trust anchors, use
/// [`super::parse_verified_lote`].
pub fn parse_lote_xml(xml_bytes: &[u8]) -> Result<LoTESummary, LoTEError> {
    if xml_bytes.is_empty() || xml_bytes.len() > MAX_LOTE_BYTES {
        return Err(LoTEError::InputTooLarge);
    }
    let text = std::str::from_utf8(xml_bytes).map_err(|_| LoTEError::Invalid)?;
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 500_000,
            ..Default::default()
        },
    )
    .map_err(|_| LoTEError::Invalid)?;
    parse_lote_xml_doc(&doc)
}

pub(crate) fn parse_lote_xml_doc(doc: &Document<'_>) -> Result<LoTESummary, LoTEError> {
    let root = doc.root_element();
    if !matches!(
        root.tag_name().name(),
        "ListOfTrustedEntities" | "LoTE" | "TrustedEntitiesListDocument"
    ) {
        return Err(LoTEError::Invalid);
    }

    let scheme_info = child_by_name(root, "ListAndSchemeInformation")
        .or_else(|| child_by_name(root, "SchemeInformation"))
        .ok_or(LoTEError::Invalid)?;

    let version_identifier =
        child_by_name(scheme_info, "LoTEVersionIdentifier").and_then(text_trimmed);
    let sequence_number = child_by_name(scheme_info, "LoTESequenceNumber")
        .and_then(text_trimmed)
        .and_then(|s| s.parse::<u64>().ok());
    let lote_type = child_by_name(scheme_info, "LoTEType")
        .and_then(text_trimmed)
        .map(|u| LoTEType::from_uri(&u));
    let scheme_territory = child_by_name(scheme_info, "SchemeTerritory").and_then(text_trimmed);
    let scheme_operator_name =
        child_by_name(scheme_info, "SchemeOperatorName").and_then(extract_xml_multilang_preferred);
    let scheme_name =
        child_by_name(scheme_info, "SchemeName").and_then(extract_xml_multilang_preferred);
    let issue_date_raw = child_by_name(scheme_info, "ListIssueDateTime").and_then(text_trimmed);
    let issue_time = issue_date_raw.as_deref().and_then(parse_iso8601_time);
    let next_update_raw = child_by_name(scheme_info, "NextUpdate").and_then(|n| {
        child_by_name(n, "dateTime")
            .or_else(|| child_by_name(n, "DateTime"))
            .and_then(text_trimmed)
            .or_else(|| text_trimmed(n))
    });
    let next_update_time = next_update_raw.as_deref().and_then(parse_iso8601_time);

    let scheme_information_uris = child_by_name(scheme_info, "SchemeInformationURI")
        .map(extract_xml_uris)
        .unwrap_or_default();

    let pointers_node = child_by_name(scheme_info, "PointersToOtherLoTE")
        .or_else(|| child_by_name(scheme_info, "PointersToOtherLoTEs"))
        .or_else(|| child_by_name(root, "PointersToOtherLoTE"))
        .or_else(|| child_by_name(root, "PointersToOtherLoTEs"));
    let other_pointers = pointers_node.map(parse_xml_pointers).unwrap_or_default();

    let trusted_entities = child_by_name(root, "TrustedEntitiesList")
        .map(|n| parse_xml_entities(n, scheme_territory.as_deref()))
        .unwrap_or_default();

    Ok(LoTESummary {
        format: LoTEFormat::Xml,
        version_identifier,
        sequence_number,
        lote_type,
        scheme_territory,
        scheme_operator_name,
        scheme_name,
        issue_date_raw,
        issue_time,
        next_update_raw,
        next_update_time,
        scheme_information_uris,
        trusted_entities,
        other_pointers,
        signature_verified: false,
        signer_certificate_der: None,
    })
}

fn child_by_name<'a, 'i>(node: Node<'a, 'i>, name: &str) -> Option<Node<'a, 'i>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == name)
}

fn text_trimmed(node: Node<'_, '_>) -> Option<String> {
    let t = node.text()?.trim();
    (!t.is_empty()).then(|| t.to_string())
}

fn extract_xml_multilang_preferred(parent: Node<'_, '_>) -> Option<String> {
    let mut fallback = None;
    for child in parent.children().filter(|n| n.is_element()) {
        if let Some(txt) = text_trimmed(child) {
            let is_en = child
                .attributes()
                .any(|a| a.name() == "lang" && a.value().eq_ignore_ascii_case("en"));
            if is_en {
                return Some(txt);
            }
            if fallback.is_none() {
                fallback = Some(txt);
            }
        }
    }
    fallback.or_else(|| text_trimmed(parent))
}

fn extract_xml_uris(parent: Node<'_, '_>) -> Vec<String> {
    parent
        .children()
        .filter(|n| n.is_element())
        .filter_map(text_trimmed)
        .collect()
}

fn parse_xml_pointers(parent: Node<'_, '_>) -> Vec<LoTEOtherPointer> {
    let mut out = Vec::new();
    for ptr in parent.children().filter(|n| {
        n.is_element()
            && matches!(
                n.tag_name().name(),
                "OtherLoTEPointer" | "PointerToOtherLoTE"
            )
    }) {
        let Some(location) = child_by_name(ptr, "LoTELocation").and_then(text_trimmed) else {
            continue;
        };
        let mut signing_certificates_der = Vec::new();
        for cert_node in ptr
            .descendants()
            .filter(|n| n.is_element() && n.tag_name().name() == "X509Certificate")
        {
            if let Some(b64) = text_trimmed(cert_node) {
                let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
                if let Ok(der) = B64.decode(&clean) {
                    if !der.is_empty() && der.len() <= MAX_CERTIFICATE_BYTES {
                        signing_certificates_der.push(der);
                    }
                }
            }
        }
        let scheme_territory = ptr
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "SchemeTerritory")
            .and_then(text_trimmed);
        let lote_type = ptr
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "LoTEType")
            .and_then(text_trimmed)
            .map(|u| LoTEType::from_uri(&u));
        let mime_type = ptr
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "MimeType")
            .and_then(text_trimmed);
        let scheme_operator_names = ptr
            .descendants()
            .find(|n| n.is_element() && n.tag_name().name() == "SchemeOperatorName")
            .map(extract_xml_uris)
            .unwrap_or_default();

        out.push(LoTEOtherPointer {
            location,
            scheme_territory,
            lote_type,
            mime_type,
            scheme_operator_names,
            signing_certificates_der,
        });
    }
    out
}

fn parse_xml_entities(
    parent: Node<'_, '_>,
    default_territory: Option<&str>,
) -> Vec<LoTETrustedEntity> {
    let mut out = Vec::new();
    for entity in parent
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "TrustedEntity")
    {
        let info = child_by_name(entity, "TrustedEntityInformation");
        let name = info
            .and_then(|i| child_by_name(i, "TEName"))
            .and_then(extract_xml_multilang_preferred)
            .unwrap_or_default();
        let trade_names = info
            .and_then(|i| child_by_name(i, "TETradeName"))
            .map(extract_xml_uris)
            .unwrap_or_default();
        let information_uris = info
            .and_then(|i| child_by_name(i, "TEInformationURI"))
            .map(extract_xml_uris)
            .unwrap_or_default();
        let territory = info
            .and_then(|i| child_by_name(i, "Territory"))
            .and_then(text_trimmed)
            .or_else(|| default_territory.map(str::to_string));

        let services = child_by_name(entity, "TrustedEntityServices")
            .map(parse_xml_services)
            .unwrap_or_default();
        out.push(LoTETrustedEntity {
            name,
            trade_names,
            territory,
            information_uris,
            services,
        });
    }
    out
}

fn parse_xml_services(parent: Node<'_, '_>) -> Vec<LoTEEntityService> {
    let mut out = Vec::new();
    for svc in parent.children().filter(|n| {
        n.is_element() && matches!(n.tag_name().name(), "TrustedEntityService" | "Service")
    }) {
        let info = child_by_name(svc, "ServiceInformation").unwrap_or(svc);
        let name = child_by_name(info, "ServiceName").and_then(extract_xml_multilang_preferred);
        let service_type = child_by_name(info, "ServiceTypeIdentifier")
            .and_then(text_trimmed)
            .map(|u| LoTEServiceType::from_uri(&u))
            .unwrap_or_else(|| LoTEServiceType::Other(String::new()));
        let status = child_by_name(info, "ServiceStatus")
            .and_then(text_trimmed)
            .map(|u| LoTEServiceStatus::from_uri(&u))
            .unwrap_or_else(|| LoTEServiceStatus::Unknown(String::new()));
        let status_starting_time = child_by_name(info, "StatusStartingTime")
            .and_then(text_trimmed)
            .and_then(|s| parse_iso8601_time(&s));
        let mut digital_identities = Vec::new();
        if let Some(sdi) = child_by_name(info, "ServiceDigitalIdentity")
            .or_else(|| child_by_name(info, "ServiceDigitalIdentities"))
        {
            for desc in sdi.descendants().filter(|n| n.is_element()) {
                match desc.tag_name().name() {
                    "X509Certificate" => {
                        if let Some(b64) = text_trimmed(desc) {
                            let clean: String =
                                b64.chars().filter(|c| !c.is_whitespace()).collect();
                            if let Ok(der) = B64.decode(&clean) {
                                if !der.is_empty() && der.len() <= MAX_CERTIFICATE_BYTES {
                                    digital_identities
                                        .push(LoTEDigitalIdentity::X509Certificate(der));
                                }
                            }
                        }
                    }
                    "X509SubjectName" => {
                        if let Some(dn) = text_trimmed(desc) {
                            digital_identities.push(LoTEDigitalIdentity::X509SubjectName(dn));
                        }
                    }
                    "X509SKI" => {
                        if let Some(b64) = text_trimmed(desc) {
                            let clean: String =
                                b64.chars().filter(|c| !c.is_whitespace()).collect();
                            if let Ok(raw) = B64.decode(&clean) {
                                if !raw.is_empty() && raw.len() <= 256 {
                                    digital_identities.push(LoTEDigitalIdentity::X509Ski(raw));
                                }
                            }
                        }
                    }
                    "URI" => {
                        if let Some(u) = text_trimmed(desc) {
                            digital_identities.push(LoTEDigitalIdentity::Uri(u));
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut history = Vec::new();
        if let Some(hist) = child_by_name(svc, "ServiceHistory") {
            for entry in hist.children().filter(|n| n.is_element()) {
                let h_type = child_by_name(entry, "ServiceTypeIdentifier")
                    .and_then(text_trimmed)
                    .map(|u| LoTEServiceType::from_uri(&u))
                    .unwrap_or_else(|| LoTEServiceType::Other(String::new()));
                let h_status = child_by_name(entry, "ServiceStatus")
                    .and_then(text_trimmed)
                    .map(|u| LoTEServiceStatus::from_uri(&u))
                    .unwrap_or_else(|| LoTEServiceStatus::Unknown(String::new()));
                let start_time = child_by_name(entry, "StatusStartingTime")
                    .and_then(text_trimmed)
                    .and_then(|s| parse_iso8601_time(&s));
                history.push(LoTEServiceHistoryEntry {
                    service_type: h_type,
                    status: h_status,
                    start_time,
                });
            }
        }
        out.push(LoTEEntityService {
            name,
            service_type,
            status,
            status_starting_time,
            digital_identities,
            history,
        });
    }
    out
}
