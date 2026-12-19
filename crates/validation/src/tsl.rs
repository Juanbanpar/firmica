//! Offline ETSI TS 119 612 EU eIDAS Trusted List (TSL) XML parser.
//!
//! Extracts granted trust-service CA certificates (e.g. `CA/QC` qualified
//! certificate authorities and `TSA/QTST` qualified timestamp authorities) into
//! [`TrustAnchor`]s for offline chain verification.
//!
//! Security note: this parser reads a caller-supplied local TSL XML file without
//! network access and does **not** verify the TSL's own XMLDSig signature against
//! the EU LOTL signing certificate.

use crate::chain::TrustAnchor;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::limits::MAX_CERTIFICATE_BYTES;
use roxmltree::{Document, ParsingOptions};

const MAX_TSL_BYTES: usize = 16 * 1024 * 1024;
const MAX_TSL_ANCHORS: usize = 2048;

/// ETSI TS 119 612 service type URI for Qualified Certificate Authorities (`CA/QC`).
pub const SERVICE_TYPE_CA_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC";

/// ETSI TS 119 612 service type URI for Qualified Time-Stamping Authorities (`TSA/QTST`).
pub const SERVICE_TYPE_QTST: &str = "http://uri.etsi.org/TrstSvc/Svctype/TSA/QTST";

/// ETSI TS 119 612 service status URI for currently granted (active) trust services.
pub const SERVICE_STATUS_GRANTED: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted";

/// Legacy ETSI TS 119 612 pre-eIDAS status URI still encountered in historical TSL entries.
const SERVICE_STATUS_RECOGNISED: &str =
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/recognisedatnationallevel";

/// Summary and extracted trust anchors from an ETSI TS 119 612 Trusted List XML file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustedListSummary {
    /// Two-letter scheme territory code (e.g. `"ES"`), when present.
    pub scheme_territory: Option<String>,
    /// Monotonic TSL sequence number, when present.
    pub sequence_number: Option<u64>,
    /// TSL `NextUpdate` ISO-8601 timestamp string, when present.
    pub next_update: Option<String>,
    /// Granted trust-service certificates extracted as [`TrustAnchor`]s.
    pub anchors: Vec<TrustAnchor>,
}

/// Failure to parse an ETSI TS 119 612 Trusted List XML document.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TslError {
    /// Input exceeds size bounds or contains disallowed XML constructs (e.g. DTD).
    #[error("unsupported or oversized Trusted List XML")]
    Unsupported,
    /// Input is not valid UTF-8 or does not contain a `TrustServiceStatusList` root.
    #[error("invalid Trusted List XML")]
    Invalid,
}

/// Parse an offline ETSI TS 119 612 Trusted List XML document into granted [`TrustAnchor`]s.
pub fn parse_trusted_list(xml_bytes: &[u8]) -> Result<TrustedListSummary, TslError> {
    if xml_bytes.is_empty() || xml_bytes.len() > MAX_TSL_BYTES {
        return Err(TslError::Unsupported);
    }
    let text = std::str::from_utf8(xml_bytes).map_err(|_| TslError::Invalid)?;
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            ..ParsingOptions::default()
        },
    )
    .map_err(|_| TslError::Invalid)?;

    let root = doc.root_element();
    if root.tag_name().name() != "TrustServiceStatusList" {
        return Err(TslError::Invalid);
    }

    let mut summary = TrustedListSummary::default();

    if let Some(info) = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "SchemeInformation")
    {
        summary.scheme_territory = child_text(info, "SchemeTerritory", 16);
        summary.sequence_number =
            child_text(info, "TSLSequenceNumber", 24).and_then(|s| s.parse::<u64>().ok());
        summary.next_update = info
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "NextUpdate")
            .and_then(|nu| child_text(nu, "dateTime", 64));
    }

    let Some(tsp_list) = root
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == "TrustServiceProviderList")
    else {
        return Ok(summary);
    };

    for tsp in tsp_list
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "TrustServiceProvider")
    {
        let provider_name = tsp
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "TSPInformation")
            .and_then(|info| {
                info.children()
                    .find(|n| n.is_element() && n.tag_name().name() == "TSPName")
            })
            .and_then(|name| child_text(name, "Name", 160));

        let Some(services) = tsp
            .children()
            .find(|n| n.is_element() && n.tag_name().name() == "TSPServices")
        else {
            continue;
        };

        for svc in services
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "TSPService")
        {
            let Some(svc_info) = svc
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "ServiceInformation")
            else {
                continue;
            };
            let Some(status) = child_text(svc_info, "ServiceStatus", 256) else {
                continue;
            };
            if status != SERVICE_STATUS_GRANTED && status != SERVICE_STATUS_RECOGNISED {
                continue;
            }
            let svc_type = child_text(svc_info, "ServiceTypeIdentifier", 256);
            let svc_name = svc_info
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "ServiceName")
                .and_then(|sn| child_text(sn, "Name", 160))
                .or_else(|| provider_name.clone());

            let Some(sdi) = svc_info
                .children()
                .find(|n| n.is_element() && n.tag_name().name() == "ServiceDigitalIdentity")
            else {
                continue;
            };
            for did in sdi
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "DigitalId")
            {
                let Some(cert_node) = did
                    .children()
                    .find(|n| n.is_element() && n.tag_name().name() == "X509Certificate")
                else {
                    continue;
                };
                let Some(raw_text) = cert_node.text() else {
                    continue;
                };
                let b64: String = raw_text.chars().filter(|c| !c.is_whitespace()).collect();
                let Ok(der) = B64.decode(&b64) else {
                    continue;
                };
                if der.len() > MAX_CERTIFICATE_BYTES {
                    continue;
                }
                if let Some(mut anchor) = TrustAnchor::from_der(der) {
                    anchor.label = svc_name.clone();
                    anchor.qualified_service_type = svc_type.clone();
                    if !summary
                        .anchors
                        .iter()
                        .any(|a| a.certificate_der == anchor.certificate_der)
                    {
                        summary.anchors.push(anchor);
                        if summary.anchors.len() >= MAX_TSL_ANCHORS {
                            return Ok(summary);
                        }
                    }
                }
            }
        }
    }

    Ok(summary)
}

fn child_text(
    parent: roxmltree::Node<'_, '_>,
    local_name: &str,
    max_chars: usize,
) -> Option<String> {
    let raw = parent
        .children()
        .find(|n| n.is_element() && n.tag_name().name() == local_name)?
        .text()?;
    let clean: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max_chars)
        .collect();
    (!clean.is_empty()).then_some(clean)
}
