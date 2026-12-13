//! XAdES-B-LT (`<xades:CertificateValues>`, `<xades:RevocationValues>`) and
//! XAdES-B-LTA (`<xades141:ArchiveTimeStamp>`) per ETSI EN 319 132-1 §5.4–§5.5.

use crate::{
    canonical::subtree_at_with_mode, ExtractedTimestamp, VerificationError, XadesError, DS, EXC,
    MAX_SIGNATURE_BYTES, XADES,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use der::{Any, Decode, Reader, SliceReader, Tag, Tagged};
use roxmltree::{Document, Node};

/// ETSI XAdES v1.4.1 namespace (`http://uri.etsi.org/01903/v1.4.1#`).
pub const XADES141: &str = "http://uri.etsi.org/01903/v1.4.1#";

const MAX_LTV_ITEMS: usize = 32;
const MAX_LTV_BYTES: usize = 8 * 1024 * 1024;

/// Validation-related DER material to embed in `<xades:UnsignedSignatureProperties>`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XadesValidationData {
    /// DER X.509 certificates for `<xades:CertificateValues>`.
    pub certificates: Vec<Vec<u8>>,
    /// DER RFC 5280 CRLs for `<xades:RevocationValues><xades:CRLValues>`.
    pub crls: Vec<Vec<u8>>,
    /// DER RFC 6960 OCSP responses for `<xades:RevocationValues><xades:OCSPValues>`.
    pub ocsps: Vec<Vec<u8>>,
}

/// Offline summary of embedded XAdES-B-LT / B-LTA validation data and archive timestamps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XadesLtvSummary {
    /// Number of `<xades:EncapsulatedX509Certificate>` entries in `<xades:CertificateValues>`.
    pub certificate_value_count: usize,
    /// Number of `<xades:EncapsulatedCRLValue>` entries in `<xades:CRLValues>`.
    pub crl_value_count: usize,
    /// Number of `<xades:EncapsulatedOCSPValue>` entries in `<xades:OCSPValues>`.
    pub ocsp_value_count: usize,
    /// Extracted `<xades141:ArchiveTimeStamp>` DER tokens paired with their canonicalized input bytes.
    pub archive_timestamps: Vec<ExtractedTimestamp>,
}

/// Upgrade a signed XAdES XML document to **XAdES-B-LT** by embedding
/// `<xades:CertificateValues>` and `<xades:RevocationValues>` inside
/// `<xades:UnsignedSignatureProperties>` of the last top-level `<ds:Signature>`.
pub fn add_validation_data(
    signed_xml: &[u8],
    data: &XadesValidationData,
) -> Result<Vec<u8>, XadesError> {
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(XadesError::InvalidPolicy);
    }
    if data.certificates.len() > MAX_LTV_ITEMS
        || data.crls.len() > MAX_LTV_ITEMS
        || data.ocsps.len() > MAX_LTV_ITEMS
    {
        return Err(XadesError::InputTooLarge);
    }
    let mut total = 0usize;
    for blob in data
        .certificates
        .iter()
        .chain(&data.crls)
        .chain(&data.ocsps)
    {
        total = total.saturating_add(blob.len());
        if blob.is_empty() || total > MAX_LTV_BYTES {
            return Err(XadesError::InputTooLarge);
        }
        validate_der_sequence(blob)?;
    }

    let mut fragment = String::new();
    if !data.certificates.is_empty() {
        fragment.push_str(&format!(
            "<xades:CertificateValues xmlns:xades=\"{XADES}\">"
        ));
        for cert in &data.certificates {
            fragment.push_str(&format!(
                "<xades:EncapsulatedX509Certificate>{}</xades:EncapsulatedX509Certificate>",
                B64.encode(cert)
            ));
        }
        fragment.push_str("</xades:CertificateValues>");
    }
    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        fragment.push_str(&format!("<xades:RevocationValues xmlns:xades=\"{XADES}\">"));
        if !data.crls.is_empty() {
            fragment.push_str("<xades:CRLValues>");
            for crl in &data.crls {
                fragment.push_str(&format!(
                    "<xades:EncapsulatedCRLValue>{}</xades:EncapsulatedCRLValue>",
                    B64.encode(crl)
                ));
            }
            fragment.push_str("</xades:CRLValues>");
        }
        if !data.ocsps.is_empty() {
            fragment.push_str("<xades:OCSPValues>");
            for ocsp in &data.ocsps {
                fragment.push_str(&format!(
                    "<xades:EncapsulatedOCSPValue>{}</xades:EncapsulatedOCSPValue>",
                    B64.encode(ocsp)
                ));
            }
            fragment.push_str("</xades:OCSPValues>");
        }
        fragment.push_str("</xades:RevocationValues>");
    }
    insert_into_unsigned_sig_props(signed_xml, &fragment)
}

/// Compute the deterministic canonicalized input bytes for an ETSI EN 319 132-1 §5.5.2.2
/// `<xades141:ArchiveTimeStamp>` covering the last top-level `<ds:Signature>` (its
/// `<ds:SignedInfo>`, `<ds:SignatureValue>`, `<ds:KeyInfo>`, `<xades:SignatureTimeStamp>`,
/// `<xades:CertificateValues>`, and `<xades:RevocationValues>`).
pub fn archive_timestamp_input(signed_xml: &[u8]) -> Result<Vec<u8>, XadesError> {
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let top_sig = last_top_level_signature(&doc).ok_or(XadesError::InvalidXml)?;
    compute_archive_input_for_sig(text, &doc, top_sig, None).map_err(|_| XadesError::InvalidXml)
}

/// Upgrade a XAdES-B-LT XML document to **XAdES-B-LTA** by embedding a DER-encoded
/// RFC 3161 `TimeStampToken` inside `<xades141:ArchiveTimeStamp>`.
pub fn add_archive_timestamp(signed_xml: &[u8], token_der: &[u8]) -> Result<Vec<u8>, XadesError> {
    if token_der.is_empty() || token_der.len() > 256 * 1024 {
        return Err(XadesError::InputTooLarge);
    }
    validate_der_sequence(token_der)?;
    let fragment = format!(
        "<xades141:ArchiveTimeStamp xmlns:xades141=\"{XADES141}\" xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades141:ArchiveTimeStamp>",
        B64.encode(token_der)
    );
    insert_into_unsigned_sig_props(signed_xml, &fragment)
}

/// Inspect embedded `<xades:CertificateValues>`, `<xades:RevocationValues>`, and
/// `<xades141:ArchiveTimeStamp>` elements offline.
pub fn inspect_ltv(signed_xml: &[u8]) -> Result<XadesLtvSummary, VerificationError> {
    if signed_xml.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(signed_xml).map_err(|_| VerificationError::Invalid)?;
    let doc = parse_xml(text).map_err(|_| VerificationError::Invalid)?;
    let mut summary = XadesLtvSummary::default();

    for sig in doc.descendants().filter(|n| {
        n.has_tag_name((DS, "Signature"))
            && !n
                .ancestors()
                .skip(1)
                .any(|a| a.has_tag_name((DS, "Signature")))
    }) {
        for node in sig.descendants().filter(Node::is_element) {
            if node.has_tag_name((XADES, "EncapsulatedX509Certificate")) {
                summary.certificate_value_count += 1;
            } else if node.has_tag_name((XADES, "EncapsulatedCRLValue")) {
                summary.crl_value_count += 1;
            } else if node.has_tag_name((XADES, "EncapsulatedOCSPValue")) {
                summary.ocsp_value_count += 1;
            } else if node.has_tag_name((XADES141, "ArchiveTimeStamp")) {
                let Some(enc) = node
                    .children()
                    .find(|c| c.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                else {
                    return Err(VerificationError::Invalid);
                };
                let b64: String = enc
                    .text()
                    .ok_or(VerificationError::Invalid)?
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let token_der = B64.decode(b64).map_err(|_| VerificationError::Invalid)?;
                let target_bytes = compute_archive_input_for_sig(text, &doc, sig, Some(node.id()))
                    .map_err(|_| VerificationError::Invalid)?;
                summary.archive_timestamps.push(ExtractedTimestamp {
                    token_der,
                    target_bytes,
                });
            }
        }
    }
    Ok(summary)
}

fn compute_archive_input_for_sig(
    text: &str,
    doc: &Document<'_>,
    sig: Node<'_, '_>,
    stop_before_archive_id: Option<roxmltree::NodeId>,
) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let append_element =
        |out: &mut Vec<u8>, ns: &str, name: &str, target: Node<'_, '_>| -> Result<(), ()> {
            let idx = doc
                .descendants()
                .filter(|n| n.has_tag_name((ns, name)))
                .position(|n| n.id() == target.id())
                .ok_or(())?;
            let c14n =
                subtree_at_with_mode(text, ns, name, idx, C14nMode::Exclusive).map_err(|_| ())?;
            out.extend_from_slice(&c14n);
            Ok(())
        };

    for (ns, name) in [(DS, "SignedInfo"), (DS, "SignatureValue"), (DS, "KeyInfo")] {
        let child = sig
            .children()
            .find(|n| n.has_tag_name((ns, name)))
            .ok_or(())?;
        append_element(&mut out, ns, name, child)?;
    }

    if let Some(usp) = sig
        .descendants()
        .find(|n| n.has_tag_name((XADES, "UnsignedSignatureProperties")))
    {
        for child in usp.children().filter(Node::is_element) {
            if Some(child.id()) == stop_before_archive_id {
                break;
            }
            if child.has_tag_name((XADES, "SignatureTimeStamp")) {
                append_element(&mut out, XADES, "SignatureTimeStamp", child)?;
            } else if child.has_tag_name((XADES, "CertificateValues")) {
                append_element(&mut out, XADES, "CertificateValues", child)?;
            } else if child.has_tag_name((XADES, "RevocationValues")) {
                append_element(&mut out, XADES, "RevocationValues", child)?;
            } else if child.has_tag_name((XADES141, "ArchiveTimeStamp"))
                && stop_before_archive_id.is_some()
            {
                append_element(&mut out, XADES141, "ArchiveTimeStamp", child)?;
            }
        }
    }
    Ok(out)
}

fn insert_into_unsigned_sig_props(signed_xml: &[u8], inner: &str) -> Result<Vec<u8>, XadesError> {
    if signed_xml.len() + inner.len() + 512 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let top_sig = last_top_level_signature(&doc).ok_or(XadesError::InvalidXml)?;
    let qualifying = top_sig
        .children()
        .filter(|n| n.has_tag_name((DS, "Object")))
        .find_map(|obj| {
            obj.children()
                .find(|n| n.has_tag_name((XADES, "QualifyingProperties")))
        })
        .ok_or(XadesError::InvalidXml)?;
    let close_offset = |node: Node<'_, '_>| -> Result<usize, XadesError> {
        let range = node.range();
        let rel = text[range.clone()]
            .rfind("</")
            .ok_or(XadesError::InvalidXml)?;
        Ok(range.start + rel)
    };
    let (insert_at, fragment) = if let Some(up) = qualifying
        .children()
        .find(|n| n.has_tag_name((XADES, "UnsignedProperties")))
    {
        if let Some(usp) = up
            .children()
            .find(|n| n.has_tag_name((XADES, "UnsignedSignatureProperties")))
        {
            (close_offset(usp)?, inner.to_owned())
        } else {
            (
                close_offset(up)?,
                format!(
                    "<xades:UnsignedSignatureProperties xmlns:xades=\"{XADES}\">{inner}</xades:UnsignedSignatureProperties>"
                ),
            )
        }
    } else {
        (
            close_offset(qualifying)?,
            format!(
                "<xades:UnsignedProperties xmlns:xades=\"{XADES}\"><xades:UnsignedSignatureProperties>{inner}</xades:UnsignedSignatureProperties></xades:UnsignedProperties>"
            ),
        )
    };
    let mut out = String::with_capacity(text.len() + fragment.len());
    out.push_str(&text[..insert_at]);
    out.push_str(&fragment);
    out.push_str(&text[insert_at..]);
    parse_xml(&out).map_err(|_| XadesError::InvalidXml)?;
    Ok(out.into_bytes())
}

fn parse_xml(text: &str) -> Result<Document<'_>, roxmltree::Error> {
    Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
}

fn last_top_level_signature<'a, 'i>(doc: &'a Document<'i>) -> Option<Node<'a, 'i>> {
    doc.descendants().rfind(|n| {
        n.has_tag_name((DS, "Signature"))
            && !n
                .ancestors()
                .skip(1)
                .any(|a| a.has_tag_name((DS, "Signature")))
    })
}

fn validate_der_sequence(bytes: &[u8]) -> Result<(), XadesError> {
    let mut reader = SliceReader::new(bytes).map_err(|_| XadesError::InvalidCertificate)?;
    let any = Any::decode(&mut reader).map_err(|_| XadesError::InvalidCertificate)?;
    if any.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(XadesError::InvalidCertificate);
    }
    Ok(())
}
