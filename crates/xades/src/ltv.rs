//! XAdES-B-LT (`<xades:CertificateValues>`, `<xades:RevocationValues>`) and
//! XAdES-B-LTA (`<xades141:ArchiveTimeStamp>`) per ETSI EN 319 132-1 §5.4–§5.5.

use crate::{
    canonical::{document_with_mode, subtree_at_with_mode},
    ExtractedTimestamp, VerificationError, XadesError, BASE64, C14N_10, C14N_11, DS, ENVELOPED,
    EXC, MAX_SIGNATURE_BYTES, XADES, XPATH_FILTER2,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use der::{Any, Decode, Reader, SliceReader, Tag, Tagged};
use roxmltree::{Document, Node};
use std::collections::BTreeMap;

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
/// `<xades141:ArchiveTimeStamp>` (using Exclusive C14N, matching [`add_archive_timestamp`])
/// over the last top-level `<ds:Signature>`:
/// 1. Processed octets of every `<ds:Reference>` in `<ds:SignedInfo>` in order of appearance
/// 2. Canonicalized `<ds:SignedInfo>`, `<ds:SignatureValue>`, and `<ds:KeyInfo>` (if present)
/// 3. Canonicalized preceding children of `<xades:UnsignedSignatureProperties>` in order
/// 4. Canonicalized `<ds:Object>` children of `<ds:Signature>` excluding `<xades:QualifyingProperties>`
pub fn archive_timestamp_input(signed_xml: &[u8]) -> Result<Vec<u8>, XadesError> {
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let top_sig = last_top_level_signature(&doc).ok_or(XadesError::InvalidXml)?;
    compute_archive_input_for_sig(text, &doc, top_sig, C14nMode::Exclusive, None)
        .map_err(|_| XadesError::InvalidXml)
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
/// `<xades141:ArchiveTimeStamp>` elements offline per ETSI EN 319 132-1 §5.4–§5.5.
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
                let c14n_mode = match node
                    .children()
                    .find(|c| c.has_tag_name((DS, "CanonicalizationMethod")))
                {
                    Some(cm) => cm
                        .attribute("Algorithm")
                        .and_then(parse_c14n_mode)
                        .ok_or(VerificationError::Unsupported)?,
                    // ETSI EN 319 132-1 §4.5: default canonicalization is Inclusive C14N 1.0 when omitted.
                    None => C14nMode::Inclusive,
                };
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
                let target_bytes =
                    compute_archive_input_for_sig(text, &doc, sig, c14n_mode, Some(node.id()))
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

/// Extract embedded DER certificates (including `<ds:KeyInfo>` and `<xades:CertificateValues>`),
/// CRLs, OCSP responses, and `<xades141:ArchiveTimeStamp>` tokens from a signed XAdES XML document.
pub fn extract_validation_data(
    signed_xml: &[u8],
) -> Result<(XadesValidationData, Vec<ExtractedTimestamp>), VerificationError> {
    if signed_xml.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let text = std::str::from_utf8(signed_xml).map_err(|_| VerificationError::Invalid)?;
    let doc = parse_xml(text).map_err(|_| VerificationError::Invalid)?;
    let mut data = XadesValidationData::default();
    let mut archive_timestamps = Vec::new();

    let decode_node = |node: Node<'_, '_>| -> Option<Vec<u8>> {
        let b64: String = node
            .text()?
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let bytes = B64.decode(b64).ok()?;
        (!bytes.is_empty()).then_some(bytes)
    };

    for sig in doc.descendants().filter(|n| {
        n.has_tag_name((DS, "Signature"))
            && !n
                .ancestors()
                .skip(1)
                .any(|a| a.has_tag_name((DS, "Signature")))
    }) {
        for node in sig.descendants().filter(Node::is_element) {
            if node.has_tag_name((XADES, "EncapsulatedX509Certificate"))
                || node.has_tag_name((DS, "X509Certificate"))
            {
                if let Some(der) = decode_node(node) {
                    if !data.certificates.contains(&der) {
                        data.certificates.push(der);
                    }
                }
            } else if node.has_tag_name((XADES, "EncapsulatedCRLValue")) {
                if let Some(der) = decode_node(node) {
                    if !data.crls.contains(&der) {
                        data.crls.push(der);
                    }
                }
            } else if node.has_tag_name((XADES, "EncapsulatedOCSPValue")) {
                if let Some(der) = decode_node(node) {
                    if !data.ocsps.contains(&der) {
                        data.ocsps.push(der);
                    }
                }
            } else if node.has_tag_name((XADES141, "ArchiveTimeStamp")) {
                let c14n_mode = match node
                    .children()
                    .find(|c| c.has_tag_name((DS, "CanonicalizationMethod")))
                {
                    Some(cm) => cm
                        .attribute("Algorithm")
                        .and_then(parse_c14n_mode)
                        .ok_or(VerificationError::Unsupported)?,
                    None => C14nMode::Inclusive,
                };
                let Some(enc) = node
                    .children()
                    .find(|c| c.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                else {
                    return Err(VerificationError::Invalid);
                };
                let token_der = decode_node(enc).ok_or(VerificationError::Invalid)?;
                let target_bytes =
                    compute_archive_input_for_sig(text, &doc, sig, c14n_mode, Some(node.id()))
                        .map_err(|_| VerificationError::Invalid)?;
                archive_timestamps.push(ExtractedTimestamp {
                    token_der,
                    target_bytes,
                });
            }
        }
    }
    Ok((data, archive_timestamps))
}

/// ETSI EN 319 132-1 §5.5.2.2 `ArchiveTimeStamp` message-imprint octet stream construction.
fn compute_archive_input_for_sig(
    text: &str,
    doc: &Document<'_>,
    sig: Node<'_, '_>,
    c14n_mode: C14nMode,
    stop_before_archive_id: Option<roxmltree::NodeId>,
) -> Result<Vec<u8>, ()> {
    let parts =
        collect_signature_components_for_sig(text, doc, sig, c14n_mode, stop_before_archive_id)?;
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total);
    for part in parts {
        out.extend_from_slice(&part);
    }
    Ok(out)
}

/// Collect the individual ordered component octet streams of a `<ds:Signature>` used by both
/// ETSI EN 319 132-1 §5.5.2.2 (`ArchiveTimeStamp`) and ETSI TS 119 132-3 §5.2.3.1
/// (`SealingEvidenceRecords`).
pub(crate) fn collect_signature_components_for_sig(
    text: &str,
    doc: &Document<'_>,
    sig: Node<'_, '_>,
    c14n_mode: C14nMode,
    stop_before_unsigned_prop_id: Option<roxmltree::NodeId>,
) -> Result<Vec<Vec<u8>>, ()> {
    let mut ids: BTreeMap<&str, Node<'_, '_>> = BTreeMap::new();
    let mut top_level_sig_ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        for attr in node.attributes() {
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(());
            }
        }
        if node.has_tag_name((DS, "Signature"))
            && !node
                .ancestors()
                .skip(1)
                .any(|a| a.has_tag_name((DS, "Signature")))
        {
            top_level_sig_ranges.push(node.range());
        }
    }
    top_level_sig_ranges.sort_by_key(|r| r.start);

    let mut parts: Vec<Vec<u8>> = Vec::new();
    let append_element =
        |out: &mut Vec<u8>, target: Node<'_, '_>, mode: C14nMode| -> Result<(), ()> {
            let ns = target.tag_name().namespace().unwrap_or("");
            let name = target.tag_name().name();
            let idx = doc
                .descendants()
                .filter(|n| {
                    n.is_element()
                        && n.tag_name().namespace().unwrap_or("") == ns
                        && n.tag_name().name() == name
                })
                .position(|n| n.id() == target.id())
                .ok_or(())?;
            let c14n = subtree_at_with_mode(text, ns, name, idx, mode).map_err(|_| ())?;
            out.extend_from_slice(&c14n);
            Ok(())
        };

    // 1. All <ds:Reference> elements in order of appearance within <ds:SignedInfo>
    //    (ETSI EN 319 132-1 §5.5.2.2 step 2 / TS 119 132-3 §5.2.3.1 step 1).
    let signed_info = sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignedInfo")))
        .ok_or(())?;
    for reference in signed_info
        .children()
        .filter(|n| n.has_tag_name((DS, "Reference")))
    {
        let mut buf = Vec::new();
        append_reference_bytes(
            &mut buf,
            text,
            sig,
            reference,
            &ids,
            &top_level_sig_ranges,
            c14n_mode,
            &append_element,
        )?;
        parts.push(buf);
    }

    // 2. <ds:SignedInfo>, <ds:SignatureValue>, and <ds:KeyInfo> if present
    //    (ETSI EN 319 132-1 §5.5.2.2 step 3 / TS 119 132-3 §5.2.3.1 step 2).
    let mut si_buf = Vec::new();
    append_element(&mut si_buf, signed_info, c14n_mode)?;
    parts.push(si_buf);

    let sig_val = sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignatureValue")))
        .ok_or(())?;
    let mut sv_buf = Vec::new();
    append_element(&mut sv_buf, sig_val, c14n_mode)?;
    parts.push(sv_buf);

    if let Some(key_info) = sig.children().find(|n| n.has_tag_name((DS, "KeyInfo"))) {
        let mut ki_buf = Vec::new();
        append_element(&mut ki_buf, key_info, c14n_mode)?;
        parts.push(ki_buf);
    }

    // 3. All unsigned signature properties appearing before this target element
    //    in order of appearance within <xades:UnsignedSignatureProperties>
    //    (ETSI EN 319 132-1 §5.5.2.2 step 4 / TS 119 132-3 §5.2.3.1 step 3).
    if let Some(usp) = sig
        .children()
        .filter(|n| n.has_tag_name((DS, "Object")))
        .find_map(|obj| {
            obj.children()
                .find(|n| n.has_tag_name((XADES, "QualifyingProperties")))
        })
        .and_then(|qp| {
            qp.children()
                .find(|n| n.has_tag_name((XADES, "UnsignedProperties")))
        })
        .and_then(|up| {
            up.children()
                .find(|n| n.has_tag_name((XADES, "UnsignedSignatureProperties")))
        })
    {
        for child in usp.children().filter(Node::is_element) {
            if Some(child.id()) == stop_before_unsigned_prop_id {
                break;
            }
            let mut prop_buf = Vec::new();
            append_element(&mut prop_buf, child, c14n_mode)?;
            parts.push(prop_buf);
        }
    }

    // 4. All <ds:Object> children of <ds:Signature> except the one containing
    //    <xades:QualifyingProperties> (ETSI EN 319 132-1 §5.5.2.2 step 5 / TS 119 132-3 step 5).
    for obj in sig.children().filter(|n| n.has_tag_name((DS, "Object"))) {
        if obj
            .children()
            .any(|c| c.has_tag_name((XADES, "QualifyingProperties")))
        {
            continue;
        }
        let mut obj_buf = Vec::new();
        append_element(&mut obj_buf, obj, c14n_mode)?;
        parts.push(obj_buf);
    }

    Ok(parts)
}

#[allow(clippy::too_many_arguments)]
fn append_reference_bytes<'a, 'i, F>(
    out: &mut Vec<u8>,
    text: &str,
    sig: Node<'a, 'i>,
    reference: Node<'a, 'i>,
    ids: &BTreeMap<&str, Node<'a, 'i>>,
    top_level_sig_ranges: &[std::ops::Range<usize>],
    archive_c14n: C14nMode,
    append_element: &F,
) -> Result<(), ()>
where
    F: Fn(&mut Vec<u8>, Node<'a, 'i>, C14nMode) -> Result<(), ()>,
{
    let uri = reference.attribute("URI").ok_or(())?;
    let transforms: Vec<&str> = reference
        .children()
        .find(|n| n.has_tag_name((DS, "Transforms")))
        .map(|ts| {
            ts.children()
                .filter(|n| n.has_tag_name((DS, "Transform")))
                .filter_map(|t| t.attribute("Algorithm"))
                .collect()
        })
        .unwrap_or_default();

    // If a <ds:Reference> explicitly ends with a C14N transform, XMLDSig reference processing
    // outputs an octet stream using that C14N transform; otherwise (node-set output), ETSI
    // EN 319 132-1 §5.5.2.2 canonicalizes using the ArchiveTimeStamp's CanonicalizationMethod.
    let explicit_c14n = transforms.iter().rev().find_map(|alg| parse_c14n_mode(alg));
    let effective_c14n = explicit_c14n.unwrap_or(archive_c14n);

    if uri.is_empty() {
        let strip_all = transforms.contains(&XPATH_FILTER2);
        let strip_self = transforms.contains(&ENVELOPED);
        if !strip_all && !strip_self {
            return Err(());
        }
        let outside = if strip_all {
            strip_ranges(text, top_level_sig_ranges)
        } else {
            strip_ranges(text, &[sig.range()])
        };
        let canonical = document_with_mode(&outside, effective_c14n).map_err(|_| ())?;
        out.extend_from_slice(&canonical);
        return Ok(());
    }

    let id = uri.strip_prefix('#').ok_or(())?;
    let target = *ids.get(id).ok_or(())?;
    if transforms.contains(&BASE64) {
        let b64: String = target
            .text()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let raw = B64.decode(b64).map_err(|_| ())?;
        out.extend_from_slice(&raw);
        return Ok(());
    }

    append_element(out, target, effective_c14n)
}

fn strip_ranges(xml: &str, sorted_ranges: &[std::ops::Range<usize>]) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut cursor = 0;
    for range in sorted_ranges {
        out.push_str(&xml[cursor..range.start]);
        cursor = range.end;
    }
    out.push_str(&xml[cursor..]);
    out
}

fn parse_c14n_mode(alg: &str) -> Option<C14nMode> {
    match alg {
        EXC => Some(C14nMode::Exclusive),
        C14N_10 => Some(C14nMode::Inclusive),
        C14N_11 => Some(C14nMode::Inclusive11),
        _ => None,
    }
}

pub(crate) fn insert_into_unsigned_sig_props(
    signed_xml: &[u8],
    inner: &str,
) -> Result<Vec<u8>, XadesError> {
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

pub(crate) fn parse_xml(text: &str) -> Result<Document<'_>, roxmltree::Error> {
    Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
        },
    )
}

pub(crate) fn last_top_level_signature<'a, 'i>(doc: &'a Document<'i>) -> Option<Node<'a, 'i>> {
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
