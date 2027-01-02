//! XAdES-B-LT (`<xades:CertificateValues>`, `<xades:RevocationValues>`,
//! `<xades141:TimeStampValidationData>`, `<xades141:AnyValidationData>`),
//! `<xades141:SignaturePolicyStore>`, and XAdES-B-LTA (`<xades141:ArchiveTimeStamp>`)
//! per ETSI EN 319 132-1 §5.3–§5.5.

use crate::{
    canonical::{document_with_spec, parse_c14n_node, C14nSpec, ParsedXml},
    legacy::inspect_legacy_xades,
    markup::escape_xml,
    ExtractedTimestamp, VerificationError, XadesError, BASE64, DS, ENVELOPED, EXC,
    MAX_SIGNATURE_BYTES, XADES, XPATH_FILTER2,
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

/// Content placed inside ETSI EN 319 132-1 §5.3.2 `<xades141:SignaturePolicyStore>`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum XadesPolicyStoreInput {
    /// Raw policy document bytes (`<xades141:SignaturePolicyDocument>` Base64).
    PolicyDocument(Vec<u8>),
    /// Local reference URI (`<xades141:SigPolDocLocalURI>`).
    LocalUri(String),
}

/// Offline summary of embedded XAdES-B-LT / B-LTA validation data and archive timestamps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XadesLtvSummary {
    /// Number of `<xades:EncapsulatedX509Certificate>` entries (including `TimeStampValidationData`/`AnyValidationData`).
    pub certificate_value_count: usize,
    /// Number of `<xades:EncapsulatedCRLValue>` entries.
    pub crl_value_count: usize,
    /// Number of `<xades:EncapsulatedOCSPValue>` entries.
    pub ocsp_value_count: usize,
    /// Extracted `<xades141:ArchiveTimeStamp>` (and legacy v1.3.2 `<xades:ArchiveTimeStamp>`) tokens.
    pub archive_timestamps: Vec<ExtractedTimestamp>,
}

/// Upgrade a signed XAdES XML document to **XAdES-B-LT** by embedding
/// `<xades:CertificateValues>` and `<xades:RevocationValues>` inside
/// `<xades:UnsignedSignatureProperties>` of the last top-level `<ds:Signature>`.
///
/// When the target signature ALREADY carries `<xades:CertificateValues>` or
/// `<xades:RevocationValues>` (e.g. during 2nd/3rd LTA archive-timestamp renewals),
/// automatically wraps the new validation data in `<xades141:TimeStampValidationData>`
/// per ETSI EN 319 132-1 §5.5.1 instead of duplicating `<xades:CertificateValues>`.
pub fn add_validation_data(
    signed_xml: &[u8],
    data: &XadesValidationData,
) -> Result<Vec<u8>, XadesError> {
    add_validation_data_for_id(signed_xml, None, data)
}

/// Per-signature variant of [`add_validation_data`] targeting the `<ds:Signature Id="..."/>`
/// (including countersignatures), or the last top-level signature when `target_sig_id` is `None`.
pub fn add_validation_data_for_id(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
    data: &XadesValidationData,
) -> Result<Vec<u8>, XadesError> {
    validate_ltv_data(data)?;
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let sig = find_signature_node(&doc, target_sig_id).ok_or(XadesError::InvalidXml)?;
    let already_has_lt = sig.descendants().any(|n| {
        n.has_tag_name((XADES, "CertificateValues")) || n.has_tag_name((XADES, "RevocationValues"))
    });
    if already_has_lt {
        add_timestamp_validation_data(signed_xml, target_sig_id, data)
    } else {
        let inner = build_cert_and_rev_values_xml(data);
        insert_into_unsigned_sig_props_for_id(signed_xml, target_sig_id, &inner)
    }
}

/// Explicitly embed validation data inside `<xades141:TimeStampValidationData>`
/// (ETSI EN 319 132-1 §5.5.1, used on 2nd/3rd LTA renewals).
pub fn add_timestamp_validation_data(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
    data: &XadesValidationData,
) -> Result<Vec<u8>, XadesError> {
    validate_ltv_data(data)?;
    let inner = build_cert_and_rev_values_xml(data);
    let fragment = format!(
        "<xades141:TimeStampValidationData xmlns:xades141=\"{XADES141}\">{inner}</xades141:TimeStampValidationData>"
    );
    insert_into_unsigned_sig_props_for_id(signed_xml, target_sig_id, &fragment)
}

/// Explicitly embed validation data inside `<xades141:AnyValidationData>`
/// (ETSI EN 319 132-1 V1.3.1 §5.5.1.2).
pub fn add_any_validation_data(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
    data: &XadesValidationData,
) -> Result<Vec<u8>, XadesError> {
    validate_ltv_data(data)?;
    let inner = build_cert_and_rev_values_xml(data);
    let fragment = format!(
        "<xades141:AnyValidationData xmlns:xades141=\"{XADES141}\">{inner}</xades141:AnyValidationData>"
    );
    insert_into_unsigned_sig_props_for_id(signed_xml, target_sig_id, &fragment)
}

/// Embed an ETSI EN 319 132-1 §5.3.2 `<xades141:SignaturePolicyStore>` unsigned property.
pub fn add_signature_policy_store(
    signed_xml: &[u8],
    sp_doc_spec_id: &str,
    input: &XadesPolicyStoreInput,
    target_sig_id: Option<&str>,
) -> Result<Vec<u8>, XadesError> {
    let trimmed_spec = sp_doc_spec_id.trim();
    if trimmed_spec.is_empty()
        || trimmed_spec.len() > 512
        || trimmed_spec.chars().any(char::is_control)
    {
        return Err(XadesError::InvalidPolicy);
    }
    let doc_elem = match input {
        XadesPolicyStoreInput::PolicyDocument(bytes) => {
            if bytes.is_empty() || bytes.len() > 4 * 1024 * 1024 {
                return Err(XadesError::InputTooLarge);
            }
            format!(
                "<xades141:SignaturePolicyDocument>{}</xades141:SignaturePolicyDocument>",
                B64.encode(bytes)
            )
        }
        XadesPolicyStoreInput::LocalUri(uri) => {
            let trimmed = uri.trim();
            if trimmed.is_empty() || trimmed.len() > 512 || trimmed.chars().any(char::is_control) {
                return Err(XadesError::InvalidPolicy);
            }
            format!(
                "<xades141:SigPolDocLocalURI>{}</xades141:SigPolDocLocalURI>",
                escape_xml(trimmed)
            )
        }
    };
    let fragment = format!(
        "<xades141:SignaturePolicyStore xmlns:xades141=\"{XADES141}\" xmlns:xades=\"{XADES}\"><xades141:SPDocSpecification><xades:Identifier>{}</xades:Identifier></xades141:SPDocSpecification>{doc_elem}</xades141:SignaturePolicyStore>",
        escape_xml(trimmed_spec)
    );
    insert_into_unsigned_sig_props_for_id(signed_xml, target_sig_id, &fragment)
}

fn validate_ltv_data(data: &XadesValidationData) -> Result<(), XadesError> {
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
    Ok(())
}

fn build_cert_and_rev_values_xml(data: &XadesValidationData) -> String {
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
    fragment
}

/// Compute the deterministic canonicalized input bytes for an ETSI EN 319 132-1 §5.5.2.2
/// `<xades141:ArchiveTimeStamp>` (using Exclusive C14N, matching [`add_archive_timestamp`])
/// over the last top-level `<ds:Signature>`.
pub fn archive_timestamp_input(signed_xml: &[u8]) -> Result<Vec<u8>, XadesError> {
    archive_timestamp_input_for_id(signed_xml, None)
}

/// Per-signature variant of [`archive_timestamp_input`] targeting `<ds:Signature Id="..."/>`
/// (including countersignatures), or the last top-level signature when `target_sig_id` is `None`.
pub fn archive_timestamp_input_for_id(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
) -> Result<Vec<u8>, XadesError> {
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let sig = find_signature_node(&doc, target_sig_id).ok_or(XadesError::InvalidXml)?;
    compute_archive_input_for_sig_spec(text, &doc, sig, &C14nSpec::new(C14nMode::Exclusive), None)
        .map_err(|_| XadesError::InvalidXml)
}

/// Upgrade a XAdES-B-LT XML document to **XAdES-B-LTA** by embedding a DER-encoded
/// RFC 3161 `TimeStampToken` inside `<xades141:ArchiveTimeStamp>`.
pub fn add_archive_timestamp(signed_xml: &[u8], token_der: &[u8]) -> Result<Vec<u8>, XadesError> {
    add_archive_timestamp_for_id(signed_xml, None, token_der)
}

/// Per-signature variant of [`add_archive_timestamp`] targeting `<ds:Signature Id="..."/>`.
pub fn add_archive_timestamp_for_id(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
    token_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if token_der.is_empty() || token_der.len() > 256 * 1024 {
        return Err(XadesError::InputTooLarge);
    }
    validate_der_sequence(token_der)?;
    let fragment = format!(
        "<xades141:ArchiveTimeStamp xmlns:xades141=\"{XADES141}\" xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades141:ArchiveTimeStamp>",
        B64.encode(token_der)
    );
    insert_into_unsigned_sig_props_for_id(signed_xml, target_sig_id, &fragment)
}

/// Inspect embedded `<xades:CertificateValues>`, `<xades:RevocationValues>`,
/// `<xades141:TimeStampValidationData>`, `<xades141:AnyValidationData>`, and
/// `<xades141:ArchiveTimeStamp>` (plus legacy v1.3.2 `<xades:ArchiveTimeStamp>`) offline.
pub fn inspect_ltv(signed_xml: &[u8]) -> Result<XadesLtvSummary, VerificationError> {
    let (data, archive_timestamps) = extract_validation_data_inner(signed_xml, false)?;
    Ok(XadesLtvSummary {
        certificate_value_count: data.certificates.len(),
        crl_value_count: data.crls.len(),
        ocsp_value_count: data.ocsps.len(),
        archive_timestamps,
    })
}

/// Extract embedded DER certificates (including `<ds:KeyInfo>`, `<xades:CertificateValues>`,
/// `<xades141:TimeStampValidationData>`, `<xades141:AnyValidationData>`, and legacy
/// `<xades:AttrAuthoritiesCertValues>`), CRLs, OCSP responses, and archive timestamps.
pub fn extract_validation_data(
    signed_xml: &[u8],
) -> Result<(XadesValidationData, Vec<ExtractedTimestamp>), VerificationError> {
    extract_validation_data_inner(signed_xml, true)
}

fn extract_validation_data_inner(
    signed_xml: &[u8],
    include_key_info_certs: bool,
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

    let parsed_xml = ParsedXml::parse(text).ok();
    for sig in doc
        .descendants()
        .filter(|n| n.has_tag_name((DS, "Signature")))
    {
        let legacy = inspect_legacy_xades(text, &doc, parsed_xml.as_ref(), sig, &mut data);
        for node in sig.descendants().filter(Node::is_element) {
            if node.has_tag_name((XADES, "EncapsulatedX509Certificate"))
                || (include_key_info_certs && node.has_tag_name((DS, "X509Certificate")))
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
                // Only process ArchiveTimeStamp belonging directly to `sig` (not a nested countersignature).
                let owning_sig = node.ancestors().find(|a| a.has_tag_name((DS, "Signature")));
                if owning_sig != Some(sig) {
                    continue;
                }
                let spec = match node
                    .children()
                    .find(|c| c.has_tag_name((DS, "CanonicalizationMethod")))
                {
                    Some(cm) => parse_c14n_node(cm).ok_or(VerificationError::Unsupported)?,
                    None => C14nSpec::new(C14nMode::Inclusive),
                };
                let target_bytes = compute_archive_input_for_sig_spec_with_parsed(
                    text,
                    &doc,
                    parsed_xml.as_ref(),
                    sig,
                    &spec,
                    Some(node.id()),
                )
                .map_err(|_| VerificationError::Invalid)?;
                let mut found_enc = false;
                for enc in node
                    .children()
                    .filter(|c| c.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                {
                    found_enc = true;
                    let token_der = decode_node(enc).ok_or(VerificationError::Invalid)?;
                    archive_timestamps.push(ExtractedTimestamp {
                        token_der,
                        target_bytes: target_bytes.clone(),
                    });
                }
                if !found_enc {
                    return Err(VerificationError::Invalid);
                }
            }
        }
        archive_timestamps.extend(legacy.archive_v132_timestamps);
    }
    Ok((data, archive_timestamps))
}

/// ETSI EN 319 132-1 §5.5.2.2 `ArchiveTimeStamp` message-imprint octet stream construction.
pub(crate) fn compute_archive_input_for_sig_spec(
    text: &str,
    doc: &Document<'_>,
    sig: Node<'_, '_>,
    c14n_spec: &C14nSpec,
    stop_before_archive_id: Option<roxmltree::NodeId>,
) -> Result<Vec<u8>, ()> {
    compute_archive_input_for_sig_spec_with_parsed(
        text,
        doc,
        None,
        sig,
        c14n_spec,
        stop_before_archive_id,
    )
}

/// Variant of [`compute_archive_input_for_sig_spec`] reusing an already-parsed [`ParsedXml`] DOM.
pub(crate) fn compute_archive_input_for_sig_spec_with_parsed(
    text: &str,
    doc: &Document<'_>,
    parsed_xml: Option<&ParsedXml>,
    sig: Node<'_, '_>,
    c14n_spec: &C14nSpec,
    stop_before_archive_id: Option<roxmltree::NodeId>,
) -> Result<Vec<u8>, ()> {
    let parts = collect_signature_components_for_sig_spec_with_parsed(
        text,
        doc,
        parsed_xml,
        sig,
        c14n_spec,
        stop_before_archive_id,
    )?;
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
pub(crate) fn collect_signature_components_for_sig_spec(
    text: &str,
    doc: &Document<'_>,
    sig: Node<'_, '_>,
    c14n_spec: &C14nSpec,
    stop_before_unsigned_prop_id: Option<roxmltree::NodeId>,
) -> Result<Vec<Vec<u8>>, ()> {
    collect_signature_components_for_sig_spec_with_parsed(
        text,
        doc,
        None,
        sig,
        c14n_spec,
        stop_before_unsigned_prop_id,
    )
}

fn collect_signature_components_for_sig_spec_with_parsed(
    text: &str,
    doc: &Document<'_>,
    parsed_xml: Option<&ParsedXml>,
    sig: Node<'_, '_>,
    c14n_spec: &C14nSpec,
    stop_before_unsigned_prop_id: Option<roxmltree::NodeId>,
) -> Result<Vec<Vec<u8>>, ()> {
    let owned_parsed;
    let parsed = match parsed_xml {
        Some(p) => p,
        None => {
            owned_parsed = ParsedXml::parse(text).map_err(|_| ())?;
            &owned_parsed
        }
    };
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
        |out: &mut Vec<u8>, target: Node<'_, '_>, spec: &C14nSpec| -> Result<(), ()> {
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
            let c14n = parsed
                .subtree_at_with_spec(ns, name, idx, spec)
                .map_err(|_| ())?;
            out.extend_from_slice(&c14n);
            Ok(())
        };

    // 1. All <ds:Reference> elements in order of appearance within <ds:SignedInfo>.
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
            c14n_spec,
            &append_element,
        )?;
        parts.push(buf);
    }

    // 2. <ds:SignedInfo>, <ds:SignatureValue>, and <ds:KeyInfo> if present.
    let mut si_buf = Vec::new();
    append_element(&mut si_buf, signed_info, c14n_spec)?;
    parts.push(si_buf);

    let sig_val = sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignatureValue")))
        .ok_or(())?;
    let mut sv_buf = Vec::new();
    append_element(&mut sv_buf, sig_val, c14n_spec)?;
    parts.push(sv_buf);

    if let Some(key_info) = sig.children().find(|n| n.has_tag_name((DS, "KeyInfo"))) {
        let mut ki_buf = Vec::new();
        append_element(&mut ki_buf, key_info, c14n_spec)?;
        parts.push(ki_buf);
    }

    // 3. Preceding children of <xades:UnsignedSignatureProperties>.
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
            append_element(&mut prop_buf, child, c14n_spec)?;
            parts.push(prop_buf);
        }
    }

    // 4. <ds:Object> children excluding QualifyingProperties.
    for obj in sig.children().filter(|n| n.has_tag_name((DS, "Object"))) {
        if obj
            .children()
            .any(|c| c.has_tag_name((XADES, "QualifyingProperties")))
        {
            continue;
        }
        let mut obj_buf = Vec::new();
        append_element(&mut obj_buf, obj, c14n_spec)?;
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
    archive_c14n: &C14nSpec,
    append_element: &F,
) -> Result<(), ()>
where
    F: Fn(&mut Vec<u8>, Node<'a, 'i>, &C14nSpec) -> Result<(), ()>,
{
    let uri = reference.attribute("URI").ok_or(())?;
    let transform_nodes: Vec<Node<'a, 'i>> = reference
        .children()
        .find(|n| n.has_tag_name((DS, "Transforms")))
        .map(|ts| {
            ts.children()
                .filter(|n| n.has_tag_name((DS, "Transform")))
                .collect()
        })
        .unwrap_or_default();
    let transforms: Vec<&str> = transform_nodes
        .iter()
        .filter_map(|t| t.attribute("Algorithm"))
        .collect();

    let explicit_c14n = transform_nodes
        .iter()
        .rev()
        .find_map(|t| parse_c14n_node(*t));
    let effective_c14n = explicit_c14n.as_ref().unwrap_or(archive_c14n);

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
        let canonical = document_with_spec(&outside, effective_c14n).map_err(|_| ())?;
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

pub(crate) fn insert_into_unsigned_sig_props(
    signed_xml: &[u8],
    inner: &str,
) -> Result<Vec<u8>, XadesError> {
    insert_into_unsigned_sig_props_for_id(signed_xml, None, inner)
}

pub(crate) fn insert_into_unsigned_sig_props_for_id(
    signed_xml: &[u8],
    target_sig_id: Option<&str>,
    inner: &str,
) -> Result<Vec<u8>, XadesError> {
    if signed_xml.len() + inner.len() + 512 > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let sig = find_signature_node(&doc, target_sig_id).ok_or(XadesError::InvalidXml)?;
    let qualifying = sig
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

pub(crate) fn find_signature_node<'a, 'i>(
    doc: &'a Document<'i>,
    target_sig_id: Option<&str>,
) -> Option<Node<'a, 'i>> {
    match target_sig_id {
        Some(id) => doc.descendants().find(|n| {
            n.has_tag_name((DS, "Signature"))
                && (n.attribute("Id") == Some(id)
                    || n.attribute("ID") == Some(id)
                    || n.attribute("id") == Some(id))
        }),
        None => last_top_level_signature(doc),
    }
}

pub(crate) fn parse_xml(text: &str) -> Result<Document<'_>, roxmltree::Error> {
    Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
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
