//! Legacy ETSI TS 101 903 XAdES (`-C`, `-X`, `-XL`, v1.3.2 `-A`) verification and strictly opt-in creation.
//!
//! Modern signatures MUST use XAdES Baseline Profiles (ETSI EN 319 132-1: B-B, B-T, B-LT, B-LTA).
//! This module supports:
//! - Full offline verification & validation-data extraction of legacy elements:
//!   `CompleteCertificateRefs` / `CompleteCertificateRefsV2`, `CompleteRevocationRefs`,
//!   `AttributeCertificateRefs` / `AttributeCertificateRefsV2`, `AttributeRevocationRefs`,
//!   `SigAndRefsTimeStamp` / `SigAndRefsTimeStampV2`, `RefsOnlyTimeStamp` / `RefsOnlyTimeStampV2`,
//!   `AttrAuthoritiesCertValues`, `AttributeRevocationValues`, and legacy v1.3.2 `<xades:ArchiveTimeStamp>`.
//! - Strictly opt-in legacy creation helpers (`add_legacy_xades_c_refs`,
//!   `legacy_xades_x_timestamp_input`, `add_legacy_xades_x_timestamp`,
//!   `add_legacy_xades_archive_timestamp_v132`).

use crate::{
    canonical::{parse_c14n_node, C14nSpec, ParsedXml},
    ltv::{
        compute_archive_input_for_sig_spec_with_parsed, insert_into_unsigned_sig_props,
        last_top_level_signature, parse_xml, XadesValidationData, XADES141,
    },
    ExtractedTimestamp, XadesError, DS, EXC, XADES,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use firmica_signing::DigestAlgorithm;
use roxmltree::{Document, Node};

/// Summary of legacy ETSI TS 101 903 elements inspected on a single `<ds:Signature>`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LegacyXadesInfo {
    /// Count of `<xades:Cert>` entries in `CompleteCertificateRefs` / `CompleteCertificateRefsV2`.
    pub complete_cert_refs_count: usize,
    /// Count of CRL/OCSP/Other refs in `CompleteRevocationRefs`.
    pub complete_revocation_refs_count: usize,
    /// Count of entries in `AttributeCertificateRefs` / `AttributeCertificateRefsV2`.
    pub attr_cert_refs_count: usize,
    /// Count of entries in `AttributeRevocationRefs`.
    pub attr_revocation_refs_count: usize,
    /// Extracted XAdES-X Type 1 (`SigAndRefsTimeStamp`/`V2`) and Type 2 (`RefsOnlyTimeStamp`/`V2`) tokens.
    pub xades_x_timestamps: Vec<ExtractedTimestamp>,
    /// Extracted legacy v1.3.2 `<xades:ArchiveTimeStamp>` tokens.
    pub archive_v132_timestamps: Vec<ExtractedTimestamp>,
}

/// Extract legacy validation data (`AttrAuthoritiesCertValues`, `AttributeRevocationValues`)
/// and legacy timestamps (`SigAndRefsTimeStamp`/`V2`, `RefsOnlyTimeStamp`/`V2`, v1.3.2
/// `<xades:ArchiveTimeStamp>`) from a single `<ds:Signature>`.
pub(crate) fn inspect_legacy_xades(
    text: &str,
    doc: &Document<'_>,
    parsed_xml: Option<&ParsedXml>,
    sig: Node<'_, '_>,
    out_data: &mut XadesValidationData,
) -> LegacyXadesInfo {
    let mut info = LegacyXadesInfo::default();
    let Some(usp) = sig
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
    else {
        return info;
    };

    let decode_b64 = |node: Node<'_, '_>| -> Option<Vec<u8>> {
        let s: String = node
            .text()?
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let bytes = B64.decode(s).ok()?;
        (!bytes.is_empty()).then_some(bytes)
    };

    for child in usp.children().filter(Node::is_element) {
        if child.has_tag_name((XADES, "CompleteCertificateRefs"))
            || child.has_tag_name((XADES141, "CompleteCertificateRefsV2"))
        {
            info.complete_cert_refs_count += child
                .descendants()
                .filter(|n| n.has_tag_name((XADES, "Cert")))
                .count();
        } else if child.has_tag_name((XADES, "CompleteRevocationRefs")) {
            info.complete_revocation_refs_count += child
                .descendants()
                .filter(|n| {
                    n.has_tag_name((XADES, "CRLRef"))
                        || n.has_tag_name((XADES, "OCSPRef"))
                        || n.has_tag_name((XADES, "OtherRef"))
                })
                .count();
        } else if child.has_tag_name((XADES, "AttributeCertificateRefs"))
            || child.has_tag_name((XADES141, "AttributeCertificateRefsV2"))
        {
            info.attr_cert_refs_count += child
                .descendants()
                .filter(|n| n.has_tag_name((XADES, "Cert")))
                .count();
        } else if child.has_tag_name((XADES, "AttributeRevocationRefs")) {
            info.attr_revocation_refs_count += child
                .descendants()
                .filter(|n| {
                    n.has_tag_name((XADES, "CRLRef"))
                        || n.has_tag_name((XADES, "OCSPRef"))
                        || n.has_tag_name((XADES, "OtherRef"))
                })
                .count();
        } else if child.has_tag_name((XADES, "AttrAuthoritiesCertValues")) {
            for cert in child
                .descendants()
                .filter(|n| n.has_tag_name((XADES, "EncapsulatedX509Certificate")))
            {
                if let Some(der) = decode_b64(cert) {
                    if !out_data.certificates.contains(&der) {
                        out_data.certificates.push(der);
                    }
                }
            }
        } else if child.has_tag_name((XADES, "AttributeRevocationValues")) {
            for crl in child
                .descendants()
                .filter(|n| n.has_tag_name((XADES, "EncapsulatedCRLValue")))
            {
                if let Some(der) = decode_b64(crl) {
                    if !out_data.crls.contains(&der) {
                        out_data.crls.push(der);
                    }
                }
            }
            for ocsp in child
                .descendants()
                .filter(|n| n.has_tag_name((XADES, "EncapsulatedOCSPValue")))
            {
                if let Some(der) = decode_b64(ocsp) {
                    if !out_data.ocsps.contains(&der) {
                        out_data.ocsps.push(der);
                    }
                }
            }
        } else if child.has_tag_name((XADES, "SigAndRefsTimeStamp"))
            || child.has_tag_name((XADES141, "SigAndRefsTimeStampV2"))
        {
            let spec = ts_c14n_spec(child);
            if let Ok(target_bytes) = compute_xades_x_input(
                text,
                doc,
                parsed_xml,
                sig,
                usp,
                Some(child.id()),
                true,
                &spec,
            ) {
                for enc in child
                    .children()
                    .filter(|n| n.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                {
                    if let Some(token_der) = decode_b64(enc) {
                        info.xades_x_timestamps.push(ExtractedTimestamp {
                            token_der,
                            target_bytes: target_bytes.clone(),
                        });
                    }
                }
            }
        } else if child.has_tag_name((XADES, "RefsOnlyTimeStamp"))
            || child.has_tag_name((XADES141, "RefsOnlyTimeStampV2"))
        {
            let spec = ts_c14n_spec(child);
            if let Ok(target_bytes) = compute_xades_x_input(
                text,
                doc,
                parsed_xml,
                sig,
                usp,
                Some(child.id()),
                false,
                &spec,
            ) {
                for enc in child
                    .children()
                    .filter(|n| n.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                {
                    if let Some(token_der) = decode_b64(enc) {
                        info.xades_x_timestamps.push(ExtractedTimestamp {
                            token_der,
                            target_bytes: target_bytes.clone(),
                        });
                    }
                }
            }
        } else if child.has_tag_name((XADES, "ArchiveTimeStamp")) {
            let spec = ts_c14n_spec(child);
            if let Ok(target_bytes) = compute_archive_input_for_sig_spec_with_parsed(
                text,
                doc,
                parsed_xml,
                sig,
                &spec,
                Some(child.id()),
            ) {
                for enc in child
                    .children()
                    .filter(|n| n.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                {
                    if let Some(token_der) = decode_b64(enc) {
                        info.archive_v132_timestamps.push(ExtractedTimestamp {
                            token_der,
                            target_bytes: target_bytes.clone(),
                        });
                    }
                }
            }
        }
    }
    info
}

fn ts_c14n_spec(node: Node<'_, '_>) -> C14nSpec {
    node.children()
        .find(|n| n.has_tag_name((DS, "CanonicalizationMethod")))
        .and_then(parse_c14n_node)
        .unwrap_or_else(|| C14nSpec::new(C14nMode::Inclusive))
}

#[allow(clippy::too_many_arguments)]
fn compute_xades_x_input(
    text: &str,
    doc: &Document<'_>,
    parsed_xml: Option<&ParsedXml>,
    sig: Node<'_, '_>,
    usp: Node<'_, '_>,
    stop_before_id: Option<roxmltree::NodeId>,
    type1: bool,
    spec: &C14nSpec,
) -> Result<Vec<u8>, ()> {
    let owned_parsed;
    let parsed = match parsed_xml {
        Some(p) => p,
        None => {
            owned_parsed = ParsedXml::parse(text).map_err(|_| ())?;
            &owned_parsed
        }
    };
    let mut out = Vec::new();
    let append_node = |buf: &mut Vec<u8>, target: Node<'_, '_>| -> Result<(), ()> {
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
        buf.extend_from_slice(&c14n);
        Ok(())
    };

    if type1 {
        let sig_val = sig
            .children()
            .find(|n| n.has_tag_name((DS, "SignatureValue")))
            .ok_or(())?;
        append_node(&mut out, sig_val)?;
    }

    let mut saw_ref = false;
    for child in usp.children().filter(Node::is_element) {
        if Some(child.id()) == stop_before_id {
            break;
        }
        let include = if type1 {
            child.has_tag_name((XADES, "SignatureTimeStamp"))
                || child.has_tag_name((XADES, "CompleteCertificateRefs"))
                || child.has_tag_name((XADES141, "CompleteCertificateRefsV2"))
                || child.has_tag_name((XADES, "CompleteRevocationRefs"))
                || child.has_tag_name((XADES, "AttributeCertificateRefs"))
                || child.has_tag_name((XADES141, "AttributeCertificateRefsV2"))
                || child.has_tag_name((XADES, "AttributeRevocationRefs"))
        } else {
            child.has_tag_name((XADES, "CompleteCertificateRefs"))
                || child.has_tag_name((XADES141, "CompleteCertificateRefsV2"))
                || child.has_tag_name((XADES, "CompleteRevocationRefs"))
                || child.has_tag_name((XADES, "AttributeCertificateRefs"))
                || child.has_tag_name((XADES141, "AttributeCertificateRefsV2"))
                || child.has_tag_name((XADES, "AttributeRevocationRefs"))
        };
        if include {
            append_node(&mut out, child)?;
            if !child.has_tag_name((XADES, "SignatureTimeStamp")) {
                saw_ref = true;
            }
        }
    }
    if !saw_ref {
        return Err(());
    }
    Ok(out)
}

/// **Strictly opt-in legacy XAdES-C** (ETSI TS 101 903 §7.4): embed
/// `<xades:CompleteCertificateRefs>` (or `<xades141:CompleteCertificateRefsV2>` when `v2_refs` is true)
/// and `<xades:CompleteRevocationRefs>` into `<xades:UnsignedSignatureProperties>`.
pub fn add_legacy_xades_c_refs(
    signed_xml: &[u8],
    data: &XadesValidationData,
    digest_alg: DigestAlgorithm,
    v2_refs: bool,
) -> Result<Vec<u8>, XadesError> {
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(XadesError::InvalidPolicy);
    }
    let dig_uri = crate::digest_to_uri(digest_alg);
    let mut fragment = String::new();
    if !data.certificates.is_empty() {
        if v2_refs {
            fragment.push_str(&format!(
                "<xades141:CompleteCertificateRefsV2 xmlns:xades141=\"{XADES141}\" xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><xades141:CertRefs>"
            ));
        } else {
            fragment.push_str(&format!(
                "<xades:CompleteCertificateRefs xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><xades:CertRefs>"
            ));
        }
        for cert in &data.certificates {
            fragment.push_str(&format!(
                "<xades:Cert><xades:CertDigest><ds:DigestMethod Algorithm=\"{dig_uri}\"/><ds:DigestValue>{}</ds:DigestValue></xades:CertDigest></xades:Cert>",
                B64.encode(digest_alg.digest(cert))
            ));
        }
        if v2_refs {
            fragment.push_str("</xades141:CertRefs></xades141:CompleteCertificateRefsV2>");
        } else {
            fragment.push_str("</xades:CertRefs></xades:CompleteCertificateRefs>");
        }
    }
    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        fragment.push_str(&format!(
            "<xades:CompleteRevocationRefs xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\">"
        ));
        if !data.crls.is_empty() {
            fragment.push_str("<xades:CRLRefs>");
            for crl in &data.crls {
                fragment.push_str(&format!(
                    "<xades:CRLRef><xades:DigestAlgAndValue><ds:DigestMethod Algorithm=\"{dig_uri}\"/><ds:DigestValue>{}</ds:DigestValue></xades:DigestAlgAndValue></xades:CRLRef>",
                    B64.encode(digest_alg.digest(crl))
                ));
            }
            fragment.push_str("</xades:CRLRefs>");
        }
        if !data.ocsps.is_empty() {
            fragment.push_str("<xades:OCSPRefs>");
            for ocsp in &data.ocsps {
                fragment.push_str(&format!(
                    "<xades:OCSPRef><xades:OCSPIdentifier><xades:ProducedAt>1970-01-01T00:00:00Z</xades:ProducedAt></xades:OCSPIdentifier><xades:DigestAlgAndValue><ds:DigestMethod Algorithm=\"{dig_uri}\"/><ds:DigestValue>{}</ds:DigestValue></xades:DigestAlgAndValue></xades:OCSPRef>",
                    B64.encode(digest_alg.digest(ocsp))
                ));
            }
            fragment.push_str("</xades:OCSPRefs>");
        }
        fragment.push_str("</xades:CompleteRevocationRefs>");
    }
    insert_into_unsigned_sig_props(signed_xml, &fragment)
}

/// **Strictly opt-in legacy XAdES-X**: compute the Exclusive-C14N imprint input for
/// `SigAndRefsTimeStamp`/`V2` (`type1 = true`) or `RefsOnlyTimeStamp`/`V2` (`type1 = false`).
pub fn legacy_xades_x_timestamp_input(
    signed_xml: &[u8],
    type1: bool,
) -> Result<Vec<u8>, XadesError> {
    let text = std::str::from_utf8(signed_xml).map_err(|_| XadesError::InvalidXml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let sig = last_top_level_signature(&doc).ok_or(XadesError::InvalidXml)?;
    let usp = sig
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
        .ok_or(XadesError::InvalidXml)?;
    compute_xades_x_input(
        text,
        &doc,
        None,
        sig,
        usp,
        None,
        type1,
        &C14nSpec::new(C14nMode::Exclusive),
    )
    .map_err(|_| XadesError::InvalidXml)
}

/// **Strictly opt-in legacy XAdES-X**: embed a DER RFC 3161 `TimeStampToken` as
/// `SigAndRefsTimeStamp`/`SigAndRefsTimeStampV2` (`type1 = true`) or
/// `RefsOnlyTimeStamp`/`RefsOnlyTimeStampV2` (`type1 = false`).
pub fn add_legacy_xades_x_timestamp(
    signed_xml: &[u8],
    token_der: &[u8],
    type1: bool,
    v2: bool,
) -> Result<Vec<u8>, XadesError> {
    if token_der.is_empty() || token_der.len() > 256 * 1024 {
        return Err(XadesError::InputTooLarge);
    }
    let b64 = B64.encode(token_der);
    let fragment = match (type1, v2) {
        (true, false) => format!(
            "<xades:SigAndRefsTimeStamp xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{b64}</xades:EncapsulatedTimeStamp></xades:SigAndRefsTimeStamp>"
        ),
        (true, true) => format!(
            "<xades141:SigAndRefsTimeStampV2 xmlns:xades141=\"{XADES141}\" xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{b64}</xades:EncapsulatedTimeStamp></xades141:SigAndRefsTimeStampV2>"
        ),
        (false, false) => format!(
            "<xades:RefsOnlyTimeStamp xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{b64}</xades:EncapsulatedTimeStamp></xades:RefsOnlyTimeStamp>"
        ),
        (false, true) => format!(
            "<xades141:RefsOnlyTimeStampV2 xmlns:xades141=\"{XADES141}\" xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{b64}</xades:EncapsulatedTimeStamp></xades141:RefsOnlyTimeStampV2>"
        ),
    };
    insert_into_unsigned_sig_props(signed_xml, &fragment)
}

/// **Strictly opt-in legacy XAdES v1.3.2-A**: embed a DER RFC 3161 `TimeStampToken` as
/// legacy `<xades:ArchiveTimeStamp>` (`http://uri.etsi.org/01903/v1.3.2#`).
pub fn add_legacy_xades_archive_timestamp_v132(
    signed_xml: &[u8],
    token_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if token_der.is_empty() || token_der.len() > 256 * 1024 {
        return Err(XadesError::InputTooLarge);
    }
    let fragment = format!(
        "<xades:ArchiveTimeStamp xmlns:xades=\"{XADES}\" xmlns:ds=\"{DS}\"><ds:CanonicalizationMethod Algorithm=\"{EXC}\"/><xades:EncapsulatedTimeStamp>{}</xades:EncapsulatedTimeStamp></xades:ArchiveTimeStamp>",
        B64.encode(token_der)
    );
    insert_into_unsigned_sig_props(signed_xml, &fragment)
}
