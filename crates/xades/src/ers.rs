//! RFC 6283 XML Evidence Record Syntax (`XMLERS`).
//!
//! Creates, renews (simple timestamp renewal per RFC 6283 §4.2 and hash-tree
//! renewal per §4.3), and verifies XML Evidence Records (`urn:ietf:params:xml:ns:ers`)
//! covering one or more archived data objects.
//!
//! RFC 3161 `TimeStampToken` CMS signature verification is performed by the caller
//! (such as `firmica-engine::ers` via `firmica-cades`), keeping `firmica-xades`
//! free of a CMS dependency.

use crate::{
    canonical::{document_with_mode, parse_c14n_mode, subtree_at_with_mode},
    ltv::{
        collect_signature_components_for_sig, insert_into_unsigned_sig_props,
        last_top_level_signature, parse_xml,
    },
    XadesError, DS, EXC, MAX_SIGNATURE_BYTES, SHA256, SHA384, SHA512,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use firmica_signing::DigestAlgorithm;
use roxmltree::{Document, Node};

/// RFC 6283 XML Evidence Record namespace URI.
pub const XMLERS_NS: &str = "urn:ietf:params:xml:ns:ers";

/// ETSI TS 119 132-3 XAdES embedded Evidence Record namespace URI.
pub const XADESEN_NS: &str = "http://uri.etsi.org/19132/v1.1.1#";

/// One Evidence Record extracted from `<xadesen:SealingEvidenceRecords>` in a XAdES signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EmbeddedXadesEvidenceRecord {
    /// Embedded RFC 6283 XMLERS (`<ers:EvidenceRecord>`), with hash trees verified against the signature.
    Xml(ExtractedXmlErs),
    /// Embedded RFC 4998 ASN.1 ERS (`<xadesen:ASN1EvidenceRecord>`) paired with the ordered
    /// signature component byte chunks needed to compute the ETSI TS 119 132-3 digest group.
    Asn1 {
        /// DER-encoded RFC 4998 `EvidenceRecord`.
        er_der: Vec<u8>,
        /// Ordered component octet streams of the covered `<ds:Signature>` per ETSI TS 119 132-3 §5.2.3.1.
        signature_components: Vec<Vec<u8>>,
    },
}

const MAX_CHAINS: usize = 64;
const MAX_ATS_PER_CHAIN: usize = 64;
const MAX_TREE_DEPTH: usize = 32;
const MAX_DIGESTS_PER_LEVEL: usize = 256;

/// Failure to parse or verify an RFC 6283 XML Evidence Record.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum XmlErsError {
    /// Malformed XMLERS structure or missing required element.
    #[error("invalid XML evidence record")]
    Invalid,
    /// Unsupported XMLERS version, digest algorithm, canonicalization, or limit exceeded.
    #[error("unsupported XML evidence record")]
    Unsupported,
    /// A data object or renewal hash did not match the evidence record's hash tree.
    #[error("XML evidence record hash mismatch")]
    DigestMismatch,
}

/// One RFC 3161 timestamp target extracted from an XML Evidence Record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct XmlErsTimestampTarget {
    /// Zero-based index of the `<ArchiveTimeStampChain>`.
    pub chain_index: usize,
    /// Zero-based index of the `<ArchiveTimeStamp>` within its chain.
    pub ats_index: usize,
    /// Digest algorithm declared by the chain's `<DigestMethod>`.
    pub digest_algorithm: DigestAlgorithm,
    /// Expected RFC 3161 `MessageImprint.hashedMessage` digest.
    pub expected_digest: Vec<u8>,
    /// DER-encoded RFC 3161 `TimeStampToken` (`ContentInfo`) decoded from `<TimeStampToken>`.
    pub token_der: Vec<u8>,
}

/// Verified structure and extracted timestamp targets of an RFC 6283 XMLERS document.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedXmlErs {
    /// Number of `<ArchiveTimeStampChain>` elements in the evidence record.
    pub chain_count: usize,
    /// Ordered RFC 3161 timestamp targets to verify against the expected digests.
    pub timestamps: Vec<XmlErsTimestampTarget>,
}

/// Computes the Merkle root digest of an RFC 6283 §3.2.1 reduced hash tree.
///
/// Mirrors RFC 4998 §4.2: a single-level tree containing one digest evaluates to
/// that digest directly; multi-entry levels sort raw binary digests in
/// lexicographic ascending order, concatenate them, and hash with `digest_alg`.
pub fn compute_reduced_hash_tree_root(
    digest_alg: DigestAlgorithm,
    levels: &[Vec<Vec<u8>>],
) -> Result<Vec<u8>, XadesError> {
    if levels.is_empty() || levels.len() > MAX_TREE_DEPTH {
        return Err(XadesError::Encoding);
    }
    if levels[0].is_empty() {
        return Err(XadesError::Encoding);
    }
    if levels.len() == 1 && levels[0].len() == 1 {
        return Ok(levels[0][0].clone());
    }

    let mut current = hash_sorted_digests(digest_alg, &levels[0]);
    for level in &levels[1..] {
        if level.len() > MAX_DIGESTS_PER_LEVEL {
            return Err(XadesError::InputTooLarge);
        }
        let mut combined = Vec::with_capacity(level.len() + 1);
        combined.push(current);
        combined.extend(level.iter().cloned());
        current = hash_sorted_digests(digest_alg, &combined);
    }
    Ok(current)
}

/// Canonicalizes an XML data object using Exclusive C14N (without comments) per
/// RFC 6283 §3.2.1 when hashing XML artifacts for an `XMLERS` evidence record.
///
/// Returns `None` if `bytes` is not well-formed UTF-8 XML.
pub fn canonicalize_xml_data_object(bytes: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(bytes).ok()?;
    let trimmed = text.trim_start();
    if !trimmed.starts_with('<') || text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return None;
    }
    document_with_mode(text, C14nMode::Exclusive).ok()
}

/// Computes the RFC 6283 Merkle root digest over `data_objects` for initial TSA timestamping.
pub fn xml_evidence_record_root_digest(
    data_objects: &[&[u8]],
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, XadesError> {
    if data_objects.is_empty() || data_objects.len() > MAX_DIGESTS_PER_LEVEL {
        return Err(XadesError::Encoding);
    }
    let mut leaves: Vec<Vec<u8>> = data_objects
        .iter()
        .map(|obj| digest_alg.digest(obj))
        .collect();
    leaves.sort();
    compute_reduced_hash_tree_root(digest_alg, &[leaves])
}

/// Builds an initial RFC 6283 XML Evidence Record embedding `token_der`.
///
/// The caller must have obtained `token_der` (a DER-encoded RFC 3161
/// `TimeStampToken`) covering [`xml_evidence_record_root_digest`].
pub fn build_xml_evidence_record_with_token(
    data_objects: &[&[u8]],
    digest_alg: DigestAlgorithm,
    token_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if data_objects.is_empty() || data_objects.len() > MAX_DIGESTS_PER_LEVEL || token_der.is_empty()
    {
        return Err(XadesError::Encoding);
    }
    let mut leaves: Vec<Vec<u8>> = data_objects
        .iter()
        .map(|obj| digest_alg.digest(obj))
        .collect();
    leaves.sort();

    let digest_uri = digest_uri(digest_alg);
    let mut xml = String::with_capacity(1024 + token_der.len() * 2);
    xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    xml.push_str(&format!(
        r#"<EvidenceRecord xmlns="{XMLERS_NS}" Version="1.0">"#
    ));
    xml.push_str("<ArchiveTimeStampSequence>");
    xml.push_str(r#"<ArchiveTimeStampChain Order="1">"#);
    xml.push_str(&format!(r#"<DigestMethod Algorithm="{digest_uri}"/>"#));
    xml.push_str(&format!(r#"<CanonicalizationMethod Algorithm="{EXC}"/>"#));
    xml.push_str(r#"<ArchiveTimeStamp Order="1">"#);
    write_hash_tree(&mut xml, &[leaves]);
    write_timestamp(&mut xml, token_der);
    xml.push_str("</ArchiveTimeStamp>");
    xml.push_str("</ArchiveTimeStampChain>");
    xml.push_str("</ArchiveTimeStampSequence>");
    xml.push_str("</EvidenceRecord>");

    let bytes = xml.into_bytes();
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    Ok(bytes)
}

/// Builds an initial RFC 6283 XML Evidence Record from one or more pre-computed
/// leaf digests (such as a XAdES ETSI TS 119 132-3 signature data group digest).
pub fn build_xml_evidence_record_from_digests_with_token(
    digests: &[Vec<u8>],
    digest_alg: DigestAlgorithm,
    token_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if digests.is_empty() || digests.len() > MAX_DIGESTS_PER_LEVEL || token_der.is_empty() {
        return Err(XadesError::Encoding);
    }
    let expected_len = digest_alg.digest(&[]).len();
    if digests.iter().any(|d| d.len() != expected_len) {
        return Err(XadesError::Encoding);
    }
    let mut leaves = digests.to_vec();
    leaves.sort();
    leaves.dedup();

    let digest_uri = digest_uri(digest_alg);
    let mut xml = String::with_capacity(1024 + token_der.len() * 2);
    xml.push_str(r#"<?xml version="1.0" encoding="UTF-8"?>"#);
    xml.push_str(&format!(
        r#"<EvidenceRecord xmlns="{XMLERS_NS}" Version="1.0">"#
    ));
    xml.push_str("<ArchiveTimeStampSequence>");
    xml.push_str(r#"<ArchiveTimeStampChain Order="1">"#);
    xml.push_str(&format!(r#"<DigestMethod Algorithm="{digest_uri}"/>"#));
    xml.push_str(&format!(r#"<CanonicalizationMethod Algorithm="{EXC}"/>"#));
    xml.push_str(r#"<ArchiveTimeStamp Order="1">"#);
    write_hash_tree(&mut xml, &[leaves]);
    write_timestamp(&mut xml, token_der);
    xml.push_str("</ArchiveTimeStamp>");
    xml.push_str("</ArchiveTimeStampChain>");
    xml.push_str("</ArchiveTimeStampSequence>");
    xml.push_str("</EvidenceRecord>");

    let bytes = xml.into_bytes();
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    Ok(bytes)
}

/// Compute the ETSI TS 119 132-3 §5.2.3.1 single signature data group digest from
/// ordered signature component octet streams.
pub fn compute_xades_digest_group(components: &[Vec<u8>], digest_alg: DigestAlgorithm) -> Vec<u8> {
    let mut digests: Vec<Vec<u8>> = components.iter().map(|c| digest_alg.digest(c)).collect();
    if digests.len() == 1 {
        return digests.pop().unwrap_or_default();
    }
    hash_sorted_digests(digest_alg, &digests)
}

/// Compute the ETSI TS 119 132-3 §5.2.3.1 signature data group digest over the last
/// top-level `<ds:Signature>` of `signed_xml` for embedding an Evidence Record in
/// `<xadesen:SealingEvidenceRecords>`.
pub fn xades_sealing_evidence_record_digest(
    signed_xml: &[u8],
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, XadesError> {
    let text = parse_utf8_xml(signed_xml)?;
    let doc = parse_xml(text).map_err(|_| XadesError::InvalidXml)?;
    let sig = last_top_level_signature(&doc).ok_or(XadesError::InvalidXml)?;
    let c14n_mode = signature_c14n_mode(sig).ok_or(XadesError::InvalidXml)?;
    let components = collect_signature_components_for_sig(text, &doc, sig, c14n_mode, None)
        .map_err(|_| XadesError::InvalidXml)?;
    if components.is_empty() {
        return Err(XadesError::InvalidXml);
    }
    Ok(compute_xades_digest_group(&components, digest_alg))
}

/// Embed an RFC 6283 XML Evidence Record inside `<xades:UnsignedSignatureProperties>`
/// using `<xadesen:SealingEvidenceRecords>` (`http://uri.etsi.org/19132/v1.1.1#`).
pub fn embed_xml_evidence_record(signed_xml: &[u8], xml_ers: &[u8]) -> Result<Vec<u8>, XadesError> {
    let er_text = parse_utf8_xml(xml_ers)?;
    let er_doc = parse_xml(er_text).map_err(|_| XadesError::InvalidXml)?;
    let er_root = er_doc.root_element();
    if !is_ers_element(er_root, "EvidenceRecord") {
        return Err(XadesError::InvalidXml);
    }
    let er_fragment = &er_text[er_root.range()];
    let wrapper = format!(
        "<xadesen:SealingEvidenceRecords xmlns:xadesen=\"{XADESEN_NS}\">{er_fragment}</xadesen:SealingEvidenceRecords>"
    );
    insert_into_unsigned_sig_props(signed_xml, &wrapper)
}

/// Embed a DER-encoded RFC 4998 ASN.1 `EvidenceRecord` inside
/// `<xades:UnsignedSignatureProperties>` using `<xadesen:SealingEvidenceRecords>`
/// and `<xadesen:ASN1EvidenceRecord>` (`http://uri.etsi.org/19132/v1.1.1#`).
pub fn embed_asn1_evidence_record(
    signed_xml: &[u8],
    ers_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if ers_der.is_empty() || ers_der.len() > MAX_SIGNATURE_BYTES / 2 {
        return Err(XadesError::InputTooLarge);
    }
    let wrapper = format!(
        "<xadesen:SealingEvidenceRecords xmlns:xadesen=\"{XADESEN_NS}\"><xadesen:ASN1EvidenceRecord>{}</xadesen:ASN1EvidenceRecord></xadesen:SealingEvidenceRecords>",
        B64.encode(ers_der)
    );
    insert_into_unsigned_sig_props(signed_xml, &wrapper)
}

/// Extract and verify embedded `<xadesen:SealingEvidenceRecords>` from all top-level
/// `<ds:Signature>` elements in `signed_xml`.
pub fn extract_embedded_evidence_records(
    signed_xml: &[u8],
) -> Result<Vec<EmbeddedXadesEvidenceRecord>, XmlErsError> {
    let text = parse_utf8_xml(signed_xml).map_err(|_| XmlErsError::Invalid)?;
    let doc = parse_xml(text).map_err(|_| XmlErsError::Invalid)?;
    let mut results = Vec::new();

    for sig in doc.descendants().filter(|n| {
        n.has_tag_name((DS, "Signature"))
            && !n
                .ancestors()
                .skip(1)
                .any(|a| a.has_tag_name((DS, "Signature")))
    }) {
        let c14n_mode = signature_c14n_mode(sig).ok_or(XmlErsError::Unsupported)?;
        for sealing in sig
            .descendants()
            .filter(|n| n.has_tag_name((XADESEN_NS, "SealingEvidenceRecords")))
        {
            let components = collect_signature_components_for_sig(
                text,
                &doc,
                sig,
                c14n_mode,
                Some(sealing.id()),
            )
            .map_err(|_| XmlErsError::Invalid)?;
            for child in sealing.children().filter(Node::is_element) {
                if is_ers_element(child, "EvidenceRecord") {
                    let er_slice = &text[child.range()];
                    let extracted = extract_xml_evidence_record_with_digest_fn(er_slice, |alg| {
                        vec![compute_xades_digest_group(&components, alg)]
                    })?;
                    results.push(EmbeddedXadesEvidenceRecord::Xml(extracted));
                } else if child.has_tag_name((XADESEN_NS, "ASN1EvidenceRecord")) {
                    let b64: String = child
                        .text()
                        .unwrap_or_default()
                        .chars()
                        .filter(|c| !c.is_ascii_whitespace())
                        .collect();
                    let er_der = B64.decode(b64).map_err(|_| XmlErsError::Invalid)?;
                    if er_der.is_empty() {
                        return Err(XmlErsError::Invalid);
                    }
                    results.push(EmbeddedXadesEvidenceRecord::Asn1 {
                        er_der,
                        signature_components: components.clone(),
                    });
                }
            }
        }
    }

    Ok(results)
}

fn signature_c14n_mode(sig: Node<'_, '_>) -> Option<C14nMode> {
    let signed_info = sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignedInfo")))?;
    let c14n_uri = signed_info
        .children()
        .find(|n| n.has_tag_name((DS, "CanonicalizationMethod")))
        .and_then(|n| n.attribute("Algorithm"));
    match c14n_uri {
        Some(uri) => parse_c14n_mode(uri),
        None => Some(C14nMode::Inclusive),
    }
}

fn extract_xml_evidence_record_with_digest_fn<F>(
    text: &str,
    expected_digests_for: F,
) -> Result<ExtractedXmlErs, XmlErsError>
where
    F: Fn(DigestAlgorithm) -> Vec<Vec<u8>>,
{
    let doc = Document::parse(text).map_err(|_| XmlErsError::Invalid)?;
    let parsed = parse_xml_ers_doc(&doc)?;

    let mut targets = Vec::new();
    let mut global_ts_idx = 0usize;

    for (chain_idx, chain) in parsed.chains.iter().enumerate() {
        let expected_leaves = expected_digests_for(chain.digest_alg);
        for (ats_idx, ats) in chain.timestamps.iter().enumerate() {
            let expected_digest = if chain_idx == 0 && ats_idx == 0 {
                let levels = ats.hash_tree.as_ref().ok_or(XmlErsError::Invalid)?;
                let first_level = levels.first().ok_or(XmlErsError::Invalid)?;
                for expected in &expected_leaves {
                    if !first_level.iter().any(|entry| entry == expected) {
                        return Err(XmlErsError::DigestMismatch);
                    }
                }
                compute_reduced_hash_tree_root(chain.digest_alg, levels)
                    .map_err(|_| XmlErsError::Invalid)?
            } else if ats_idx > 0 {
                let prev_ts_idx = global_ts_idx.checked_sub(1).ok_or(XmlErsError::Invalid)?;
                let prev_ts_c14n = subtree_at_with_mode(
                    text,
                    XMLERS_NS,
                    "TimeStamp",
                    prev_ts_idx,
                    chain.c14n_mode,
                )
                .map_err(|_| XmlErsError::Invalid)?;
                let prev_ts_digest = chain.digest_alg.digest(&prev_ts_c14n);
                match &ats.hash_tree {
                    None => prev_ts_digest,
                    Some(levels) => {
                        let first_level = levels.first().ok_or(XmlErsError::Invalid)?;
                        if !first_level.iter().any(|entry| entry == &prev_ts_digest) {
                            return Err(XmlErsError::DigestMismatch);
                        }
                        compute_reduced_hash_tree_root(chain.digest_alg, levels)
                            .map_err(|_| XmlErsError::Invalid)?
                    }
                }
            } else {
                let levels = ats.hash_tree.as_ref().ok_or(XmlErsError::Invalid)?;
                let first_level = levels.first().ok_or(XmlErsError::Invalid)?;
                let prev_seq_c14n = canonicalize_sequence_prefix(text, chain_idx, chain.c14n_mode)
                    .map_err(|_| XmlErsError::Invalid)?;
                let prev_seq_digest = chain.digest_alg.digest(&prev_seq_c14n);
                if !first_level.iter().any(|entry| entry == &prev_seq_digest) {
                    return Err(XmlErsError::DigestMismatch);
                }
                for expected in &expected_leaves {
                    if !first_level.iter().any(|entry| entry == expected) {
                        return Err(XmlErsError::DigestMismatch);
                    }
                }
                compute_reduced_hash_tree_root(chain.digest_alg, levels)
                    .map_err(|_| XmlErsError::Invalid)?
            };

            targets.push(XmlErsTimestampTarget {
                chain_index: chain_idx,
                ats_index: ats_idx,
                digest_algorithm: chain.digest_alg,
                expected_digest,
                token_der: ats.token_der.clone(),
            });
            global_ts_idx += 1;
        }
    }

    Ok(ExtractedXmlErs {
        chain_count: parsed.chains.len(),
        timestamps: targets,
    })
}

/// Computes the `(DigestAlgorithm, digest)` required to obtain a simple
/// timestamp renewal token (RFC 6283 §4.2) for an existing XMLERS document.
///
/// Canonicalizes the last `<TimeStamp>` element in the last
/// `<ArchiveTimeStampChain>` using that chain's `<CanonicalizationMethod>` and
/// hashes it with that chain's `<DigestMethod>`.
pub fn xml_evidence_record_renewal_digest(
    xml_ers: &[u8],
) -> Result<(DigestAlgorithm, Vec<u8>), XadesError> {
    let text = parse_utf8_xml(xml_ers)?;
    let doc = Document::parse(text).map_err(|_| XadesError::InvalidXml)?;
    let parsed = parse_xml_ers_doc(&doc).map_err(|_| XadesError::InvalidXml)?;

    let last_chain = parsed.chains.last().ok_or(XadesError::InvalidXml)?;
    let last_ts_global_index = parsed
        .total_timestamps
        .checked_sub(1)
        .ok_or(XadesError::InvalidXml)?;
    let c14n_ts = subtree_at_with_mode(
        text,
        XMLERS_NS,
        "TimeStamp",
        last_ts_global_index,
        last_chain.c14n_mode,
    )?;
    Ok((
        last_chain.digest_alg,
        last_chain.digest_alg.digest(&c14n_ts),
    ))
}

/// Appends a simple timestamp renewal `<ArchiveTimeStamp>` (RFC 6283 §4.2) to
/// the last `<ArchiveTimeStampChain>` of `xml_ers`.
pub fn renew_xml_evidence_record_timestamp(
    xml_ers: &[u8],
    token_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if token_der.is_empty() {
        return Err(XadesError::Encoding);
    }
    let text = parse_utf8_xml(xml_ers)?;
    let doc = Document::parse(text).map_err(|_| XadesError::InvalidXml)?;
    let parsed = parse_xml_ers_doc(&doc).map_err(|_| XadesError::InvalidXml)?;
    let last_chain = parsed.chains.last().ok_or(XadesError::InvalidXml)?;
    if last_chain.timestamps.len() >= MAX_ATS_PER_CHAIN {
        return Err(XadesError::InputTooLarge);
    }
    let next_order = last_chain.timestamps.len() + 1;

    let (close_chain, prefix) =
        find_last_closing_tag(text, "ArchiveTimeStampChain").ok_or(XadesError::InvalidXml)?;
    let pfx = prefix.map(|p| format!("{p}:")).unwrap_or_default();

    let mut fragment = String::with_capacity(256 + token_der.len() * 2);
    fragment.push_str(&format!(r#"<{pfx}ArchiveTimeStamp Order="{next_order}">"#));
    write_timestamp_prefixed(&mut fragment, &pfx, token_der);
    fragment.push_str(&format!("</{pfx}ArchiveTimeStamp>"));

    let mut out = String::with_capacity(text.len() + fragment.len());
    out.push_str(&text[..close_chain]);
    out.push_str(&fragment);
    out.push_str(&text[close_chain..]);

    let bytes = out.into_bytes();
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    Ok(bytes)
}

/// Computes the Merkle root digest required for an RFC 6283 §4.3 hash-tree
/// renewal starting a new `<ArchiveTimeStampChain>` with `new_digest_alg`.
///
/// The new chain's first `<HashTree>` covers the canonicalized existing
/// `<ArchiveTimeStampSequence>` (using Exclusive C14N) together with all
/// `data_objects`.
pub fn xml_evidence_record_hash_tree_renewal_digest(
    xml_ers: &[u8],
    data_objects: &[&[u8]],
    new_digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, XadesError> {
    if data_objects.is_empty() || data_objects.len() + 1 > MAX_DIGESTS_PER_LEVEL {
        return Err(XadesError::Encoding);
    }
    let text = parse_utf8_xml(xml_ers)?;
    let doc = Document::parse(text).map_err(|_| XadesError::InvalidXml)?;
    let _ = parse_xml_ers_doc(&doc).map_err(|_| XadesError::InvalidXml)?;

    let seq_c14n = canonicalize_sequence_prefix(text, usize::MAX, C14nMode::Exclusive)?;
    let mut leaves = Vec::with_capacity(data_objects.len() + 1);
    leaves.push(new_digest_alg.digest(&seq_c14n));
    for obj in data_objects {
        leaves.push(new_digest_alg.digest(obj));
    }
    leaves.sort();
    compute_reduced_hash_tree_root(new_digest_alg, &[leaves])
}

/// Appends a new `<ArchiveTimeStampChain>` (RFC 6283 §4.3 hash-tree renewal)
/// using `new_digest_alg` and `token_der`.
pub fn renew_xml_evidence_record_hash_tree(
    xml_ers: &[u8],
    data_objects: &[&[u8]],
    new_digest_alg: DigestAlgorithm,
    token_der: &[u8],
) -> Result<Vec<u8>, XadesError> {
    if data_objects.is_empty()
        || data_objects.len() + 1 > MAX_DIGESTS_PER_LEVEL
        || token_der.is_empty()
    {
        return Err(XadesError::Encoding);
    }
    let text = parse_utf8_xml(xml_ers)?;
    let doc = Document::parse(text).map_err(|_| XadesError::InvalidXml)?;
    let parsed = parse_xml_ers_doc(&doc).map_err(|_| XadesError::InvalidXml)?;
    if parsed.chains.len() >= MAX_CHAINS {
        return Err(XadesError::InputTooLarge);
    }

    let seq_c14n = canonicalize_sequence_prefix(text, usize::MAX, C14nMode::Exclusive)?;
    let mut leaves = Vec::with_capacity(data_objects.len() + 1);
    leaves.push(new_digest_alg.digest(&seq_c14n));
    for obj in data_objects {
        leaves.push(new_digest_alg.digest(obj));
    }
    leaves.sort();

    let next_chain_order = parsed.chains.len() + 1;
    let digest_uri = digest_uri(new_digest_alg);

    let (close_seq, prefix) =
        find_last_closing_tag(text, "ArchiveTimeStampSequence").ok_or(XadesError::InvalidXml)?;
    let pfx = prefix.map(|p| format!("{p}:")).unwrap_or_default();

    let mut fragment = String::with_capacity(512 + token_der.len() * 2);
    fragment.push_str(&format!(
        r#"<{pfx}ArchiveTimeStampChain Order="{next_chain_order}">"#
    ));
    fragment.push_str(&format!(r#"<{pfx}DigestMethod Algorithm="{digest_uri}"/>"#));
    fragment.push_str(&format!(
        r#"<{pfx}CanonicalizationMethod Algorithm="{EXC}"/>"#
    ));
    fragment.push_str(&format!(r#"<{pfx}ArchiveTimeStamp Order="1">"#));
    write_hash_tree_prefixed(&mut fragment, &pfx, &[leaves]);
    write_timestamp_prefixed(&mut fragment, &pfx, token_der);
    fragment.push_str(&format!("</{pfx}ArchiveTimeStamp>"));
    fragment.push_str(&format!("</{pfx}ArchiveTimeStampChain>"));

    let mut out = String::with_capacity(text.len() + fragment.len());
    out.push_str(&text[..close_seq]);
    out.push_str(&fragment);
    out.push_str(&text[close_seq..]);

    let bytes = out.into_bytes();
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    Ok(bytes)
}

/// Parses an RFC 6283 XML Evidence Record, verifies its hash trees and renewal
/// chaining against `data_objects`, and returns all RFC 3161 timestamp targets
/// for cryptographic verification.
pub fn extract_xml_evidence_record(
    xml_ers: &[u8],
    data_objects: &[&[u8]],
) -> Result<ExtractedXmlErs, XmlErsError> {
    if data_objects.is_empty() {
        return Err(XmlErsError::Invalid);
    }
    let text = parse_utf8_xml(xml_ers).map_err(|_| XmlErsError::Invalid)?;
    let doc = Document::parse(text).map_err(|_| XmlErsError::Invalid)?;
    let parsed = parse_xml_ers_doc(&doc)?;

    let mut targets = Vec::new();
    let mut global_ts_idx = 0usize;

    for (chain_idx, chain) in parsed.chains.iter().enumerate() {
        for (ats_idx, ats) in chain.timestamps.iter().enumerate() {
            let expected_digest = if chain_idx == 0 && ats_idx == 0 {
                let levels = ats.hash_tree.as_ref().ok_or(XmlErsError::Invalid)?;
                let first_level = levels.first().ok_or(XmlErsError::Invalid)?;
                for obj in data_objects {
                    let obj_digest = chain.digest_alg.digest(obj);
                    if !first_level.iter().any(|entry| entry == &obj_digest) {
                        return Err(XmlErsError::DigestMismatch);
                    }
                }
                compute_reduced_hash_tree_root(chain.digest_alg, levels)
                    .map_err(|_| XmlErsError::Invalid)?
            } else if ats_idx > 0 {
                // RFC 6283 §4.2: simple timestamp renewal covers canonicalized previous <TimeStamp>.
                let prev_ts_idx = global_ts_idx.checked_sub(1).ok_or(XmlErsError::Invalid)?;
                let prev_ts_c14n = subtree_at_with_mode(
                    text,
                    XMLERS_NS,
                    "TimeStamp",
                    prev_ts_idx,
                    chain.c14n_mode,
                )
                .map_err(|_| XmlErsError::Invalid)?;
                let prev_ts_digest = chain.digest_alg.digest(&prev_ts_c14n);
                match &ats.hash_tree {
                    None => prev_ts_digest,
                    Some(levels) => {
                        let first_level = levels.first().ok_or(XmlErsError::Invalid)?;
                        if !first_level.iter().any(|entry| entry == &prev_ts_digest) {
                            return Err(XmlErsError::DigestMismatch);
                        }
                        compute_reduced_hash_tree_root(chain.digest_alg, levels)
                            .map_err(|_| XmlErsError::Invalid)?
                    }
                }
            } else {
                // RFC 6283 §4.3: hash-tree renewal starting a new <ArchiveTimeStampChain>.
                let levels = ats.hash_tree.as_ref().ok_or(XmlErsError::Invalid)?;
                let first_level = levels.first().ok_or(XmlErsError::Invalid)?;
                let prev_seq_c14n = canonicalize_sequence_prefix(text, chain_idx, chain.c14n_mode)
                    .map_err(|_| XmlErsError::Invalid)?;
                let prev_seq_digest = chain.digest_alg.digest(&prev_seq_c14n);
                if !levels
                    .iter()
                    .any(|lvl| lvl.iter().any(|entry| entry == &prev_seq_digest))
                {
                    return Err(XmlErsError::DigestMismatch);
                }
                for obj in data_objects {
                    let obj_digest = chain.digest_alg.digest(obj);
                    if !first_level.iter().any(|entry| entry == &obj_digest) {
                        return Err(XmlErsError::DigestMismatch);
                    }
                }
                compute_reduced_hash_tree_root(chain.digest_alg, levels)
                    .map_err(|_| XmlErsError::Invalid)?
            };

            targets.push(XmlErsTimestampTarget {
                chain_index: chain_idx,
                ats_index: ats_idx,
                digest_algorithm: chain.digest_alg,
                expected_digest,
                token_der: ats.token_der.clone(),
            });
            global_ts_idx += 1;
        }
    }

    Ok(ExtractedXmlErs {
        chain_count: parsed.chains.len(),
        timestamps: targets,
    })
}

struct ParsedXmlErs {
    chains: Vec<ParsedChain>,
    total_timestamps: usize,
}

struct ParsedChain {
    digest_alg: DigestAlgorithm,
    c14n_mode: C14nMode,
    timestamps: Vec<ParsedAts>,
}

struct ParsedAts {
    hash_tree: Option<Vec<Vec<Vec<u8>>>>,
    token_der: Vec<u8>,
}

fn parse_utf8_xml(bytes: &[u8]) -> Result<&str, XadesError> {
    if bytes.is_empty() || bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(XadesError::InputTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| XadesError::InvalidXml)?;
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(XadesError::InvalidXml);
    }
    Ok(text)
}

fn parse_xml_ers_doc(doc: &Document<'_>) -> Result<ParsedXmlErs, XmlErsError> {
    let root = doc.root_element();
    if !is_ers_element(root, "EvidenceRecord") {
        return Err(XmlErsError::Invalid);
    }
    if let Some(version) = root.attribute("Version") {
        if version != "1.0" {
            return Err(XmlErsError::Unsupported);
        }
    }
    if root
        .children()
        .any(|child| is_ers_element(child, "EncryptionInformation"))
    {
        return Err(XmlErsError::Unsupported);
    }
    let seq = root
        .children()
        .find(|child| is_ers_element(*child, "ArchiveTimeStampSequence"))
        .ok_or(XmlErsError::Invalid)?;

    let mut raw_chains: Vec<(usize, Node<'_, '_>)> = Vec::new();
    for child in seq
        .children()
        .filter(|n| is_ers_element(*n, "ArchiveTimeStampChain"))
    {
        let order: usize = child
            .attribute("Order")
            .and_then(|v| v.parse().ok())
            .ok_or(XmlErsError::Invalid)?;
        raw_chains.push((order, child));
    }
    if raw_chains.is_empty() || raw_chains.len() > MAX_CHAINS {
        return Err(XmlErsError::Invalid);
    }
    raw_chains.sort_by_key(|(order, _)| *order);

    let mut chains = Vec::with_capacity(raw_chains.len());
    let mut total_timestamps = 0usize;
    for (idx, (order, chain_node)) in raw_chains.into_iter().enumerate() {
        if order != idx + 1 {
            return Err(XmlErsError::Invalid);
        }
        let digest_uri = chain_node
            .children()
            .find(|n| is_ers_element(*n, "DigestMethod"))
            .and_then(|n| n.attribute("Algorithm"))
            .ok_or(XmlErsError::Invalid)?;
        let digest_alg = parse_digest_uri(digest_uri).ok_or(XmlErsError::Unsupported)?;

        let c14n_uri = chain_node
            .children()
            .find(|n| is_ers_element(*n, "CanonicalizationMethod"))
            .and_then(|n| n.attribute("Algorithm"))
            .ok_or(XmlErsError::Invalid)?;
        let c14n_mode = parse_c14n_mode(c14n_uri).ok_or(XmlErsError::Unsupported)?;

        let mut raw_ats: Vec<(usize, Node<'_, '_>)> = Vec::new();
        for child in chain_node
            .children()
            .filter(|n| is_ers_element(*n, "ArchiveTimeStamp"))
        {
            let ats_order: usize = child
                .attribute("Order")
                .and_then(|v| v.parse().ok())
                .ok_or(XmlErsError::Invalid)?;
            raw_ats.push((ats_order, child));
        }
        if raw_ats.is_empty() || raw_ats.len() > MAX_ATS_PER_CHAIN {
            return Err(XmlErsError::Invalid);
        }
        raw_ats.sort_by_key(|(o, _)| *o);

        let mut timestamps = Vec::with_capacity(raw_ats.len());
        for (ats_idx, (ats_order, ats_node)) in raw_ats.into_iter().enumerate() {
            if ats_order != ats_idx + 1 {
                return Err(XmlErsError::Invalid);
            }
            let hash_tree = if let Some(ht_node) =
                ats_node.children().find(|n| is_ers_element(*n, "HashTree"))
            {
                Some(parse_hash_tree(ht_node)?)
            } else {
                None
            };
            let ts_node = ats_node
                .children()
                .find(|n| is_ers_element(*n, "TimeStamp"))
                .ok_or(XmlErsError::Invalid)?;
            let token_node = ts_node
                .children()
                .find(|n| is_ers_element(*n, "TimeStampToken"))
                .ok_or(XmlErsError::Invalid)?;
            if let Some(kind) = token_node.attribute("Type") {
                if kind != "RFC3161" {
                    return Err(XmlErsError::Unsupported);
                }
            }
            let b64: String = token_node
                .text()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let token_der = B64.decode(b64).map_err(|_| XmlErsError::Invalid)?;
            if token_der.is_empty() {
                return Err(XmlErsError::Invalid);
            }
            timestamps.push(ParsedAts {
                hash_tree,
                token_der,
            });
            total_timestamps += 1;
        }
        chains.push(ParsedChain {
            digest_alg,
            c14n_mode,
            timestamps,
        });
    }

    Ok(ParsedXmlErs {
        chains,
        total_timestamps,
    })
}

fn parse_hash_tree(ht_node: Node<'_, '_>) -> Result<Vec<Vec<Vec<u8>>>, XmlErsError> {
    let mut raw_seqs: Vec<(usize, Node<'_, '_>)> = Vec::new();
    for child in ht_node
        .children()
        .filter(|n| is_ers_element(*n, "Sequence"))
    {
        let order: usize = child
            .attribute("Order")
            .and_then(|v| v.parse().ok())
            .ok_or(XmlErsError::Invalid)?;
        raw_seqs.push((order, child));
    }
    if raw_seqs.is_empty() || raw_seqs.len() > MAX_TREE_DEPTH {
        return Err(XmlErsError::Invalid);
    }
    raw_seqs.sort_by_key(|(o, _)| *o);

    let mut levels = Vec::with_capacity(raw_seqs.len());
    for (idx, (order, seq_node)) in raw_seqs.into_iter().enumerate() {
        if order != idx + 1 {
            return Err(XmlErsError::Invalid);
        }
        let mut digests = Vec::new();
        for dv in seq_node
            .children()
            .filter(|n| is_ers_element(*n, "DigestValue"))
        {
            if digests.len() >= MAX_DIGESTS_PER_LEVEL {
                return Err(XmlErsError::Unsupported);
            }
            let b64: String = dv
                .text()
                .unwrap_or_default()
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let raw = B64.decode(b64).map_err(|_| XmlErsError::Invalid)?;
            if raw.is_empty() {
                return Err(XmlErsError::Invalid);
            }
            digests.push(raw);
        }
        if digests.is_empty() {
            return Err(XmlErsError::Invalid);
        }
        levels.push(digests);
    }
    Ok(levels)
}

/// Canonicalizes `<ArchiveTimeStampSequence>` keeping only the first
/// `keep_chains` `<ArchiveTimeStampChain>` children (or all chains when
/// `keep_chains == usize::MAX`).
fn canonicalize_sequence_prefix(
    xml: &str,
    keep_chains: usize,
    mode: C14nMode,
) -> Result<Vec<u8>, XadesError> {
    if keep_chains == usize::MAX {
        return subtree_at_with_mode(xml, XMLERS_NS, "ArchiveTimeStampSequence", 0, mode);
    }
    let doc = Document::parse(xml).map_err(|_| XadesError::InvalidXml)?;
    let seq = doc
        .root_element()
        .children()
        .find(|n| is_ers_element(*n, "ArchiveTimeStampSequence"))
        .ok_or(XadesError::InvalidXml)?;
    let mut ranges: Vec<std::ops::Range<usize>> = seq
        .children()
        .filter(|n| is_ers_element(*n, "ArchiveTimeStampChain"))
        .skip(keep_chains)
        .map(|n| n.range())
        .collect();
    if ranges.is_empty() {
        return subtree_at_with_mode(xml, XMLERS_NS, "ArchiveTimeStampSequence", 0, mode);
    }
    ranges.sort_by_key(|r| r.start);
    let mut stripped = String::with_capacity(xml.len());
    let mut cursor = 0usize;
    for r in ranges {
        stripped.push_str(&xml[cursor..r.start]);
        cursor = r.end;
    }
    stripped.push_str(&xml[cursor..]);
    subtree_at_with_mode(&stripped, XMLERS_NS, "ArchiveTimeStampSequence", 0, mode)
}

fn is_ers_element(node: Node<'_, '_>, local_name: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == local_name
        && node.tag_name().namespace() == Some(XMLERS_NS)
}

fn hash_sorted_digests(digest_alg: DigestAlgorithm, digests: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = digests.iter().map(Vec::as_slice).collect();
    sorted.sort();
    let total: usize = sorted.iter().map(|s| s.len()).sum();
    let mut concat = Vec::with_capacity(total);
    for d in sorted {
        concat.extend_from_slice(d);
    }
    digest_alg.digest(&concat)
}

fn digest_uri(alg: DigestAlgorithm) -> &'static str {
    match alg {
        DigestAlgorithm::Sha256 => SHA256,
        DigestAlgorithm::Sha384 => SHA384,
        DigestAlgorithm::Sha512 => SHA512,
    }
}

fn parse_digest_uri(uri: &str) -> Option<DigestAlgorithm> {
    match uri {
        SHA256 => Some(DigestAlgorithm::Sha256),
        SHA384 => Some(DigestAlgorithm::Sha384),
        SHA512 => Some(DigestAlgorithm::Sha512),
        _ => None,
    }
}

fn find_last_closing_tag<'a>(xml: &'a str, local_name: &str) -> Option<(usize, Option<&'a str>)> {
    let suffix = format!("{local_name}>");
    let mut search_end = xml.len();
    while let Some(pos) = xml[..search_end].rfind(&suffix) {
        let before = &xml[..pos];
        if let Some(open_slash) = before.rfind("</") {
            let between = &xml[open_slash + 2..pos];
            if between.is_empty() {
                return Some((open_slash, None));
            }
            if let Some(prefix) = between.strip_suffix(':') {
                if !prefix.is_empty()
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                {
                    return Some((open_slash, Some(prefix)));
                }
            }
        }
        search_end = pos;
    }
    None
}

fn write_hash_tree(out: &mut String, levels: &[Vec<Vec<u8>>]) {
    write_hash_tree_prefixed(out, "", levels);
}

fn write_hash_tree_prefixed(out: &mut String, pfx: &str, levels: &[Vec<Vec<u8>>]) {
    out.push_str(&format!("<{pfx}HashTree>"));
    for (idx, level) in levels.iter().enumerate() {
        out.push_str(&format!(r#"<{pfx}Sequence Order="{}">"#, idx + 1));
        for digest in level {
            out.push_str(&format!("<{pfx}DigestValue>"));
            out.push_str(&B64.encode(digest));
            out.push_str(&format!("</{pfx}DigestValue>"));
        }
        out.push_str(&format!("</{pfx}Sequence>"));
    }
    out.push_str(&format!("</{pfx}HashTree>"));
}

fn write_timestamp(out: &mut String, token_der: &[u8]) {
    write_timestamp_prefixed(out, "", token_der);
}

fn write_timestamp_prefixed(out: &mut String, pfx: &str, token_der: &[u8]) {
    out.push_str(&format!(
        r#"<{pfx}TimeStamp><{pfx}TimeStampToken Type="RFC3161">"#
    ));
    out.push_str(&B64.encode(token_der));
    out.push_str(&format!("</{pfx}TimeStampToken></{pfx}TimeStamp>"));
}
