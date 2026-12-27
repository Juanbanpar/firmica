//! ETSI EN 319 162-1 embedded Evidence Records inside ASiC-E containers.
//!
//! Embeds RFC 4998 ASN.1 (`META-INF/evidencerecord001.ers`) or RFC 6283 XML
//! (`META-INF/evidencerecord001.xml`) Evidence Records paired with
//! `META-INF/ASiCEvidenceRecordManifest001.xml`, and verifies embedded Evidence
//! Records offline against container entries and RFC 3161 timestamps.

use crate::{
    manifest::{
        decode_zip_uri, digest_method_uri, encode_zip_uri, escape_xml_attr, parse_digest_method_uri,
    },
    zip_io::{read_container, validate_entry_name, write_container},
    AsicError, AsicKind, AsicPayload, ASIC_E_MIMETYPE, ASIC_NS, ASIC_S_MIMETYPE,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::{
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use roxmltree::{Document, Node};
use std::collections::{BTreeMap, BTreeSet};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Wire format for an Evidence Record embedded in an ASiC-E container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsicEvidenceRecordKind {
    /// RFC 4998 ASN.1 DER Evidence Record (`META-INF/evidencerecordNNN.ers`).
    Asn1Ers,
    /// RFC 6283 XML Evidence Record (`META-INF/evidencerecordNNN.xml`).
    XmlErs,
}

/// Offline verification result for one Evidence Record embedded in an ASiC container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsicEvidenceRecordCheck {
    /// ZIP entry path of the Evidence Record (e.g. `META-INF/evidencerecord001.ers`).
    pub entry_name: String,
    /// Associated `META-INF/ASiCEvidenceRecordManifest*.xml` entry, if present.
    pub manifest_name: Option<String>,
    /// Detected wire format (`Asn1Ers` or `XmlErs`).
    pub kind: AsicEvidenceRecordKind,
    /// Overall integrity of the manifest bindings, Merkle tree, and RFC 3161 timestamps.
    pub status: Integrity,
    /// Number of `ArchiveTimeStampChain` entries verified.
    pub chain_count: usize,
    /// Chronological RFC 3161 `TimeStampToken` verification results.
    pub timestamps: Vec<TimestampCheck>,
}

/// Create a standalone ETSI EN 319 162-1 §4.3.2 **ASiC-S Evidence Record container**
/// containing one root payload file and `META-INF/evidencerecord.ers` (ASN.1) or
/// `META-INF/evidencerecord.xml` (XMLERS).
pub fn create_asic_s_evidence_record<F, E>(
    payload: AsicPayload<'_>,
    kind: AsicEvidenceRecordKind,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    validate_entry_name(payload.name, true, true)?;
    let (er_name, er_bytes) = build_er_for_entries(
        kind,
        &[(
            payload.name,
            payload.mime_type.unwrap_or("application/octet-stream"),
            payload.bytes,
        )],
        digest_alg,
        nonce,
        exchange_tsa,
        true,
    )?;
    write_container(
        ASIC_S_MIMETYPE,
        &[(payload.name, payload.bytes), (er_name.as_str(), &er_bytes)],
    )
}

/// Embed an RFC 4998 ASN.1 or RFC 6283 XML Evidence Record into an existing **ASiC-S**
/// (`META-INF/evidencerecord.{ers,xml}`) or **ASiC-E** (`META-INF/evidencerecordNNN.{ers,xml}` +
/// `META-INF/ASiCEvidenceRecordManifestNNN.xml`) container covering all payload documents,
/// signatures, manifests, and timestamps currently in the archive.
pub fn add_evidence_record<F, E>(
    container_bytes: &[u8],
    kind: AsicEvidenceRecordKind,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let mut container = read_container(container_bytes)?;
    let mut covered: Vec<(&str, &str, &[u8])> = Vec::new();
    for (name, bytes) in &container.entries {
        if name == "mimetype" || name == "META-INF/manifest.xml" {
            continue;
        }
        let mime = guess_mime_type(name);
        covered.push((name.as_str(), mime, bytes.as_slice()));
    }
    if covered.is_empty() {
        return Err(AsicError::InvalidContainer);
    }

    if container.kind == AsicKind::Simple {
        let (er_uri, er_bytes) =
            build_er_for_entries(kind, &covered, digest_alg, nonce, exchange_tsa, true)?;
        container.entries.insert(er_uri, er_bytes);
        let ordered: Vec<(&str, &[u8])> = container
            .entries
            .iter()
            .filter(|(k, _)| k.as_str() != "mimetype")
            .map(|(k, v)| (k.as_str(), v.as_slice()))
            .collect();
        return write_container(ASIC_S_MIMETYPE, &ordered);
    }

    let ext = match kind {
        AsicEvidenceRecordKind::Asn1Ers => "ers",
        AsicEvidenceRecordKind::XmlErs => "xml",
    };
    let er_uri = next_available_name(&container.entries, "META-INF/evidencerecord", ext)?;
    let manifest_uri = next_available_name(
        &container.entries,
        "META-INF/ASiCEvidenceRecordManifest",
        "xml",
    )?;
    let manifest_bytes = build_er_manifest(&er_uri, &covered, digest_alg);
    let (_, er_bytes) =
        build_er_for_entries(kind, &covered, digest_alg, nonce, exchange_tsa, false)?;

    container.entries.insert(manifest_uri, manifest_bytes);
    container.entries.insert(er_uri, er_bytes);
    let ordered: Vec<(&str, &[u8])> = container
        .entries
        .iter()
        .filter(|(k, _)| k.as_str() != "mimetype")
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    write_container(ASIC_E_MIMETYPE, &ordered)
}

/// Perform an **in-place RFC 4998 §5.2 / RFC 6283 §4.2 simple timestamp renewal** on an
/// embedded ASN.1 or XML Evidence Record inside an ASiC-S or ASiC-E container (targeting
/// `target_er_entry`, or the last embedded ER when `None`).
pub fn renew_evidence_record_timestamp<F, E>(
    container_bytes: &[u8],
    target_er_entry: Option<&str>,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let mut container = read_container(container_bytes)?;
    let er_entry = resolve_er_entry(&container.entries, target_er_entry)?;
    let er_bytes = container
        .entries
        .get(&er_entry)
        .ok_or(AsicError::InvalidContainer)?
        .clone();

    let renewed = if er_bytes.starts_with(&[0x30]) {
        firmica_cades::ers::renew_evidence_record_timestamp(&er_bytes, nonce, exchange_tsa)
            .map_err(|_| AsicError::InvalidContainer)?
    } else {
        let (alg, digest) = firmica_xades::ers::xml_evidence_record_renewal_digest(&er_bytes)
            .map_err(|_| AsicError::InvalidContainer)?;
        let tsq = firmica_cades::build_timestamp_request_digest(alg, &digest, nonce)
            .map_err(|_| AsicError::InvalidContainer)?;
        let tsr = exchange_tsa(&tsq).map_err(|_| AsicError::InvalidContainer)?;
        let tst_der =
            firmica_cades::extract_verified_timestamp_token_digest(&tsr, alg, &digest, nonce)
                .map_err(|_| AsicError::InvalidContainer)?;
        firmica_xades::ers::renew_xml_evidence_record_timestamp(&er_bytes, &tst_der)
            .map_err(|_| AsicError::InvalidContainer)?
    };

    container.entries.insert(er_entry, renewed);
    let mimetype = match container.kind {
        AsicKind::Simple => ASIC_S_MIMETYPE,
        AsicKind::Extended => ASIC_E_MIMETYPE,
    };
    let ordered: Vec<(&str, &[u8])> = container
        .entries
        .iter()
        .filter(|(k, _)| k.as_str() != "mimetype")
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    write_container(mimetype, &ordered)
}

/// Perform an **in-place RFC 4998 §5.3 / RFC 6283 §4.3 hash-tree renewal** on an embedded
/// ASN.1 or XML Evidence Record inside an ASiC-S or ASiC-E container, upgrading to
/// `new_digest_alg`.
pub fn renew_evidence_record_hash_tree<F, E>(
    container_bytes: &[u8],
    target_er_entry: Option<&str>,
    new_digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let mut container = read_container(container_bytes)?;
    let er_entry = resolve_er_entry(&container.entries, target_er_entry)?;
    let er_bytes = container
        .entries
        .get(&er_entry)
        .ok_or(AsicError::InvalidContainer)?
        .clone();

    // Find covered data objects (via matching ASiCEvidenceRecordManifest if present, else direct targets).
    let covered_names = find_covered_entries_for_er(&container.entries, &er_entry)?;
    let covered_pairs: Vec<(&str, &[u8])> = covered_names
        .iter()
        .map(|name| {
            let b = container
                .entries
                .get(name)
                .ok_or(AsicError::InvalidContainer)?;
            Ok((name.as_str(), b.as_slice()))
        })
        .collect::<Result<Vec<_>, AsicError>>()?;

    let renewed = if er_bytes.starts_with(&[0x30]) {
        let raw_slices: Vec<&[u8]> = covered_pairs.iter().map(|(_, b)| *b).collect();
        firmica_cades::ers::renew_evidence_record_hash_tree(
            &er_bytes,
            &raw_slices,
            new_digest_alg,
            nonce,
            exchange_tsa,
        )
        .map_err(|_| AsicError::InvalidContainer)?
    } else {
        let owned_objects: Vec<Vec<u8>> = covered_pairs
            .iter()
            .map(|(name, bytes)| {
                if name.ends_with(".xml") {
                    firmica_xades::ers::canonicalize_xml_data_object(bytes)
                        .unwrap_or_else(|| bytes.to_vec())
                } else {
                    bytes.to_vec()
                }
            })
            .collect();
        let slices: Vec<&[u8]> = owned_objects.iter().map(Vec::as_slice).collect();
        let root = firmica_xades::ers::xml_evidence_record_hash_tree_renewal_digest(
            &er_bytes,
            &slices,
            new_digest_alg,
        )
        .map_err(|_| AsicError::InvalidContainer)?;
        let tsq = firmica_cades::build_timestamp_request_digest(new_digest_alg, &root, nonce)
            .map_err(|_| AsicError::InvalidContainer)?;
        let tsr = exchange_tsa(&tsq).map_err(|_| AsicError::InvalidContainer)?;
        let tst_der = firmica_cades::extract_verified_timestamp_token_digest(
            &tsr,
            new_digest_alg,
            &root,
            nonce,
        )
        .map_err(|_| AsicError::InvalidContainer)?;
        firmica_xades::ers::renew_xml_evidence_record_hash_tree(
            &er_bytes,
            &slices,
            new_digest_alg,
            &tst_der,
        )
        .map_err(|_| AsicError::InvalidContainer)?
    };

    container.entries.insert(er_entry, renewed);
    let mimetype = match container.kind {
        AsicKind::Simple => ASIC_S_MIMETYPE,
        AsicKind::Extended => ASIC_E_MIMETYPE,
    };
    let ordered: Vec<(&str, &[u8])> = container
        .entries
        .iter()
        .filter(|(k, _)| k.as_str() != "mimetype")
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    write_container(mimetype, &ordered)
}

fn build_er_for_entries<F, E>(
    kind: AsicEvidenceRecordKind,
    covered: &[(&str, &str, &[u8])],
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
    asic_s_name: bool,
) -> Result<(String, Vec<u8>), AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let default_name = match (kind, asic_s_name) {
        (AsicEvidenceRecordKind::Asn1Ers, true) => "META-INF/evidencerecord.ers",
        (AsicEvidenceRecordKind::XmlErs, true) => "META-INF/evidencerecord.xml",
        (AsicEvidenceRecordKind::Asn1Ers, false) => "META-INF/evidencerecord001.ers",
        (AsicEvidenceRecordKind::XmlErs, false) => "META-INF/evidencerecord001.xml",
    };
    let er_bytes = match kind {
        AsicEvidenceRecordKind::Asn1Ers => {
            let data_objects: Vec<&[u8]> = covered.iter().map(|(_, _, bytes)| *bytes).collect();
            firmica_cades::ers::create_evidence_record(
                &data_objects,
                digest_alg,
                nonce,
                exchange_tsa,
            )
            .map_err(|_| AsicError::InvalidContainer)?
        }
        AsicEvidenceRecordKind::XmlErs => {
            let owned_objects: Vec<Vec<u8>> = covered
                .iter()
                .map(|(name, _, bytes)| {
                    if name.ends_with(".xml") {
                        firmica_xades::ers::canonicalize_xml_data_object(bytes)
                            .unwrap_or_else(|| bytes.to_vec())
                    } else {
                        bytes.to_vec()
                    }
                })
                .collect();
            let data_objects: Vec<&[u8]> = owned_objects.iter().map(Vec::as_slice).collect();
            let root =
                firmica_xades::ers::xml_evidence_record_root_digest(&data_objects, digest_alg)
                    .map_err(|_| AsicError::InvalidContainer)?;
            let tsq = firmica_cades::build_timestamp_request_digest(digest_alg, &root, nonce)
                .map_err(|_| AsicError::InvalidContainer)?;
            let tsr = exchange_tsa(&tsq).map_err(|_| AsicError::InvalidContainer)?;
            let tst_der = firmica_cades::extract_verified_timestamp_token_digest(
                &tsr, digest_alg, &root, nonce,
            )
            .map_err(|_| AsicError::InvalidContainer)?;
            firmica_xades::ers::build_xml_evidence_record_with_token(
                &data_objects,
                digest_alg,
                &tst_der,
            )
            .map_err(|_| AsicError::InvalidContainer)?
        }
    };
    Ok((default_name.to_owned(), er_bytes))
}

fn resolve_er_entry(
    entries: &BTreeMap<String, Vec<u8>>,
    target: Option<&str>,
) -> Result<String, AsicError> {
    if let Some(name) = target {
        if entries.contains_key(name) && is_er_entry(name) {
            return Ok(name.to_owned());
        }
        return Err(AsicError::InvalidContainer);
    }
    entries
        .keys()
        .rev()
        .find(|name| is_er_entry(name))
        .cloned()
        .ok_or(AsicError::InvalidContainer)
}

fn find_covered_entries_for_er(
    entries: &BTreeMap<String, Vec<u8>>,
    er_entry: &str,
) -> Result<Vec<String>, AsicError> {
    for (name, manifest_bytes) in entries {
        if let Some(leaf) = name.strip_prefix("META-INF/") {
            if !leaf.contains('/')
                && leaf.contains("ASiCEvidenceRecordManifest")
                && leaf.ends_with(".xml")
            {
                if let Ok((sig_uri, covered)) =
                    parse_and_verify_er_manifest(manifest_bytes, entries)
                {
                    if sig_uri == er_entry {
                        return Ok(covered);
                    }
                }
            }
        }
    }
    let direct: Vec<String> = entries
        .keys()
        .filter(|name| {
            *name != "mimetype"
                && *name != "META-INF/manifest.xml"
                && !is_er_entry(name)
                && !name.contains("ASiCEvidenceRecordManifest")
        })
        .cloned()
        .collect();
    if direct.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    Ok(direct)
}

/// Offline-verify all embedded Evidence Records (`META-INF/evidencerecord*.ers|.xml`
/// and any accompanying `META-INF/ASiCEvidenceRecordManifest*.xml`) inside an ASiC container.
pub fn verify_evidence_records(
    container_bytes: &[u8],
) -> Result<Vec<AsicEvidenceRecordCheck>, AsicError> {
    let container = read_container(container_bytes)?;
    let mut results = Vec::new();
    let mut seen_er_entries = BTreeSet::new();

    // 1. Manifest-referenced Evidence Records (ETSI EN 319 162-1 ASiC-E).
    for (name, manifest_bytes) in &container.entries {
        let Some(leaf) = name.strip_prefix("META-INF/") else {
            continue;
        };
        if leaf.contains('/')
            || !leaf.contains("ASiCEvidenceRecordManifest")
            || !leaf.ends_with(".xml")
        {
            continue;
        }
        let (er_uri, covered_uris) =
            parse_and_verify_er_manifest(manifest_bytes, &container.entries)?;
        let er_bytes = container
            .entries
            .get(&er_uri)
            .ok_or(AsicError::InvalidContainer)?;
        seen_er_entries.insert(er_uri.clone());
        let mut target_items: Vec<(&str, &[u8])> = Vec::with_capacity(covered_uris.len());
        for uri in &covered_uris {
            let bytes = container
                .entries
                .get(uri)
                .ok_or(AsicError::InvalidContainer)?;
            target_items.push((uri.as_str(), bytes.as_slice()));
        }
        let check = verify_er_blob(&er_uri, Some(name.clone()), er_bytes, &target_items)?;
        results.push(check);
    }

    // 2. Direct (manifest-less) META-INF/evidencerecord*.ers|.xml entries.
    let direct_targets: Vec<(&str, &[u8])> = container
        .entries
        .iter()
        .filter(|(name, _)| {
            *name != "mimetype"
                && *name != "META-INF/manifest.xml"
                && !is_er_entry(name)
                && !name.contains("ASiCEvidenceRecordManifest")
        })
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();

    for (name, er_bytes) in &container.entries {
        if !is_er_entry(name) || seen_er_entries.contains(name) {
            continue;
        }
        let check = verify_er_blob(name, None, er_bytes, &direct_targets)?;
        results.push(check);
    }

    Ok(results)
}

fn verify_er_blob(
    entry_name: &str,
    manifest_name: Option<String>,
    er_bytes: &[u8],
    data_objects: &[(&str, &[u8])],
) -> Result<AsicEvidenceRecordCheck, AsicError> {
    let trimmed = er_bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &er_bytes[i..])
        .unwrap_or(&[]);
    if trimmed.starts_with(b"<") {
        let canonical_owned: Vec<Vec<u8>> = data_objects
            .iter()
            .map(|(name, bytes)| {
                if name.ends_with(".xml") {
                    firmica_xades::ers::canonicalize_xml_data_object(bytes)
                        .unwrap_or_else(|| bytes.to_vec())
                } else {
                    bytes.to_vec()
                }
            })
            .collect();
        let canonical_slices: Vec<&[u8]> = canonical_owned.iter().map(Vec::as_slice).collect();
        let raw_slices: Vec<&[u8]> = data_objects.iter().map(|(_, b)| *b).collect();
        let extracted_res =
            firmica_xades::ers::extract_xml_evidence_record(er_bytes, &canonical_slices).or_else(
                |_| firmica_xades::ers::extract_xml_evidence_record(er_bytes, &raw_slices),
            );
        match extracted_res {
            Ok(extracted) => {
                let mut timestamps = Vec::with_capacity(extracted.timestamps.len());
                let mut all_valid = !extracted.timestamps.is_empty();
                for target in &extracted.timestamps {
                    let ts = firmica_cades::verify_timestamp_token_digest(
                        &target.token_der,
                        target.digest_algorithm,
                        &target.expected_digest,
                    );
                    if ts.status != Integrity::Valid {
                        all_valid = false;
                    }
                    timestamps.push(ts);
                }
                Ok(AsicEvidenceRecordCheck {
                    entry_name: entry_name.to_owned(),
                    manifest_name,
                    kind: AsicEvidenceRecordKind::XmlErs,
                    status: if all_valid {
                        Integrity::Valid
                    } else {
                        Integrity::Invalid
                    },
                    chain_count: extracted.chain_count,
                    timestamps,
                })
            }
            Err(firmica_xades::ers::XmlErsError::DigestMismatch) => Ok(AsicEvidenceRecordCheck {
                entry_name: entry_name.to_owned(),
                manifest_name,
                kind: AsicEvidenceRecordKind::XmlErs,
                status: Integrity::Invalid,
                chain_count: 0,
                timestamps: Vec::new(),
            }),
            Err(_) => Err(AsicError::InvalidContainer),
        }
    } else if er_bytes.starts_with(&[0x30]) {
        let raw_slices: Vec<&[u8]> = data_objects.iter().map(|(_, b)| *b).collect();
        let check = firmica_cades::ers::verify_evidence_record(er_bytes, &raw_slices)
            .map_err(|_| AsicError::InvalidContainer)?;
        Ok(AsicEvidenceRecordCheck {
            entry_name: entry_name.to_owned(),
            manifest_name,
            kind: AsicEvidenceRecordKind::Asn1Ers,
            status: check.status,
            chain_count: check.chain_count,
            timestamps: check.timestamps,
        })
    } else {
        Err(AsicError::InvalidContainer)
    }
}

fn is_er_entry(name: &str) -> bool {
    let Some(leaf) = name.strip_prefix("META-INF/") else {
        return false;
    };
    !leaf.contains('/')
        && leaf.contains("evidencerecord")
        && (leaf.ends_with(".ers") || leaf.ends_with(".xml"))
}

fn next_available_name(
    entries: &std::collections::BTreeMap<String, Vec<u8>>,
    prefix: &str,
    ext: &str,
) -> Result<String, AsicError> {
    for n in 1..=999 {
        let candidate = format!("{prefix}{n:03}.{ext}");
        if !entries.contains_key(&candidate) {
            return Ok(candidate);
        }
    }
    Err(AsicError::InvalidContainer)
}

fn build_er_manifest(
    er_uri: &str,
    entries: &[(&str, &str, &[u8])],
    digest: DigestAlgorithm,
) -> Vec<u8> {
    let digest_uri = digest_method_uri(digest);
    let mut xml = String::with_capacity(512 + entries.len() * 192);
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>");
    xml.push_str(&format!(
        "<asic:ASiCManifest xmlns:asic=\"{ASIC_NS}\" xmlns:ds=\"{DS}\">"
    ));
    xml.push_str(&format!(
        "<asic:SigReference URI=\"{}\"/>",
        escape_xml_attr(&encode_zip_uri(er_uri))
    ));
    for &(uri, mime, bytes) in entries {
        let hash = B64.encode(digest.digest(bytes));
        xml.push_str(&format!(
            "<asic:DataObjectReference URI=\"{}\" MimeType=\"{}\"><ds:DigestMethod Algorithm=\"{digest_uri}\"/><ds:DigestValue>{hash}</ds:DigestValue></asic:DataObjectReference>",
            escape_xml_attr(&encode_zip_uri(uri)),
            escape_xml_attr(mime),
        ));
    }
    xml.push_str("</asic:ASiCManifest>");
    xml.into_bytes()
}

fn parse_and_verify_er_manifest(
    manifest_bytes: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<(String, Vec<String>), AsicError> {
    let xml = std::str::from_utf8(manifest_bytes).map_err(|_| AsicError::InvalidContainer)?;
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 10_000,
            ..Default::default()
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;
    let root = doc.root_element();
    if !root.has_tag_name((ASIC_NS, "ASiCManifest")) {
        return Err(AsicError::InvalidContainer);
    }

    let mut sig_uri = None;
    let mut covered = Vec::new();
    for child in root.children().filter(Node::is_element) {
        if child.has_tag_name((ASIC_NS, "SigReference")) {
            let raw_uri = child.attribute("URI").ok_or(AsicError::InvalidContainer)?;
            let decoded = decode_zip_uri(raw_uri)?;
            if !decoded.starts_with("META-INF/") || sig_uri.replace(decoded).is_some() {
                return Err(AsicError::InvalidContainer);
            }
        } else if child.has_tag_name((ASIC_NS, "DataObjectReference")) {
            let raw_uri = child.attribute("URI").ok_or(AsicError::InvalidContainer)?;
            let decoded = decode_zip_uri(raw_uri)?;
            if decoded == "mimetype" {
                return Err(AsicError::InvalidContainer);
            }
            let digest_method = child
                .children()
                .find(|n| n.has_tag_name((DS, "DigestMethod")))
                .and_then(|n| n.attribute("Algorithm"))
                .ok_or(AsicError::InvalidContainer)?;
            let digest_alg =
                parse_digest_method_uri(digest_method).ok_or(AsicError::UnsupportedContainer)?;
            let digest_value = child
                .children()
                .find(|n| n.has_tag_name((DS, "DigestValue")))
                .and_then(|n| n.text())
                .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
                .ok_or(AsicError::InvalidContainer)?;
            let expected = B64
                .decode(digest_value)
                .map_err(|_| AsicError::InvalidContainer)?;
            let Some(entry_bytes) = entries.get(&decoded) else {
                return Err(AsicError::InvalidContainer);
            };
            if expected.as_slice() != digest_alg.digest(entry_bytes).as_slice() {
                return Err(AsicError::InvalidContainer);
            }
            covered.push(decoded);
        }
    }
    let sig_uri = sig_uri.ok_or(AsicError::InvalidContainer)?;
    if covered.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    Ok((sig_uri, covered))
}

fn guess_mime_type(name: &str) -> &'static str {
    if name.ends_with(".p7s") {
        "application/pkcs7-signature"
    } else if name.ends_with(".xml") {
        "text/xml"
    } else if name.ends_with(".tst") {
        "application/vnd.etsi.timestamp-token"
    } else if name.ends_with(".ers") {
        "application/ers"
    } else if name.ends_with(".pdf") {
        "application/pdf"
    } else if name.ends_with(".txt") {
        "text/plain"
    } else if name.ends_with(".json") {
        "application/json"
    } else {
        "application/octet-stream"
    }
}
