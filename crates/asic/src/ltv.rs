//! ETSI EN 319 162-1 ASiC-S and ASiC-E Long-Term Validation (**B-T**, **B-LT**, and **B-LTA**).
//!
//! Supports all four container profiles:
//! - **ASiC-S with CAdES**: upgrades `META-INF/signature.p7s` via CAdES-B-T, CAdES-B-LT,
//!   and CAdES-B-LTA (`id-aa-ets-archiveTimestampV3` + `id-aa-ATSHashIndex-v3`).
//! - **ASiC-E with CAdES**: upgrades `META-INF/signature*.p7s` via CAdES-B-T / CAdES-B-LT,
//!   and appends `META-INF/ASiCArchiveManifest.xml` + `META-INF/timestamp*.tst` per
//!   ETSI EN 319 162-1 §5.4 for **B-LTA** (with manifest chaining on renewal).
//! - **ASiC-S & ASiC-E with XAdES**: upgrades `META-INF/signatures*.xml` via XAdES-B-T
//!   (`<xades:SignatureTimeStamp>`), XAdES-B-LT (`<xades:CertificateValues>` /
//!   `<xades:RevocationValues>`), and XAdES-B-LTA (`<xades141:ArchiveTimeStamp>` covering
//!   ZIP payload octets and signature elements per ETSI EN 319 132-1 §5.5.2.2).

use crate::{
    manifest::{
        build_archive_manifest, decode_zip_uri, parse_and_verify_archive_manifest, ArchiveEntryRef,
    },
    zip_io::{read_container, write_container, ParsedContainer},
    AsicError, AsicKind, ASIC_E_MIMETYPE, ASIC_S_MIMETYPE,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use firmica_cades::CadesValidationData;
use firmica_signing::{
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use firmica_xades::{XadesValidationData, XADES141};
use roxmltree::{Document, Node};
use std::collections::BTreeMap;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XADES: &str = "http://uri.etsi.org/01903/v1.3.2#";
const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const C14N_11: &str = "http://www.w3.org/2006/12/xml-c14n11";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Validation-related DER material to embed into an ASiC-S or ASiC-E container for **B-LT**.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AsicValidationData {
    /// DER-encoded X.509 certificates.
    pub certificates: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 CRLs (`CertificateList`).
    pub crls: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 `OCSPResponse` blobs.
    pub ocsps: Vec<Vec<u8>>,
}

/// Offline summary of embedded ASiC-S/E validation material and archive timestamps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AsicLtvSummary {
    /// Total certificates embedded across signatures in the container.
    pub certificate_value_count: usize,
    /// Total CRLs embedded across signatures in the container.
    pub crl_value_count: usize,
    /// Total OCSP responses embedded across signatures in the container.
    pub ocsp_value_count: usize,
    /// Offline cryptographic checks of embedded archive timestamps (`archive-time-stamp-v3`,
    /// `<xades141:ArchiveTimeStamp>`, or `META-INF/ASiCArchiveManifest*.xml` + `.tst`).
    pub archive_timestamps: Vec<TimestampCheck>,
}

enum TargetSignature {
    Cades {
        sig_entry: String,
        detached_entry: String,
    },
    Xades {
        sig_entry: String,
    },
}

/// Extract the exact signature bytes to timestamp for upgrading an ASiC-S or ASiC-E
/// container to **B-T** (raw CMS signature value for CAdES, or canonicalized
/// `<ds:SignatureValue>` for XAdES).
pub fn signature_timestamp_input(container_bytes: &[u8]) -> Result<Vec<u8>, AsicError> {
    signature_timestamp_input_for_entry(container_bytes, None)
}

/// Per-entry variant of [`signature_timestamp_input`] targeting a specific signature ZIP
/// path (e.g. `"META-INF/signature001.p7s"` or `"META-INF/signatures001.xml"`), or the
/// latest signature when `target_entry` is `None`.
pub fn signature_timestamp_input_for_entry(
    container_bytes: &[u8],
    target_entry: Option<&str>,
) -> Result<Vec<u8>, AsicError> {
    let container = read_container(container_bytes)?;
    match resolve_target_signature(&container, target_entry)? {
        TargetSignature::Cades { sig_entry, .. } => {
            let p7s = container
                .entries
                .get(&sig_entry)
                .ok_or(AsicError::InvalidContainer)?;
            Ok(firmica_cades::latest_signature_value(p7s)?)
        }
        TargetSignature::Xades { sig_entry } => {
            let xml = container
                .entries
                .get(&sig_entry)
                .ok_or(AsicError::InvalidContainer)?;
            firmica_xades::latest_signature_value_c14n(xml).map_err(|_| AsicError::InvalidContainer)
        }
    }
}

/// Upgrade an ASiC-S or ASiC-E container to **B-T** by embedding a verified RFC 3161
/// `TimeStampToken` into its latest signature entry (`META-INF/signature*.p7s` or
/// `META-INF/signatures*.xml`).
pub fn add_signature_timestamp(
    container_bytes: &[u8],
    token_der: &[u8],
) -> Result<Vec<u8>, AsicError> {
    add_signature_timestamp_for_entry(container_bytes, None, token_der)
}

/// Per-entry variant of [`add_signature_timestamp`] targeting a specific signature ZIP path
/// in multi-signature or mixed CAdES+XAdES containers.
pub fn add_signature_timestamp_for_entry(
    container_bytes: &[u8],
    target_entry: Option<&str>,
    token_der: &[u8],
) -> Result<Vec<u8>, AsicError> {
    let mut container = read_container(container_bytes)?;
    match resolve_target_signature(&container, target_entry)? {
        TargetSignature::Cades { sig_entry, .. } => {
            let p7s = container
                .entries
                .get(&sig_entry)
                .ok_or(AsicError::InvalidContainer)?;
            let updated = firmica_cades::add_timestamp_token(p7s, token_der)?;
            container.entries.insert(sig_entry, updated);
        }
        TargetSignature::Xades { sig_entry } => {
            let xml = container
                .entries
                .get(&sig_entry)
                .ok_or(AsicError::InvalidContainer)?;
            let target = firmica_xades::latest_signature_value_c14n(xml)
                .map_err(|_| AsicError::InvalidContainer)?;
            if firmica_cades::verify_timestamp_token(token_der, &[&target]).status
                != Integrity::Valid
            {
                return Err(AsicError::InvalidContainer);
            }
            let updated = firmica_xades::add_timestamp_token(xml, token_der)
                .map_err(|_| AsicError::InvalidContainer)?;
            container.entries.insert(sig_entry, updated);
        }
    }
    rewrite_container(&container)
}

/// Upgrade an ASiC-S or ASiC-E container to **B-LT** by embedding validation data
/// (certificates, CRLs, OCSP responses) into its latest signature entry.
pub fn add_validation_data(
    container_bytes: &[u8],
    data: &AsicValidationData,
) -> Result<Vec<u8>, AsicError> {
    add_validation_data_for_entry(container_bytes, None, data)
}

/// Per-entry variant of [`add_validation_data`] targeting a specific signature ZIP path
/// in multi-signature or mixed CAdES+XAdES containers.
pub fn add_validation_data_for_entry(
    container_bytes: &[u8],
    target_entry: Option<&str>,
    data: &AsicValidationData,
) -> Result<Vec<u8>, AsicError> {
    let mut container = read_container(container_bytes)?;
    match resolve_target_signature(&container, target_entry)? {
        TargetSignature::Cades { sig_entry, .. } => {
            let target_cms_entry = if container.kind == AsicKind::Extended && target_entry.is_none()
            {
                container
                    .entries
                    .get("META-INF/ASiCArchiveManifest.xml")
                    .and_then(|manifest_bytes| {
                        parse_and_verify_archive_manifest(manifest_bytes, &container.entries).ok()
                    })
                    .filter(|tst_uri| container.entries.contains_key(tst_uri))
                    .unwrap_or(sig_entry)
            } else {
                sig_entry
            };
            let cms_bytes = container
                .entries
                .get(&target_cms_entry)
                .ok_or(AsicError::InvalidContainer)?;
            let updated = firmica_cades::add_validation_data(
                cms_bytes,
                &CadesValidationData {
                    certificates: data.certificates.clone(),
                    crls: data.crls.clone(),
                    ocsps: data.ocsps.clone(),
                },
            )?;
            container.entries.insert(target_cms_entry, updated);
        }
        TargetSignature::Xades { sig_entry } => {
            let xml = container
                .entries
                .get(&sig_entry)
                .ok_or(AsicError::InvalidContainer)?;
            let updated = firmica_xades::add_validation_data(
                xml,
                &XadesValidationData {
                    certificates: data.certificates.clone(),
                    crls: data.crls.clone(),
                    ocsps: data.ocsps.clone(),
                },
            )
            .map_err(|_| AsicError::InvalidContainer)?;
            container.entries.insert(sig_entry, updated);
        }
    }
    rewrite_container(&container)
}

/// Upgrade an ASiC-S or ASiC-E container to **B-LTA** using a caller-supplied sans-IO
/// RFC 3161 timestamp callback (`timestamp_fn` receives the exact raw message-imprint
/// input bytes and returns a verified DER `TimeStampToken`).
pub fn add_archive_timestamp<F, E>(
    container_bytes: &[u8],
    digest_alg: DigestAlgorithm,
    timestamp_fn: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    add_archive_timestamp_for_entry(container_bytes, None, digest_alg, timestamp_fn)
}

/// Per-entry variant of [`add_archive_timestamp`] targeting a specific signature ZIP path
/// (or the latest signature when `target_entry` is `None`).
pub fn add_archive_timestamp_for_entry<F, E>(
    container_bytes: &[u8],
    target_entry: Option<&str>,
    digest_alg: DigestAlgorithm,
    timestamp_fn: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let mut container = read_container(container_bytes)?;
    match resolve_target_signature(&container, target_entry)? {
        TargetSignature::Cades {
            sig_entry,
            detached_entry,
        } => {
            if container.kind == AsicKind::Simple {
                let p7s = container
                    .entries
                    .get(&sig_entry)
                    .ok_or(AsicError::InvalidContainer)?;
                let payload = container
                    .entries
                    .get(&detached_entry)
                    .ok_or(AsicError::InvalidContainer)?;
                let imprint = firmica_cades::build_archive_timestamp_v3_input(
                    p7s,
                    Some(payload),
                    digest_alg,
                )?;
                let token_der = timestamp_fn(&imprint).map_err(|_| AsicError::InvalidContainer)?;
                if firmica_cades::verify_timestamp_token(&token_der, &[&imprint]).status
                    != Integrity::Valid
                {
                    return Err(AsicError::InvalidContainer);
                }
                let updated = firmica_cades::add_archive_timestamp_v3(p7s, &token_der)?;
                container.entries.insert(sig_entry, updated);
            } else {
                // ETSI EN 319 162-1 §5.4: ASiC-E with CAdES uses META-INF/ASiCArchiveManifest.xml
                // + META-INF/timestampNNN.tst. If an existing ASiCArchiveManifest.xml is present,
                // rename it to the next numbered manifest and mark it Rootfile="true".
                let previous_root_name = if let Some(prev_bytes) =
                    container.entries.remove("META-INF/ASiCArchiveManifest.xml")
                {
                    let numbered = next_numbered_entry(
                        &container.entries,
                        "META-INF/ASiCArchiveManifest",
                        ".xml",
                    );
                    container.entries.insert(numbered.clone(), prev_bytes);
                    Some(numbered)
                } else {
                    None
                };

                let tst_entry =
                    next_numbered_entry(&container.entries, "META-INF/timestamp", ".tst");
                let refs: Vec<ArchiveEntryRef<'_>> = container
                    .entries
                    .iter()
                    .filter(|(name, _)| *name != "mimetype")
                    .map(|(name, bytes)| ArchiveEntryRef {
                        uri: name.as_str(),
                        mime_type: infer_asic_entry_mime(name),
                        bytes: bytes.as_slice(),
                        rootfile: previous_root_name.as_deref() == Some(name.as_str()),
                    })
                    .collect();
                let archive_manifest_xml = build_archive_manifest(&tst_entry, &refs, digest_alg);
                let token_der =
                    timestamp_fn(&archive_manifest_xml).map_err(|_| AsicError::InvalidContainer)?;
                if firmica_cades::verify_timestamp_token(&token_der, &[&archive_manifest_xml])
                    .status
                    != Integrity::Valid
                {
                    return Err(AsicError::InvalidContainer);
                }
                container.entries.insert(
                    "META-INF/ASiCArchiveManifest.xml".to_owned(),
                    archive_manifest_xml,
                );
                container.entries.insert(tst_entry, token_der);
            }
        }
        TargetSignature::Xades { sig_entry } => {
            let xml = container
                .entries
                .get(&sig_entry)
                .ok_or(AsicError::InvalidContainer)?;
            let imprint = compute_asic_xades_archive_input(
                xml,
                &container.entries,
                C14nMode::Exclusive,
                None,
            )?;
            let token_der = timestamp_fn(&imprint).map_err(|_| AsicError::InvalidContainer)?;
            if firmica_cades::verify_timestamp_token(&token_der, &[&imprint]).status
                != Integrity::Valid
            {
                return Err(AsicError::InvalidContainer);
            }
            let updated = firmica_xades::add_archive_timestamp(xml, &token_der)
                .map_err(|_| AsicError::InvalidContainer)?;
            container.entries.insert(sig_entry, updated);
        }
    }
    rewrite_container(&container)
}

/// Inspect an ASiC-S or ASiC-E container offline for embedded validation data
/// and verify all archive timestamps (`archive-time-stamp-v3`, `<xades141:ArchiveTimeStamp>`,
/// and `META-INF/ASiCArchiveManifest*.xml` + `META-INF/timestamp*.tst`).
pub fn inspect_ltv(container_bytes: &[u8]) -> Result<AsicLtvSummary, AsicError> {
    let container = read_container(container_bytes)?;
    let mut summary = AsicLtvSummary::default();

    // 1. Inspect CAdES signature entries (ASiC-S and ASiC-E).
    if container.kind == AsicKind::Simple {
        let root_payload = container
            .entries
            .iter()
            .find(|(name, _)| *name != "mimetype" && !name.starts_with("META-INF/"))
            .map(|(_, bytes)| bytes.as_slice());
        if let Some(p7s) = container.entries.get("META-INF/signature.p7s") {
            let cades = firmica_cades::inspect_ltv(p7s, root_payload)
                .map_err(|_| AsicError::InvalidContainer)?;
            summary.certificate_value_count += cades.certificate_count;
            summary.crl_value_count += cades.crl_count;
            summary.ocsp_value_count += cades.ocsp_count;
            summary.archive_timestamps.extend(cades.archive_timestamps);
        }
    } else {
        for (name, bytes) in &container.entries {
            let Some(leaf) = name.strip_prefix("META-INF/") else {
                continue;
            };
            if !leaf.contains('/') && leaf.contains("ASiCManifest") && leaf.ends_with(".xml") {
                let parsed = crate::manifest::parse_and_verify_manifest(bytes, &container.entries)?;
                if let Some(p7s) = container.entries.get(&parsed.sig_uri) {
                    let cades = firmica_cades::inspect_ltv(p7s, Some(bytes))
                        .map_err(|_| AsicError::InvalidContainer)?;
                    summary.certificate_value_count += cades.certificate_count;
                    summary.crl_value_count += cades.crl_count;
                    summary.ocsp_value_count += cades.ocsp_count;
                    summary.archive_timestamps.extend(cades.archive_timestamps);
                }
            }
        }

        // ASiC-E archive manifests + detached RFC 3161 timestamp tokens (ETSI EN 319 162-1 §5.4).
        for (name, manifest_bytes) in &container.entries {
            let Some(leaf) = name.strip_prefix("META-INF/") else {
                continue;
            };
            if !leaf.contains('/')
                && leaf.starts_with("ASiCArchiveManifest")
                && leaf.ends_with(".xml")
            {
                match parse_and_verify_archive_manifest(manifest_bytes, &container.entries) {
                    Ok(tst_uri) => {
                        let check = container
                            .entries
                            .get(&tst_uri)
                            .map(|tst| {
                                firmica_cades::verify_timestamp_token(tst, &[manifest_bytes])
                            })
                            .unwrap_or_else(|| Integrity::Invalid.into());
                        summary.archive_timestamps.push(check);
                    }
                    Err(_) => summary.archive_timestamps.push(Integrity::Invalid.into()),
                }
            }
        }
    }

    // 2. Inspect XAdES signature entries (ASiC-S and ASiC-E).
    for (name, xml_bytes) in &container.entries {
        let Some(leaf) = name.strip_prefix("META-INF/") else {
            continue;
        };
        if !leaf.contains('/') && leaf.contains("signatures") && leaf.ends_with(".xml") {
            inspect_asic_xades_ltv(xml_bytes, &container.entries, &mut summary)?;
        }
    }

    Ok(summary)
}

/// Extract embedded DER certificates, CRLs, OCSP responses, and verified archive
/// timestamps from an ASiC-S or ASiC-E container (CAdES or XAdES).
pub fn extract_validation_data(
    container_bytes: &[u8],
) -> Result<(AsicValidationData, Vec<TimestampCheck>), AsicError> {
    let container = read_container(container_bytes)?;
    let mut data = AsicValidationData::default();
    let mut archive_timestamps = Vec::new();

    let push_unique = |dest: &mut Vec<Vec<u8>>, src: Vec<Vec<u8>>| {
        for item in src {
            if !dest.contains(&item) {
                dest.push(item);
            }
        }
    };

    if container.kind == AsicKind::Simple {
        if let Some(p7s) = container.entries.get("META-INF/signature.p7s") {
            let payload_name = container
                .entries
                .keys()
                .find(|name| name.as_str() != "mimetype" && !name.starts_with("META-INF/"))
                .ok_or(AsicError::InvalidContainer)?;
            let payload = container
                .entries
                .get(payload_name)
                .ok_or(AsicError::InvalidContainer)?;
            let (cades_data, cades_ats) =
                firmica_cades::extract_validation_data(p7s, Some(payload))
                    .map_err(|_| AsicError::InvalidContainer)?;
            push_unique(&mut data.certificates, cades_data.certificates);
            push_unique(&mut data.crls, cades_data.crls);
            push_unique(&mut data.ocsps, cades_data.ocsps);
            archive_timestamps.extend(cades_ats);
        }
    } else {
        for (name, bytes) in &container.entries {
            let Some(leaf) = name.strip_prefix("META-INF/") else {
                continue;
            };
            if !leaf.contains('/') && leaf.contains("ASiCManifest") && leaf.ends_with(".xml") {
                let parsed = crate::manifest::parse_and_verify_manifest(bytes, &container.entries)?;
                if let Some(p7s) = container.entries.get(&parsed.sig_uri) {
                    let (cades_data, cades_ats) =
                        firmica_cades::extract_validation_data(p7s, Some(bytes))
                            .map_err(|_| AsicError::InvalidContainer)?;
                    push_unique(&mut data.certificates, cades_data.certificates);
                    push_unique(&mut data.crls, cades_data.crls);
                    push_unique(&mut data.ocsps, cades_data.ocsps);
                    archive_timestamps.extend(cades_ats);
                }
            }
        }

        for (name, manifest_bytes) in &container.entries {
            let Some(leaf) = name.strip_prefix("META-INF/") else {
                continue;
            };
            if !leaf.contains('/')
                && leaf.starts_with("ASiCArchiveManifest")
                && leaf.ends_with(".xml")
            {
                match parse_and_verify_archive_manifest(manifest_bytes, &container.entries) {
                    Ok(tst_uri) => {
                        let check = container
                            .entries
                            .get(&tst_uri)
                            .map(|tst| {
                                if let Ok((tst_data, _)) =
                                    firmica_cades::extract_validation_data(tst, None)
                                {
                                    push_unique(&mut data.certificates, tst_data.certificates);
                                    push_unique(&mut data.crls, tst_data.crls);
                                    push_unique(&mut data.ocsps, tst_data.ocsps);
                                }
                                firmica_cades::verify_timestamp_token(tst, &[manifest_bytes])
                            })
                            .unwrap_or_else(|| Integrity::Invalid.into());
                        archive_timestamps.push(check);
                    }
                    Err(_) => archive_timestamps.push(Integrity::Invalid.into()),
                }
            }
        }
    }

    for (name, xml_bytes) in &container.entries {
        let Some(leaf) = name.strip_prefix("META-INF/") else {
            continue;
        };
        if !leaf.contains('/') && leaf.contains("signatures") && leaf.ends_with(".xml") {
            let text = std::str::from_utf8(xml_bytes).map_err(|_| AsicError::InvalidContainer)?;
            let doc = Document::parse_with_options(
                text,
                roxmltree::ParsingOptions {
                    allow_dtd: false,
                    nodes_limit: 100_000,
                    ..Default::default()
                },
            )
            .map_err(|_| AsicError::InvalidContainer)?;

            let decode_node = |node: Node<'_, '_>| -> Option<Vec<u8>> {
                let b64: String = node
                    .text()?
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                let bytes = B64.decode(b64).ok()?;
                (!bytes.is_empty()).then_some(bytes)
            };

            for node in doc.descendants().filter(Node::is_element) {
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
                            .ok_or(AsicError::UnsupportedContainer)?,
                        None => C14nMode::Inclusive,
                    };
                    let check = node
                        .children()
                        .find(|c| c.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                        .and_then(decode_node)
                        .and_then(|token_der| {
                            let imprint = compute_asic_xades_archive_input(
                                xml_bytes,
                                &container.entries,
                                c14n_mode,
                                Some(node.id()),
                            )
                            .ok()?;
                            Some(firmica_cades::verify_timestamp_token(
                                &token_der,
                                &[&imprint],
                            ))
                        })
                        .unwrap_or_else(|| Integrity::Invalid.into());
                    archive_timestamps.push(check);
                }
            }
        }
    }

    Ok((data, archive_timestamps))
}

fn inspect_asic_xades_ltv(
    xml_bytes: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
    summary: &mut AsicLtvSummary,
) -> Result<(), AsicError> {
    let text = std::str::from_utf8(xml_bytes).map_err(|_| AsicError::InvalidContainer)?;
    let doc = Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;

    for node in doc.descendants().filter(Node::is_element) {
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
                    .ok_or(AsicError::UnsupportedContainer)?,
                None => C14nMode::Inclusive,
            };
            let check = node
                .children()
                .find(|c| c.has_tag_name((XADES, "EncapsulatedTimeStamp")))
                .and_then(|n| n.text())
                .and_then(|t| {
                    let b64: String = t.chars().filter(|c| !c.is_whitespace()).collect();
                    B64.decode(b64).ok()
                })
                .and_then(|token_der| {
                    let imprint = compute_asic_xades_archive_input(
                        xml_bytes,
                        entries,
                        c14n_mode,
                        Some(node.id()),
                    )
                    .ok()?;
                    Some(firmica_cades::verify_timestamp_token(
                        &token_der,
                        &[&imprint],
                    ))
                })
                .unwrap_or_else(|| Integrity::Invalid.into());
            summary.archive_timestamps.push(check);
        }
    }
    Ok(())
}

/// Compute ETSI EN 319 132-1 §5.5.2.2 `<xades141:ArchiveTimeStamp>` input for the
/// last `<ds:Signature>` inside an ASiC `<asic:XAdESSignatures>` XML entry, resolving
/// relative ZIP entry `<ds:Reference>` URIs directly from `entries`.
fn compute_asic_xades_archive_input(
    xml_bytes: &[u8],
    entries: &BTreeMap<String, Vec<u8>>,
    c14n_mode: C14nMode,
    stop_before_archive_id: Option<roxmltree::NodeId>,
) -> Result<Vec<u8>, AsicError> {
    let text = std::str::from_utf8(xml_bytes).map_err(|_| AsicError::InvalidContainer)?;
    let doc = Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| AsicError::InvalidContainer)?;
    let sig = if let Some(archive_id) = stop_before_archive_id {
        doc.get_node(archive_id)
            .and_then(|n| {
                n.ancestors().find(|a| {
                    a.has_tag_name((DS, "Signature"))
                        && !a
                            .ancestors()
                            .skip(1)
                            .any(|p| p.has_tag_name((DS, "Signature")))
                })
            })
            .ok_or(AsicError::InvalidContainer)?
    } else {
        doc.descendants()
            .rfind(|n| {
                n.has_tag_name((DS, "Signature"))
                    && !n
                        .ancestors()
                        .skip(1)
                        .any(|a| a.has_tag_name((DS, "Signature")))
            })
            .ok_or(AsicError::InvalidContainer)?
    };

    let mut ids: BTreeMap<&str, Node<'_, '_>> = BTreeMap::new();
    for node in doc.descendants().filter(Node::is_element) {
        for attr in node.attributes() {
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(AsicError::InvalidContainer);
            }
        }
    }

    let c14n_doc = bergshamra_xml::uppsala::parse(text).map_err(|_| AsicError::InvalidContainer)?;
    let append_element =
        |out: &mut Vec<u8>, target: Node<'_, '_>, mode: C14nMode| -> Result<(), AsicError> {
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
                .ok_or(AsicError::InvalidContainer)?;
            let elements = XmlDocument::find_elements(&c14n_doc, ns, name);
            let &elem = elements.get(idx).ok_or(AsicError::InvalidContainer)?;
            let nodes = NodeSet::tree_without_comments(elem, &c14n_doc);
            let bytes = canonicalize_doc::<&str>(&c14n_doc, mode, Some(&nodes), &[])
                .map_err(|_| AsicError::InvalidContainer)?;
            out.extend_from_slice(&bytes);
            Ok(())
        };

    let mut out = Vec::new();

    // 1. All <ds:Reference> elements in order inside <ds:SignedInfo>.
    let signed_info = sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignedInfo")))
        .ok_or(AsicError::InvalidContainer)?;
    for reference in signed_info
        .children()
        .filter(|n| n.has_tag_name((DS, "Reference")))
    {
        let uri = reference
            .attribute("URI")
            .ok_or(AsicError::InvalidContainer)?;
        if let Some(id) = uri.strip_prefix('#') {
            let target = *ids.get(id).ok_or(AsicError::InvalidContainer)?;
            let ref_c14n = reference
                .children()
                .find(|n| n.has_tag_name((DS, "Transforms")))
                .and_then(|ts| {
                    ts.children()
                        .filter(|n| n.has_tag_name((DS, "Transform")))
                        .filter_map(|t| t.attribute("Algorithm").and_then(parse_c14n_mode))
                        .next_back()
                })
                .unwrap_or(c14n_mode);
            append_element(&mut out, target, ref_c14n)?;
        } else {
            let decoded = decode_zip_uri(uri)?;
            let entry_bytes = entries.get(&decoded).ok_or(AsicError::InvalidContainer)?;
            out.extend_from_slice(entry_bytes);
        }
    }

    // 2. <ds:SignedInfo>, <ds:SignatureValue>, <ds:KeyInfo>.
    append_element(&mut out, signed_info, c14n_mode)?;
    let sig_val = sig
        .children()
        .find(|n| n.has_tag_name((DS, "SignatureValue")))
        .ok_or(AsicError::InvalidContainer)?;
    append_element(&mut out, sig_val, c14n_mode)?;
    if let Some(key_info) = sig.children().find(|n| n.has_tag_name((DS, "KeyInfo"))) {
        append_element(&mut out, key_info, c14n_mode)?;
    }

    // 3. Preceding <xades:UnsignedSignatureProperties> children in order.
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
            if Some(child.id()) == stop_before_archive_id {
                break;
            }
            append_element(&mut out, child, c14n_mode)?;
        }
    }

    // 4. Non-QualifyingProperties <ds:Object> elements.
    for obj in sig.children().filter(|n| n.has_tag_name((DS, "Object"))) {
        if obj
            .children()
            .any(|c| c.has_tag_name((XADES, "QualifyingProperties")))
        {
            continue;
        }
        append_element(&mut out, obj, c14n_mode)?;
    }

    Ok(out)
}

fn resolve_target_signature(
    container: &ParsedContainer,
    target_entry: Option<&str>,
) -> Result<TargetSignature, AsicError> {
    if let Some(entry_name) = target_entry {
        if !container.entries.contains_key(entry_name) {
            return Err(AsicError::InvalidContainer);
        }
        if entry_name.ends_with(".xml") {
            return Ok(TargetSignature::Xades {
                sig_entry: entry_name.to_owned(),
            });
        }
        if entry_name.ends_with(".p7s") {
            if container.kind == AsicKind::Simple {
                let payload_entry = container
                    .entries
                    .keys()
                    .find(|name| *name != "mimetype" && !name.starts_with("META-INF/"))
                    .ok_or(AsicError::InvalidContainer)?
                    .clone();
                return Ok(TargetSignature::Cades {
                    sig_entry: entry_name.to_owned(),
                    detached_entry: payload_entry,
                });
            }
            for (manifest_name, manifest_bytes) in &container.entries {
                if manifest_name.strip_prefix("META-INF/").is_some_and(|leaf| {
                    !leaf.contains('/') && leaf.contains("ASiCManifest") && leaf.ends_with(".xml")
                }) {
                    if let Ok(parsed) = crate::manifest::parse_and_verify_manifest(
                        manifest_bytes,
                        &container.entries,
                    ) {
                        if parsed.sig_uri == entry_name {
                            return Ok(TargetSignature::Cades {
                                sig_entry: entry_name.to_owned(),
                                detached_entry: manifest_name.clone(),
                            });
                        }
                    }
                }
            }
            return Err(AsicError::InvalidContainer);
        }
        return Err(AsicError::UnsupportedContainer);
    }
    find_latest_signature(container)
}

fn find_latest_signature(container: &ParsedContainer) -> Result<TargetSignature, AsicError> {
    if container.kind == AsicKind::Simple {
        if container.entries.contains_key("META-INF/signature.p7s") {
            let payload_entry = container
                .entries
                .keys()
                .find(|name| *name != "mimetype" && !name.starts_with("META-INF/"))
                .ok_or(AsicError::InvalidContainer)?
                .clone();
            return Ok(TargetSignature::Cades {
                sig_entry: "META-INF/signature.p7s".to_owned(),
                detached_entry: payload_entry,
            });
        }
        if container.entries.contains_key("META-INF/signatures.xml") {
            return Ok(TargetSignature::Xades {
                sig_entry: "META-INF/signatures.xml".to_owned(),
            });
        }
        return Err(AsicError::InvalidContainer);
    }

    if let Some((manifest_name, manifest_bytes)) =
        container.entries.iter().rev().find(|(name, _)| {
            name.strip_prefix("META-INF/").is_some_and(|leaf| {
                !leaf.contains('/') && leaf.contains("ASiCManifest") && leaf.ends_with(".xml")
            })
        })
    {
        let parsed =
            crate::manifest::parse_and_verify_manifest(manifest_bytes, &container.entries)?;
        return Ok(TargetSignature::Cades {
            sig_entry: parsed.sig_uri,
            detached_entry: manifest_name.clone(),
        });
    }

    if let Some(xml_name) = container.entries.keys().rev().find(|name| {
        name.strip_prefix("META-INF/").is_some_and(|leaf| {
            !leaf.contains('/') && leaf.contains("signatures") && leaf.ends_with(".xml")
        })
    }) {
        return Ok(TargetSignature::Xades {
            sig_entry: xml_name.clone(),
        });
    }

    Err(AsicError::InvalidContainer)
}

fn rewrite_container(container: &ParsedContainer) -> Result<Vec<u8>, AsicError> {
    let mimetype = match container.kind {
        AsicKind::Simple => ASIC_S_MIMETYPE,
        AsicKind::Extended => ASIC_E_MIMETYPE,
    };
    let entries: Vec<(&str, &[u8])> = container
        .entries
        .iter()
        .filter(|(name, _)| *name != "mimetype")
        .map(|(name, bytes)| (name.as_str(), bytes.as_slice()))
        .collect();
    write_container(mimetype, &entries)
}

fn next_numbered_entry(entries: &BTreeMap<String, Vec<u8>>, prefix: &str, suffix: &str) -> String {
    for n in 1u32..=999 {
        let candidate = format!("{prefix}{n:03}{suffix}");
        if !entries.contains_key(&candidate) {
            return candidate;
        }
    }
    format!("{prefix}999{suffix}")
}

fn infer_asic_entry_mime(name: &str) -> &'static str {
    if name.ends_with(".p7s") || name.ends_with(".p7m") {
        "application/pkcs7-signature"
    } else if name.ends_with(".tst") {
        "application/vnd.etsi.timestamp-token"
    } else if name.ends_with(".xml") {
        "text/xml"
    } else if name.ends_with(".pdf") {
        "application/pdf"
    } else if name.ends_with(".txt") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

fn parse_c14n_mode(uri: &str) -> Option<C14nMode> {
    match uri {
        C14N_10 => Some(C14nMode::Inclusive),
        C14N_11 => Some(C14nMode::Inclusive11),
        EXC => Some(C14nMode::Exclusive),
        _ => None,
    }
}
