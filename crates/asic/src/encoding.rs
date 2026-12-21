use crate::{
    manifest::{
        build_archive_manifest, build_asic_manifest, build_odf_manifest, build_timestamp_manifest,
        ArchiveEntryRef,
    },
    xades_container::{append_xades_signature, build_xades_signatures},
    zip_io::{read_container, validate_entry_name, write_container},
    AsicError, ASIC_E_MIMETYPE, ASIC_S_MIMETYPE,
};
use firmica_cades::{ContentMode, SigningOptions as CadesSigningOptions};
use firmica_signing::{
    format::{CountersignTarget, SignaturePolicy, XadesOptions, XmlMode},
    verification::Integrity,
    DigestAlgorithm, SignatureAlgorithm, SigningKey,
};
use std::{
    collections::{BTreeMap, HashSet},
    time::SystemTime,
};

const MAX_PAYLOAD_FILES: usize = 32;

/// ETSI EN 319 162-1 container profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsicKind {
    /// Simple ASiC-S (`.asics`) associating one root-level file with detached signatures/timestamps/ERS.
    Simple,
    /// Extended ASiC-E (`.asice`) associating one or more files with manifests/signatures/timestamps/ERS.
    Extended,
}

/// Embedded signature syntax inside an ASiC container.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsicSignatureKind {
    /// CAdES detached CMS signature (`META-INF/signature*.p7s`).
    Cades,
    /// XAdES XML signature (`META-INF/signatures*.xml`).
    Xades,
}

/// One payload file to embed inside an ASiC-S or ASiC-E container.
#[derive(Clone, Copy, Debug)]
pub struct AsicPayload<'a> {
    /// Relative ZIP entry path (e.g. `"contract.pdf"` or `"docs/annex.xml"`).
    pub name: &'a str,
    /// Optional MIME type recorded in `ASiCManifest` / `<xades:DataObjectFormat>`.
    pub mime_type: Option<&'a str>,
    /// Exact raw bytes of the file.
    pub bytes: &'a [u8],
}

/// Explicit signing options for ASiC-S or ASiC-E container creation.
#[derive(Clone, Debug)]
pub struct AsicSigningOptions {
    /// Whether to embed CAdES or XAdES signatures.
    pub signature_kind: AsicSignatureKind,
    /// Required signature algorithm advertised by the signing key.
    pub algorithm: SignatureAlgorithm,
    /// Claimed signing time (unauthenticated caller claim).
    pub signing_time: SystemTime,
    /// Optional explicit signature policy.
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signer roles.
    pub claimed_roles: Vec<String>,
}

/// Create an ETSI EN 319 162-1 **ASiC-S** (`.asics`) container for a single root-level file.
pub fn sign_asic_s(
    key: &mut dyn SigningKey,
    payload: AsicPayload<'_>,
    options: AsicSigningOptions,
) -> Result<Vec<u8>, AsicError> {
    validate_entry_name(payload.name, true, true)?;
    let (sig_name, sig_bytes) = match options.signature_kind {
        AsicSignatureKind::Cades => {
            let p7s = firmica_cades::sign(
                key,
                payload.bytes,
                CadesSigningOptions {
                    algorithm: options.algorithm,
                    mode: ContentMode::Detached,
                    signing_time: options.signing_time,
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                },
            )?;
            ("META-INF/signature.p7s", p7s)
        }
        AsicSignatureKind::Xades => {
            let xml = build_xades_signatures(key, &[payload], &options)?;
            ("META-INF/signatures.xml", xml)
        }
    };
    write_container(
        ASIC_S_MIMETYPE,
        &[(payload.name, payload.bytes), (sig_name, &sig_bytes)],
    )
}

/// Create an ETSI EN 319 162-1 **ASiC-E** (`.asice`) container covering 1..=32 payload files.
pub fn sign_asic_e(
    key: &mut dyn SigningKey,
    payloads: &[AsicPayload<'_>],
    options: AsicSigningOptions,
) -> Result<Vec<u8>, AsicError> {
    if payloads.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    if payloads.len() > MAX_PAYLOAD_FILES {
        return Err(AsicError::InputTooLarge);
    }
    let mut seen = HashSet::with_capacity(payloads.len());
    for payload in payloads {
        validate_entry_name(payload.name, true, false)?;
        if !seen.insert(payload.name) {
            return Err(AsicError::InvalidName);
        }
    }

    let mut entries: Vec<(&str, &[u8])> = payloads.iter().map(|p| (p.name, p.bytes)).collect();
    match options.signature_kind {
        AsicSignatureKind::Cades => {
            let manifest_bytes = build_asic_manifest(
                "META-INF/signature001.p7s",
                payloads,
                options.algorithm.digest(),
            );
            let sig_bytes = firmica_cades::sign(
                key,
                &manifest_bytes,
                CadesSigningOptions {
                    algorithm: options.algorithm,
                    mode: ContentMode::Detached,
                    signing_time: options.signing_time,
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                },
            )?;
            entries.push(("META-INF/ASiCManifest001.xml", &manifest_bytes));
            entries.push(("META-INF/signature001.p7s", &sig_bytes));
            write_container(ASIC_E_MIMETYPE, &entries)
        }
        AsicSignatureKind::Xades => {
            let odf_manifest = build_odf_manifest(payloads);
            let sig_xml = build_xades_signatures(key, payloads, &options)?;
            entries.push(("META-INF/manifest.xml", &odf_manifest));
            entries.push(("META-INF/signatures001.xml", &sig_xml));
            write_container(ASIC_E_MIMETYPE, &entries)
        }
    }
}

/// Co-sign an existing **ASiC-S** container by adding a parallel CAdES `SignerInfo` into
/// `META-INF/signature.p7s` or appending a parallel `<ds:Signature>` inside
/// `META-INF/signatures.xml` (ETSI EN 319 162-1 §4.3.2 forbids mixing CAdES and XAdES in ASiC-S).
pub fn cosign_asic_s(
    existing_container: &[u8],
    key: &mut dyn SigningKey,
    options: AsicSigningOptions,
) -> Result<Vec<u8>, AsicError> {
    let mut container = read_container(existing_container)?;
    if container.kind != AsicKind::Simple {
        return Err(AsicError::UnsupportedContainer);
    }
    let payload_entries: Vec<(String, Vec<u8>)> = container
        .entries
        .iter()
        .filter(|(name, _)| *name != "mimetype" && !name.starts_with("META-INF/"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if payload_entries.len() != 1 || payload_entries[0].0.contains('/') {
        return Err(AsicError::InvalidContainer);
    }
    let (payload_name, payload_bytes) = &payload_entries[0];

    match options.signature_kind {
        AsicSignatureKind::Cades => {
            if container.entries.contains_key("META-INF/signatures.xml") {
                return Err(AsicError::UnsupportedContainer);
            }
            let existing_p7s = container
                .entries
                .get("META-INF/signature.p7s")
                .ok_or(AsicError::InvalidContainer)?;
            let updated = firmica_cades::cosign_detached(
                key,
                existing_p7s,
                payload_bytes,
                CadesSigningOptions {
                    algorithm: options.algorithm,
                    mode: ContentMode::Detached,
                    signing_time: options.signing_time,
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                },
                &firmica_cades::CadesExtendedOptions::default(),
            )?;
            container
                .entries
                .insert("META-INF/signature.p7s".to_owned(), updated);
        }
        AsicSignatureKind::Xades => {
            if container.entries.contains_key("META-INF/signature.p7s") {
                return Err(AsicError::UnsupportedContainer);
            }
            let existing_xml = container
                .entries
                .get("META-INF/signatures.xml")
                .ok_or(AsicError::InvalidContainer)?;
            let payload = AsicPayload {
                name: payload_name.as_str(),
                mime_type: None,
                bytes: payload_bytes.as_slice(),
            };
            let updated = append_xades_signature(existing_xml, key, &[payload], &options)?;
            container
                .entries
                .insert("META-INF/signatures.xml".to_owned(), updated);
        }
    }
    rewrite_entries(ASIC_S_MIMETYPE, &container.entries)
}

/// Co-sign an existing **ASiC-E** container covering all payload entries currently in the archive:
/// - `Cades`: adds `META-INF/ASiCManifestNNN.xml` + `META-INF/signatureNNN.p7s`.
/// - `Xades`: when `append_to_existing_xades_file` is `true` and a `META-INF/signatures*.xml`
///   entry exists, appends a parallel `<ds:Signature>` into the latest one; otherwise writes
///   a fresh `META-INF/signaturesNNN.xml` (ensuring `META-INF/manifest.xml` exists).
pub fn cosign_asic_e(
    existing_container: &[u8],
    key: &mut dyn SigningKey,
    options: AsicSigningOptions,
    append_to_existing_xades_file: bool,
) -> Result<Vec<u8>, AsicError> {
    let mut container = read_container(existing_container)?;
    if container.kind != AsicKind::Extended {
        return Err(AsicError::UnsupportedContainer);
    }
    let payload_owned: Vec<(String, Vec<u8>)> = container
        .entries
        .iter()
        .filter(|(name, _)| *name != "mimetype" && !name.starts_with("META-INF/"))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if payload_owned.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    let payloads: Vec<AsicPayload<'_>> = payload_owned
        .iter()
        .map(|(name, bytes)| AsicPayload {
            name: name.as_str(),
            mime_type: None,
            bytes: bytes.as_slice(),
        })
        .collect();

    match options.signature_kind {
        AsicSignatureKind::Cades => {
            let sig_uri = next_numbered(&container.entries, "META-INF/signature", ".p7s");
            let manifest_uri = next_numbered(&container.entries, "META-INF/ASiCManifest", ".xml");
            let manifest_bytes =
                build_asic_manifest(&sig_uri, &payloads, options.algorithm.digest());
            let sig_bytes = firmica_cades::sign(
                key,
                &manifest_bytes,
                CadesSigningOptions {
                    algorithm: options.algorithm,
                    mode: ContentMode::Detached,
                    signing_time: options.signing_time,
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                },
            )?;
            container.entries.insert(manifest_uri, manifest_bytes);
            container.entries.insert(sig_uri, sig_bytes);
        }
        AsicSignatureKind::Xades => {
            if !container.entries.contains_key("META-INF/manifest.xml") {
                container.entries.insert(
                    "META-INF/manifest.xml".to_owned(),
                    build_odf_manifest(&payloads),
                );
            }
            let existing_xades_name = if append_to_existing_xades_file {
                container
                    .entries
                    .keys()
                    .rev()
                    .find(|name| {
                        name.strip_prefix("META-INF/").is_some_and(|leaf| {
                            !leaf.contains('/')
                                && leaf.contains("signatures")
                                && leaf.ends_with(".xml")
                        })
                    })
                    .cloned()
            } else {
                None
            };
            if let Some(target_name) = existing_xades_name {
                let existing_xml = container
                    .entries
                    .get(&target_name)
                    .ok_or(AsicError::InvalidContainer)?;
                let updated = append_xades_signature(existing_xml, key, &payloads, &options)?;
                container.entries.insert(target_name, updated);
            } else {
                let sig_name = next_numbered(&container.entries, "META-INF/signatures", ".xml");
                let sig_xml = build_xades_signatures(key, &payloads, &options)?;
                container.entries.insert(sig_name, sig_xml);
            }
        }
    }
    rewrite_entries(ASIC_E_MIMETYPE, &container.entries)
}

/// Add a CAdES `id-countersignature` or XAdES `<xades:CounterSignature>` inside an existing
/// ASiC-S or ASiC-E container, targeting `target_sig_entry` (or the latest signature entry
/// when `None`).
pub fn countersign_asic(
    existing_container: &[u8],
    key: &mut dyn SigningKey,
    options: AsicSigningOptions,
    target_sig_entry: Option<&str>,
    target: CountersignTarget,
) -> Result<Vec<u8>, AsicError> {
    let mut container = read_container(existing_container)?;
    let chosen_entry = match target_sig_entry {
        Some(name) => {
            if !container.entries.contains_key(name) {
                return Err(AsicError::InvalidContainer);
            }
            name.to_owned()
        }
        None => container
            .entries
            .keys()
            .rev()
            .find(|name| {
                name.strip_prefix("META-INF/").is_some_and(|leaf| {
                    !leaf.contains('/')
                        && ((leaf.starts_with("signature") && leaf.ends_with(".p7s"))
                            || (leaf.contains("signatures") && leaf.ends_with(".xml")))
                })
            })
            .cloned()
            .ok_or(AsicError::InvalidContainer)?,
    };

    if chosen_entry.ends_with(".p7s") {
        let existing_p7s = container
            .entries
            .get(&chosen_entry)
            .ok_or(AsicError::InvalidContainer)?;
        let (updated, _) = firmica_cades::countersign_with_signature_values(
            key,
            existing_p7s,
            CadesSigningOptions {
                algorithm: options.algorithm,
                mode: ContentMode::Detached,
                signing_time: options.signing_time,
                policy: options.policy,
                claimed_roles: options.claimed_roles,
            },
            target,
        )?;
        container.entries.insert(chosen_entry, updated);
    } else if chosen_entry.ends_with(".xml") {
        let existing_xml = container
            .entries
            .get(&chosen_entry)
            .ok_or(AsicError::InvalidContainer)?;
        let mut xopts = XadesOptions::new(XmlMode::Enveloped);
        xopts.policy = options.policy;
        xopts.claimed_roles = options.claimed_roles;
        xopts.countersign_target = target;
        let updated = firmica_xades::countersign(
            key,
            existing_xml,
            options.algorithm,
            xopts,
            options.signing_time,
        )
        .map_err(|_| AsicError::InvalidContainer)?;
        container.entries.insert(chosen_entry, updated);
    } else {
        return Err(AsicError::UnsupportedContainer);
    }

    let mimetype = match container.kind {
        AsicKind::Simple => ASIC_S_MIMETYPE,
        AsicKind::Extended => ASIC_E_MIMETYPE,
    };
    rewrite_entries(mimetype, &container.entries)
}

/// Create an ETSI EN 319 162-1 §4.3.2 standalone **ASiC-S timestamp container** containing
/// one root payload file and `META-INF/timestamp.tst` (verified against `payload.bytes`).
pub fn create_asic_s_timestamp(
    payload: AsicPayload<'_>,
    token_der: &[u8],
) -> Result<Vec<u8>, AsicError> {
    validate_entry_name(payload.name, true, true)?;
    if firmica_cades::verify_timestamp_token(token_der, &[payload.bytes]).status != Integrity::Valid
    {
        return Err(AsicError::InvalidContainer);
    }
    write_container(
        ASIC_S_MIMETYPE,
        &[
            (payload.name, payload.bytes),
            ("META-INF/timestamp.tst", token_der),
        ],
    )
}

/// Create an ETSI EN 319 162-1 §4.3.2 standalone **ASiC-E timestamp container** covering
/// 1..=32 payload files via `META-INF/ASiCManifest001.xml` and `META-INF/timestamp001.tst`.
pub fn create_asic_e_timestamp<F, E>(
    payloads: &[AsicPayload<'_>],
    digest_alg: DigestAlgorithm,
    timestamp_fn: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    validate_payload_slice(payloads)?;
    let manifest_bytes =
        build_timestamp_manifest("META-INF/timestamp001.tst", payloads, digest_alg);
    let token_der = timestamp_fn(&manifest_bytes).map_err(|_| AsicError::InvalidContainer)?;
    if firmica_cades::verify_timestamp_token(&token_der, &[&manifest_bytes]).status
        != Integrity::Valid
    {
        return Err(AsicError::InvalidContainer);
    }
    let mut entries: Vec<(&str, &[u8])> = payloads.iter().map(|p| (p.name, p.bytes)).collect();
    entries.push(("META-INF/ASiCManifest001.xml", &manifest_bytes));
    entries.push(("META-INF/timestamp001.tst", &token_der));
    write_container(ASIC_E_MIMETYPE, &entries)
}

/// Create an ETSI EN 319 162-1 §5.4 standalone **ASiC-E archive-timestamp container**
/// covering 1..=32 payload files via `META-INF/ASiCArchiveManifest.xml` and
/// `META-INF/timestamp001.tst`.
pub fn create_asic_e_archive_timestamp<F, E>(
    payloads: &[AsicPayload<'_>],
    digest_alg: DigestAlgorithm,
    timestamp_fn: F,
) -> Result<Vec<u8>, AsicError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    validate_payload_slice(payloads)?;
    let refs: Vec<ArchiveEntryRef<'_>> = payloads
        .iter()
        .map(|p| ArchiveEntryRef {
            uri: p.name,
            mime_type: p.mime_type.unwrap_or("application/octet-stream"),
            bytes: p.bytes,
            rootfile: false,
        })
        .collect();
    let manifest_bytes = build_archive_manifest("META-INF/timestamp001.tst", &refs, digest_alg);
    let token_der = timestamp_fn(&manifest_bytes).map_err(|_| AsicError::InvalidContainer)?;
    if firmica_cades::verify_timestamp_token(&token_der, &[&manifest_bytes]).status
        != Integrity::Valid
    {
        return Err(AsicError::InvalidContainer);
    }
    let mut entries: Vec<(&str, &[u8])> = payloads.iter().map(|p| (p.name, p.bytes)).collect();
    entries.push(("META-INF/ASiCArchiveManifest.xml", &manifest_bytes));
    entries.push(("META-INF/timestamp001.tst", &token_der));
    write_container(ASIC_E_MIMETYPE, &entries)
}

fn validate_payload_slice(payloads: &[AsicPayload<'_>]) -> Result<(), AsicError> {
    if payloads.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    if payloads.len() > MAX_PAYLOAD_FILES {
        return Err(AsicError::InputTooLarge);
    }
    let mut seen = HashSet::with_capacity(payloads.len());
    for payload in payloads {
        validate_entry_name(payload.name, true, false)?;
        if !seen.insert(payload.name) {
            return Err(AsicError::InvalidName);
        }
    }
    Ok(())
}

fn rewrite_entries(
    mimetype: &str,
    entries: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<u8>, AsicError> {
    let ordered: Vec<(&str, &[u8])> = entries
        .iter()
        .filter(|(k, _)| k.as_str() != "mimetype")
        .map(|(k, v)| (k.as_str(), v.as_slice()))
        .collect();
    write_container(mimetype, &ordered)
}

fn next_numbered(entries: &BTreeMap<String, Vec<u8>>, prefix: &str, suffix: &str) -> String {
    for n in 1u32..=999 {
        let candidate = format!("{prefix}{n:03}{suffix}");
        if !entries.contains_key(&candidate) {
            return candidate;
        }
    }
    format!("{prefix}999{suffix}")
}
