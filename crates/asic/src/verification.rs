use crate::{
    manifest::{parse_and_verify_archive_manifest, parse_and_verify_manifest},
    xades_container::verify_xades_signatures,
    zip_io::read_container,
    AsicError, AsicKind,
};
use firmica_signing::verification::{Integrity, SignatureCheck, TimestampCheck};

/// One verified signature inside an ASiC-S or ASiC-E container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsicSignatureCheck {
    /// Underlying cryptographic check of the embedded CAdES or XAdES signature.
    pub signature: SignatureCheck,
    /// Relative ZIP path of the signature artifact (e.g. `META-INF/signature.p7s`).
    pub signature_file: String,
    /// Relative ZIP paths of the payload files covered by this signature.
    pub covered_files: Vec<String>,
}

/// One verified standalone RFC 3161 timestamp inside an ASiC-S (`META-INF/timestamp.tst`)
/// or ASiC-E (`META-INF/ASiCManifest*.xml` / `META-INF/ASiCArchiveManifest*.xml` → `.tst`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsicTimestampCheck {
    /// Underlying RFC 3161 timestamp token verification result.
    pub timestamp: TimestampCheck,
    /// Relative ZIP path of the `.tst` timestamp entry.
    pub timestamp_file: String,
    /// Associated `META-INF/ASiCManifest*.xml` or `META-INF/ASiCArchiveManifest*.xml`, if any.
    pub manifest_file: Option<String>,
    /// Relative ZIP paths of the files covered by this timestamp.
    pub covered_files: Vec<String>,
    /// True when the timestamp is backed by an `ASiCArchiveManifest*.xml`.
    pub is_archive_timestamp: bool,
}

/// Offline verification result for an ASiC-S or ASiC-E container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsicVerification {
    /// Whether this container is ASiC-S (`Simple`) or ASiC-E (`Extended`).
    pub kind: AsicKind,
    /// All verified signature records inside the container.
    pub signatures: Vec<AsicSignatureCheck>,
    /// All standalone container timestamps (`META-INF/timestamp*.tst`).
    pub timestamps: Vec<AsicTimestampCheck>,
}

/// Verify an ETSI EN 319 162-1 ASiC-S or ASiC-E container offline.
///
/// Validates ZIP safety bounds, container identification (`mimetype` entry, ZIP comment,
/// or `META-INF/` heuristics fallback), manifest/reference hashes against exact container
/// payload bytes, all CAdES/XAdES signatures (including recursive countersignatures), and
/// any standalone RFC 3161 timestamps (`META-INF/timestamp*.tst`).
pub fn verify(bytes: &[u8]) -> Result<AsicVerification, AsicError> {
    let container = read_container(bytes)?;
    match container.kind {
        AsicKind::Simple => verify_asic_s(&container.entries),
        AsicKind::Extended => verify_asic_e(&container.entries),
    }
}

fn verify_asic_s(
    entries: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<AsicVerification, AsicError> {
    // ETSI EN 319 162-1 §4.3.2: ASiC-S has exactly one root-level signed object outside META-INF/.
    let payload_entries: Vec<(&String, &Vec<u8>)> = entries
        .iter()
        .filter(|(name, _)| *name != "mimetype" && !name.starts_with("META-INF/"))
        .collect();
    if payload_entries.len() != 1 || payload_entries[0].0.contains('/') {
        return Err(AsicError::InvalidContainer);
    }
    let (payload_name, payload_bytes) = payload_entries[0];

    let mut signatures = Vec::new();
    let mut timestamps = Vec::new();

    if let Some(p7s) = entries.get("META-INF/signature.p7s") {
        let verified = firmica_cades::verify(p7s, Some(payload_bytes))
            .map_err(|_| AsicError::InvalidContainer)?;
        let firmica_cades::Verification::Signatures(checks) = verified else {
            return Err(AsicError::InvalidContainer);
        };
        for check in checks {
            signatures.push(AsicSignatureCheck {
                signature: check,
                signature_file: "META-INF/signature.p7s".to_owned(),
                covered_files: vec![payload_name.clone()],
            });
        }
    }
    if let Some(xades_xml) = entries.get("META-INF/signatures.xml") {
        for (check, covered) in verify_xades_signatures(xades_xml, entries)? {
            // Top-level ASiC-S XAdES signatures must cover the single root payload file;
            // nested countersignatures cover their parent signature's SignatureValue.
            let check = if check.is_countersignature
                || (covered.len() == 1 && covered[0] == *payload_name)
            {
                check
            } else {
                SignatureCheck::from(Integrity::Invalid)
            };
            signatures.push(AsicSignatureCheck {
                signature: check,
                signature_file: "META-INF/signatures.xml".to_owned(),
                covered_files: covered,
            });
        }
    }
    if let Some(tst_der) = entries.get("META-INF/timestamp.tst") {
        let ts = firmica_cades::verify_timestamp_token(tst_der, &[payload_bytes]);
        timestamps.push(AsicTimestampCheck {
            timestamp: ts,
            timestamp_file: "META-INF/timestamp.tst".to_owned(),
            manifest_file: None,
            covered_files: vec![payload_name.clone()],
            is_archive_timestamp: false,
        });
    }
    if signatures.is_empty() && timestamps.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    Ok(AsicVerification {
        kind: AsicKind::Simple,
        signatures,
        timestamps,
    })
}

fn verify_asic_e(
    entries: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<AsicVerification, AsicError> {
    let mut signatures = Vec::new();
    let mut timestamps = Vec::new();

    // 1. CAdES signatures & standalone timestamps via META-INF/*ASiCManifest*.xml.
    for (name, manifest_bytes) in entries {
        let Some(leaf) = name.strip_prefix("META-INF/") else {
            continue;
        };
        if !leaf.contains('/') && leaf.contains("ASiCManifest") && leaf.ends_with(".xml") {
            let parsed = parse_and_verify_manifest(manifest_bytes, entries)?;
            let target_bytes = entries
                .get(&parsed.sig_uri)
                .ok_or(AsicError::InvalidContainer)?;
            let is_tst =
                parsed.sig_mime_type.as_deref().is_some_and(|m| {
                    m.eq_ignore_ascii_case("application/vnd.etsi.timestamp-token")
                }) || parsed.sig_uri.ends_with(".tst");
            if is_tst {
                let ts = firmica_cades::verify_timestamp_token(target_bytes, &[manifest_bytes]);
                timestamps.push(AsicTimestampCheck {
                    timestamp: ts,
                    timestamp_file: parsed.sig_uri,
                    manifest_file: Some(name.clone()),
                    covered_files: parsed.covered_files,
                    is_archive_timestamp: false,
                });
            } else {
                let verified = firmica_cades::verify(target_bytes, Some(manifest_bytes))
                    .map_err(|_| AsicError::InvalidContainer)?;
                let firmica_cades::Verification::Signatures(checks) = verified else {
                    return Err(AsicError::InvalidContainer);
                };
                for check in checks {
                    signatures.push(AsicSignatureCheck {
                        signature: check,
                        signature_file: parsed.sig_uri.clone(),
                        covered_files: parsed.covered_files.clone(),
                    });
                }
            }
        }
    }

    // 2. Archive manifests (ETSI EN 319 162-1 §5.4: META-INF/ASiCArchiveManifest*.xml -> *.tst).
    for (name, manifest_bytes) in entries {
        let Some(leaf) = name.strip_prefix("META-INF/") else {
            continue;
        };
        if !leaf.contains('/') && leaf.starts_with("ASiCArchiveManifest") && leaf.ends_with(".xml")
        {
            let tst_uri = parse_and_verify_archive_manifest(manifest_bytes, entries)?;
            let tst_bytes = entries.get(&tst_uri).ok_or(AsicError::InvalidContainer)?;
            let ts = firmica_cades::verify_timestamp_token(tst_bytes, &[manifest_bytes]);
            let covered: Vec<String> = entries
                .keys()
                .filter(|k| *k != "mimetype" && !k.starts_with("META-INF/"))
                .cloned()
                .collect();
            timestamps.push(AsicTimestampCheck {
                timestamp: ts,
                timestamp_file: tst_uri,
                manifest_file: Some(name.clone()),
                covered_files: covered,
                is_archive_timestamp: true,
            });
        }
    }

    // 3. XAdES ASiC-E via META-INF/*signatures*.xml.
    for (name, xml_bytes) in entries {
        let Some(leaf) = name.strip_prefix("META-INF/") else {
            continue;
        };
        if !leaf.contains('/') && leaf.contains("signatures") && leaf.ends_with(".xml") {
            for (check, covered) in verify_xades_signatures(xml_bytes, entries)? {
                signatures.push(AsicSignatureCheck {
                    signature: check,
                    signature_file: name.clone(),
                    covered_files: covered,
                });
            }
        }
    }

    if signatures.is_empty() && timestamps.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    Ok(AsicVerification {
        kind: AsicKind::Extended,
        signatures,
        timestamps,
    })
}
