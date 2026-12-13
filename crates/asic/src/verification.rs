use crate::{
    manifest::parse_and_verify_manifest, xades_container::verify_xades_signatures,
    zip_io::read_container, AsicError, AsicKind,
};
use firmica_signing::verification::{Integrity, SignatureCheck};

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

/// Offline verification result for an ASiC-S or ASiC-E container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AsicVerification {
    /// Whether this container is ASiC-S (`Simple`) or ASiC-E (`Extended`).
    pub kind: AsicKind,
    /// All verified signature records inside the container.
    pub signatures: Vec<AsicSignatureCheck>,
}

/// Verify an ETSI EN 319 162-1 ASiC-S or ASiC-E container offline.
///
/// Validates ZIP safety bounds, uncompressed first-entry `mimetype`, manifest/reference
/// hashes against exact container payload bytes, and all CAdES/XAdES signatures.
/// Never checks certificate trust chains, revocation, or legal qualification.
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
            // In ASiC-S, the XAdES signature must cover the single root payload file.
            let check = if covered.len() == 1 && covered[0] == *payload_name {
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
    if signatures.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    Ok(AsicVerification {
        kind: AsicKind::Simple,
        signatures,
    })
}

fn verify_asic_e(
    entries: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<AsicVerification, AsicError> {
    let mut signatures = Vec::new();

    // 1. CAdES ASiC-E via META-INF/*ASiCManifest*.xml + referenced META-INF/*.p7s.
    for (name, manifest_bytes) in entries {
        let Some(leaf) = name.strip_prefix("META-INF/") else {
            continue;
        };
        if !leaf.contains('/') && leaf.contains("ASiCManifest") && leaf.ends_with(".xml") {
            let parsed = parse_and_verify_manifest(manifest_bytes, entries)?;
            let sig_bytes = entries
                .get(&parsed.sig_uri)
                .ok_or(AsicError::InvalidContainer)?;
            let verified = firmica_cades::verify(sig_bytes, Some(manifest_bytes))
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

    // 2. XAdES ASiC-E via META-INF/*signatures*.xml.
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

    if signatures.is_empty() {
        return Err(AsicError::InvalidContainer);
    }
    Ok(AsicVerification {
        kind: AsicKind::Extended,
        signatures,
    })
}
