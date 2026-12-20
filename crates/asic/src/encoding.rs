use crate::{
    manifest::{build_asic_manifest, build_odf_manifest},
    xades_container::build_xades_signatures,
    zip_io::{validate_entry_name, write_container},
    AsicError, ASIC_E_MIMETYPE, ASIC_S_MIMETYPE,
};
use firmica_cades::{ContentMode, SigningOptions as CadesSigningOptions};
use firmica_signing::{format::SignaturePolicy, SignatureAlgorithm, SigningKey};
use std::{collections::HashSet, time::SystemTime};

const MAX_PAYLOAD_FILES: usize = 32;

/// ETSI EN 319 162-1 container profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsicKind {
    /// Simple ASiC-S (`.asics`) associating one root-level file with detached signatures.
    Simple,
    /// Extended ASiC-E (`.asice`) associating one or more files with manifests/signatures.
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
///
/// Writes uncompressed `mimetype` (`application/vnd.etsi.asic-s+zip`) as the first ZIP entry,
/// the payload file at the root of the archive, and either `META-INF/signature.p7s` (CAdES)
/// or `META-INF/signatures.xml` (XAdES).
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
///
/// Writes uncompressed `mimetype` (`application/vnd.etsi.asic-e+zip`) as the first ZIP entry,
/// all payload entries, and either:
/// - `META-INF/ASiCManifest001.xml` + `META-INF/signature001.p7s` (`AsicSignatureKind::Cades`), or
/// - `META-INF/signatures001.xml` (`AsicSignatureKind::Xades`).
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
