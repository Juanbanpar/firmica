//! Per-user browser/OS trust installation for Firmica's NameConstraints-locked loopback CA.
//!
//! Only certificates matching Firmica's verified `critical NameConstraints` CA
//! (`DNS:localhost`, `IP:127.0.0.1/255.255.255.255`) are ever installed, and
//! trust changes are strictly scoped to per-user stores (never requiring root
//! or Administrator privileges).

use crate::local_tls::AppIdentity;
use der::{asn1::ObjectIdentifier, Decode};
use openssl::{hash::MessageDigest, nid::Nid, x509::X509};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use thiserror::Error;
use x509_cert::{
    ext::pkix::{constraints::name::NameConstraints, name::GeneralName},
    Certificate,
};

const OID_NAME_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.30");

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::{
    inspect_nss_database, inspect_nss_database_with_nickname, install_nss_database,
    install_nss_database_with_nickname, remove_nss_database, remove_nss_database_with_nickname,
    DEFAULT_CA_NICKNAME,
};

/// A user-level browser or OS trust store target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreKind {
    ChromiumNss,
    FirefoxProfile,
    WindowsCurrentUserRoot,
    MacOsLoginKeychain,
}

/// Observed trust status for Firmica's current loopback CA in a target store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TrustState {
    Trusted,
    NotTrusted,
    ToolUnavailable,
}

/// Trust status of a single user-level browser/OS store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TrustTarget {
    pub kind: StoreKind,
    pub label: String,
    pub path: Option<PathBuf>,
    pub state: TrustState,
}

/// Aggregated per-user browser trust report.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TrustReport {
    pub targets: Vec<TrustTarget>,
}

impl TrustReport {
    /// True when at least one store was detected and every detected store trusts the CA.
    pub fn all_trusted(&self) -> bool {
        !self.targets.is_empty()
            && self
                .targets
                .iter()
                .all(|target| target.state == TrustState::Trusted)
    }

    /// True when at least one store trusts the CA.
    pub fn any_trusted(&self) -> bool {
        self.targets
            .iter()
            .any(|target| target.state == TrustState::Trusted)
    }

    /// True when at least one store needs trust installation and has the required tool.
    pub fn can_install_any(&self) -> bool {
        self.targets
            .iter()
            .any(|target| target.state == TrustState::NotTrusted)
    }
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("cannot read or validate Firmica's local CA certificate")]
    InvalidCa,
    #[error("required per-user trust tool is not installed")]
    ToolUnavailable,
    #[error("trust store operation failed")]
    OperationFailed,
    #[error("I/O error accessing trust store")]
    Io(#[from] io::Error),
}

struct VerifiedCa {
    #[cfg(target_os = "linux")]
    der: Vec<u8>,
    #[cfg(target_os = "macos")]
    sha256_hex: String,
    #[cfg(windows)]
    sha1_hex: String,
}

fn normalize_hex(input: &str) -> String {
    input
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

fn verify_strict_loopback_name_constraints(cert_der: &[u8]) -> Result<(), Error> {
    let parsed = Certificate::from_der(cert_der).map_err(|_| Error::InvalidCa)?;
    let exts = parsed
        .tbs_certificate
        .extensions
        .as_deref()
        .ok_or(Error::InvalidCa)?;
    let mut matching_exts = exts.iter().filter(|e| e.extn_id == OID_NAME_CONSTRAINTS);
    let ext = matching_exts.next().ok_or(Error::InvalidCa)?;
    if matching_exts.next().is_some() || !ext.critical {
        return Err(Error::InvalidCa);
    }
    let nc = NameConstraints::from_der(ext.extn_value.as_bytes()).map_err(|_| Error::InvalidCa)?;
    let permitted = nc.permitted_subtrees.as_deref().ok_or(Error::InvalidCa)?;
    if permitted.len() != 2 {
        return Err(Error::InvalidCa);
    }
    let mut has_localhost_dns = false;
    let mut has_loopback_ipv4 = false;
    for subtree in permitted {
        if subtree.minimum != 0 || subtree.maximum.is_some() {
            return Err(Error::InvalidCa);
        }
        match &subtree.base {
            GeneralName::DnsName(dns) if dns.as_str().eq_ignore_ascii_case("localhost") => {
                has_localhost_dns = true;
            }
            GeneralName::IpAddress(octets)
                if octets.as_bytes() == [127, 0, 0, 1, 255, 255, 255, 255] =>
            {
                has_loopback_ipv4 = true;
            }
            _ => return Err(Error::InvalidCa),
        }
    }
    if !(has_localhost_dns && has_loopback_ipv4) {
        return Err(Error::InvalidCa);
    }
    Ok(())
}

fn verify_ca_certificate(ca_pem: &Path, expected_fingerprint: &str) -> Result<VerifiedCa, Error> {
    verify_ca_certificate_inner(ca_pem, expected_fingerprint, None)
}

fn verify_ca_certificate_for_identity(
    ca_pem: &Path,
    expected_fingerprint: &str,
    identity: &AppIdentity,
) -> Result<VerifiedCa, Error> {
    verify_ca_certificate_inner(
        ca_pem,
        expected_fingerprint,
        Some(identity.ca_common_name()),
    )
}

fn verify_ca_certificate_inner(
    ca_pem: &Path,
    expected_fingerprint: &str,
    expected_cn: Option<&str>,
) -> Result<VerifiedCa, Error> {
    let pem = fs::read(ca_pem).map_err(|_| Error::InvalidCa)?;
    let mut certs = X509::stack_from_pem(&pem).map_err(|_| Error::InvalidCa)?;
    if certs.len() != 1 {
        return Err(Error::InvalidCa);
    }
    let cert = certs.remove(0);
    if let Some(cn) = expected_cn {
        let mut cns = cert.subject_name().entries_by_nid(Nid::COMMONNAME);
        let first = cns
            .next()
            .and_then(|e| std::str::from_utf8(e.data().as_slice()).ok());
        if first != Some(cn) || cns.next().is_some() {
            return Err(Error::InvalidCa);
        }
    }
    let digest = cert
        .digest(MessageDigest::sha256())
        .map_err(|_| Error::InvalidCa)?;
    let sha256_hex: String = digest.iter().map(|b| format!("{b:02X}")).collect();
    if sha256_hex != normalize_hex(expected_fingerprint) {
        return Err(Error::InvalidCa);
    }
    let der = cert.to_der().map_err(|_| Error::InvalidCa)?;
    // Defense-in-depth: strictly parse DER critical NameConstraints (2.5.29.30) and
    // verify that ONLY DNS:localhost and IP:127.0.0.1/255.255.255.255 are permitted.
    verify_strict_loopback_name_constraints(&der)?;
    #[cfg(not(target_os = "linux"))]
    let _ = der;
    #[cfg(windows)]
    let sha1_hex: String = cert
        .digest(MessageDigest::sha1())
        .map_err(|_| Error::InvalidCa)?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(VerifiedCa {
        #[cfg(target_os = "linux")]
        der,
        #[cfg(target_os = "macos")]
        sha256_hex,
        #[cfg(windows)]
        sha1_hex,
    })
}

/// Inspect per-user browser and OS trust stores for Firmica's current loopback CA.
pub fn inspect(ca_pem: &Path, expected_fingerprint: &str) -> Result<TrustReport, Error> {
    inspect_with_identity(ca_pem, expected_fingerprint, &AppIdentity::firmica())
}

/// Inspect per-user browser and OS trust stores for a custom [`AppIdentity`]'s loopback CA.
pub fn inspect_with_identity(
    ca_pem: &Path,
    expected_fingerprint: &str,
    identity: &AppIdentity,
) -> Result<TrustReport, Error> {
    let ca = verify_ca_certificate_for_identity(ca_pem, expected_fingerprint, identity)?;
    #[cfg(target_os = "linux")]
    {
        Ok(linux::inspect(&ca, identity))
    }
    #[cfg(windows)]
    {
        Ok(windows::inspect(&ca, identity))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos::inspect(&ca, identity))
    }
}

/// Install Firmica's verified NameConstraints-locked loopback CA into all
/// detected per-user browser / OS trust stores (replacing any stale previous
/// Firmica CA entry).
pub fn install_all(ca_pem: &Path, expected_fingerprint: &str) -> Result<TrustReport, Error> {
    install_all_with_identity(ca_pem, expected_fingerprint, &AppIdentity::firmica())
}

/// Install a custom [`AppIdentity`]'s verified NameConstraints-locked loopback CA
/// into all detected per-user browser / OS trust stores.
pub fn install_all_with_identity(
    ca_pem: &Path,
    expected_fingerprint: &str,
    identity: &AppIdentity,
) -> Result<TrustReport, Error> {
    let ca = verify_ca_certificate_for_identity(ca_pem, expected_fingerprint, identity)?;
    #[cfg(target_os = "linux")]
    {
        linux::install_all(ca_pem, &ca, identity)
    }
    #[cfg(windows)]
    {
        windows::install_all(ca_pem, &ca, identity)
    }
    #[cfg(target_os = "macos")]
    {
        macos::install_all(ca_pem, &ca, identity)
    }
}

/// Remove Firmica's loopback CA from detected per-user browser / OS trust stores.
pub fn remove_all(ca_pem: &Path, expected_fingerprint: &str) -> Result<TrustReport, Error> {
    remove_all_with_identity(ca_pem, expected_fingerprint, &AppIdentity::firmica())
}

/// Remove a custom [`AppIdentity`]'s loopback CA from detected per-user browser / OS trust stores.
pub fn remove_all_with_identity(
    ca_pem: &Path,
    expected_fingerprint: &str,
    identity: &AppIdentity,
) -> Result<TrustReport, Error> {
    let ca = verify_ca_certificate_for_identity(ca_pem, expected_fingerprint, identity)?;
    #[cfg(target_os = "linux")]
    {
        linux::remove_all(&ca, identity)
    }
    #[cfg(windows)]
    {
        windows::remove_all(&ca, identity)
    }
    #[cfg(target_os = "macos")]
    {
        macos::remove_all(&ca, identity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::local_tls::Profiles;
    use der::{
        asn1::{Ia5String, OctetString},
        Encode,
    };
    use openssl::{
        asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time},
        bn::BigNum,
        ec::{EcGroup, EcKey},
        nid::Nid,
        pkey::PKey,
        x509::{X509Extension, X509Name},
    };
    use x509_cert::ext::pkix::constraints::name::GeneralSubtree;

    #[test]
    fn strict_der_name_constraints_accepts_generated_ca_and_rejects_extra_subtrees() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AppIdentity::custom(
            "acme-signer",
            "Acme Local Loopback CA",
            "Acme Loopback Listener",
            "Acme Local Loopback CA",
        )
        .unwrap();
        let profiles = Profiles::at_with_identity(dir.path().to_path_buf(), identity);
        let profile = profiles
            .initialize("https://portal.acme.example")
            .expect("custom identity profile initializes");
        let status = profiles
            .self_test()
            .expect("self_test passes without transport");
        assert!(verify_ca_certificate(&status.trust_certificate, &status.fingerprint).is_ok());
        // Leaf SAN includes both 127.0.0.1 and DNS:localhost.
        let leaf_pem = fs::read(&profile.certificate).unwrap();
        let leaf = X509::from_pem(&leaf_pem).unwrap();
        let leaf_text = String::from_utf8(leaf.to_text().unwrap()).unwrap();
        assert!(leaf_text.contains("DNS:localhost"));
        assert!(leaf_text.contains("IP Address:127.0.0.1"));

        // Construct a rogue CA that has localhost + 127.0.0.1 PLUS an extra DNS:evil.example subtree.
        let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
        let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(77).unwrap()).unwrap();
        builder.set_serial_number(&serial).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Rogue CA")
            .unwrap();
        let name = name.build();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let rogue_nc = NameConstraints {
            permitted_subtrees: Some(vec![
                GeneralSubtree {
                    base: GeneralName::DnsName(Ia5String::new("localhost").unwrap()),
                    minimum: 0,
                    maximum: None,
                },
                GeneralSubtree {
                    base: GeneralName::IpAddress(
                        OctetString::new([127, 0, 0, 1, 255, 255, 255, 255]).unwrap(),
                    ),
                    minimum: 0,
                    maximum: None,
                },
                GeneralSubtree {
                    base: GeneralName::DnsName(Ia5String::new("evil.example").unwrap()),
                    minimum: 0,
                    maximum: None,
                },
            ]),
            excluded_subtrees: None,
        };
        let oid = Asn1Object::from_str("2.5.29.30").unwrap();
        let val = Asn1OctetString::new_from_bytes(&rogue_nc.to_der().unwrap()).unwrap();
        builder
            .append_extension(X509Extension::new_from_der(&oid, true, &val).unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let rogue_ca = builder.build();
        let rogue_path = dir.path().join("rogue-ca.pem");
        fs::write(&rogue_path, rogue_ca.to_pem().unwrap()).unwrap();
        let rogue_fp: String = rogue_ca
            .digest(MessageDigest::sha256())
            .unwrap()
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect();
        assert!(matches!(
            verify_ca_certificate(&rogue_path, &rogue_fp),
            Err(Error::InvalidCa)
        ));
    }
}
