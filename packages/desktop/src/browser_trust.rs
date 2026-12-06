//! Per-user browser/OS trust installation for Firmica's NameConstraints-locked loopback CA.
//!
//! Only certificates matching Firmica's verified `critical NameConstraints` CA
//! (`DNS:localhost`, `IP:127.0.0.1/255.255.255.255`) are ever installed, and
//! trust changes are strictly scoped to per-user stores (never requiring root
//! or Administrator privileges).

use openssl::{hash::MessageDigest, x509::X509};
use std::{
    fs, io,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
pub use linux::{
    inspect_nss_database, install_nss_database, remove_nss_database, DEFAULT_CA_NICKNAME,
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

fn verify_ca_certificate(ca_pem: &Path, expected_fingerprint: &str) -> Result<VerifiedCa, Error> {
    let pem = fs::read(ca_pem).map_err(|_| Error::InvalidCa)?;
    let mut certs = X509::stack_from_pem(&pem).map_err(|_| Error::InvalidCa)?;
    if certs.len() != 1 {
        return Err(Error::InvalidCa);
    }
    let cert = certs.remove(0);
    let digest = cert
        .digest(MessageDigest::sha256())
        .map_err(|_| Error::InvalidCa)?;
    let sha256_hex: String = digest.iter().map(|b| format!("{b:02X}")).collect();
    if sha256_hex != normalize_hex(expected_fingerprint) {
        return Err(Error::InvalidCa);
    }
    // Defense-in-depth: refuse to install any certificate that lacks critical
    // NameConstraints restricting it to localhost and 127.0.0.1.
    let text = String::from_utf8(cert.to_text().map_err(|_| Error::InvalidCa)?)
        .map_err(|_| Error::InvalidCa)?;
    if !text.contains("X509v3 Name Constraints: critical")
        || !text.contains("DNS:localhost")
        || !text.contains("IP:127.0.0.1/255.255.255.255")
    {
        return Err(Error::InvalidCa);
    }
    #[cfg(target_os = "linux")]
    let der = cert.to_der().map_err(|_| Error::InvalidCa)?;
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
    let ca = verify_ca_certificate(ca_pem, expected_fingerprint)?;
    #[cfg(target_os = "linux")]
    {
        Ok(linux::inspect(&ca))
    }
    #[cfg(windows)]
    {
        Ok(windows::inspect(&ca))
    }
    #[cfg(target_os = "macos")]
    {
        Ok(macos::inspect(&ca))
    }
}

/// Install Firmica's verified NameConstraints-locked loopback CA into all
/// detected per-user browser / OS trust stores (replacing any stale previous
/// Firmica CA entry).
pub fn install_all(ca_pem: &Path, expected_fingerprint: &str) -> Result<TrustReport, Error> {
    let ca = verify_ca_certificate(ca_pem, expected_fingerprint)?;
    #[cfg(target_os = "linux")]
    {
        linux::install_all(ca_pem, &ca)
    }
    #[cfg(windows)]
    {
        windows::install_all(ca_pem, &ca)
    }
    #[cfg(target_os = "macos")]
    {
        macos::install_all(ca_pem, &ca)
    }
}

/// Remove Firmica's loopback CA from detected per-user browser / OS trust stores.
pub fn remove_all(ca_pem: &Path, expected_fingerprint: &str) -> Result<TrustReport, Error> {
    let ca = verify_ca_certificate(ca_pem, expected_fingerprint)?;
    #[cfg(target_os = "linux")]
    {
        linux::remove_all(&ca)
    }
    #[cfg(windows)]
    {
        windows::remove_all(&ca)
    }
    #[cfg(target_os = "macos")]
    {
        macos::remove_all(&ca)
    }
}
