//! Linux per-user NSS trust management (`~/.pki/nssdb` and detected Firefox profiles).

use super::{Error, StoreKind, TrustReport, TrustState, TrustTarget, VerifiedCa};
use crate::nss_config;
use openssl::x509::X509;
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::{Path, PathBuf},
    process::Command,
};

/// Nickname used when storing Firmica's local loopback CA in user NSS databases.
pub const DEFAULT_CA_NICKNAME: &str = "Firmica Local Loopback CA";

const CERTUTIL_PATHS: &[&str] = &[
    "/usr/bin/certutil",
    "/bin/certutil",
    "/usr/local/bin/certutil",
];

fn find_certutil() -> Option<PathBuf> {
    CERTUTIL_PATHS
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

fn chromium_nss_dir() -> Option<PathBuf> {
    let home = std::env::home_dir()?;
    let primary = home.join(".pki").join("nssdb");
    if primary.join("cert9.db").is_file() {
        return Some(primary);
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
    {
        let alt = xdg.join("pki").join("nssdb");
        if alt.join("cert9.db").is_file() {
            return Some(alt);
        }
    }
    Some(primary)
}

fn user_targets() -> Vec<(StoreKind, String, PathBuf)> {
    let mut targets = Vec::new();
    if let Some(chromium) = chromium_nss_dir() {
        targets.push((
            StoreKind::ChromiumNss,
            "Chrome / Chromium / Edge".to_owned(),
            chromium,
        ));
    }
    let mut seen = Vec::new();
    for profile in nss_config::profiles() {
        if !profile.available {
            continue;
        }
        let canonical = profile
            .path
            .canonicalize()
            .unwrap_or_else(|_| profile.path.clone());
        if seen.contains(&canonical) {
            continue;
        }
        seen.push(canonical.clone());
        let label = if profile.name.is_empty() {
            "Firefox".to_owned()
        } else {
            format!("Firefox ({})", profile.name)
        };
        targets.push((StoreKind::FirefoxProfile, label, canonical));
    }
    targets
}

/// Inspect a specific SQL NSS database directory for an exact CA DER match with SSL trust (`C`).
pub fn inspect_nss_database(db_dir: &Path, expected_ca_der: &[u8]) -> TrustState {
    let Some(certutil) = find_certutil() else {
        return TrustState::ToolUnavailable;
    };
    inspect_with_certutil(&certutil, db_dir, expected_ca_der)
}

fn inspect_with_certutil(certutil: &Path, db_dir: &Path, expected_ca_der: &[u8]) -> TrustState {
    if !db_dir.join("cert9.db").is_file() {
        return TrustState::NotTrusted;
    }
    let db_arg = format!("sql:{}", db_dir.display());
    // 1. Export the stored certificate by nickname and verify exact DER match.
    let export = Command::new(certutil)
        .args(["-L", "-d", &db_arg, "-n", DEFAULT_CA_NICKNAME, "-a"])
        .output();
    let Ok(export) = export else {
        return TrustState::NotTrusted;
    };
    if !export.status.success() {
        return TrustState::NotTrusted;
    }
    let Ok(stored_cert) = X509::from_pem(&export.stdout) else {
        return TrustState::NotTrusted;
    };
    let Ok(stored_der) = stored_cert.to_der() else {
        return TrustState::NotTrusted;
    };
    if stored_der != expected_ca_der {
        return TrustState::NotTrusted;
    }
    // 2. Verify trust flags grant SSL CA trust ('C' in the first trust triplet).
    let list = Command::new(certutil).args(["-L", "-d", &db_arg]).output();
    let Ok(list) = list else {
        return TrustState::NotTrusted;
    };
    if !list.status.success() {
        return TrustState::NotTrusted;
    }
    let stdout = String::from_utf8_lossy(&list.stdout);
    let trusted = stdout.lines().any(|line| {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix(DEFAULT_CA_NICKNAME) else {
            return false;
        };
        let flags = rest.trim();
        let ssl_flags = flags.split(',').next().unwrap_or("");
        ssl_flags.contains('C')
    });
    if trusted {
        TrustState::Trusted
    } else {
        TrustState::NotTrusted
    }
}

/// Install a verified NameConstraints-locked CA PEM into a specific SQL NSS database.
/// If `create_if_missing` is true, initializes a new empty-password SQL NSS database.
pub fn install_nss_database(
    db_dir: &Path,
    ca_pem: &Path,
    expected_fingerprint: &str,
    create_if_missing: bool,
) -> Result<(), Error> {
    let ca = super::verify_ca_certificate(ca_pem, expected_fingerprint)?;
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    install_with_certutil(&certutil, db_dir, ca_pem, &ca.der, create_if_missing)
}

fn install_with_certutil(
    certutil: &Path,
    db_dir: &Path,
    ca_pem: &Path,
    expected_ca_der: &[u8],
    create_if_missing: bool,
) -> Result<(), Error> {
    let db_arg = format!("sql:{}", db_dir.display());
    if !db_dir.join("cert9.db").is_file() {
        if !create_if_missing {
            return Err(Error::OperationFailed);
        }
        // Reject symlinks on the target path before creating a user NSS directory.
        if let Ok(meta) = fs::symlink_metadata(db_dir) {
            if !meta.is_dir() {
                return Err(Error::OperationFailed);
            }
        } else {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(db_dir)?;
        }
        let init = Command::new(certutil)
            .args(["-N", "-d", &db_arg, "--empty-password"])
            .output()?;
        if !init.status.success() {
            return Err(Error::OperationFailed);
        }
    }
    // Remove any stale prior Firmica CA entries before adding the current CA.
    for _ in 0..8 {
        let deleted = Command::new(certutil)
            .args(["-D", "-d", &db_arg, "-n", DEFAULT_CA_NICKNAME])
            .output()?;
        if !deleted.status.success() {
            break;
        }
    }
    let add = Command::new(certutil)
        .args([
            "-A",
            "-d",
            &db_arg,
            "-n",
            DEFAULT_CA_NICKNAME,
            "-t",
            "C,,",
            "-i",
        ])
        .arg(ca_pem)
        .output()?;
    if !add.status.success() {
        return Err(Error::OperationFailed);
    }
    if inspect_with_certutil(certutil, db_dir, expected_ca_der) != TrustState::Trusted {
        return Err(Error::OperationFailed);
    }
    Ok(())
}

/// Remove Firmica's loopback CA from a specific SQL NSS database directory.
pub fn remove_nss_database(db_dir: &Path) -> Result<(), Error> {
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    remove_with_certutil(&certutil, db_dir)
}

fn remove_with_certutil(certutil: &Path, db_dir: &Path) -> Result<(), Error> {
    if !db_dir.join("cert9.db").is_file() {
        return Ok(());
    }
    let db_arg = format!("sql:{}", db_dir.display());
    for _ in 0..8 {
        let deleted = Command::new(certutil)
            .args(["-D", "-d", &db_arg, "-n", DEFAULT_CA_NICKNAME])
            .output()?;
        if !deleted.status.success() {
            break;
        }
    }
    Ok(())
}

pub(super) fn inspect(ca: &VerifiedCa) -> TrustReport {
    let certutil = find_certutil();
    let targets = user_targets()
        .into_iter()
        .map(|(kind, label, path)| {
            let state = match &certutil {
                Some(bin) => inspect_with_certutil(bin, &path, &ca.der),
                None => TrustState::ToolUnavailable,
            };
            TrustTarget {
                kind,
                label,
                path: Some(path),
                state,
            }
        })
        .collect();
    TrustReport { targets }
}

pub(super) fn install_all(ca_pem: &Path, ca: &VerifiedCa) -> Result<TrustReport, Error> {
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    let mut installed_any = false;
    for (kind, _, path) in user_targets() {
        let create = kind == StoreKind::ChromiumNss;
        if install_with_certutil(&certutil, &path, ca_pem, &ca.der, create).is_ok() {
            installed_any = true;
        }
    }
    let report = inspect(ca);
    if !installed_any && !report.any_trusted() {
        return Err(Error::OperationFailed);
    }
    Ok(report)
}

pub(super) fn remove_all(ca: &VerifiedCa) -> Result<TrustReport, Error> {
    let certutil = find_certutil().ok_or(Error::ToolUnavailable)?;
    for (_, _, path) in user_targets() {
        let _ = remove_with_certutil(&certutil, &path);
    }
    Ok(inspect(ca))
}
