//! macOS per-user login Keychain trust management via `/usr/bin/security`.

use super::{Error, StoreKind, TrustReport, TrustState, TrustTarget, VerifiedCa};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

const SECURITY_BIN: &str = "/usr/bin/security";
const CA_COMMON_NAME: &str = "Firmica local browser CA";

fn login_keychain() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    if !home.is_absolute() {
        return None;
    }
    let dir = home.join("Library").join("Keychains");
    let modern = dir.join("login.keychain-db");
    if modern.is_file() {
        return Some(modern);
    }
    let legacy = dir.join("login.keychain");
    legacy.is_file().then_some(legacy)
}

fn is_trusted(keychain: &Path, expected_sha256_hex: &str) -> TrustState {
    if !Path::new(SECURITY_BIN).is_file() {
        return TrustState::ToolUnavailable;
    }
    let output = Command::new(SECURITY_BIN)
        .args(["find-certificate", "-a", "-Z", "-c", CA_COMMON_NAME])
        .arg(keychain)
        .output();
    let Ok(output) = output else {
        return TrustState::ToolUnavailable;
    };
    if !output.status.success() {
        return TrustState::NotTrusted;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let found = stdout.lines().any(|line| {
        line.trim()
            .strip_prefix("SHA-256 hash:")
            .is_some_and(|hex| hex.trim().eq_ignore_ascii_case(expected_sha256_hex))
    });
    if found {
        TrustState::Trusted
    } else {
        TrustState::NotTrusted
    }
}

pub(super) fn inspect(ca: &VerifiedCa) -> TrustReport {
    let Some(keychain) = login_keychain() else {
        return TrustReport {
            targets: vec![TrustTarget {
                kind: StoreKind::MacOsLoginKeychain,
                label: "macOS Keychain (login · Safari / Chrome)".to_owned(),
                path: None,
                state: TrustState::ToolUnavailable,
            }],
        };
    };
    let state = is_trusted(&keychain, &ca.sha256_hex);
    TrustReport {
        targets: vec![TrustTarget {
            kind: StoreKind::MacOsLoginKeychain,
            label: "macOS Keychain (login · Safari / Chrome)".to_owned(),
            path: Some(keychain),
            state,
        }],
    }
}

pub(super) fn install_all(ca_pem: &Path, ca: &VerifiedCa) -> Result<TrustReport, Error> {
    if !Path::new(SECURITY_BIN).is_file() {
        return Err(Error::ToolUnavailable);
    }
    let keychain = login_keychain().ok_or(Error::ToolUnavailable)?;
    // Remove stale prior Firmica CA entries before installing the current one.
    for _ in 0..8 {
        let deleted = Command::new(SECURITY_BIN)
            .args(["delete-certificate", "-c", CA_COMMON_NAME])
            .arg(&keychain)
            .output()?;
        if !deleted.status.success() {
            break;
        }
    }
    // Triggers macOS's own Touch ID / password sheet, scoped strictly to SSL on login keychain.
    let status = Command::new(SECURITY_BIN)
        .args(["add-trusted-cert", "-r", "trustRoot", "-p", "ssl", "-k"])
        .arg(&keychain)
        .arg(ca_pem)
        .output()?;
    if !status.status.success() {
        return Err(Error::OperationFailed);
    }
    let report = inspect(ca);
    if !report.any_trusted() {
        return Err(Error::OperationFailed);
    }
    Ok(report)
}

pub(super) fn remove_all(ca: &VerifiedCa) -> Result<TrustReport, Error> {
    if !Path::new(SECURITY_BIN).is_file() {
        return Err(Error::ToolUnavailable);
    }
    let keychain = login_keychain().ok_or(Error::ToolUnavailable)?;
    for _ in 0..8 {
        let deleted = Command::new(SECURITY_BIN)
            .args(["delete-certificate", "-c", CA_COMMON_NAME])
            .arg(&keychain)
            .output()?;
        if !deleted.status.success() {
            break;
        }
    }
    Ok(inspect(ca))
}
