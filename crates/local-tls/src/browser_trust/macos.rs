//! macOS per-user login Keychain trust management via `/usr/bin/security`.

use super::{Error, StoreKind, TrustReport, TrustState, TrustTarget, VerifiedCa};
use crate::local_tls::AppIdentity;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

const SECURITY_BIN: &str = "/usr/bin/security";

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

fn is_trusted(keychain: &Path, expected_sha256_hex: &str, ca_cn: &str) -> TrustState {
    if !Path::new(SECURITY_BIN).is_file() {
        return TrustState::ToolUnavailable;
    }
    let output = Command::new(SECURITY_BIN)
        .args(["find-certificate", "-a", "-Z", "-c", ca_cn])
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

pub(super) fn inspect(ca: &VerifiedCa, identity: &AppIdentity) -> TrustReport {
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
    let state = is_trusted(&keychain, &ca.sha256_hex, identity.ca_common_name());
    TrustReport {
        targets: vec![TrustTarget {
            kind: StoreKind::MacOsLoginKeychain,
            label: "macOS Keychain (login · Safari / Chrome)".to_owned(),
            path: Some(keychain),
            state,
        }],
    }
}

pub(super) fn install_all(
    ca_pem: &Path,
    ca: &VerifiedCa,
    identity: &AppIdentity,
) -> Result<TrustReport, Error> {
    if !Path::new(SECURITY_BIN).is_file() {
        return Err(Error::ToolUnavailable);
    }
    let keychain = login_keychain().ok_or(Error::ToolUnavailable)?;
    // Remove stale prior CA entries for this identity before installing the current one.
    for _ in 0..8 {
        let deleted = Command::new(SECURITY_BIN)
            .args(["delete-certificate", "-c", identity.ca_common_name()])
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
    let report = inspect(ca, identity);
    if !report.any_trusted() {
        return Err(Error::OperationFailed);
    }
    Ok(report)
}

pub(super) fn remove_all(ca: &VerifiedCa, identity: &AppIdentity) -> Result<TrustReport, Error> {
    if !Path::new(SECURITY_BIN).is_file() {
        return Err(Error::ToolUnavailable);
    }
    let keychain = login_keychain().ok_or(Error::ToolUnavailable)?;
    for _ in 0..8 {
        let deleted = Command::new(SECURITY_BIN)
            .args(["delete-certificate", "-c", identity.ca_common_name()])
            .arg(&keychain)
            .output()?;
        if !deleted.status.success() {
            break;
        }
    }
    Ok(inspect(ca, identity))
}
