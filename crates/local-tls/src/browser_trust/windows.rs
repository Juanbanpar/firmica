//! Windows per-user trust management via `%SystemRoot%\System32\certutil.exe -user`.

use super::{Error, StoreKind, TrustReport, TrustState, TrustTarget, VerifiedCa};
use crate::local_tls::AppIdentity;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn certutil_path() -> Option<PathBuf> {
    let root = std::env::var_os("SystemRoot").map(PathBuf::from)?;
    if !root.is_absolute() {
        return None;
    }
    let path = root.join("System32").join("certutil.exe");
    path.is_file().then_some(path)
}

fn is_trusted(certutil: &Path, sha1_hex: &str) -> TrustState {
    let output = Command::new(certutil)
        .args(["-user", "-verifystore", "ROOT", sha1_hex])
        .output();
    match output {
        Ok(output) if output.status.success() => TrustState::Trusted,
        Ok(_) => TrustState::NotTrusted,
        Err(_) => TrustState::ToolUnavailable,
    }
}

pub(super) fn inspect(ca: &VerifiedCa, _identity: &AppIdentity) -> TrustReport {
    let state = match certutil_path() {
        Some(bin) => is_trusted(&bin, &ca.sha1_hex),
        None => TrustState::ToolUnavailable,
    };
    TrustReport {
        targets: vec![TrustTarget {
            kind: StoreKind::WindowsCurrentUserRoot,
            label: "Windows (Current User Root · Chrome / Edge / Firefox)".to_owned(),
            path: None,
            state,
        }],
    }
}

pub(super) fn install_all(
    ca_pem: &Path,
    ca: &VerifiedCa,
    identity: &AppIdentity,
) -> Result<TrustReport, Error> {
    let certutil = certutil_path().ok_or(Error::ToolUnavailable)?;
    // Remove this exact CA fingerprint if already present before installing.
    let _ = Command::new(&certutil)
        .args(["-user", "-delstore", "ROOT", &ca.sha1_hex])
        .output();
    // Triggers Windows' own native per-user confirmation dialog (no admin required).
    let status = Command::new(&certutil)
        .args(["-user", "-addstore", "ROOT"])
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
    let certutil = certutil_path().ok_or(Error::ToolUnavailable)?;
    // Delete strictly by SHA-1 thumbprint rather than CN substring so unrelated roots
    // in CurrentUser\ROOT can never be matched by a short custom AppIdentity CN.
    let _ = Command::new(&certutil)
        .args(["-user", "-delstore", "ROOT", &ca.sha1_hex])
        .output();
    Ok(inspect(ca, identity))
}
