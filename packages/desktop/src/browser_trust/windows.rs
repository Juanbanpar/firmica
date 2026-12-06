//! Windows per-user trust management via `%SystemRoot%\System32\certutil.exe -user`.

use super::{Error, StoreKind, TrustReport, TrustState, TrustTarget, VerifiedCa};
use std::{
    path::{Path, PathBuf},
    process::Command,
};

const CA_COMMON_NAME: &str = "Firmica local browser CA";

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

pub(super) fn inspect(ca: &VerifiedCa) -> TrustReport {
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

pub(super) fn install_all(ca_pem: &Path, ca: &VerifiedCa) -> Result<TrustReport, Error> {
    let certutil = certutil_path().ok_or(Error::ToolUnavailable)?;
    // Remove any stale prior Firmica CA before installing the current one.
    let _ = Command::new(&certutil)
        .args(["-user", "-delstore", "ROOT", CA_COMMON_NAME])
        .output();
    // Triggers Windows' own native per-user confirmation dialog (no admin required).
    let status = Command::new(&certutil)
        .args(["-user", "-addstore", "ROOT"])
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
    let certutil = certutil_path().ok_or(Error::ToolUnavailable)?;
    let _ = Command::new(&certutil)
        .args(["-user", "-delstore", "ROOT", CA_COMMON_NAME])
        .output();
    Ok(inspect(ca))
}
