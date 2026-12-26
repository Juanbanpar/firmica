//! The user's explicitly authorized PKCS#11 module paths and fingerprints.

use crate::local_tls::{self, app_config};
use secrecy::{ExposeSecret, SecretBox};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
};

const FILE: &str = "pkcs11-modules.json";
const LOCK: &str = "pkcs11-modules.lock";
const MAX_MODULES: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("the module configuration could not be accessed securely")]
    Storage(#[from] local_tls::Error),
    #[error("the module configuration is invalid")]
    Invalid,
    #[error("a module with this name or path is already configured")]
    Duplicate,
    #[error("the module must be an accessible local library at an absolute path")]
    Missing,
    #[error("the module has changed since it was authorized")]
    Changed,
    #[error("the module is no longer configured")]
    Removed,
    #[error("the configured module limit was reached")]
    Limit,
}

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub name: String,
    pub path: PathBuf,
    pub enabled: bool,
    fingerprint: [u8; 32],
}

/// An unapproved OS-installed PKCS#11 driver discovered in a standard system location.
/// Never loaded until explicitly authorized and pinned by canonical path and SHA-256.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DetectedModule {
    pub name: String,
    pub path: PathBuf,
    pub fingerprint: [u8; 32],
}

impl Module {
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub fn authorized_path(&self) -> Result<&Path, Error> {
        let resolved = canonical_module(&self.path)?;
        if resolved != self.path || fingerprint(&resolved)? != self.fingerprint {
            return Err(Error::Changed);
        }
        Ok(&self.path)
    }
}

pub fn list() -> Result<Vec<Module>, Error> {
    decode(app_config::read(FILE)?)
}

/// Record authorization without opening or executing the selected library.
pub fn add(name: String, path: PathBuf) -> Result<(), Error> {
    let name = name.trim().to_owned();
    if !valid_name(&name) {
        return Err(Error::Invalid);
    }
    let path = canonical_module(&path)?;
    let fingerprint = fingerprint(&path)?;
    insert_authorized(name, path, fingerprint)
}

/// Record authorization for a pre-inspected library only if its canonical path and
/// SHA-256 fingerprint still match what was shown to the user.
pub fn add_pinned(
    name: String,
    path: PathBuf,
    expected_fingerprint: [u8; 32],
) -> Result<(), Error> {
    let name = name.trim().to_owned();
    if !valid_name(&name) {
        return Err(Error::Invalid);
    }
    let path = canonical_module(&path)?;
    let actual = fingerprint(&path)?;
    if actual != expected_fingerprint {
        return Err(Error::Changed);
    }
    insert_authorized(name, path, actual)
}

fn insert_authorized(name: String, path: PathBuf, fingerprint: [u8; 32]) -> Result<(), Error> {
    update(move |modules| {
        if modules
            .iter()
            .any(|module| module.name == name || module.path == path)
        {
            return Err(Error::Duplicate);
        }
        if modules.len() >= MAX_MODULES {
            return Err(Error::Limit);
        }
        modules.push(Module {
            name,
            path,
            enabled: true,
            fingerprint,
        });
        Ok(())
    })
}

/// Inspect standard OS system directories for well-known smart-card PKCS#11 drivers
/// (DNIe, OpenSC, Bit4id/FNMT, YubiKey) that are not yet configured.
///
/// Only reads regular, non-writable system libraries to compute their SHA-256
/// fingerprint for explicit user confirmation; never loads or executes any library.
pub fn detect_system_modules() -> Vec<DetectedModule> {
    let existing = list().unwrap_or_default();
    detect_in_candidates(SYSTEM_PKCS11_CANDIDATES, &existing, true)
}

#[cfg(target_os = "linux")]
const SYSTEM_PKCS11_CANDIDATES: &[(&str, &str)] = &[
    ("DNIe oficial", "/usr/lib64/libpkcs11-dnie.so"),
    (
        "DNIe oficial",
        "/usr/lib/x86_64-linux-gnu/libpkcs11-dnie.so",
    ),
    (
        "DNIe oficial",
        "/usr/lib/aarch64-linux-gnu/libpkcs11-dnie.so",
    ),
    ("DNIe oficial", "/usr/lib/libpkcs11-dnie.so"),
    ("OpenSC (DNIe / tarjetas)", "/usr/lib64/opensc-pkcs11.so"),
    (
        "OpenSC (DNIe / tarjetas)",
        "/usr/lib64/pkcs11/opensc-pkcs11.so",
    ),
    (
        "OpenSC (DNIe / tarjetas)",
        "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
    ),
    (
        "OpenSC (DNIe / tarjetas)",
        "/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so",
    ),
    (
        "OpenSC (DNIe / tarjetas)",
        "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
    ),
    (
        "OpenSC (DNIe / tarjetas)",
        "/usr/lib/aarch64-linux-gnu/pkcs11/opensc-pkcs11.so",
    ),
    ("OpenSC (DNIe / tarjetas)", "/usr/lib/opensc-pkcs11.so"),
    (
        "OpenSC (DNIe / tarjetas)",
        "/usr/lib/pkcs11/opensc-pkcs11.so",
    ),
    ("Bit4id / FNMT", "/usr/lib64/libbit4xpki.so"),
    ("Bit4id / FNMT", "/usr/lib/x86_64-linux-gnu/libbit4xpki.so"),
    ("Bit4id / FNMT", "/usr/lib/libbit4xpki.so"),
    ("YubiKey (YKCS11)", "/usr/lib64/libykcs11.so"),
    ("YubiKey (YKCS11)", "/usr/lib/x86_64-linux-gnu/libykcs11.so"),
    (
        "YubiKey (YKCS11)",
        "/usr/lib/aarch64-linux-gnu/libykcs11.so",
    ),
    ("YubiKey (YKCS11)", "/usr/lib/libykcs11.so"),
];

#[cfg(windows)]
const SYSTEM_PKCS11_CANDIDATES: &[(&str, &str)] = &[
    ("DNIe oficial", r"C:\Program Files\DNIe\DNIe_P11.dll"),
    ("DNIe oficial", r"C:\Windows\System32\UsrPkcs11.dll"),
    (
        "OpenSC (DNIe / tarjetas)",
        r"C:\Program Files\OpenSC Project\OpenSC\pkcs11\opensc-pkcs11.dll",
    ),
    (
        "OpenSC (DNIe / tarjetas)",
        r"C:\Windows\System32\opensc-pkcs11.dll",
    ),
    ("Bit4id / FNMT", r"C:\Windows\System32\bit4xpki.dll"),
    (
        "Bit4id / FNMT",
        r"C:\Program Files\Bit4id\Universal Middleware\bit4xpki.dll",
    ),
    ("FNMT CERES", r"C:\Windows\System32\FNMT_P11.dll"),
    ("FNMT CERES", r"C:\Program Files\FNMT\CERES\FNMT_P11.dll"),
    (
        "YubiKey (YKCS11)",
        r"C:\Program Files\Yubico\Yubico PIV Tool\bin\libykcs11.dll",
    ),
];

#[cfg(target_os = "macos")]
const SYSTEM_PKCS11_CANDIDATES: &[(&str, &str)] = &[
    ("DNIe oficial", "/Library/DNIe/lib/libpkcs11-dnie.so"),
    ("DNIe oficial", "/Library/DNIe/lib/libpkcs11-dnie.dylib"),
    (
        "OpenSC (DNIe / tarjetas)",
        "/Library/OpenSC/lib/opensc-pkcs11.so",
    ),
    (
        "OpenSC (DNIe / tarjetas)",
        "/Library/OpenSC/lib/onepin-opensc-pkcs11.so",
    ),
    ("Bit4id / FNMT", "/Library/bit4id/pkcs11/libbit4xpki.dylib"),
    ("FNMT CERES", "/Library/FNMT/CERES/libpkcs11-ceres.dylib"),
    ("YubiKey (YKCS11)", "/usr/local/lib/libykcs11.dylib"),
    ("YubiKey (YKCS11)", "/opt/homebrew/lib/libykcs11.dylib"),
];

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const SYSTEM_PKCS11_CANDIDATES: &[(&str, &str)] = &[];

fn detect_in_candidates(
    candidates: &[(&str, &str)],
    existing: &[Module],
    require_system_permissions: bool,
) -> Vec<DetectedModule> {
    let mut seen_paths: HashSet<PathBuf> = existing.iter().map(|m| m.path.clone()).collect();
    let mut seen_names: HashSet<String> = existing.iter().map(|m| m.name.clone()).collect();
    let mut detected = Vec::new();
    for &(base_name, raw_path) in candidates {
        let Ok(canonical) = canonical_module(Path::new(raw_path)) else {
            continue;
        };
        if !seen_paths.insert(canonical.clone()) {
            continue;
        }
        let Ok(metadata) = std::fs::metadata(&canonical) else {
            continue;
        };
        if !metadata.is_file() {
            continue;
        }
        if require_system_permissions && !safe_system_library(&metadata) {
            continue;
        }
        let Ok(hash) = fingerprint(&canonical) else {
            continue;
        };
        let mut name = base_name.to_owned();
        if !seen_names.insert(name.clone()) {
            let mut n = 2usize;
            loop {
                let candidate_name = format!("{base_name} ({n})");
                if seen_names.insert(candidate_name.clone()) {
                    name = candidate_name;
                    break;
                }
                n += 1;
            }
        }
        detected.push(DetectedModule {
            name,
            path: canonical,
            fingerprint: hash,
        });
    }
    detected
}

fn safe_system_library(metadata: &std::fs::Metadata) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.uid() == 0 && (metadata.mode() & 0o022 == 0)
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::MetadataExt;
        metadata.mode() & 0o022 == 0
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = metadata;
        true
    }
}

pub fn set_enabled(entry: &Module, enabled: bool) -> Result<(), Error> {
    update(|modules| {
        let module = modules
            .iter_mut()
            .find(|module| module.path == entry.path && module.fingerprint == entry.fingerprint)
            .ok_or(Error::Removed)?;
        if enabled {
            module.authorized_path()?;
        }
        module.enabled = enabled;
        Ok(())
    })
}

pub fn remove(entry: &Module) -> Result<(), Error> {
    update(|modules| {
        let index = modules
            .iter()
            .position(|module| module.path == entry.path && module.fingerprint == entry.fingerprint)
            .ok_or(Error::Removed)?;
        modules.remove(index);
        Ok(())
    })
}

fn update(edit: impl FnOnce(&mut Vec<Module>) -> Result<(), Error>) -> Result<(), Error> {
    app_config::update(FILE, LOCK, |bytes| {
        let mut modules = decode(bytes)?;
        edit(&mut modules)?;
        serde_json::to_vec(&modules).map_err(|_| Error::Invalid)
    })
}

fn decode(bytes: Option<SecretBox<Vec<u8>>>) -> Result<Vec<Module>, Error> {
    let Some(bytes) = bytes else {
        return Ok(Vec::new());
    };
    let modules: Vec<Module> =
        serde_json::from_slice(bytes.expose_secret()).map_err(|_| Error::Invalid)?;
    let mut names = HashSet::new();
    let mut paths = HashSet::new();
    if modules.len() > MAX_MODULES
        || modules.iter().any(|module| {
            !valid_name(&module.name)
                || !valid_path(&module.path)
                || !names.insert(&module.name)
                || !paths.insert(&module.path)
        })
    {
        return Err(Error::Invalid);
    }
    Ok(modules)
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}

fn valid_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if !matches!(path.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)))
        {
            return false;
        }
    }
    path.is_absolute()
        && path
            .to_str()
            .is_some_and(|text| text.len() <= 4096 && !text.contains('\0'))
}

fn canonical_module(path: &Path) -> Result<PathBuf, Error> {
    if !valid_path(path) {
        return Err(Error::Missing);
    }
    let path = path.canonicalize().map_err(|_| Error::Missing)?;
    if !valid_path(&path) {
        return Err(Error::Missing);
    }
    Ok(path)
}

fn fingerprint(path: &Path) -> Result<[u8; 32], Error> {
    firmica_providers::pkcs11::fingerprint_pkcs11_module(path).map_err(|_| Error::Missing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn authorized_bytes_are_bound_to_the_recorded_canonical_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("synthetic-module");
        fs::write(&path, b"authorized bytes").unwrap();
        let path = canonical_module(&path).unwrap();
        let module = Module {
            name: "Synthetic".into(),
            path: path.clone(),
            enabled: true,
            fingerprint: fingerprint(&path).unwrap(),
        };
        assert_eq!(module.authorized_path().unwrap(), path);
        fs::write(&path, b"replacement bytes").unwrap();
        assert!(matches!(module.authorized_path(), Err(Error::Changed)));
    }

    #[test]
    fn module_file_rejects_relative_paths_and_credentials() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().canonicalize().unwrap().join("module");
        let mut valid = serde_json::json!([{
            "name": "Test",
            "path": path,
            "enabled": true,
            "fingerprint": vec![0_u8; 32]
        }]);
        let mut relative = valid.clone();
        relative[0]["path"] = serde_json::json!("relative");
        let encode = |input: &serde_json::Value| {
            Some(SecretBox::new(Box::new(serde_json::to_vec(input).unwrap())))
        };
        assert!(decode(encode(&valid)).is_ok());
        valid[0]["pin"] = serde_json::json!("synthetic");
        for input in [relative, valid] {
            assert!(matches!(decode(encode(&input)), Err(Error::Invalid)));
        }
    }

    #[test]
    fn detect_deduplicates_canonical_paths_and_skips_configured_modules() {
        let dir = tempfile::tempdir().unwrap();
        let lib = dir.path().join("opensc-pkcs11.so");
        fs::write(&lib, b"synthetic pkcs11 driver").unwrap();
        let canonical = canonical_module(&lib).unwrap();
        let path_str = canonical.to_str().unwrap();

        let detected = detect_in_candidates(
            &[("OpenSC", path_str), ("OpenSC duplicate", path_str)],
            &[],
            false,
        );
        assert_eq!(detected.len(), 1);
        assert_eq!(detected[0].name, "OpenSC");
        assert_eq!(detected[0].path, canonical);
        assert_eq!(detected[0].fingerprint, fingerprint(&canonical).unwrap());

        let existing = vec![Module {
            name: "Already configured".into(),
            path: canonical.clone(),
            enabled: true,
            fingerprint: detected[0].fingerprint,
        }];
        assert!(detect_in_candidates(&[("OpenSC", path_str)], &existing, false).is_empty());
    }
}
