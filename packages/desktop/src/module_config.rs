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
pub(crate) enum Error {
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
pub(crate) struct Module {
    pub name: String,
    pub path: PathBuf,
    pub enabled: bool,
    fingerprint: [u8; 32],
}

impl Module {
    pub(crate) fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    pub(crate) fn authorized_path(&self) -> Result<&Path, Error> {
        let resolved = canonical_module(&self.path)?;
        if resolved != self.path || fingerprint(&resolved)? != self.fingerprint {
            return Err(Error::Changed);
        }
        Ok(&self.path)
    }
}

pub(crate) fn list() -> Result<Vec<Module>, Error> {
    decode(app_config::read(FILE)?)
}

/// Record authorization without opening or executing the selected library.
pub(crate) fn add(name: String, path: PathBuf) -> Result<(), Error> {
    let name = name.trim().to_owned();
    if !valid_name(&name) {
        return Err(Error::Invalid);
    }
    let path = canonical_module(&path)?;
    let fingerprint = fingerprint(&path)?;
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

pub(crate) fn set_enabled(entry: &Module, enabled: bool) -> Result<(), Error> {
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

pub(crate) fn remove(entry: &Module) -> Result<(), Error> {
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
}
