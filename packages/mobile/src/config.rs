//! Persisted unified [`AppPreferences`] storage for Firmica Mobile (Android & iOS).
//!
//! Stores non-secret user preferences as JSON inside app-private storage (`0600` on Unix).
//! Private keys, PINs, CANs, and document bytes are never stored here.

use firmica_core::preferences::{AppPreferences, PreferencesError, MAX_PREFERENCES_BYTES};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

const FILE_NAME: &str = "app-preferences.json";

/// Load validated [`AppPreferences`] from `dir`, returning defaults if absent.
pub fn load_from_dir(dir: &Path) -> Result<AppPreferences, PreferencesError> {
    let path = dir.join(FILE_NAME);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Ok(AppPreferences::default());
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(PreferencesError::Validation(
            "preferences path is not a regular file".into(),
        ));
    }
    if meta.len() as usize > MAX_PREFERENCES_BYTES {
        return Err(PreferencesError::Oversized);
    }
    let file = fs::File::open(&path)
        .map_err(|e| PreferencesError::Validation(format!("could not read preferences: {e}")))?;
    let mut raw = String::new();
    file.take(MAX_PREFERENCES_BYTES as u64 + 1)
        .read_to_string(&mut raw)
        .map_err(|e| PreferencesError::Validation(format!("could not read preferences: {e}")))?;
    if raw.len() > MAX_PREFERENCES_BYTES {
        return Err(PreferencesError::Oversized);
    }
    if raw.trim().is_empty() {
        return Ok(AppPreferences::default());
    }
    AppPreferences::from_json_str(&raw)
}

/// Validate and atomically write [`AppPreferences`] as private JSON in `dir`.
pub fn save_to_dir(dir: &Path, prefs: &AppPreferences) -> Result<(), PreferencesError> {
    prefs.validate()?;
    fs::create_dir_all(dir)
        .map_err(|e| PreferencesError::Validation(format!("could not create directory: {e}")))?;
    let rendered = prefs.to_json_pretty()?;
    let tmp_path = dir.join(format!("{FILE_NAME}.tmp"));
    let final_path = dir.join(FILE_NAME);
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| PreferencesError::Validation(format!("could not open temp file: {e}")))?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)
        .map_err(|e| PreferencesError::Validation(format!("could not open temp file: {e}")))?;
    file.write_all(rendered.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| PreferencesError::Validation(format!("could not write preferences: {e}")))?;
    drop(file);
    fs::rename(&tmp_path, &final_path)
        .map_err(|e| PreferencesError::Validation(format!("could not persist preferences: {e}")))
}

/// Reset preferences in `dir` back to defaults.
pub fn reset_in_dir(dir: &Path) -> Result<AppPreferences, PreferencesError> {
    let defaults = AppPreferences::default();
    save_to_dir(dir, &defaults)?;
    Ok(defaults)
}

/// Resolve the app-private configuration directory on iOS (`$HOME/Library/Application Support/Firmica`).
#[cfg(target_os = "ios")]
pub fn ios_storage_dir() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).map(|home| {
        home.join("Library")
            .join("Application Support")
            .join("Firmica")
    })
}

/// Resolve the app-private TSL cache directory inside `base_dir`.
pub fn tsl_cache_dir(base_dir: &Path) -> PathBuf {
    base_dir.join("tsl-cache")
}

/// Build an active [`firmica_net::ProxyConfig`] from [`AppPreferences`], if enabled and valid.
pub fn active_proxy(prefs: &AppPreferences) -> Option<firmica_net::ProxyConfig> {
    if !prefs.network.proxy.enabled {
        return None;
    }
    let url = prefs.network.proxy.url.trim();
    if url.is_empty() {
        return None;
    }
    firmica_net::ProxyConfig::new(url, prefs.network.proxy.no_proxy.clone()).ok()
}

/// Return the active public HTTPS TSA URL from [`AppPreferences`], if enabled and valid.
pub fn active_tsa_url(prefs: &AppPreferences) -> Option<String> {
    if !prefs.tsa.enabled && !prefs.signing.default_level.requires_tsa() {
        return None;
    }
    let trimmed = prefs.tsa.url.trim();
    firmica_net::validate_tsa_url(trimmed)
        .ok()
        .map(|_| trimmed.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_core::preferences::SignatureLevel;

    #[test]
    fn mobile_preferences_persist_and_reload_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_from_dir(dir.path()).unwrap(),
            AppPreferences::default()
        );

        let mut prefs = AppPreferences::default();
        prefs.signing.default_level = SignatureLevel::BaselineLt;
        prefs.tsa.enabled = true;
        prefs.tsa.url = "https://tsa.example.eu/tsr".into();
        prefs.network.proxy.enabled = true;
        prefs.network.proxy.url = "http://proxy.corp.example:8080".into();
        prefs.verification.lotl_territory = "FR".into();

        save_to_dir(dir.path(), &prefs).unwrap();
        let reloaded = load_from_dir(dir.path()).unwrap();
        assert_eq!(reloaded, prefs);
        assert!(active_proxy(&reloaded).is_some());
        assert_eq!(
            active_tsa_url(&reloaded).as_deref(),
            Some("https://tsa.example.eu/tsr")
        );

        let reset = reset_in_dir(dir.path()).unwrap();
        assert_eq!(reset, AppPreferences::default());
    }
}
