//! Private local configuration for CSC API v2.0.0.2 / ETSI TS 119 432 Remote QES
//! providers (RSSPs / QTSPs).
//!
//! Only non-secret provider metadata (display name, validated public `https://` base URL,
//! OAuth 2.0 client ID, optional custom OAuth2 endpoint URLs, and scope) is stored on disk
//! under private `0600` permissions. OAuth 2.0 access tokens, refresh tokens, PKCE
//! verifiers, PINs, OTPs, and SCAL2 SADs are **never** persisted to disk.

use crate::local_tls::{self, app_config};
use firmica_net::validate_csc_base_url;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

const FILE: &str = "csc-config.json";
const LOCK: &str = "csc-config.lock";

/// Maximum number of saved CSC API v2 RSSP profiles.
pub const MAX_CSC_PROFILES: usize = 16;
const MAX_ID_LEN: usize = 64;
const MAX_NAME_LEN: usize = 120;
const MAX_CLIENT_ID_LEN: usize = 256;
const MAX_SCOPE_LEN: usize = 128;

/// Non-secret configuration for one remote CSC API v2.0.0.2 QTSP / RSSP.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CscProfile {
    /// Stable profile identifier (`[A-Za-z0-9_-]`, 1..=64 chars).
    pub id: String,
    /// Human-readable provider display name (e.g. `"EU QTSP Cloud Sign"`).
    pub name: String,
    /// Validated public `https://` CSC API v2 base URL (without `/csc/v2/...` suffix).
    pub base_url: String,
    /// OAuth 2.0 `client_id` registered with the QTSP.
    pub client_id: String,
    /// Optional explicit OAuth 2.0 authorization endpoint (`https://...`).
    /// When omitted, Firmica derives it from `/csc/v2/info`'s `oauth2` field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_authorize_url: Option<String>,
    /// Optional explicit OAuth 2.0 token endpoint (`https://...`).
    /// When omitted, Firmica derives it from `/csc/v2/info`'s `oauth2` field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_token_url: Option<String>,
    /// Optional explicit RFC 9126 Pushed Authorization Request (PAR) endpoint (`https://...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_par_url: Option<String>,
    /// Requested OAuth 2.0 scope (defaults to `"service"`).
    #[serde(default = "default_scope")]
    pub scope: String,
    /// Optional fixed loopback TCP port (`1024..=65535`) for `http://127.0.0.1:<port>/callback`
    /// when a QTSP requires a pre-registered redirect port. `None` uses an ephemeral OS port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_port: Option<u16>,
}

fn default_scope() -> String {
    "service".to_owned()
}

/// Persisted list of saved CSC API v2 remote QES provider profiles.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CscConfig {
    /// Configured remote QTSP profiles (never includes credentials or tokens).
    #[serde(default)]
    pub profiles: Vec<CscProfile>,
}

/// Validation and storage errors for [`CscConfig`].
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum CscConfigError {
    /// Profile identifier is empty, too long, or contains disallowed characters.
    #[error("profile ID must use 1..=64 ASCII letters, digits, '-' or '_'")]
    InvalidId,
    /// Display name is empty, too long, or contains control characters.
    #[error("provider name must be non-empty and under 120 characters")]
    InvalidName,
    /// Base URL or OAuth2 endpoint URL failed public `https://` SSRF validation.
    #[error("endpoint URL must be a valid public https:// address")]
    InvalidUrl,
    /// OAuth 2.0 client_id is empty, too long, or contains whitespace/control characters.
    #[error("OAuth2 client_id must be non-empty without whitespace")]
    InvalidClientId,
    /// OAuth 2.0 scope is empty, too long, or contains control characters.
    #[error("OAuth2 scope must be non-empty and under 128 characters")]
    InvalidScope,
    /// Configured loopback redirect port is privileged (`< 1024`).
    #[error("loopback redirect port must be >= 1024")]
    InvalidPort,
    /// Profile limit (`MAX_CSC_PROFILES`) exceeded.
    #[error("maximum number of saved CSC profiles reached")]
    TooManyProfiles,
    /// Private configuration storage failed.
    #[error("could not update private CSC configuration")]
    Storage,
}

/// Validate and normalize a [`CscProfile`] before saving or connecting.
pub fn validate_profile(profile: &CscProfile) -> Result<CscProfile, CscConfigError> {
    let id = profile.id.trim();
    if id.is_empty()
        || id.len() > MAX_ID_LEN
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CscConfigError::InvalidId);
    }

    let name = profile.name.trim();
    if name.is_empty() || name.len() > MAX_NAME_LEN || name.chars().any(char::is_control) {
        return Err(CscConfigError::InvalidName);
    }

    let base_url = profile.base_url.trim().trim_end_matches('/');
    validate_csc_base_url(base_url).map_err(|_| CscConfigError::InvalidUrl)?;

    let client_id = profile.client_id.trim();
    if client_id.is_empty()
        || client_id.len() > MAX_CLIENT_ID_LEN
        || client_id
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(CscConfigError::InvalidClientId);
    }

    let normalize_opt_url = |raw: &Option<String>| -> Result<Option<String>, CscConfigError> {
        let Some(value) = raw.as_deref().map(str::trim).filter(|v| !v.is_empty()) else {
            return Ok(None);
        };
        validate_csc_base_url(value).map_err(|_| CscConfigError::InvalidUrl)?;
        Ok(Some(value.to_owned()))
    };
    let oauth_authorize_url = normalize_opt_url(&profile.oauth_authorize_url)?;
    let oauth_token_url = normalize_opt_url(&profile.oauth_token_url)?;
    let oauth_par_url = normalize_opt_url(&profile.oauth_par_url)?;

    let scope = profile.scope.trim();
    let scope = if scope.is_empty() { "service" } else { scope };
    if scope.len() > MAX_SCOPE_LEN || scope.chars().any(char::is_control) {
        return Err(CscConfigError::InvalidScope);
    }

    if let Some(port) = profile.redirect_port {
        if port < 1024 {
            return Err(CscConfigError::InvalidPort);
        }
    }

    Ok(CscProfile {
        id: id.to_owned(),
        name: name.to_owned(),
        base_url: base_url.to_owned(),
        client_id: client_id.to_owned(),
        oauth_authorize_url,
        oauth_token_url,
        oauth_par_url,
        scope: scope.to_owned(),
        redirect_port: profile.redirect_port,
    })
}

/// Derive a clean ASCII slug identifier from a display name.
pub fn slugify_profile_id(name: &str) -> String {
    let mut out = String::new();
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= 40 {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "qtsp".to_owned()
    } else {
        trimmed
    }
}

/// Load saved CSC API v2 profiles strictly from `csc-config.json` without consulting `config.toml`.
pub(crate) fn load_json_only() -> Result<CscConfig, local_tls::Error> {
    let bytes = app_config::read(FILE)?;
    let Some(bytes) = bytes.filter(|b| !b.expose_secret().is_empty()) else {
        return Ok(CscConfig::default());
    };
    let parsed: CscConfig =
        serde_json::from_slice(bytes.expose_secret()).map_err(|_| local_tls::Error::Invalid)?;
    if parsed.profiles.len() > MAX_CSC_PROFILES {
        return Err(local_tls::Error::Invalid);
    }
    let mut validated = Vec::with_capacity(parsed.profiles.len());
    for profile in &parsed.profiles {
        validated.push(validate_profile(profile).map_err(|_| local_tls::Error::Invalid)?);
    }
    Ok(CscConfig {
        profiles: validated,
    })
}

/// Load saved CSC API v2 profiles from private storage.
/// Falls back to migrating the `[csc]` section of `config.toml` if `csc-config.json` is empty.
pub fn load() -> Result<CscConfig, local_tls::Error> {
    let from_json = load_json_only()?;
    if !from_json.profiles.is_empty() {
        return Ok(from_json);
    }
    if let Ok(Some(cfg)) = crate::signing_config::load_toml_only() {
        let endpoint = cfg.csc.endpoint_url.trim();
        let client_id = cfg.csc.client_id.trim();
        if cfg.csc.enabled && !endpoint.is_empty() && !client_id.is_empty() {
            let opt = |raw: &str| {
                let t = raw.trim();
                (!t.is_empty()).then(|| t.to_owned())
            };
            let candidate = CscProfile {
                id: "config-toml-csc".to_owned(),
                name: "Remote QES (config.toml)".to_owned(),
                base_url: endpoint.to_owned(),
                client_id: client_id.to_owned(),
                oauth_authorize_url: opt(&cfg.csc.oauth_authorize_url),
                oauth_token_url: opt(&cfg.csc.oauth_token_url),
                oauth_par_url: opt(&cfg.csc.oauth_par_url),
                scope: if cfg.csc.scope.trim().is_empty() {
                    "service".to_owned()
                } else {
                    cfg.csc.scope.trim().to_owned()
                },
                redirect_port: None,
            };
            if let Ok(valid) = validate_profile(&candidate) {
                return Ok(CscConfig {
                    profiles: vec![valid],
                });
            }
        }
    }
    Ok(CscConfig::default())
}

/// Insert or update a validated [`CscProfile`] in private storage and synchronize `[csc]` in `config.toml`.
pub fn upsert_profile(profile: CscProfile) -> Result<CscConfig, CscConfigError> {
    let clean = validate_profile(&profile)?;
    let mut cfg = load().unwrap_or_default();
    if let Some(existing) = cfg.profiles.iter_mut().find(|p| p.id == clean.id) {
        *existing = clean;
    } else {
        if cfg.profiles.len() >= MAX_CSC_PROFILES {
            return Err(CscConfigError::TooManyProfiles);
        }
        cfg.profiles.push(clean);
    }
    save_all(&cfg)?;
    sync_signing_config_csc(&cfg);
    Ok(cfg)
}

/// Remove a saved profile by `id` from private storage and synchronize `[csc]` in `config.toml`.
pub fn remove_profile(id: &str) -> Result<CscConfig, CscConfigError> {
    let mut cfg = load().unwrap_or_default();
    cfg.profiles.retain(|p| p.id != id);
    save_all(&cfg)?;
    sync_signing_config_csc(&cfg);
    Ok(cfg)
}

fn sync_signing_config_csc(csc: &CscConfig) {
    if let Ok(mut signing_cfg) = crate::signing_config::load() {
        if let Some(first) = csc.profiles.first() {
            signing_cfg.csc.enabled = true;
            signing_cfg.csc.endpoint_url = first.base_url.clone();
            signing_cfg.csc.client_id = first.client_id.clone();
            signing_cfg.csc.oauth_authorize_url =
                first.oauth_authorize_url.clone().unwrap_or_default();
            signing_cfg.csc.oauth_token_url = first.oauth_token_url.clone().unwrap_or_default();
            signing_cfg.csc.oauth_par_url = first.oauth_par_url.clone().unwrap_or_default();
            signing_cfg.csc.scope = first.scope.clone();
        } else {
            signing_cfg.csc = crate::signing_config::CscConfig::default();
        }
        let _ = crate::signing_config::save(&signing_cfg);
    }
}

fn save_all(cfg: &CscConfig) -> Result<(), CscConfigError> {
    let encoded = serde_json::to_vec(cfg).map_err(|_| CscConfigError::Storage)?;
    app_config::update(FILE, LOCK, |_| Ok(encoded.clone()))
        .map_err(|_: local_tls::Error| CscConfigError::Storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_profile() -> CscProfile {
        CscProfile {
            id: "eu-qtsp-demo".into(),
            name: "EU QTSP Demo".into(),
            base_url: "https://qtsp.example.eu/".into(),
            client_id: "firmica-desktop".into(),
            oauth_authorize_url: None,
            oauth_token_url: None,
            oauth_par_url: None,
            scope: "service".into(),
            redirect_port: None,
        }
    }

    #[test]
    fn validates_and_normalizes_public_https_profile() {
        let p = validate_profile(&sample_profile()).expect("valid profile");
        assert_eq!(p.base_url, "https://qtsp.example.eu");
        assert_eq!(p.scope, "service");
    }

    #[test]
    fn rejects_non_https_private_or_localhost_urls() {
        for bad in [
            "http://qtsp.example.eu",
            "https://localhost/csc",
            "https://127.0.0.1/csc",
            "https://10.0.0.1/csc",
            "https://user:pass@qtsp.example.eu",
            "https://qtsp.local/csc",
        ] {
            let mut p = sample_profile();
            p.base_url = bad.into();
            assert_eq!(
                validate_profile(&p),
                Err(CscConfigError::InvalidUrl),
                "expected {bad} to fail"
            );
        }
    }

    #[test]
    fn rejects_invalid_ids_ports_and_custom_oauth_urls() {
        let mut bad_id = sample_profile();
        bad_id.id = "has spaces!".into();
        assert_eq!(validate_profile(&bad_id), Err(CscConfigError::InvalidId));

        let mut bad_port = sample_profile();
        bad_port.redirect_port = Some(80);
        assert_eq!(
            validate_profile(&bad_port),
            Err(CscConfigError::InvalidPort)
        );

        let mut bad_oauth = sample_profile();
        bad_oauth.oauth_token_url = Some("http://qtsp.example.eu/token".into());
        assert_eq!(
            validate_profile(&bad_oauth),
            Err(CscConfigError::InvalidUrl)
        );
    }

    #[test]
    fn slugifies_human_provider_names() {
        assert_eq!(
            slugify_profile_id("FNMT Cloud QES (ES)"),
            "fnmt-cloud-qes-es"
        );
        assert_eq!(slugify_profile_id("   "), "qtsp");
    }
}
