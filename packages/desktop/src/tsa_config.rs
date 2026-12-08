//! Private local configuration for optional explicit-consent RFC 3161 timestamping.
//!
//! Disabled by default. Firmica never contacts a timestamp authority unless the user
//! explicitly enables a validated public `https://` TSA endpoint and authorizes it on
//! the signing review screen.

use crate::local_tls::{self, app_config};
use firmica_transport::tsa::validate_tsa_url;
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};

const FILE: &str = "tsa-config.json";
const LOCK: &str = "tsa-config.lock";

/// Saved local preference for optional RFC 3161 (`-T`) timestamping.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TsaConfig {
    /// Whether local signing defaults to requesting an RFC 3161 timestamp.
    pub enabled: bool,
    /// Validated public `https://` RFC 3161 TSA endpoint URL, if configured.
    pub url: Option<String>,
}

impl TsaConfig {
    /// Returns the validated TSA URL only when timestamping is enabled and valid.
    pub fn active_url(&self) -> Option<&str> {
        if !self.enabled {
            return None;
        }
        self.url
            .as_deref()
            .filter(|url| validate_tsa_url(url).is_ok())
    }
}

/// Errors returned when saving TSA settings.
#[derive(Debug)]
pub enum TsaConfigError {
    /// The URL is empty (when enabled) or not a valid public `https://` endpoint.
    InvalidUrl,
    /// Private configuration storage failed.
    Storage(local_tls::Error),
}

/// Load the saved local TSA preference. Returns disabled defaults if none is saved.
pub fn load() -> Result<TsaConfig, local_tls::Error> {
    let Some(bytes) = app_config::read(FILE)? else {
        return Ok(TsaConfig::default());
    };
    if bytes.expose_secret().is_empty() {
        return Ok(TsaConfig::default());
    }
    let parsed: TsaConfig =
        serde_json::from_slice(bytes.expose_secret()).map_err(|_| local_tls::Error::Invalid)?;
    if let Some(url) = parsed.url.as_deref() {
        validate_tsa_url(url).map_err(|_| local_tls::Error::Invalid)?;
    } else if parsed.enabled {
        return Err(local_tls::Error::Invalid);
    }
    Ok(parsed)
}

/// Validate and persist the local TSA preference in private configuration storage.
pub fn save(enabled: bool, raw_url: Option<&str>) -> Result<TsaConfig, TsaConfigError> {
    let normalized = raw_url
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    if let Some(url) = normalized.as_deref() {
        validate_tsa_url(url).map_err(|_| TsaConfigError::InvalidUrl)?;
    } else if enabled {
        return Err(TsaConfigError::InvalidUrl);
    }
    let config = TsaConfig {
        enabled,
        url: normalized,
    };
    let encoded = serde_json::to_vec(&config)
        .map_err(|_| TsaConfigError::Storage(local_tls::Error::Invalid))?;
    app_config::update(FILE, LOCK, |_| Ok(encoded.clone())).map_err(TsaConfigError::Storage)?;
    Ok(config)
}

/// Remove any saved TSA preference and disable timestamping.
pub fn clear() -> Result<(), local_tls::Error> {
    app_config::update(FILE, LOCK, |_| Ok(Vec::new()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_url_requires_enabled_and_valid_https_url() {
        let disabled = TsaConfig {
            enabled: false,
            url: Some("https://tsa.example.org/tsr".into()),
        };
        assert_eq!(disabled.active_url(), None);

        let enabled_valid = TsaConfig {
            enabled: true,
            url: Some("https://tsa.example.org/tsr".into()),
        };
        assert_eq!(
            enabled_valid.active_url(),
            Some("https://tsa.example.org/tsr")
        );

        let enabled_http = TsaConfig {
            enabled: true,
            url: Some("http://tsa.example.org/tsr".into()),
        };
        assert_eq!(enabled_http.active_url(), None);

        let enabled_empty = TsaConfig {
            enabled: true,
            url: None,
        };
        assert_eq!(enabled_empty.active_url(), None);
    }
}
