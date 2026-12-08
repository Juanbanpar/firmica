//! Explicit user-configured HTTP/HTTPS proxy settings for outbound HTTPS requests.
//!
//! Firmica never reads ambient `HTTP_PROXY` / `HTTPS_PROXY` environment variables
//! and never proxies loopback desktop WebSocket connections (`127.0.0.1`). A proxy
//! is used only when explicitly configured by the user and only for outbound HTTPS
//! connections (RFC 3161 TSA and mobile storage/retrieval servlets).

use std::fmt;
use url::{Host, Url};

/// Maximum accepted length of a configured proxy URL.
pub const MAX_PROXY_URL_LEN: usize = 512;
/// Maximum number of entries in the `no_proxy` bypass list.
pub const MAX_NO_PROXY_HOSTS: usize = 64;
/// Maximum length of a single `no_proxy` host entry.
pub const MAX_NO_PROXY_HOST_LEN: usize = 255;

/// Validation failures for an explicit HTTP/HTTPS proxy configuration.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProxyError {
    /// The proxy URL is empty, oversized, malformed, or uses a scheme other than `http`/`https`.
    #[error("proxy URL must be a valid http:// or https:// endpoint")]
    InvalidUrl,
    /// A `no_proxy` entry is malformed or the list exceeds [`MAX_NO_PROXY_HOSTS`].
    #[error("proxy bypass list contains an invalid or oversized entry")]
    InvalidBypassList,
}

/// Validated explicit HTTP/HTTPS proxy configuration.
///
/// Custom `Debug` redacts any embedded password so credentials never enter logs.
#[derive(Clone, Eq, PartialEq)]
pub struct ProxyConfig {
    url: Url,
    no_proxy: Vec<String>,
}

impl fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyConfig")
            .field("url", &self.redacted_url())
            .field("no_proxy", &self.no_proxy)
            .finish()
    }
}

impl ProxyConfig {
    /// Validate and construct an explicit proxy configuration.
    ///
    /// Accepts `http://` and `https://` proxy endpoints (with optional host/port and
    /// optional credentials) and an optional list of hostnames or `.domain` suffixes
    /// that bypass the proxy.
    ///
    /// # Errors
    /// Rejects non-HTTP(S) schemes, missing hosts, fragments, query strings,
    /// control characters, whitespace, oversized URLs, or malformed bypass entries.
    pub fn new(raw_url: &str, no_proxy: Vec<String>) -> Result<Self, ProxyError> {
        if raw_url.is_empty()
            || raw_url.len() > MAX_PROXY_URL_LEN
            || raw_url
                .chars()
                .any(|ch| ch.is_control() || ch.is_whitespace())
        {
            return Err(ProxyError::InvalidUrl);
        }
        let url = Url::parse(raw_url).map_err(|_| ProxyError::InvalidUrl)?;
        if !matches!(url.scheme(), "http" | "https")
            || url.host().is_none()
            || url.fragment().is_some()
            || url.query().is_some()
            || !matches!(url.path(), "" | "/")
        {
            return Err(ProxyError::InvalidUrl);
        }
        if no_proxy.len() > MAX_NO_PROXY_HOSTS {
            return Err(ProxyError::InvalidBypassList);
        }
        let mut normalized_bypass = Vec::with_capacity(no_proxy.len());
        for entry in no_proxy {
            let clean = entry.trim().to_ascii_lowercase();
            if clean.is_empty() {
                continue;
            }
            if clean.len() > MAX_NO_PROXY_HOST_LEN
                || clean
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace() || matches!(ch, '/' | '?'))
            {
                return Err(ProxyError::InvalidBypassList);
            }
            if !normalized_bypass.contains(&clean) {
                normalized_bypass.push(clean);
            }
        }
        Ok(Self {
            url,
            no_proxy: normalized_bypass,
        })
    }

    /// Validated proxy URL.
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Normalized lowercase `no_proxy` hostnames and `.domain` suffixes.
    pub fn no_proxy(&self) -> &[String] {
        &self.no_proxy
    }

    /// Safe display string for UI and diagnostics, redacting any password.
    pub fn redacted_url(&self) -> String {
        let mut copy = self.url.clone();
        if copy.password().is_some() {
            let _ = copy.set_password(Some("***"));
        }
        copy.to_string()
    }

    /// Whether outbound connections to `host` should bypass this proxy.
    ///
    /// Loopback addresses (`localhost`, `127.0.0.1`, `::1`) always bypass the proxy.
    pub fn bypasses_host(&self, host: &str) -> bool {
        let normalized = host
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty()
            || normalized == "localhost"
            || normalized.ends_with(".localhost")
            || normalized == "127.0.0.1"
            || normalized == "::1"
        {
            return true;
        }
        self.no_proxy.iter().any(|rule| {
            let rule = rule.trim_end_matches('.');
            if let Some(suffix) = rule.strip_prefix('.') {
                normalized == suffix
                    || (normalized.len() > suffix.len()
                        && normalized.ends_with(suffix)
                        && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.')
            } else {
                normalized == rule
                    || (normalized.len() > rule.len()
                        && normalized.ends_with(rule)
                        && normalized.as_bytes()[normalized.len() - rule.len() - 1] == b'.')
            }
        })
    }

    pub(crate) fn to_reqwest_proxy(&self) -> Result<reqwest::Proxy, ProxyError> {
        let mut base = self.url.clone();
        let username = (!self.url.username().is_empty()).then(|| self.url.username().to_owned());
        let password = self.url.password().map(ToOwned::to_owned);
        let _ = base.set_username("");
        let _ = base.set_password(None);
        let mut proxy = reqwest::Proxy::https(base.as_str()).map_err(|_| ProxyError::InvalidUrl)?;
        if let Some(user) = username {
            proxy = proxy.basic_auth(&user, password.as_deref().unwrap_or(""));
        }
        Ok(proxy)
    }

    /// Returns `true` when the proxy host itself is a literal IP address.
    pub fn has_ip_host(&self) -> bool {
        matches!(self.url.host(), Some(Host::Ipv4(_) | Host::Ipv6(_)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_http_and_https_proxy_urls_and_redacts_credentials() {
        let plain = ProxyConfig::new("http://proxy.corp.example:8080", vec![]).unwrap();
        assert_eq!(plain.redacted_url(), "http://proxy.corp.example:8080/");
        assert!(!plain.has_ip_host());

        let auth = ProxyConfig::new(
            "https://alice:s3cr3t@10.0.0.5:3128",
            vec!["tsa.internal.es".into(), ".gob.es".into()],
        )
        .unwrap();
        assert!(auth.has_ip_host());
        let redacted = auth.redacted_url();
        assert!(!redacted.contains("s3cr3t"));
        assert!(redacted.contains("***"));
        let debug = format!("{auth:?}");
        assert!(!debug.contains("s3cr3t"));

        assert!(auth.bypasses_host("localhost"));
        assert!(auth.bypasses_host("127.0.0.1"));
        assert!(auth.bypasses_host("::1"));
        assert!(auth.bypasses_host("tsa.internal.es"));
        assert!(auth.bypasses_host("sub.tsa.internal.es"));
        assert!(auth.bypasses_host("sede.gob.es"));
        assert!(auth.bypasses_host("gob.es"));
        assert!(!auth.bypasses_host("notgob.es"));
        assert!(!auth.bypasses_host("freetsa.org"));
    }

    #[test]
    fn rejects_invalid_proxy_urls_and_bypass_lists() {
        for bad in [
            "",
            "socks5://127.0.0.1:1080",
            "ftp://proxy.example:21",
            "http://proxy.example:8080/path",
            "http://proxy.example:8080?x=1",
            "http://proxy.example:8080#frag",
            "http://proxy.example:8080\n",
            "not-a-url",
        ] {
            assert_eq!(
                ProxyConfig::new(bad, vec![]).err(),
                Some(ProxyError::InvalidUrl),
                "{bad}"
            );
        }
        assert_eq!(
            ProxyConfig::new("http://proxy.example:8080", vec!["bad/host".into()]).err(),
            Some(ProxyError::InvalidBypassList)
        );
        assert_eq!(
            ProxyConfig::new(
                "http://proxy.example:8080",
                (0..=MAX_NO_PROXY_HOSTS)
                    .map(|i| format!("h{i}.example"))
                    .collect()
            )
            .err(),
            Some(ProxyError::InvalidBypassList)
        );
    }
}
