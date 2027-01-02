//! Explicit user-configured HTTP/HTTPS proxy settings for outbound requests.
//!
//! `firmica-net` never reads ambient `HTTP_PROXY` / `HTTPS_PROXY` environment
//! variables and never proxies loopback destinations (`localhost`, `127.0.0.0/8`,
//! `::1`). A proxy is used only when explicitly configured by the caller.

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
#[non_exhaustive]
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
    /// optional credentials) and an optional list of hostnames, `.domain` / `*.domain`
    /// suffixes, IP literals, CIDR ranges, or `*` that bypass the proxy.
    ///
    /// # Errors
    /// Rejects non-HTTP(S) schemes, missing hosts, fragments, query strings,
    /// non-root paths, invalid percent-encoded userinfo, control characters,
    /// whitespace, oversized URLs, or malformed bypass entries.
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
        if !url.username().is_empty() {
            percent_decode_utf8(url.username())?;
        }
        if let Some(password) = url.password() {
            percent_decode_utf8(password)?;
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
                    .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '?')
                || !is_valid_no_proxy_entry(&clean)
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

    /// Normalized lowercase `no_proxy` hostnames, `.domain` suffixes, and CIDR rules.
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
    /// Loopback addresses (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`) always bypass the proxy.
    /// Supports exact hosts, `.domain` / `*.domain` suffixes, `*` wildcard, IPv4/IPv6 literals,
    /// and CIDR ranges (`10.0.0.0/8`, `fd00::/8`).
    pub fn bypasses_host(&self, host: &str) -> bool {
        let normalized = strip_brackets(host.trim())
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if normalized.is_empty() || normalized == "localhost" || normalized.ends_with(".localhost")
        {
            return true;
        }
        let parsed_ip = normalized.parse::<std::net::IpAddr>().ok();
        if let Some(ip) = parsed_ip {
            if ip.is_loopback() {
                return true;
            }
        }
        self.no_proxy.iter().any(|rule| {
            let rule = rule.trim();
            if rule == "*" {
                return true;
            }
            if let Some((net_str, prefix_str)) = rule.split_once('/') {
                if let (Some(ip), Ok(net_ip), Ok(prefix)) = (
                    parsed_ip,
                    strip_brackets(net_str).parse::<std::net::IpAddr>(),
                    prefix_str.parse::<u8>(),
                ) {
                    return ip_in_cidr(ip, net_ip, prefix);
                }
                return false;
            }
            let rule_host = strip_brackets(rule).trim_end_matches('.');
            if let (Some(ip), Ok(rule_ip)) = (parsed_ip, rule_host.parse::<std::net::IpAddr>()) {
                return ip == rule_ip;
            }
            let suffix = rule_host
                .strip_prefix("*.")
                .or_else(|| rule_host.strip_prefix('.'))
                .unwrap_or(rule_host);
            if suffix.is_empty() {
                return false;
            }
            normalized == suffix
                || (normalized.len() > suffix.len()
                    && normalized.ends_with(suffix)
                    && normalized.as_bytes()[normalized.len() - suffix.len() - 1] == b'.')
        })
    }

    /// Convert this explicit proxy configuration into a [`reqwest::Proxy`] covering
    /// both HTTP and HTTPS traffic, preserving percent-decoded Basic auth credentials.
    pub fn to_reqwest_proxy(&self) -> Result<reqwest::Proxy, ProxyError> {
        let mut base = self.url.clone();
        let username = (!self.url.username().is_empty())
            .then(|| percent_decode_utf8(self.url.username()))
            .transpose()?;
        let password = self.url.password().map(percent_decode_utf8).transpose()?;
        let _ = base.set_username("");
        let _ = base.set_password(None);
        // Proxy both `http://` (e.g. RFC 6960 OCSP / RFC 5280 CRL) and `https://`
        // requests; HTTPS-only callers additionally enforce `.https_only(true)` on
        // their `ClientBuilder`.
        let mut proxy = reqwest::Proxy::all(base.as_str()).map_err(|_| ProxyError::InvalidUrl)?;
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

fn strip_brackets(text: &str) -> &str {
    text.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(text)
}

fn is_valid_no_proxy_entry(clean: &str) -> bool {
    if clean == "*" {
        return true;
    }
    if let Some((net_str, prefix_str)) = clean.split_once('/') {
        let Ok(net_ip) = strip_brackets(net_str).parse::<std::net::IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_str.parse::<u8>() else {
            return false;
        };
        return match net_ip {
            std::net::IpAddr::V4(_) => prefix <= 32,
            std::net::IpAddr::V6(_) => prefix <= 128,
        };
    }
    if clean.contains('/') {
        return false;
    }
    let body = strip_brackets(clean)
        .strip_prefix("*.")
        .or_else(|| strip_brackets(clean).strip_prefix('.'))
        .unwrap_or(strip_brackets(clean))
        .trim_end_matches('.');
    !body.is_empty() && !body.contains('*')
}

fn ip_in_cidr(ip: std::net::IpAddr, net: std::net::IpAddr, prefix: u8) -> bool {
    match (ip, net) {
        (std::net::IpAddr::V4(ip), std::net::IpAddr::V4(net)) if prefix <= 32 => {
            let mask = if prefix == 0 {
                0u32
            } else {
                !0u32 << (32 - prefix)
            };
            (u32::from(ip) & mask) == (u32::from(net) & mask)
        }
        (std::net::IpAddr::V6(ip), std::net::IpAddr::V6(net)) if prefix <= 128 => {
            let mask = if prefix == 0 {
                0u128
            } else {
                !0u128 << (128 - prefix)
            };
            (u128::from(ip) & mask) == (u128::from(net) & mask)
        }
        _ => false,
    }
}

fn percent_decode_utf8(input: &str) -> Result<String, ProxyError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err(ProxyError::InvalidUrl);
            }
            let hex =
                std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| ProxyError::InvalidUrl)?;
            let value = u8::from_str_radix(hex, 16).map_err(|_| ProxyError::InvalidUrl)?;
            out.push(value);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ProxyError::InvalidUrl)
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
            "http://user%ZZ:pass@proxy.example:8080",
            "http://user:bad%2@proxy.example:8080",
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

    #[test]
    fn handles_percent_encoded_auth_cidr_wildcards_loopback_and_ipv6_bypass() {
        let proxy = ProxyConfig::new(
            "http://user%40corp:p%40ss%3Aword@proxy.corp.example:8080",
            vec![
                "10.0.0.0/8".into(),
                "fd00::/8".into(),
                "*.gob.es".into(),
                "[2001:db8::1]".into(),
            ],
        )
        .unwrap();
        assert!(proxy.to_reqwest_proxy().is_ok());
        assert!(proxy.bypasses_host("127.0.0.2"));
        assert!(proxy.bypasses_host("127.255.255.254"));
        assert!(proxy.bypasses_host("10.20.30.40"));
        assert!(!proxy.bypasses_host("11.0.0.1"));
        assert!(proxy.bypasses_host("fd12:3456::1"));
        assert!(proxy.bypasses_host("[2001:db8:0:0::1]"));
        assert!(proxy.bypasses_host("sede.gob.es"));
        assert!(proxy.bypasses_host("gob.es"));
        assert!(!proxy.bypasses_host("evilgob.es"));

        let star = ProxyConfig::new("http://proxy.corp.example:8080", vec!["*".into()]).unwrap();
        assert!(star.bypasses_host("anywhere.example"));

        for bad in [
            ".",
            "*.",
            "10.0.0.0/33",
            "fd00::/129",
            "10.0.0.0/abc",
            "a*b.example",
        ] {
            assert_eq!(
                ProxyConfig::new("http://proxy.corp.example:8080", vec![bad.into()]).err(),
                Some(ProxyError::InvalidBypassList),
                "{bad}"
            );
        }
    }
}
