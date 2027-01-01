//! Opt-in SSRF-hardened HTTPS fetcher for IETF Token Status Lists
//! (`application/statuslist+jwt` and `application/statuslist+cwt`).
//!
//! Callers must obtain explicit user consent before fetching any remote status list URI.
//! Enforces `https://`, blocks credentials/fragments/non-public IPs/DNS rebinding, disables
//! HTTP redirects and ambient environment proxies, honors explicit [`ProxyConfig`], caps
//! response size to [`MAX_STATUS_LIST_DOWNLOAD_BYTES`], and cryptographically verifies the
//! downloaded list via [`firmica_eaa::verify_status_list`].

use crate::{proxy::ProxyConfig, public_ip::is_public};
use firmica_eaa::{verify_status_list, EaaError, TokenStatusList, MAX_EAA_INPUT_BYTES};
use reqwest::{header::ACCEPT, redirect::Policy, Client, StatusCode};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use url::{Host, Url};

/// Maximum accepted Token Status List URL length.
pub const MAX_STATUS_LIST_URL_LEN: usize = 1024;
/// Maximum accepted Token Status List download size (8 MiB).
pub const MAX_STATUS_LIST_DOWNLOAD_BYTES: usize = MAX_EAA_INPUT_BYTES;

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Static errors from Token Status List URL validation, bounded HTTPS fetching, or verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum StatusListFetchError {
    /// URL failed scheme (`https://`), syntax, credential, or public-host validation.
    #[error("Token Status List URL must be a valid public HTTPS endpoint")]
    InvalidUrl,
    /// DNS resolution returned a non-public IP address.
    #[error("Token Status List host resolved to a non-public address")]
    NonPublicAddress,
    /// Request timed out.
    #[error("Token Status List download timed out")]
    Timeout,
    /// TCP/TLS connection failed.
    #[error("Token Status List connection failed")]
    Connection,
    /// Endpoint returned a non-200 HTTP status code.
    #[error("Token Status List endpoint returned HTTP status {0}")]
    HttpStatus(u16),
    /// Redirect, empty body, or oversized response.
    #[error("Token Status List endpoint returned an invalid or oversized response")]
    InvalidResponse,
    /// Signature, structure, or zip-bomb verification failed.
    #[error("Token Status List verification failed: {0}")]
    Verification(#[from] EaaError),
}

/// Validate a user-authorized public `https://` IETF Token Status List URL.
pub fn validate_status_list_url(raw: &str) -> Result<Url, StatusListFetchError> {
    if raw.is_empty()
        || raw.len() > MAX_STATUS_LIST_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(StatusListFetchError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| StatusListFetchError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(StatusListFetchError::InvalidUrl);
    }
    match url.host().ok_or(StatusListFetchError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(StatusListFetchError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(StatusListFetchError::InvalidUrl);
            }
        }
        Host::Domain(domain) => {
            let lower = domain.trim_end_matches('.').to_ascii_lowercase();
            if lower.is_empty()
                || lower == "localhost"
                || lower.ends_with(".localhost")
                || lower.ends_with(".local")
                || lower.ends_with(".internal")
            {
                return Err(StatusListFetchError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// Download raw Token Status List bytes from a public `https://` endpoint with SSRF protection.
pub async fn fetch_status_list_bytes(
    raw_url: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, StatusListFetchError> {
    let url = validate_status_list_url(raw_url)?;
    let use_proxy = proxy.filter(|cfg| url.host_str().is_none_or(|host| !cfg.bypasses_host(host)));

    let mut builder = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .https_only(true)
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT);

    if let Some(cfg) = use_proxy {
        let req_proxy = cfg
            .to_reqwest_proxy()
            .map_err(|_| StatusListFetchError::InvalidUrl)?;
        builder = builder.proxy(req_proxy);
    } else if let Some(Host::Domain(domain)) = url.host() {
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| StatusListFetchError::Connection)?
            .take(MAX_ADDRESSES)
            .collect();
        if addrs.is_empty() || addrs.iter().any(|addr| !is_public(addr.ip())) {
            return Err(StatusListFetchError::NonPublicAddress);
        }
        builder = builder.resolve_to_addrs(domain, &addrs);
    }

    let client = builder
        .build()
        .map_err(|_| StatusListFetchError::Connection)?;
    let mut resp = client
        .get(url)
        .header(
            ACCEPT,
            "application/statuslist+jwt, application/statuslist+cwt",
        )
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                StatusListFetchError::Timeout
            } else {
                StatusListFetchError::Connection
            }
        })?;

    if resp.status() != StatusCode::OK {
        return Err(StatusListFetchError::HttpStatus(resp.status().as_u16()));
    }
    if resp
        .content_length()
        .is_some_and(|len| len as usize > MAX_STATUS_LIST_DOWNLOAD_BYTES)
    {
        return Err(StatusListFetchError::InvalidResponse);
    }

    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| StatusListFetchError::Connection)?
    {
        if body.len().saturating_add(chunk.len()) > MAX_STATUS_LIST_DOWNLOAD_BYTES {
            return Err(StatusListFetchError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(StatusListFetchError::InvalidResponse);
    }
    Ok(body)
}

/// Download and cryptographically verify an IETF Token Status List (JWT or CWT).
pub async fn fetch_verified_status_list(
    raw_url: &str,
    fallback_issuer_cert_der: Option<&[u8]>,
    proxy: Option<&ProxyConfig>,
) -> Result<TokenStatusList, StatusListFetchError> {
    let bytes = fetch_status_list_bytes(raw_url, proxy).await?;
    verify_status_list(&bytes, fallback_issuer_cert_der).map_err(Into::into)
}

/// Blocking wrapper for [`fetch_verified_status_list`].
pub fn fetch_verified_status_list_blocking(
    raw_url: &str,
    fallback_issuer_cert_der: Option<&[u8]>,
    proxy: Option<&ProxyConfig>,
) -> Result<TokenStatusList, StatusListFetchError> {
    crate::blocking::block_on_safe(
        fetch_verified_status_list(raw_url, fallback_issuer_cert_der, proxy),
        || StatusListFetchError::Connection,
    )
}
