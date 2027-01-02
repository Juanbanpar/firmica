//! Opt-in SSRF-hardened HTTPS fetcher for IETF Token Status Lists
//! (`application/statuslist+jwt` and `application/statuslist+cwt`).
//!
//! Callers must obtain explicit user consent before fetching any remote status list URI.
//! Enforces `https://`, blocks credentials/fragments/non-public IPs/DNS rebinding, disables
//! HTTP redirects and ambient environment proxies, honors explicit [`crate::ProxyConfig`], caps
//! response size to [`MAX_STATUS_LIST_DOWNLOAD_BYTES`], and cryptographically verifies the
//! downloaded list via [`firmica_eaa::verify_status_list`].

use crate::{public_ip::is_public, resolver::is_non_public_ip_error};
use firmica_eaa::{EaaError, MAX_EAA_INPUT_BYTES};
use reqwest::{header::ACCEPT, Client, StatusCode};
use std::net::IpAddr;
use url::{Host, Url};

/// Maximum accepted Token Status List URL length.
pub const MAX_STATUS_LIST_URL_LEN: usize = 1024;
/// Maximum accepted Token Status List download size (8 MiB).
pub const MAX_STATUS_LIST_DOWNLOAD_BYTES: usize = MAX_EAA_INPUT_BYTES;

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

pub(crate) async fn fetch_status_list_with_client(
    client: &Client,
    url: Url,
) -> Result<Vec<u8>, StatusListFetchError> {
    let mut resp = client
        .get(url)
        .header(
            ACCEPT,
            "application/statuslist+jwt, application/statuslist+cwt",
        )
        .send()
        .await
        .map_err(|e| {
            if is_non_public_ip_error(&e) {
                StatusListFetchError::NonPublicAddress
            } else if e.is_timeout() {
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
