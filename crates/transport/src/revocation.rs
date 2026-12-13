//! Opt-in bounded HTTP/HTTPS transport for RFC 6960 OCSP responders and RFC 5280 CRL downloads.
//!
//! Callers must obtain explicit user authorization before contacting any CA responder
//! or CRL distribution point. Firmica never fetches revocation material automatically
//! during offline verification or signing.
//!
//! Security boundaries:
//! - Allows `http://` and `https://` endpoints (per RFC 6960 / RFC 5280 CA conventions),
//!   rejecting embedded credentials, fragments, control chars, private/loopback literal IPs,
//!   and `.local`/`.internal`/`.localhost` domains.
//! - Resolves DNS up front, verifies every resolved IP is globally routable (`is_public`),
//!   and pins connections to those addresses when not tunneling through an explicit [`ProxyConfig`].
//! - Disables HTTP redirects and ambient environment proxies.
//! - Bounds OCSP requests (16 KiB), OCSP responses (64 KiB), and CRL downloads (8 MiB).

use crate::{proxy::ProxyConfig, public_ip::is_public};
use reqwest::{
    header::{ACCEPT, CONTENT_TYPE},
    redirect::Policy,
    Client, StatusCode,
};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use url::{Host, Url};

/// Maximum accepted length of a configured OCSP or CRL endpoint URL.
pub const MAX_REVOCATION_URL_LEN: usize = 512;
/// Maximum accepted DER size of an outbound RFC 6960 `OCSPRequest` (16 KiB).
pub const MAX_OCSP_REQUEST_BYTES: usize = 16 * 1024;
/// Maximum accepted DER size of an inbound RFC 6960 `OCSPResponse` (64 KiB).
pub const MAX_OCSP_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum accepted DER size of a downloaded RFC 5280 `CertificateList` CRL (8 MiB).
pub const MAX_CRL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
const MIME_OCSP_REQUEST: &str = "application/ocsp-request";
const MIME_OCSP_RESPONSE: &str = "application/ocsp-response";

/// Static failures from opt-in OCSP/CRL URL validation or network exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum RevocationError {
    /// Endpoint URL is not a valid public `http://` or `https://` URL.
    #[error("revocation URL must be a valid public http:// or https:// endpoint")]
    InvalidUrl,
    /// DNS resolution returned a non-public address or too many addresses.
    #[error("revocation host resolved to a non-public address")]
    NonPublicAddress,
    /// Outbound OCSP request is empty or exceeds [`MAX_OCSP_REQUEST_BYTES`].
    #[error("OCSP request exceeds size bounds")]
    RequestTooLarge,
    /// Request timed out.
    #[error("revocation request timed out")]
    Timeout,
    /// TCP/TLS connection failed.
    #[error("revocation connection failed")]
    Connection,
    /// Non-200 status, redirect, empty body, or oversized response.
    #[error("revocation endpoint returned an invalid or oversized response")]
    InvalidResponse,
}

/// Validate a user-authorized public `http://` or `https://` OCSP responder or CRL URL.
pub fn validate_revocation_url(raw: &str) -> Result<Url, RevocationError> {
    if raw.is_empty()
        || raw.len() > MAX_REVOCATION_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(RevocationError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| RevocationError::InvalidUrl)?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(RevocationError::InvalidUrl);
    }
    match url.host().ok_or(RevocationError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(RevocationError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(RevocationError::InvalidUrl);
            }
        }
        Host::Domain(domain) => {
            let lowered = domain.trim_end_matches('.').to_ascii_lowercase();
            if lowered.is_empty()
                || !lowered.contains('.')
                || lowered == "localhost"
                || lowered.ends_with(".localhost")
                || lowered.ends_with(".local")
                || lowered.ends_with(".localdomain")
                || lowered.ends_with(".internal")
            {
                return Err(RevocationError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// POST an RFC 6960 DER `OCSPRequest` to a validated public OCSP responder URL,
/// optionally tunneling through an explicit [`ProxyConfig`].
pub async fn fetch_ocsp_with_proxy(
    endpoint: &Url,
    request_der: &[u8],
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, RevocationError> {
    let endpoint = validate_revocation_url(endpoint.as_str())?;
    if request_der.is_empty() || request_der.len() > MAX_OCSP_REQUEST_BYTES {
        return Err(RevocationError::RequestTooLarge);
    }
    let client = build_client(&endpoint, proxy).await?;
    let mut response = client
        .post(endpoint)
        .header(CONTENT_TYPE, MIME_OCSP_REQUEST)
        .header(ACCEPT, MIME_OCSP_RESPONSE)
        .body(request_der.to_vec())
        .send()
        .await
        .map_err(map_reqwest_error)?;
    read_bounded_response(&mut response, MAX_OCSP_RESPONSE_BYTES).await
}

/// GET an RFC 5280 DER CRL (`CertificateList`) from a validated public CRL distribution
/// point URL, optionally tunneling through an explicit [`ProxyConfig`].
pub async fn fetch_crl_with_proxy(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, RevocationError> {
    let endpoint = validate_revocation_url(endpoint.as_str())?;
    let client = build_client(&endpoint, proxy).await?;
    let mut response = client
        .get(endpoint)
        .header(ACCEPT, "application/pkix-crl, application/octet-stream")
        .send()
        .await
        .map_err(map_reqwest_error)?;
    read_bounded_response(&mut response, MAX_CRL_RESPONSE_BYTES).await
}

async fn build_client(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Client, RevocationError> {
    let host = endpoint.host_str().ok_or(RevocationError::InvalidUrl)?;
    let builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT);
    if let Some(proxy) = proxy.filter(|cfg| !cfg.bypasses_host(host)) {
        let reqwest_proxy = proxy
            .to_reqwest_proxy()
            .map_err(|_| RevocationError::Connection)?;
        return builder
            .proxy(reqwest_proxy)
            .build()
            .map_err(|_| RevocationError::Connection);
    }
    let port = endpoint
        .port_or_known_default()
        .ok_or(RevocationError::InvalidUrl)?;
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| RevocationError::Connection)?;
    let mut addresses: Vec<SocketAddr> = Vec::new();
    for address in resolved {
        if !is_public(address.ip()) {
            return Err(RevocationError::NonPublicAddress);
        }
        if addresses.contains(&address) {
            continue;
        }
        if addresses.len() >= MAX_ADDRESSES {
            return Err(RevocationError::NonPublicAddress);
        }
        addresses.push(address);
    }
    if addresses.is_empty() {
        return Err(RevocationError::Connection);
    }
    builder
        .resolve_to_addrs(host, &addresses)
        .build()
        .map_err(|_| RevocationError::Connection)
}

async fn read_bounded_response(
    response: &mut reqwest::Response,
    limit: usize,
) -> Result<Vec<u8>, RevocationError> {
    if response.status() != StatusCode::OK {
        return Err(RevocationError::InvalidResponse);
    }
    if response
        .content_length()
        .is_some_and(|len| len > limit as u64)
    {
        return Err(RevocationError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
        if body.len().saturating_add(chunk.len()) > limit {
            return Err(RevocationError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(RevocationError::InvalidResponse);
    }
    Ok(body)
}

fn map_reqwest_error(error: reqwest::Error) -> RevocationError {
    if error.is_timeout() {
        RevocationError::Timeout
    } else {
        RevocationError::Connection
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_public_ocsp_and_crl_urls_and_rejects_ssrf_targets() {
        assert!(validate_revocation_url("http://ocsp.dnie.es/ocsp").is_ok());
        assert!(validate_revocation_url("https://crl.fnmt.es/ca.crl").is_ok());
        for bad in [
            "",
            "ftp://crl.example.org/ca.crl",
            "ldap://ldap.example.org/cn=crl",
            "http://127.0.0.1/ocsp",
            "http://10.0.0.1/ocsp",
            "http://169.254.169.254/latest/meta-data",
            "https://[::1]/ocsp",
            "http://localhost/ocsp",
            "http://intranet/ocsp",
            "http://ocsp.local/ocsp",
            "http://user:pass@ocsp.example.org/ocsp",
            "https://ocsp.example.org/ocsp#frag",
        ] {
            assert_eq!(
                validate_revocation_url(bad),
                Err(RevocationError::InvalidUrl),
                "{bad}"
            );
        }
    }
}
