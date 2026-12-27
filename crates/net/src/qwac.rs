//! Opt-in SSRF-hardened HTTPS discovery for ETSI TS 119 411-5 V2.1.1 1-QWAC / 2-QWAC
//! website authentication: captures the peer TLS certificate chain and discovers/fetches
//! HTTP `Link: <url>; rel="tls-certificate-binding"` (RFC 8288) 2-QWAC JAdES bindings.

use crate::{proxy::ProxyConfig, public_ip::is_public};
use reqwest::{header::LINK, redirect::Policy, Client, StatusCode};
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::net::TcpStream;
use tokio_rustls::{
    rustls::{pki_types::ServerName, ClientConfig, RootCertStore},
    TlsConnector,
};
use url::{Host, Url};

/// Maximum accepted length of a website or 2-QWAC binding URL.
pub const MAX_QWAC_URL_LEN: usize = 1024;

/// Maximum accepted byte length of a fetched 2-QWAC `TLS-Certificate-Binding-v1` JWS (256 KiB).
pub const MAX_QWAC_BINDING_BYTES: usize = 256 * 1024;

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Static failures from website QWAC discovery and 2-QWAC binding retrieval.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum QwacFetchError {
    /// Target URL failed `https://`, syntax, credential, or public-host checks.
    #[error("QWAC target URL must be a valid public HTTPS endpoint")]
    InvalidUrl,
    /// DNS resolution returned a non-public IP address.
    #[error("QWAC target resolved to a non-public address")]
    NonPublicAddress,
    /// Network request or TLS handshake timed out.
    #[error("QWAC probe timed out")]
    Timeout,
    /// TCP or TLS connection failed.
    #[error("QWAC TLS/HTTP connection failed")]
    Connection,
    /// Endpoint returned an unexpected status or oversized binding response.
    #[error("QWAC endpoint returned an invalid or oversized response")]
    InvalidResponse,
}

/// Collected HTTPS TLS certificate chain and optional 2-QWAC binding JWS from a website probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QwacWebsiteProbe {
    /// Canonical probed website URL.
    pub website_url: String,
    /// Peer TLS certificate chain presented during the TLS handshake (leaf first).
    pub tls_cert_chain_der: Vec<Vec<u8>>,
    /// Resolved `https://` binding URL advertised in HTTP `Link: rel="tls-certificate-binding"`, if any.
    pub tls_binding_url: Option<String>,
    /// Downloaded Compact JAdES `TLS-Certificate-Binding-v1` JWS string, if advertised and fetched.
    pub tls_binding_jws: Option<String>,
}

/// Validate a user-authorized public `https://` URL for QWAC probing or 2-QWAC binding download.
pub fn validate_qwac_url(raw: &str) -> Result<Url, QwacFetchError> {
    if raw.is_empty()
        || raw.len() > MAX_QWAC_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(QwacFetchError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| QwacFetchError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(QwacFetchError::InvalidUrl);
    }
    match url.host().ok_or(QwacFetchError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(QwacFetchError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(QwacFetchError::InvalidUrl);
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
                return Err(QwacFetchError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// Parse an RFC 8288 HTTP `Link` header value and extract the first target URL whose `rel`
/// parameter contains `tls-certificate-binding` (ETSI TS 119 411-5 §6.2), resolving relative
/// references against `base_url` and validating the resulting public `https://` URL.
pub fn parse_tls_binding_link_header(header_value: &str, base_url: &Url) -> Option<Url> {
    for entry in header_value.split(',') {
        let entry = entry.trim();
        let rest = entry.strip_prefix('<')?;
        let (target_raw, params) = rest.split_once('>')?;
        let has_rel = params.split(';').skip(1).any(|param| {
            let Some((k, v)) = param.split_once('=') else {
                return false;
            };
            if !k.trim().eq_ignore_ascii_case("rel") {
                return false;
            }
            let unquoted = v.trim().trim_matches('"');
            unquoted
                .split_whitespace()
                .any(|tok| tok.eq_ignore_ascii_case("tls-certificate-binding"))
        });
        if has_rel {
            let resolved = base_url.join(target_raw.trim()).ok()?;
            return validate_qwac_url(resolved.as_str()).ok();
        }
    }
    None
}

/// Opt-in SSRF-hardened probe of a public `https://` website:
/// 1. Establishes a verified TLS connection (using WebPKI roots) to capture the peer TLS
///    certificate chain (`tls_cert_chain_der`).
/// 2. Sends a bounded HTTPS `HEAD` (falling back to `GET`) to inspect `Link` headers for
///    `rel="tls-certificate-binding"` and downloads the 2-QWAC binding JWS if present.
pub async fn probe_website_qwac(
    raw_url: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<QwacWebsiteProbe, QwacFetchError> {
    let url = validate_qwac_url(raw_url)?;
    let host = url.host_str().ok_or(QwacFetchError::InvalidUrl)?;
    let port = url
        .port_or_known_default()
        .ok_or(QwacFetchError::InvalidUrl)?;

    // Resolve and pin public IP addresses up front.
    let addrs = resolve_public_addrs(host, port).await?;

    // 1. Capture the peer TLS certificate chain via rustls with standard WebPKI roots.
    let tls_cert_chain_der = capture_peer_tls_chain(host, &addrs).await?;

    // 2. Inspect HTTP Link headers for a 2-QWAC TLS Certificate Binding URL.
    let client = build_http_client(host, &addrs, proxy)?;
    let resp = client
        .head(url.clone())
        .send()
        .await
        .map_err(map_reqwest_err)?;

    let mut binding_url: Option<Url> = None;
    for val in resp.headers().get_all(LINK) {
        if let Ok(s) = val.to_str() {
            if let Some(found) = parse_tls_binding_link_header(s, &url) {
                binding_url = Some(found);
                break;
            }
        }
    }

    let tls_binding_jws = if let Some(ref b_url) = binding_url {
        let b_host = b_url.host_str().ok_or(QwacFetchError::InvalidUrl)?;
        let b_port = b_url
            .port_or_known_default()
            .ok_or(QwacFetchError::InvalidUrl)?;
        let b_addrs = resolve_public_addrs(b_host, b_port).await?;
        let b_client = build_http_client(b_host, &b_addrs, proxy)?;
        let bytes = fetch_bounded_bytes(&b_client, b_url.clone()).await?;
        Some(String::from_utf8(bytes).map_err(|_| QwacFetchError::InvalidResponse)?)
    } else {
        None
    };

    Ok(QwacWebsiteProbe {
        website_url: url.to_string(),
        tls_cert_chain_der,
        tls_binding_url: binding_url.map(|u| u.to_string()),
        tls_binding_jws,
    })
}

async fn resolve_public_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, QwacFetchError> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| QwacFetchError::Connection)?
        .take(MAX_ADDRESSES + 1)
        .collect();
    if addrs.is_empty() || addrs.len() > MAX_ADDRESSES {
        return Err(QwacFetchError::NonPublicAddress);
    }
    if addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(QwacFetchError::NonPublicAddress);
    }
    Ok(addrs)
}

async fn capture_peer_tls_chain(
    host: &str,
    addrs: &[SocketAddr],
) -> Result<Vec<Vec<u8>>, QwacFetchError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let config = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| QwacFetchError::Connection)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(config));
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| QwacFetchError::InvalidUrl)?;

    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addrs))
        .await
        .map_err(|_| QwacFetchError::Timeout)?
        .map_err(|_| QwacFetchError::Connection)?;
    let tls_stream = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(server_name, stream))
        .await
        .map_err(|_| QwacFetchError::Timeout)?
        .map_err(|_| QwacFetchError::Connection)?;

    let (_, conn) = tls_stream.get_ref();
    let certs: Vec<Vec<u8>> = conn
        .peer_certificates()
        .map(|slice| slice.iter().map(|c| c.as_ref().to_vec()).collect())
        .unwrap_or_default();
    if certs.is_empty() {
        return Err(QwacFetchError::Connection);
    }
    Ok(certs)
}

fn build_http_client(
    host: &str,
    addrs: &[SocketAddr],
    proxy: Option<&ProxyConfig>,
) -> Result<Client, QwacFetchError> {
    let mut builder = Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT);
    if let Some(proxy_cfg) = proxy.filter(|p| !p.bypasses_host(host)) {
        let reqwest_proxy = proxy_cfg
            .to_reqwest_proxy()
            .map_err(|_| QwacFetchError::Connection)?;
        builder = builder.proxy(reqwest_proxy);
    } else {
        builder = builder.resolve_to_addrs(host, addrs);
    }
    builder.build().map_err(|_| QwacFetchError::Connection)
}

async fn fetch_bounded_bytes(client: &Client, url: Url) -> Result<Vec<u8>, QwacFetchError> {
    let mut resp = client.get(url).send().await.map_err(map_reqwest_err)?;
    if resp.status() != StatusCode::OK {
        return Err(QwacFetchError::InvalidResponse);
    }
    if resp
        .content_length()
        .is_some_and(|l| l as usize > MAX_QWAC_BINDING_BYTES)
    {
        return Err(QwacFetchError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(map_reqwest_err)? {
        if body.len().saturating_add(chunk.len()) > MAX_QWAC_BINDING_BYTES {
            return Err(QwacFetchError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(QwacFetchError::InvalidResponse);
    }
    Ok(body)
}

fn map_reqwest_err(err: reqwest::Error) -> QwacFetchError {
    if err.is_timeout() {
        QwacFetchError::Timeout
    } else {
        QwacFetchError::Connection
    }
}
