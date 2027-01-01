//! Opt-in SSRF-hardened HTTPS discovery for ETSI TS 119 411-5 V2.1.1 1-QWAC / 2-QWAC
//! website authentication: captures the peer TLS certificate chain and discovers/fetches
//! HTTP `Link: <url>; rel="tls-certificate-binding"` (RFC 8288) 2-QWAC JAdES bindings.

use crate::{
    proxy::ProxyConfig,
    public_ip::is_public,
    resolver::{is_non_public_ip_error, PublicIpResolver},
};
use reqwest::{header::LINK, redirect::Policy, Client, StatusCode};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
};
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
    /// Endpoint returned a non-200 HTTP status code.
    #[error("QWAC endpoint returned HTTP status {0}")]
    HttpStatus(u16),
    /// Endpoint returned an unexpected or oversized binding response.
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

    let active_proxy = proxy.filter(|p| !p.bypasses_host(host));

    // 1. Capture the peer TLS certificate chain via rustls (through HTTP CONNECT tunnel when proxied).
    let tls_cert_chain_der = if let Some(proxy_cfg) = active_proxy {
        capture_peer_tls_chain_via_proxy(host, port, proxy_cfg).await?
    } else {
        let addrs = resolve_public_addrs(host, port).await?;
        capture_peer_tls_chain(host, &addrs).await?
    };

    // 2. Inspect HTTP Link headers for a 2-QWAC TLS Certificate Binding URL
    //    (HEAD first, falling back to GET on 405 Method Not Allowed / 501 Not Implemented).
    let resp = if let Some(proxy_cfg) = active_proxy {
        let client = build_proxied_http_client(proxy_cfg)?;
        send_head_or_get(&client, &url).await?
    } else {
        send_head_or_get(pooled_direct_http_client()?, &url).await?
    };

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
        let bytes = if let Some(proxy_cfg) = proxy.filter(|p| !p.bypasses_host(b_host)) {
            let b_client = build_proxied_http_client(proxy_cfg)?;
            fetch_bounded_bytes(&b_client, b_url.clone()).await?
        } else {
            fetch_bounded_bytes(pooled_direct_http_client()?, b_url.clone()).await?
        };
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

async fn send_head_or_get(client: &Client, url: &Url) -> Result<reqwest::Response, QwacFetchError> {
    let resp = client
        .head(url.clone())
        .send()
        .await
        .map_err(map_reqwest_err)?;
    if matches!(
        resp.status(),
        StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_IMPLEMENTED
    ) {
        client
            .get(url.clone())
            .send()
            .await
            .map_err(map_reqwest_err)
    } else {
        Ok(resp)
    }
}

static SHARED_TLS_CONFIG: OnceLock<Result<Arc<ClientConfig>, ()>> = OnceLock::new();

fn shared_tls_config() -> Result<Arc<ClientConfig>, QwacFetchError> {
    SHARED_TLS_CONFIG
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            #[allow(deprecated)]
            let config = ClientConfig::builder_with_provider(Arc::new(
                tokio_rustls::rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .map_err(|_| ())?
            .with_root_certificates(roots)
            .with_no_client_auth();
            Ok(Arc::new(config))
        })
        .as_ref()
        .cloned()
        .map_err(|_| QwacFetchError::Connection)
}

static POOLED_DIRECT_HTTP: OnceLock<Result<Client, ()>> = OnceLock::new();

fn pooled_direct_http_client() -> Result<&'static Client, QwacFetchError> {
    POOLED_DIRECT_HTTP
        .get_or_init(|| {
            Client::builder()
                .redirect(Policy::none())
                .no_proxy()
                .https_only(true)
                .dns_resolver(Arc::new(PublicIpResolver))
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(READ_TIMEOUT)
                .timeout(TOTAL_TIMEOUT)
                .build()
                .map_err(|_| ())
        })
        .as_ref()
        .map_err(|_| QwacFetchError::Connection)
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
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addrs))
        .await
        .map_err(|_| QwacFetchError::Timeout)?
        .map_err(|_| QwacFetchError::Connection)?;
    tls_handshake_extract_certs(host, stream).await
}

async fn capture_peer_tls_chain_via_proxy(
    host: &str,
    port: u16,
    proxy: &ProxyConfig,
) -> Result<Vec<Vec<u8>>, QwacFetchError> {
    let proxy_url = proxy.url();
    if proxy_url.scheme() != "http" {
        return Err(QwacFetchError::Connection);
    }
    let proxy_host = proxy_url.host_str().ok_or(QwacFetchError::Connection)?;
    let proxy_port = proxy_url
        .port_or_known_default()
        .ok_or(QwacFetchError::Connection)?;
    let mut stream = tokio::time::timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((proxy_host, proxy_port)),
    )
    .await
    .map_err(|_| QwacFetchError::Timeout)?
    .map_err(|_| QwacFetchError::Connection)?;

    let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
    if !proxy_url.username().is_empty() || proxy_url.password().is_some() {
        let user = percent_decode_simple(proxy_url.username());
        let pass = proxy_url
            .password()
            .map(percent_decode_simple)
            .unwrap_or_default();
        let raw = format!("{user}:{pass}");
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&encode_base64_std(raw.as_bytes()));
        req.push_str("\r\n");
    }
    req.push_str("\r\n");

    tokio::time::timeout(CONNECT_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| QwacFetchError::Timeout)?
        .map_err(|_| QwacFetchError::Connection)?;

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(READ_TIMEOUT, reader.read_line(&mut status_line))
        .await
        .map_err(|_| QwacFetchError::Timeout)?
        .map_err(|_| QwacFetchError::Connection)?;
    if n == 0 || !status_line.contains(" 200") {
        return Err(QwacFetchError::Connection);
    }
    let mut header_count = 0usize;
    loop {
        let mut line = String::new();
        let read = tokio::time::timeout(READ_TIMEOUT, reader.read_line(&mut line))
            .await
            .map_err(|_| QwacFetchError::Timeout)?
            .map_err(|_| QwacFetchError::Connection)?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > 64 {
            return Err(QwacFetchError::InvalidResponse);
        }
    }
    let stream = reader.into_inner();
    tls_handshake_extract_certs(host, stream).await
}

async fn tls_handshake_extract_certs(
    host: &str,
    stream: TcpStream,
) -> Result<Vec<Vec<u8>>, QwacFetchError> {
    let connector = TlsConnector::from(shared_tls_config()?);
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| QwacFetchError::InvalidUrl)?;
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

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn build_proxied_http_client(proxy_cfg: &ProxyConfig) -> Result<Client, QwacFetchError> {
    let reqwest_proxy = proxy_cfg
        .to_reqwest_proxy()
        .map_err(|_| QwacFetchError::Connection)?;
    Client::builder()
        .redirect(Policy::none())
        .no_proxy()
        .https_only(true)
        .proxy(reqwest_proxy)
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .build()
        .map_err(|_| QwacFetchError::Connection)
}

async fn fetch_bounded_bytes(client: &Client, url: Url) -> Result<Vec<u8>, QwacFetchError> {
    let mut resp = client.get(url).send().await.map_err(map_reqwest_err)?;
    if resp.status() != StatusCode::OK {
        return Err(QwacFetchError::HttpStatus(resp.status().as_u16()));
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
    if is_non_public_ip_error(&err) {
        QwacFetchError::NonPublicAddress
    } else if err.is_timeout() {
        QwacFetchError::Timeout
    } else {
        QwacFetchError::Connection
    }
}
