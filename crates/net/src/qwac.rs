//! Opt-in SSRF-hardened HTTPS discovery for ETSI TS 119 411-5 V2.1.1 1-QWAC / 2-QWAC
//! website authentication: captures the peer TLS certificate chain and discovers/fetches
//! HTTP `Link: <url>; rel="tls-certificate-binding"` (RFC 8288) 2-QWAC JAdES bindings.

use crate::{
    http::pooled_direct_client, proxy::ProxyConfig, public_ip::is_public,
    resolver::is_non_public_ip_error,
};
use reqwest::{header::LINK, redirect::Policy, Client, StatusCode};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
};
use tokio_rustls::{
    rustls::{
        pki_types::{CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};
use url::{Host, Url};

const MAX_CONNECT_LINE_BYTES: usize = 4096;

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
        let Some(rest) = entry.strip_prefix('<') else {
            continue;
        };
        let Some((target_raw, params)) = rest.split_once('>') else {
            continue;
        };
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
            let Ok(resolved) = base_url.join(target_raw.trim()) else {
                continue;
            };
            if let Ok(validated) = validate_qwac_url(resolved.as_str()) {
                return Some(validated);
            }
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
    let tls_cfg = shared_tls_config()?;

    // 1. Capture the peer TLS certificate chain via rustls (through HTTP/HTTPS CONNECT tunnel when proxied).
    let tls_cert_chain_der = if let Some(proxy_cfg) = active_proxy {
        capture_peer_tls_chain_via_proxy(
            host,
            port,
            proxy_cfg,
            tls_cfg.clone(),
            CONNECT_TIMEOUT,
            READ_TIMEOUT,
            TOTAL_TIMEOUT,
        )
        .await?
    } else {
        let addrs = resolve_public_addrs(host, port).await?;
        capture_peer_tls_chain(host, &addrs, tls_cfg, CONNECT_TIMEOUT).await?
    };

    // 2. Build at most ONE proxied HTTP client for both the Link probe and binding download.
    let proxied_http = match proxy {
        Some(cfg) => Some(build_proxied_http_client(cfg)?),
        None => None,
    };
    let select_client = |target_host: &str| -> Result<&Client, QwacFetchError> {
        match (proxy, proxied_http.as_ref()) {
            (Some(cfg), Some(c)) if !cfg.bypasses_host(target_host) => Ok(c),
            _ => pooled_direct_client(true).map_err(|()| QwacFetchError::Connection),
        }
    };

    let resp = send_head_or_get(select_client(host)?, &url).await?;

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
        let bytes = fetch_bounded_bytes(select_client(b_host)?, b_url.clone()).await?;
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

pub(crate) async fn probe_website_qwac_with_client(
    net_client: &crate::http::NetClient,
    raw_url: &str,
) -> Result<QwacWebsiteProbe, QwacFetchError> {
    #[cfg(feature = "test-loopback")]
    let (url, loopback_mode) = if net_client.allow_loopback() {
        let parsed = Url::parse(raw_url).map_err(|_| QwacFetchError::InvalidUrl)?;
        if crate::http::is_allowed_loopback_url(&parsed, false) {
            (parsed, true)
        } else {
            (validate_qwac_url(raw_url)?, false)
        }
    } else {
        (validate_qwac_url(raw_url)?, false)
    };
    #[cfg(not(feature = "test-loopback"))]
    let (url, loopback_mode) = (validate_qwac_url(raw_url)?, false);
    let host = url.host_str().ok_or(QwacFetchError::InvalidUrl)?;
    let port = url
        .port_or_known_default()
        .ok_or(QwacFetchError::InvalidUrl)?;

    let proxy = net_client.proxy();
    let active_proxy = proxy.filter(|p| !p.bypasses_host(host));
    let tls_cfg = if net_client.extra_root_ders().is_empty() {
        shared_tls_config()?
    } else {
        build_tls_config_with_extra_roots(net_client.extra_root_ders())?
    };

    let tls_cert_chain_der = if let Some(proxy_cfg) = active_proxy {
        capture_peer_tls_chain_via_proxy(
            host,
            port,
            proxy_cfg,
            tls_cfg,
            net_client.connect_timeout(),
            net_client.read_timeout(),
            net_client.total_timeout(),
        )
        .await?
    } else if loopback_mode {
        let bare = strip_ipv6_brackets(host);
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
            .await
            .map_err(|_| QwacFetchError::Connection)?
            .take(MAX_ADDRESSES)
            .collect();
        if addrs.is_empty() || addrs.iter().any(|a| !a.ip().is_loopback()) {
            return Err(QwacFetchError::NonPublicAddress);
        }
        capture_peer_tls_chain(host, &addrs, tls_cfg, net_client.connect_timeout()).await?
    } else {
        let addrs = resolve_public_addrs(host, port).await?;
        capture_peer_tls_chain(host, &addrs, tls_cfg, net_client.connect_timeout()).await?
    };

    let resp = send_head_or_get(net_client.select_https_client(host), &url).await?;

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
        let bytes =
            fetch_bounded_bytes(net_client.select_https_client(b_host), b_url.clone()).await?;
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

fn build_tls_config_with_extra_roots(
    extra_root_ders: &[Vec<u8>],
) -> Result<Arc<ClientConfig>, QwacFetchError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in extra_root_ders {
        roots
            .add(CertificateDer::from(der.clone()))
            .map_err(|_| QwacFetchError::Connection)?;
    }
    #[allow(deprecated)]
    let config = ClientConfig::builder_with_provider(Arc::new(
        tokio_rustls::rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|_| QwacFetchError::Connection)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

async fn resolve_public_addrs(host: &str, port: u16) -> Result<Vec<SocketAddr>, QwacFetchError> {
    let bare = strip_ipv6_brackets(host);
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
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
    tls_cfg: Arc<ClientConfig>,
    connect_timeout: Duration,
) -> Result<Vec<Vec<u8>>, QwacFetchError> {
    let stream = tokio::time::timeout(connect_timeout, TcpStream::connect(addrs))
        .await
        .map_err(|_| QwacFetchError::Timeout)?
        .map_err(|_| QwacFetchError::Connection)?;
    tls_handshake_extract_certs(host, stream, tls_cfg, connect_timeout).await
}

async fn capture_peer_tls_chain_via_proxy(
    host: &str,
    port: u16,
    proxy: &ProxyConfig,
    tls_cfg: Arc<ClientConfig>,
    connect_timeout: Duration,
    read_timeout: Duration,
    total_timeout: Duration,
) -> Result<Vec<Vec<u8>>, QwacFetchError> {
    let proxy_url = proxy.url();
    let is_https_proxy = match proxy_url.scheme() {
        "http" => false,
        "https" => true,
        _ => return Err(QwacFetchError::Connection),
    };
    let proxy_host_raw = proxy_url.host_str().ok_or(QwacFetchError::Connection)?;
    let proxy_host = strip_ipv6_brackets(proxy_host_raw);
    let proxy_port = proxy_url
        .port_or_known_default()
        .ok_or(QwacFetchError::Connection)?;
    let tcp = tokio::time::timeout(
        connect_timeout,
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

    if is_https_proxy {
        let connector = TlsConnector::from(tls_cfg.clone());
        let proxy_server_name =
            ServerName::try_from(proxy_host.to_string()).map_err(|_| QwacFetchError::Connection)?;
        let proxy_tls =
            tokio::time::timeout(connect_timeout, connector.connect(proxy_server_name, tcp))
                .await
                .map_err(|_| QwacFetchError::Timeout)?
                .map_err(|_| QwacFetchError::Connection)?;
        let tunneled = tokio::time::timeout(
            total_timeout,
            perform_connect_handshake(proxy_tls, req.as_bytes(), connect_timeout, read_timeout),
        )
        .await
        .map_err(|_| QwacFetchError::Timeout)??;
        tls_handshake_extract_certs(host, tunneled, tls_cfg, connect_timeout).await
    } else {
        let tunneled = tokio::time::timeout(
            total_timeout,
            perform_connect_handshake(tcp, req.as_bytes(), connect_timeout, read_timeout),
        )
        .await
        .map_err(|_| QwacFetchError::Timeout)??;
        tls_handshake_extract_certs(host, tunneled, tls_cfg, connect_timeout).await
    }
}

async fn perform_connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    req_bytes: &[u8],
    connect_timeout: Duration,
    read_timeout: Duration,
) -> Result<S, QwacFetchError> {
    tokio::time::timeout(connect_timeout, stream.write_all(req_bytes))
        .await
        .map_err(|_| QwacFetchError::Timeout)?
        .map_err(|_| QwacFetchError::Connection)?;

    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, read_timeout).await?;
    if !is_http_200_status_line(&status_line) {
        return Err(QwacFetchError::Connection);
    }
    let mut header_count = 0usize;
    loop {
        let line = read_bounded_line(&mut reader, read_timeout).await?;
        if line.is_empty() {
            // Premature EOF before the terminating blank line of the CONNECT response.
            return Err(QwacFetchError::Connection);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count += 1;
        if header_count > 64 {
            return Err(QwacFetchError::InvalidResponse);
        }
    }
    Ok(reader.into_inner())
}

async fn read_bounded_line<S: AsyncRead + Unpin>(
    reader: &mut BufReader<S>,
    read_timeout: Duration,
) -> Result<String, QwacFetchError> {
    let mut buf = Vec::new();
    loop {
        let avail = tokio::time::timeout(read_timeout, reader.fill_buf())
            .await
            .map_err(|_| QwacFetchError::Timeout)?
            .map_err(|_| QwacFetchError::Connection)?;
        if avail.is_empty() {
            break;
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = pos + 1;
            if buf.len().saturating_add(take) > MAX_CONNECT_LINE_BYTES {
                return Err(QwacFetchError::InvalidResponse);
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let take = avail.len();
        if buf.len().saturating_add(take) > MAX_CONNECT_LINE_BYTES {
            return Err(QwacFetchError::InvalidResponse);
        }
        buf.extend_from_slice(avail);
        reader.consume(take);
    }
    String::from_utf8(buf).map_err(|_| QwacFetchError::InvalidResponse)
}

fn is_http_200_status_line(line: &str) -> bool {
    let trimmed = line.trim_end_matches(['\r', '\n']);
    let mut parts = trimmed.split_ascii_whitespace();
    let Some(version) = parts.next() else {
        return false;
    };
    let Some(code) = parts.next() else {
        return false;
    };
    matches!(version, "HTTP/1.0" | "HTTP/1.1") && code == "200"
}

async fn tls_handshake_extract_certs<S: AsyncRead + AsyncWrite + Unpin>(
    host: &str,
    stream: S,
    tls_cfg: Arc<ClientConfig>,
    connect_timeout: Duration,
) -> Result<Vec<Vec<u8>>, QwacFetchError> {
    let connector = TlsConnector::from(tls_cfg);
    let bare = strip_ipv6_brackets(host);
    let server_name =
        ServerName::try_from(bare.to_string()).map_err(|_| QwacFetchError::InvalidUrl)?;
    let tls_stream = tokio::time::timeout(connect_timeout, connector.connect(server_name, stream))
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
        .retry(reqwest::retry::never())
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_status_line_and_ipv6_bracket_helpers() {
        assert!(is_http_200_status_line(
            "HTTP/1.1 200 Connection Established\r\n"
        ));
        assert!(is_http_200_status_line("HTTP/1.0 200 OK\n"));
        assert!(!is_http_200_status_line(
            "HTTP/1.1 407 Proxy 200 Required\r\n"
        ));
        assert!(!is_http_200_status_line("HTTP/2 200 OK\r\n"));
        assert_eq!(strip_ipv6_brackets("[fd00::1]"), "fd00::1");
        assert_eq!(strip_ipv6_brackets("proxy.example"), "proxy.example");
    }

    #[tokio::test]
    async fn connect_handshake_rejects_premature_eof() {
        let (mut client_side, mut server_side) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 256];
            let _ = server_side.read(&mut buf).await;
            // Send 200 status + one header, then close WITHOUT terminating blank line.
            let _ = server_side
                .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: test\r\n")
                .await;
            drop(server_side);
        });
        let err = perform_connect_handshake(
            &mut client_side,
            b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n",
            Duration::from_secs(2),
            Duration::from_secs(2),
        )
        .await
        .unwrap_err();
        assert_eq!(err, QwacFetchError::Connection);
        srv.await.unwrap();
    }
}
