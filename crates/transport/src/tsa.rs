//! Explicit-consent HTTPS transport for RFC 3161 timestamp authorities (TSA).
//!
//! Sends an opaque DER `TimeStampReq` (`application/timestamp-query`) over TLS
//! to a user-authorized public `https://` endpoint and returns the bounded DER
//! `TimeStampResp` bytes. Callers are responsible for obtaining explicit user
//! consent for the endpoint URL, constructing a request containing only the
//! signature-value hash, and cryptographically verifying the returned token.

use crate::public_ip::is_public;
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

/// Maximum accepted length of a configured HTTPS TSA URL.
pub const MAX_TSA_URL_LEN: usize = 512;
/// Maximum accepted DER size of an outbound RFC 3161 `TimeStampReq` (16 KiB).
pub const MAX_TSA_REQUEST_BYTES: usize = 16 * 1024;
/// Maximum accepted DER size of an inbound RFC 3161 `TimeStampResp` (260 KiB).
pub const MAX_TSA_RESPONSE_BYTES: usize = 256 * 1024 + 4096;

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
const MIME_TIMESTAMP_QUERY: &str = "application/timestamp-query";
const MIME_TIMESTAMP_REPLY: &str = "application/timestamp-reply";

/// Static failures from TSA URL validation or HTTPS exchange; never includes
/// document bytes, secrets, or server-controlled error text.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum TsaError {
    /// The URL is not a valid public `https://` endpoint.
    #[error("TSA URL must be a valid public https:// endpoint")]
    InvalidUrl,
    /// DNS resolution returned a non-public address or too many addresses.
    #[error("TSA host resolved to a non-public address")]
    NonPublicAddress,
    /// The outbound DER request is empty or exceeds [`MAX_TSA_REQUEST_BYTES`].
    #[error("timestamp request exceeds size bounds")]
    RequestTooLarge,
    /// Connecting to or reading from the TSA timed out.
    #[error("TSA request timed out")]
    Timeout,
    /// TLS or TCP connection to the TSA failed.
    #[error("TSA connection failed")]
    Connection,
    /// The TSA returned a non-200 status, redirect, empty body, or oversized response.
    #[error("TSA returned an invalid or oversized response")]
    InvalidResponse,
}

/// Validate a user-provided RFC 3161 TSA URL.
///
/// Requires `https://`, rejects embedded credentials, fragments, control characters,
/// whitespace, URLs longer than [`MAX_TSA_URL_LEN`], non-public literal IP addresses,
/// single-label intranet hostnames, and `.local`/`.internal`/`.localhost` domains.
pub fn validate_tsa_url(raw: &str) -> Result<Url, TsaError> {
    if raw.is_empty()
        || raw.len() > MAX_TSA_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(TsaError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| TsaError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(TsaError::InvalidUrl);
    }
    match url.host().ok_or(TsaError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(TsaError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(TsaError::InvalidUrl);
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
                return Err(TsaError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// POST a DER RFC 3161 `TimeStampReq` to a validated public `https://` TSA endpoint.
///
/// Resolves DNS first, verifies every resolved IP address is globally routable,
/// pins the TLS connection to those addresses (preventing DNS rebinding), disables
/// redirects and ambient proxies, enforces strict timeouts, and bounds the response
/// to [`MAX_TSA_RESPONSE_BYTES`].
pub async fn request_timestamp(endpoint: &Url, request_der: &[u8]) -> Result<Vec<u8>, TsaError> {
    let endpoint = validate_tsa_url(endpoint.as_str())?;
    if request_der.is_empty() || request_der.len() > MAX_TSA_REQUEST_BYTES {
        return Err(TsaError::RequestTooLarge);
    }
    let host = endpoint.host_str().ok_or(TsaError::InvalidUrl)?;
    let port = endpoint
        .port_or_known_default()
        .ok_or(TsaError::InvalidUrl)?;
    let resolved = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| TsaError::Connection)?;
    let mut addresses = Vec::new();
    for address in resolved {
        if !is_public(address.ip()) {
            return Err(TsaError::NonPublicAddress);
        }
        if addresses.contains(&address) {
            continue;
        }
        if addresses.len() >= MAX_ADDRESSES {
            return Err(TsaError::NonPublicAddress);
        }
        addresses.push(address);
    }
    if addresses.is_empty() {
        return Err(TsaError::Connection);
    }
    let client = build_client(host, &addresses)
        .build()
        .map_err(|_| TsaError::Connection)?;
    post_query(&client, &endpoint, request_der).await
}

/// Blocking wrapper around [`request_timestamp`] for use inside blocking signing threads.
///
/// Reuses the current Tokio runtime handle when called inside `spawn_blocking`,
/// or creates a minimal single-threaded runtime otherwise.
pub fn request_timestamp_blocking(endpoint: &Url, request_der: &[u8]) -> Result<Vec<u8>, TsaError> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.block_on(request_timestamp(endpoint, request_der))
    } else {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| TsaError::Connection)?;
        runtime.block_on(request_timestamp(endpoint, request_der))
    }
}

fn build_client(host: &str, addresses: &[SocketAddr]) -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .resolve_to_addrs(host, addresses)
}

async fn post_query(
    client: &Client,
    endpoint: &Url,
    request_der: &[u8],
) -> Result<Vec<u8>, TsaError> {
    let mut response = client
        .post(endpoint.clone())
        .header(CONTENT_TYPE, MIME_TIMESTAMP_QUERY)
        .header(ACCEPT, MIME_TIMESTAMP_REPLY)
        .body(request_der.to_vec())
        .send()
        .await
        .map_err(map_reqwest_error)?;
    if response.status() != StatusCode::OK
        || response
            .content_length()
            .is_some_and(|length| length > MAX_TSA_RESPONSE_BYTES as u64)
    {
        return Err(TsaError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(map_reqwest_error)? {
        if chunk.len() > MAX_TSA_RESPONSE_BYTES - body.len() {
            return Err(TsaError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(TsaError::InvalidResponse);
    }
    Ok(body)
}

fn map_reqwest_error(error: reqwest::Error) -> TsaError {
    if error.is_timeout() {
        TsaError::Timeout
    } else {
        TsaError::Connection
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{net::Ipv4Addr, sync::Arc};
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };
    use tokio_rustls::{
        rustls::{
            self,
            pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        },
        TlsAcceptor,
    };

    #[test]
    fn url_validation_enforces_public_https_endpoints() {
        for valid in [
            "https://tsa.example.org/tsr",
            "https://timestamp.digicert.com",
            "https://freetsa.org/tsr",
            "https://tsa.example.es:8443/rfc3161?profile=default",
            "https://1.1.1.1/tsr",
        ] {
            assert!(validate_tsa_url(valid).is_ok(), "expected valid: {valid}");
        }

        for invalid in [
            "",
            "http://tsa.example.org/tsr",
            "https://user:pass@tsa.example.org/tsr",
            "https://user@tsa.example.org/tsr",
            "https://tsa.example.org/tsr#frag",
            "https://tsa.example.org/tsr\n",
            " https://tsa.example.org/tsr",
            "https://localhost/tsr",
            "https://sub.localhost/tsr",
            "https://printer.local/tsr",
            "https://tsa.internal/tsr",
            "https://intranet/tsr",
            "https://127.0.0.1/tsr",
            "https://10.0.0.5/tsr",
            "https://192.168.1.10/tsr",
            "https://169.254.169.254/latest",
            "https://[::1]/tsr",
            "https://[fe80::1]/tsr",
            "https://[fd00::1]/tsr",
        ] {
            assert_eq!(
                validate_tsa_url(invalid),
                Err(TsaError::InvalidUrl),
                "expected invalid: {invalid}"
            );
        }

        let too_long = format!("https://tsa.example.org/{}", "a".repeat(MAX_TSA_URL_LEN));
        assert_eq!(validate_tsa_url(&too_long), Err(TsaError::InvalidUrl));
    }

    #[tokio::test]
    async fn post_query_checks_headers_redirects_and_bounds() {
        let directory = tempfile::tempdir().unwrap();
        let (cert, key, ca) = crate::test_tls::ephemeral_tls(directory.path(), "DNS:tsa.example");
        let certs = CertificateDer::pem_file_iter(cert)
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_file(key).unwrap();
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let ca = reqwest::Certificate::from_pem(&std::fs::read(ca).unwrap()).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let url = Url::parse(&format!("https://tsa.example:{}/tsr", address.port())).unwrap();
        // Loopback is only used by this fixture. Production calls request_timestamp,
        // which rejects loopback answers before constructing the pinned client.
        let client = build_client("tsa.example", &[address])
            .add_root_certificate(ca)
            .build()
            .unwrap();

        let query_bytes = b"\x30\x05\x02\x01\x01\x05\x00".to_vec();
        let reply_bytes = b"\x30\x03\x02\x01\x00".to_vec();
        let responses: Vec<Vec<u8>> = vec![
            [
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply_bytes.len()
                )
                .into_bytes(),
                reply_bytes.clone(),
            ]
            .concat(),
            b"HTTP/1.1 302 Found\r\nLocation: https://other.example/tsr\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 3\r\nConnection: close\r\n\r\nerr".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ];

        let expected_query = query_bytes.clone();
        let server = tokio::spawn(async move {
            for response in responses {
                let (stream, _) = listener.accept().await.unwrap();
                let mut tls = BufReader::new(acceptor.accept(stream).await.unwrap());
                let mut line = String::new();
                tls.read_line(&mut line).await.unwrap();
                assert_eq!(line, "POST /tsr HTTP/1.1\r\n");
                let mut length = None;
                let mut seen_content_type = false;
                loop {
                    line.clear();
                    assert_ne!(tls.read_line(&mut line).await.unwrap(), 0);
                    if line == "\r\n" {
                        break;
                    }
                    let lowered = line.to_ascii_lowercase();
                    if let Some(value) = lowered.strip_prefix("content-length: ") {
                        length = Some(value.trim_end().parse::<usize>().unwrap());
                    }
                    if lowered.trim_end() == "content-type: application/timestamp-query" {
                        seen_content_type = true;
                    }
                }
                assert!(seen_content_type, "must send RFC 3161 query Content-Type");
                let mut body = vec![0; length.unwrap()];
                tls.read_exact(&mut body).await.unwrap();
                assert_eq!(body, expected_query);
                tls.get_mut().write_all(&response).await.unwrap();
                tls.get_mut().shutdown().await.unwrap();
            }
        });

        assert_eq!(
            post_query(&client, &url, &query_bytes).await.unwrap(),
            reply_bytes
        );
        for _ in 0..3 {
            assert_eq!(
                post_query(&client, &url, &query_bytes).await,
                Err(TsaError::InvalidResponse)
            );
        }
        server.await.unwrap();
    }
}
