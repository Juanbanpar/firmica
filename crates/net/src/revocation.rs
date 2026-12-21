//! Opt-in bounded HTTP/HTTPS transport for RFC 6960 OCSP responders and RFC 5280 CRL downloads.
//!
//! Callers must obtain explicit user authorization before contacting any CA responder
//! or CRL distribution point. Offline verification and signing never invoke this module
//! automatically.
//!
//! Security boundaries:
//! - Allows `http://` and `https://` endpoints (per RFC 6960 / RFC 5280 CA conventions),
//!   rejecting embedded credentials, fragments, control chars, private/loopback literal IPs,
//!   and `.local`/`.internal`/`.localhost` domains.
//! - Resolves DNS up front, verifies every resolved IP is globally routable ([`crate::is_public_ip`]),
//!   and pins connections to those addresses when not tunneling through an explicit [`ProxyConfig`].
//! - Disables HTTP redirects, retries, and ambient environment proxies.
//! - Bounds OCSP requests (16 KiB), OCSP responses (64 KiB), and CRL downloads (8 MiB).

use crate::{proxy::ProxyConfig, public_ip::is_public};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{asn1::ObjectIdentifier, Any, Decode, Encode, Reader, SliceReader, Tag, Tagged};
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
/// Maximum accepted DER size of an RFC 6960 Appendix A.1.1 HTTP GET `OCSPRequest` (255 bytes).
pub const MAX_OCSP_GET_REQUEST_BYTES: usize = 255;
/// Maximum accepted DER size of an inbound RFC 6960 `OCSPResponse` (64 KiB).
pub const MAX_OCSP_RESPONSE_BYTES: usize = 64 * 1024;
/// Maximum accepted DER size of a downloaded RFC 5280 `CertificateList` CRL (8 MiB).
pub const MAX_CRL_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum accepted size of an AIA `caIssuers` response (DER cert, PEM bundle, or PKCS#7 `.p7c`, 2 MiB).
pub const MAX_AIA_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of X.509 certificates extracted from one AIA `caIssuers` bundle.
pub const MAX_AIA_CERTIFICATES: usize = 32;

const OID_SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);
const MIME_OCSP_REQUEST: &str = "application/ocsp-request";
const MIME_OCSP_RESPONSE: &str = "application/ocsp-response";

/// Static failures from opt-in OCSP/CRL URL validation or network exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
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

/// POST an RFC 6960 DER `OCSPRequest` directly to a validated public OCSP responder URL.
pub async fn fetch_ocsp(endpoint: &Url, request_der: &[u8]) -> Result<Vec<u8>, RevocationError> {
    fetch_ocsp_with_proxy(endpoint, request_der, None).await
}

/// POST an RFC 6960 DER `OCSPRequest` to a validated public OCSP responder URL,
/// optionally routing through an explicit [`ProxyConfig`].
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
    post_ocsp(&client, &endpoint, request_der).await
}

/// Blocking wrapper around [`fetch_ocsp`] for synchronous callers.
pub fn fetch_ocsp_blocking(endpoint: &Url, request_der: &[u8]) -> Result<Vec<u8>, RevocationError> {
    fetch_ocsp_blocking_with_proxy(endpoint, request_der, None)
}

/// Blocking wrapper around [`fetch_ocsp_with_proxy`] for synchronous callers.
pub fn fetch_ocsp_blocking_with_proxy(
    endpoint: &Url,
    request_der: &[u8],
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, RevocationError> {
    run_blocking(fetch_ocsp_with_proxy(endpoint, request_der, proxy))
}

/// GET an RFC 5280 DER CRL (`CertificateList`) directly from a validated public CRL
/// distribution point URL.
pub async fn fetch_crl(endpoint: &Url) -> Result<Vec<u8>, RevocationError> {
    fetch_crl_with_proxy(endpoint, None).await
}

/// GET an RFC 5280 DER CRL (`CertificateList`) from a validated public CRL distribution
/// point URL, optionally routing through an explicit [`ProxyConfig`].
pub async fn fetch_crl_with_proxy(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, RevocationError> {
    let endpoint = validate_revocation_url(endpoint.as_str())?;
    let client = build_client(&endpoint, proxy).await?;
    get_crl(&client, &endpoint).await
}

/// Blocking wrapper around [`fetch_crl`] for synchronous callers.
pub fn fetch_crl_blocking(endpoint: &Url) -> Result<Vec<u8>, RevocationError> {
    fetch_crl_blocking_with_proxy(endpoint, None)
}

/// Blocking wrapper around [`fetch_crl_with_proxy`] for synchronous callers.
pub fn fetch_crl_blocking_with_proxy(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, RevocationError> {
    run_blocking(fetch_crl_with_proxy(endpoint, proxy))
}

/// Send an RFC 6960 Appendix A.1.1 HTTP **GET** OCSP request (`<endpoint>/<url-encoded-base64-der>`)
/// directly to a validated public OCSP responder URL.
pub async fn fetch_ocsp_get(
    endpoint: &Url,
    request_der: &[u8],
) -> Result<Vec<u8>, RevocationError> {
    fetch_ocsp_get_with_proxy(endpoint, request_der, None).await
}

/// Send an RFC 6960 Appendix A.1.1 HTTP **GET** OCSP request, optionally via [`ProxyConfig`].
pub async fn fetch_ocsp_get_with_proxy(
    endpoint: &Url,
    request_der: &[u8],
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, RevocationError> {
    let endpoint = validate_revocation_url(endpoint.as_str())?;
    let full_url = build_ocsp_get_url(&endpoint, request_der)?;
    let client = build_client(&full_url, proxy).await?;
    get_ocsp(&client, &full_url).await
}

/// Blocking wrapper around [`fetch_ocsp_get`].
pub fn fetch_ocsp_get_blocking(
    endpoint: &Url,
    request_der: &[u8],
) -> Result<Vec<u8>, RevocationError> {
    fetch_ocsp_get_blocking_with_proxy(endpoint, request_der, None)
}

/// Blocking wrapper around [`fetch_ocsp_get_with_proxy`].
pub fn fetch_ocsp_get_blocking_with_proxy(
    endpoint: &Url,
    request_der: &[u8],
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, RevocationError> {
    run_blocking(fetch_ocsp_get_with_proxy(endpoint, request_der, proxy))
}

/// Build the RFC 6960 Appendix A.1.1 HTTP GET OCSP URL by appending percent-encoded
/// standard Base64 DER to `endpoint`.
pub fn build_ocsp_get_url(endpoint: &Url, request_der: &[u8]) -> Result<Url, RevocationError> {
    if request_der.is_empty() || request_der.len() > MAX_OCSP_GET_REQUEST_BYTES {
        return Err(RevocationError::RequestTooLarge);
    }
    let b64 = B64.encode(request_der);
    let mut encoded = String::with_capacity(b64.len() + 16);
    for ch in b64.chars() {
        match ch {
            '+' => encoded.push_str("%2B"),
            '/' => encoded.push_str("%2F"),
            '=' => encoded.push_str("%3D"),
            other => encoded.push(other),
        }
    }
    let base = endpoint.as_str().trim_end_matches('/');
    let combined = format!("{base}/{encoded}");
    validate_revocation_url(&combined)
}

/// Fetch intermediate CA certificates from a validated public X.509 AIA `caIssuers` URL.
///
/// Supports single DER certificates (`.cer`/`.crt`), PEM bundles, and PKCS#7 certs-only
/// DER bundles (`.p7c`, `ContentInfo { SignedData { certificates } }`), bounded to
/// [`MAX_AIA_RESPONSE_BYTES`] and [`MAX_AIA_CERTIFICATES`].
pub async fn fetch_aia_certificates(endpoint: &Url) -> Result<Vec<Vec<u8>>, RevocationError> {
    fetch_aia_certificates_with_proxy(endpoint, None).await
}

/// Proxy-aware variant of [`fetch_aia_certificates`].
pub async fn fetch_aia_certificates_with_proxy(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<Vec<u8>>, RevocationError> {
    let endpoint = validate_revocation_url(endpoint.as_str())?;
    let client = build_client(&endpoint, proxy).await?;
    let body = get_aia(&client, &endpoint).await?;
    decode_aia_certificates(&body)
}

/// Blocking wrapper around [`fetch_aia_certificates`].
pub fn fetch_aia_certificates_blocking(endpoint: &Url) -> Result<Vec<Vec<u8>>, RevocationError> {
    fetch_aia_certificates_blocking_with_proxy(endpoint, None)
}

/// Blocking wrapper around [`fetch_aia_certificates_with_proxy`].
pub fn fetch_aia_certificates_blocking_with_proxy(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<Vec<u8>>, RevocationError> {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.block_on(fetch_aia_certificates_with_proxy(endpoint, proxy))
    } else {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| RevocationError::Connection)?;
        runtime.block_on(fetch_aia_certificates_with_proxy(endpoint, proxy))
    }
}

/// Decode one or more X.509 DER certificates from an AIA `caIssuers` payload
/// (single DER cert, PEM bundle, or PKCS#7 `.p7c` certs-only `SignedData`).
pub fn decode_aia_certificates(body: &[u8]) -> Result<Vec<Vec<u8>>, RevocationError> {
    if body.is_empty() || body.len() > MAX_AIA_RESPONSE_BYTES {
        return Err(RevocationError::InvalidResponse);
    }
    // 1. PEM bundle (`-----BEGIN CERTIFICATE-----`).
    if let Ok(text) = std::str::from_utf8(body) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let anchors = firmica_validation::TrustAnchor::from_pem_bundle(body);
            let certs: Vec<Vec<u8>> = anchors
                .into_iter()
                .take(MAX_AIA_CERTIFICATES)
                .map(|a| a.certificate_der)
                .collect();
            return if certs.is_empty() {
                Err(RevocationError::InvalidResponse)
            } else {
                Ok(certs)
            };
        }
    }
    // 2. Single DER X.509 certificate.
    if let Some(anchor) = firmica_validation::TrustAnchor::from_der(body.to_vec()) {
        return Ok(vec![anchor.certificate_der]);
    }
    // 3. PKCS#7 / CMS certs-only bundle (`.p7c`: ContentInfo { id-signedData, SignedData { certificates [0] IMPLICIT } }).
    if let Some(certs) = extract_pkcs7_certificates(body) {
        if !certs.is_empty() {
            return Ok(certs);
        }
    }
    Err(RevocationError::InvalidResponse)
}

fn extract_pkcs7_certificates(der_bytes: &[u8]) -> Option<Vec<Vec<u8>>> {
    let ci = Any::from_der(der_bytes).ok()?;
    if ci.tag() != Tag::Sequence {
        return None;
    }
    let mut r = SliceReader::new(ci.value()).ok()?;
    let oid = ObjectIdentifier::decode(&mut r).ok()?;
    if oid != OID_SIGNED_DATA {
        return None;
    }
    let content = Any::decode(&mut r).ok()?;
    if content.tag()
        != (Tag::ContextSpecific {
            number: der::TagNumber::N0,
            constructed: true,
        })
    {
        return None;
    }
    let sd = Any::from_der(content.value()).ok()?;
    if sd.tag() != Tag::Sequence {
        return None;
    }
    let mut sdr = SliceReader::new(sd.value()).ok()?;
    // version, digestAlgorithms, encapContentInfo
    let _version = Any::decode(&mut sdr).ok()?;
    let _digest_algs = Any::decode(&mut sdr).ok()?;
    let _encap = Any::decode(&mut sdr).ok()?;

    let mut certs = Vec::new();
    while !sdr.is_finished() {
        let field = Any::decode(&mut sdr).ok()?;
        if field.tag()
            == (Tag::ContextSpecific {
                number: der::TagNumber::N0,
                constructed: true,
            })
        {
            let mut cr = SliceReader::new(field.value()).ok()?;
            while !cr.is_finished() && certs.len() < MAX_AIA_CERTIFICATES {
                let item = Any::decode(&mut cr).ok()?;
                if item.tag() == Tag::Sequence {
                    if let Ok(raw) = item.to_der() {
                        if let Some(anchor) = firmica_validation::TrustAnchor::from_der(raw) {
                            if !certs.contains(&anchor.certificate_der) {
                                certs.push(anchor.certificate_der);
                            }
                        }
                    }
                }
            }
            break;
        }
    }
    Some(certs)
}

fn run_blocking<F>(future: F) -> Result<Vec<u8>, RevocationError>
where
    F: std::future::Future<Output = Result<Vec<u8>, RevocationError>>,
{
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.block_on(future)
    } else {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| RevocationError::Connection)?;
        runtime.block_on(future)
    }
}

async fn post_ocsp(
    client: &Client,
    endpoint: &Url,
    request_der: &[u8],
) -> Result<Vec<u8>, RevocationError> {
    let mut response = client
        .post(endpoint.clone())
        .header(CONTENT_TYPE, MIME_OCSP_REQUEST)
        .header(ACCEPT, MIME_OCSP_RESPONSE)
        .body(request_der.to_vec())
        .send()
        .await
        .map_err(map_reqwest_error)?;
    read_bounded_response(&mut response, MAX_OCSP_RESPONSE_BYTES).await
}

async fn get_crl(client: &Client, endpoint: &Url) -> Result<Vec<u8>, RevocationError> {
    let mut response = client
        .get(endpoint.clone())
        .header(ACCEPT, "application/pkix-crl, application/octet-stream")
        .send()
        .await
        .map_err(map_reqwest_error)?;
    read_bounded_response(&mut response, MAX_CRL_RESPONSE_BYTES).await
}

async fn get_ocsp(client: &Client, endpoint: &Url) -> Result<Vec<u8>, RevocationError> {
    let mut response = client
        .get(endpoint.clone())
        .header(ACCEPT, MIME_OCSP_RESPONSE)
        .send()
        .await
        .map_err(map_reqwest_error)?;
    read_bounded_response(&mut response, MAX_OCSP_RESPONSE_BYTES).await
}

async fn get_aia(client: &Client, endpoint: &Url) -> Result<Vec<u8>, RevocationError> {
    let mut response = client
        .get(endpoint.clone())
        .header(
            ACCEPT,
            "application/pkix-cert, application/pkcs7-mime, application/x-x509-ca-cert, application/octet-stream",
        )
        .send()
        .await
        .map_err(map_reqwest_error)?;
    read_bounded_response(&mut response, MAX_AIA_RESPONSE_BYTES).await
}

fn base_client_builder() -> reqwest::ClientBuilder {
    Client::builder()
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .no_proxy()
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
}

async fn build_client(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Client, RevocationError> {
    let host = endpoint.host_str().ok_or(RevocationError::InvalidUrl)?;
    let builder = base_client_builder();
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
    use std::net::Ipv4Addr;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };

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

    #[tokio::test]
    async fn ocsp_and_crl_enforce_headers_redirects_and_bounds() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = base_client_builder()
            .resolve_to_addrs("ocsp.example", &[addr])
            .build()
            .unwrap();
        let ocsp_url = Url::parse(&format!("http://ocsp.example:{}/ocsp", addr.port())).unwrap();
        let crl_url = Url::parse(&format!("http://ocsp.example:{}/ca.crl", addr.port())).unwrap();
        let ocsp_req = b"\x30\x05\x02\x01\x01\x05\x00".to_vec();
        let ocsp_resp = b"\x30\x03\x0a\x01\x00".to_vec();
        let crl_bytes = b"\x30\x04\x02\x02\x01\x02".to_vec();

        let expected_req = ocsp_req.clone();
        let ocsp_resp_clone = ocsp_resp.clone();
        let crl_clone = crl_bytes.clone();
        let server = tokio::spawn(async move {
            // 1. Valid OCSP POST
            {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, "POST /ocsp HTTP/1.1\r\n");
                let mut length = 0usize;
                let mut seen_ct = false;
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    let lowered = line.to_ascii_lowercase();
                    if let Some(v) = lowered.strip_prefix("content-length: ") {
                        length = v.trim_end().parse().unwrap();
                    }
                    if lowered.trim_end() == "content-type: application/ocsp-request" {
                        seen_ct = true;
                    }
                }
                assert!(seen_ct);
                let mut body = vec![0; length];
                reader.read_exact(&mut body).await.unwrap();
                assert_eq!(body, expected_req);
                let resp = [
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        ocsp_resp_clone.len()
                    )
                    .into_bytes(),
                    ocsp_resp_clone,
                ]
                .concat();
                reader.get_mut().write_all(&resp).await.unwrap();
                reader.get_mut().shutdown().await.unwrap();
            }
            // 2. Redirect rejected for OCSP
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://other.example/ocsp\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
            // 3. Valid CRL GET
            {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert_eq!(line, "GET /ca.crl HTTP/1.1\r\n");
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                }
                let resp = [
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        crl_clone.len()
                    )
                    .into_bytes(),
                    crl_clone,
                ]
                .concat();
                reader.get_mut().write_all(&resp).await.unwrap();
                reader.get_mut().shutdown().await.unwrap();
            }
            // 4. Empty body rejected for CRL
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let _ = stream.read(&mut buf).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        assert_eq!(
            post_ocsp(&client, &ocsp_url, &ocsp_req).await.unwrap(),
            ocsp_resp
        );
        assert_eq!(
            post_ocsp(&client, &ocsp_url, &ocsp_req).await,
            Err(RevocationError::InvalidResponse)
        );
        assert_eq!(get_crl(&client, &crl_url).await.unwrap(), crl_bytes);
        assert_eq!(
            get_crl(&client, &crl_url).await,
            Err(RevocationError::InvalidResponse)
        );
        server.await.unwrap();
    }

    #[tokio::test]
    async fn proxied_http_crl_routes_through_explicit_proxy() {
        let proxy_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let crl_bytes = b"\x30\x04\x02\x02\x09\x09".to_vec();
        let crl_clone = crl_bytes.clone();

        let proxy_task = tokio::spawn(async move {
            let (stream, _) = proxy_listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut first_line = String::new();
            reader.read_line(&mut first_line).await.unwrap();
            assert_eq!(first_line, "GET http://crl.example.org/ca.crl HTTP/1.1\r\n");
            loop {
                let mut hdr = String::new();
                reader.read_line(&mut hdr).await.unwrap();
                if hdr == "\r\n" {
                    break;
                }
            }
            let resp = [
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    crl_clone.len()
                )
                .into_bytes(),
                crl_clone,
            ]
            .concat();
            reader.get_mut().write_all(&resp).await.unwrap();
            reader.get_mut().shutdown().await.unwrap();
        });

        let proxy_cfg = ProxyConfig::new(&format!("http://{proxy_addr}"), vec![]).unwrap();
        let url = Url::parse("http://crl.example.org/ca.crl").unwrap();
        assert_eq!(
            fetch_crl_with_proxy(&url, Some(&proxy_cfg)).await.unwrap(),
            crl_bytes
        );
        proxy_task.await.unwrap();
    }
}
