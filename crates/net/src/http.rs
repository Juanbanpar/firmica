//! Reusable pooled SSRF-hardened HTTP/HTTPS client for `firmica-net`.
//!
//! [`NetClient`] maintains persistent connection pools (HTTP/2 keep-alive + TLS
//! session reuse) backed by [`PublicIpResolver`] for direct traffic and an optional
//! explicit [`ProxyConfig`] pool for proxied traffic, eliminating per-request
//! `reqwest::Client` construction overhead in high-volume servers and LTV batch jobs.

use crate::{
    proxy::{ProxyConfig, ProxyError},
    resolver::PublicIpResolver,
};
use reqwest::{redirect::Policy, Client};
use std::{sync::Arc, time::Duration};
#[cfg(any(feature = "tsa", feature = "revocation"))]
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(15);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

/// Reusable SSRF-hardened HTTP/HTTPS client with connection pooling and TLS session
/// resumption across TSA, OCSP, CRL, and AIA requests.
///
/// Cloning a `NetClient` is cheap (`Arc`-backed internal pools) and shares live
/// HTTP/2 and TLS connections across tasks.
#[derive(Clone, Debug)]
pub struct NetClient {
    #[allow(dead_code)]
    http_direct: Client,
    #[allow(dead_code)]
    https_direct: Client,
    proxy: Option<ProxyConfig>,
    #[allow(dead_code)]
    http_proxied: Option<Client>,
    #[allow(dead_code)]
    https_proxied: Option<Client>,
}

impl NetClient {
    /// Construct a pooled SSRF-hardened direct client (no ambient environment proxies).
    pub fn new() -> Result<Self, ProxyError> {
        Self::with_proxy(None)
    }

    /// Construct a pooled SSRF-hardened client with an optional explicit [`ProxyConfig`].
    ///
    /// Hosts matching `proxy.bypasses_host(host)` automatically route through the direct
    /// [`PublicIpResolver`]-guarded pool; all other hosts route through the explicit proxy pool.
    pub fn with_proxy(proxy: Option<ProxyConfig>) -> Result<Self, ProxyError> {
        let resolver = Arc::new(PublicIpResolver);
        let http_direct = base_builder(false)
            .dns_resolver(resolver.clone())
            .build()
            .map_err(|_| ProxyError::InvalidUrl)?;
        let https_direct = base_builder(true)
            .dns_resolver(resolver)
            .build()
            .map_err(|_| ProxyError::InvalidUrl)?;

        let (http_proxied, https_proxied) = if let Some(ref cfg) = proxy {
            let p1 = cfg.to_reqwest_proxy()?;
            let p2 = cfg.to_reqwest_proxy()?;
            let hp = base_builder(false)
                .proxy(p1)
                .build()
                .map_err(|_| ProxyError::InvalidUrl)?;
            let hsp = base_builder(true)
                .proxy(p2)
                .build()
                .map_err(|_| ProxyError::InvalidUrl)?;
            (Some(hp), Some(hsp))
        } else {
            (None, None)
        };

        Ok(Self {
            http_direct,
            https_direct,
            proxy,
            http_proxied,
            https_proxied,
        })
    }

    /// Active explicit proxy configuration, if any.
    pub fn proxy(&self) -> Option<&ProxyConfig> {
        self.proxy.as_ref()
    }

    #[cfg(feature = "tsa")]
    fn select_https_client(&self, host: &str) -> &Client {
        match (&self.proxy, &self.https_proxied) {
            (Some(cfg), Some(client)) if !cfg.bypasses_host(host) => client,
            _ => &self.https_direct,
        }
    }

    #[cfg(feature = "revocation")]
    fn select_http_client(&self, host: &str) -> &Client {
        match (&self.proxy, &self.http_proxied) {
            (Some(cfg), Some(client)) if !cfg.bypasses_host(host) => client,
            _ => &self.http_direct,
        }
    }

    /// POST a DER RFC 3161 `TimeStampReq` over the pooled HTTPS client.
    #[cfg(feature = "tsa")]
    pub async fn request_timestamp(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::tsa::TsaError> {
        let endpoint = crate::tsa::validate_tsa_url(endpoint.as_str())?;
        if request_der.is_empty() || request_der.len() > crate::tsa::MAX_TSA_REQUEST_BYTES {
            return Err(crate::tsa::TsaError::RequestTooLarge);
        }
        let host = endpoint
            .host_str()
            .ok_or(crate::tsa::TsaError::InvalidUrl)?;
        crate::tsa::post_query(self.select_https_client(host), &endpoint, request_der).await
    }

    /// Blocking wrapper around [`Self::request_timestamp`].
    #[cfg(feature = "tsa")]
    pub fn request_timestamp_blocking(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::tsa::TsaError> {
        crate::blocking::block_on_safe(self.request_timestamp(endpoint, request_der), || {
            crate::tsa::TsaError::Connection
        })
    }

    /// POST an RFC 6960 DER `OCSPRequest` over the pooled client.
    #[cfg(feature = "revocation")]
    pub async fn fetch_ocsp(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        let endpoint = crate::revocation::validate_revocation_url(endpoint.as_str())?;
        if request_der.is_empty() || request_der.len() > crate::revocation::MAX_OCSP_REQUEST_BYTES {
            return Err(crate::revocation::RevocationError::RequestTooLarge);
        }
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        crate::revocation::post_ocsp(self.select_http_client(host), &endpoint, request_der).await
    }

    /// Blocking wrapper around [`Self::fetch_ocsp`].
    #[cfg(feature = "revocation")]
    pub fn fetch_ocsp_blocking(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        crate::blocking::block_on_safe(self.fetch_ocsp(endpoint, request_der), || {
            crate::revocation::RevocationError::Connection
        })
    }

    /// Send an RFC 6960 Appendix A.1.1 HTTP GET OCSP request over the pooled client.
    #[cfg(feature = "revocation")]
    pub async fn fetch_ocsp_get(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        let endpoint = crate::revocation::validate_revocation_url(endpoint.as_str())?;
        let full_url = crate::revocation::build_ocsp_get_url(&endpoint, request_der)?;
        let host = full_url
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        crate::revocation::get_ocsp(self.select_http_client(host), &full_url).await
    }

    /// Blocking wrapper around [`Self::fetch_ocsp_get`].
    #[cfg(feature = "revocation")]
    pub fn fetch_ocsp_get_blocking(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        crate::blocking::block_on_safe(self.fetch_ocsp_get(endpoint, request_der), || {
            crate::revocation::RevocationError::Connection
        })
    }

    /// GET an RFC 5280 DER CRL over the pooled client.
    #[cfg(feature = "revocation")]
    pub async fn fetch_crl(
        &self,
        endpoint: &Url,
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        let endpoint = crate::revocation::validate_revocation_url(endpoint.as_str())?;
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        crate::revocation::get_crl(self.select_http_client(host), &endpoint).await
    }

    /// Blocking wrapper around [`Self::fetch_crl`].
    #[cfg(feature = "revocation")]
    pub fn fetch_crl_blocking(
        &self,
        endpoint: &Url,
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        crate::blocking::block_on_safe(self.fetch_crl(endpoint), || {
            crate::revocation::RevocationError::Connection
        })
    }

    /// Fetch intermediate CA certificates from a validated public AIA `caIssuers` URL.
    #[cfg(feature = "revocation")]
    pub async fn fetch_aia_certificates(
        &self,
        endpoint: &Url,
    ) -> Result<Vec<Vec<u8>>, crate::revocation::RevocationError> {
        let endpoint = crate::revocation::validate_revocation_url(endpoint.as_str())?;
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let body = crate::revocation::get_aia(self.select_http_client(host), &endpoint).await?;
        crate::revocation::decode_aia_certificates(&body)
    }

    /// Blocking wrapper around [`Self::fetch_aia_certificates`].
    #[cfg(feature = "revocation")]
    pub fn fetch_aia_certificates_blocking(
        &self,
        endpoint: &Url,
    ) -> Result<Vec<Vec<u8>>, crate::revocation::RevocationError> {
        crate::blocking::block_on_safe(self.fetch_aia_certificates(endpoint), || {
            crate::revocation::RevocationError::Connection
        })
    }
}

fn base_builder(https_only: bool) -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .https_only(https_only)
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_direct_and_proxied_pooled_clients() {
        let direct = NetClient::new().expect("direct NetClient");
        assert!(direct.proxy().is_none());

        let proxy = ProxyConfig::new("http://proxy.example.org:8080", vec![".internal".into()])
            .expect("valid proxy");
        let proxied = NetClient::with_proxy(Some(proxy)).expect("proxied NetClient");
        assert!(proxied.proxy().is_some());
    }

    #[cfg(feature = "tsa")]
    #[tokio::test]
    async fn rejects_non_public_tsa_url_before_network() {
        let client = NetClient::new().unwrap();
        let url = Url::parse("https://127.0.0.1/tsr").unwrap();
        assert_eq!(
            client
                .request_timestamp(&url, b"\x30\x03\x02\x01\x01")
                .await,
            Err(crate::tsa::TsaError::InvalidUrl)
        );
    }

    #[cfg(feature = "revocation")]
    #[tokio::test]
    async fn rejects_non_public_crl_url_before_network() {
        let client = NetClient::new().unwrap();
        let url = Url::parse("http://169.254.169.254/latest").unwrap();
        assert_eq!(
            client.fetch_crl(&url).await,
            Err(crate::revocation::RevocationError::InvalidUrl)
        );
    }
}
