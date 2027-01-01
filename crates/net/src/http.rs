//! Reusable pooled SSRF-hardened HTTP/HTTPS client and optional TTL revocation cache
//! for `firmica-net`.
//!
//! [`NetClient`] maintains persistent connection pools (HTTP/2 keep-alive + TLS
//! session reuse) backed by [`PublicIpResolver`] for direct traffic and an optional
//! explicit [`ProxyConfig`] pool for proxied traffic, eliminating per-request
//! `reqwest::Client` construction overhead across TSA, OCSP, CRL, AIA, TSL, LoTE,
//! Token Status List, QWAC, and LTV workloads.

use crate::{
    proxy::{ProxyConfig, ProxyError},
    resolver::PublicIpResolver,
};
use reqwest::{redirect::Policy, Certificate as ReqwestCertificate, Client};
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant},
};
#[cfg(any(feature = "tsa", feature = "revocation", feature = "tsl"))]
use url::Url;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(20);

const DEFAULT_CRL_TTL: Duration = Duration::from_secs(15 * 60);
const DEFAULT_OCSP_TTL: Duration = Duration::from_secs(5 * 60);
const DEFAULT_AIA_TTL: Duration = Duration::from_secs(60 * 60);
const DEFAULT_MAX_CACHE_ENTRIES: usize = 256;

static DIRECT_HTTP_POOL: OnceLock<Client> = OnceLock::new();
static DIRECT_HTTPS_POOL: OnceLock<Client> = OnceLock::new();

/// Return a process-wide pooled direct [`reqwest::Client`] guarded by [`PublicIpResolver`].
#[allow(dead_code)]
pub(crate) fn pooled_direct_client(https_only: bool) -> Result<&'static Client, ()> {
    let slot = if https_only {
        &DIRECT_HTTPS_POOL
    } else {
        &DIRECT_HTTP_POOL
    };
    if let Some(client) = slot.get() {
        return Ok(client);
    }
    let client = base_builder(
        https_only,
        DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_READ_TIMEOUT,
        DEFAULT_TOTAL_TIMEOUT,
    )
    .dns_resolver(Arc::new(PublicIpResolver))
    .build()
    .map_err(|_| ())?;
    Ok(slot.get_or_init(|| client))
}

#[derive(Debug, Default)]
struct RevocationCacheInner {
    crls: HashMap<String, (Instant, Vec<u8>)>,
    ocsps: HashMap<(String, Vec<u8>), (Instant, Vec<u8>)>,
    aia_certs: HashMap<String, (Instant, Vec<Vec<u8>>)>,
}

/// Optional thread-safe, bounded in-memory TTL cache for CRLs, OCSP responses, and
/// AIA `caIssuers` certificates shared across cloned [`NetClient`] instances.
///
/// Prevents multi-signature documents and high-throughput validation servers from
/// re-downloading identical multi-MiB CRLs or intermediate CA certificates.
#[derive(Clone, Debug)]
pub struct RevocationCache {
    inner: Arc<RwLock<RevocationCacheInner>>,
    crl_ttl: Duration,
    ocsp_ttl: Duration,
    aia_ttl: Duration,
    max_entries: usize,
}

impl Default for RevocationCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationCache {
    /// Construct a cache with default TTLs (CRL: 15m, OCSP: 5m, AIA: 60m, max 256 entries per bucket).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(RevocationCacheInner::default())),
            crl_ttl: DEFAULT_CRL_TTL,
            ocsp_ttl: DEFAULT_OCSP_TTL,
            aia_ttl: DEFAULT_AIA_TTL,
            max_entries: DEFAULT_MAX_CACHE_ENTRIES,
        }
    }

    /// Override the CRL cache TTL.
    pub fn with_crl_ttl(mut self, ttl: Duration) -> Self {
        self.crl_ttl = ttl;
        self
    }

    /// Override the OCSP response cache TTL.
    pub fn with_ocsp_ttl(mut self, ttl: Duration) -> Self {
        self.ocsp_ttl = ttl;
        self
    }

    /// Override the AIA `caIssuers` certificate cache TTL.
    pub fn with_aia_ttl(mut self, ttl: Duration) -> Self {
        self.aia_ttl = ttl;
        self
    }

    /// Override the maximum number of cached entries per category (clamped to `>= 1`).
    pub fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.max_entries = max_entries.max(1);
        self
    }

    /// Clear all cached CRL, OCSP, and AIA entries.
    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.write() {
            guard.crls.clear();
            guard.ocsps.clear();
            guard.aia_certs.clear();
        }
    }

    #[cfg(feature = "revocation")]
    fn get_crl(&self, url: &str) -> Option<Vec<u8>> {
        let now = Instant::now();
        let guard = self.inner.read().ok()?;
        let (ts, bytes) = guard.crls.get(url)?;
        (now.saturating_duration_since(*ts) <= self.crl_ttl).then(|| bytes.clone())
    }

    #[cfg(feature = "revocation")]
    fn put_crl(&self, url: String, bytes: Vec<u8>) {
        if let Ok(mut guard) = self.inner.write() {
            let now = Instant::now();
            guard
                .crls
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) <= self.crl_ttl);
            if guard.crls.len() >= self.max_entries {
                if let Some(oldest) = guard
                    .crls
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    guard.crls.remove(&oldest);
                }
            }
            guard.crls.insert(url, (now, bytes));
        }
    }

    #[cfg(feature = "revocation")]
    fn get_ocsp(&self, url: &str, req_der: &[u8]) -> Option<Vec<u8>> {
        let now = Instant::now();
        let guard = self.inner.read().ok()?;
        let key = (url.to_owned(), req_der.to_vec());
        let (ts, bytes) = guard.ocsps.get(&key)?;
        (now.saturating_duration_since(*ts) <= self.ocsp_ttl).then(|| bytes.clone())
    }

    #[cfg(feature = "revocation")]
    fn put_ocsp(&self, url: String, req_der: Vec<u8>, resp_der: Vec<u8>) {
        if let Ok(mut guard) = self.inner.write() {
            let now = Instant::now();
            guard
                .ocsps
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) <= self.ocsp_ttl);
            if guard.ocsps.len() >= self.max_entries {
                if let Some(oldest) = guard
                    .ocsps
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    guard.ocsps.remove(&oldest);
                }
            }
            guard.ocsps.insert((url, req_der), (now, resp_der));
        }
    }

    #[cfg(feature = "revocation")]
    fn get_aia(&self, url: &str) -> Option<Vec<Vec<u8>>> {
        let now = Instant::now();
        let guard = self.inner.read().ok()?;
        let (ts, certs) = guard.aia_certs.get(url)?;
        (now.saturating_duration_since(*ts) <= self.aia_ttl).then(|| certs.clone())
    }

    #[cfg(feature = "revocation")]
    fn put_aia(&self, url: String, certs: Vec<Vec<u8>>) {
        if let Ok(mut guard) = self.inner.write() {
            let now = Instant::now();
            guard
                .aia_certs
                .retain(|_, (ts, _)| now.saturating_duration_since(*ts) <= self.aia_ttl);
            if guard.aia_certs.len() >= self.max_entries {
                if let Some(oldest) = guard
                    .aia_certs
                    .iter()
                    .min_by_key(|(_, (ts, _))| *ts)
                    .map(|(k, _)| k.clone())
                {
                    guard.aia_certs.remove(&oldest);
                }
            }
            guard.aia_certs.insert(url, (now, certs));
        }
    }
}

/// Builder for configuring a reusable pooled [`NetClient`].
#[derive(Clone, Debug)]
pub struct NetClientBuilder {
    proxy: Option<ProxyConfig>,
    connect_timeout: Duration,
    read_timeout: Duration,
    timeout: Duration,
    extra_roots: Vec<ReqwestCertificate>,
    revocation_cache: Option<RevocationCache>,
    #[cfg(feature = "test-loopback")]
    allow_loopback: bool,
}

impl Default for NetClientBuilder {
    fn default() -> Self {
        Self {
            proxy: None,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            timeout: DEFAULT_TOTAL_TIMEOUT,
            extra_roots: Vec::new(),
            revocation_cache: None,
            #[cfg(feature = "test-loopback")]
            allow_loopback: false,
        }
    }
}

impl NetClientBuilder {
    /// Configure an explicit HTTP/HTTPS proxy (ambient environment proxies are never consulted).
    pub fn proxy(mut self, proxy: Option<ProxyConfig>) -> Self {
        self.proxy = proxy;
        self
    }

    /// Set the TCP/TLS connection timeout (default: 10 seconds).
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Set the per-read socket timeout (default: 15 seconds).
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Set the total end-to-end request timeout (default: 20 seconds).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Trust an additional PEM-encoded root CA certificate (for enterprise CAs, corporate
    /// TLS proxies, or local HTTPS integration tests).
    pub fn add_root_certificate_pem(mut self, pem: &[u8]) -> Result<Self, ProxyError> {
        let cert = ReqwestCertificate::from_pem(pem).map_err(|_| ProxyError::InvalidUrl)?;
        self.extra_roots.push(cert);
        Ok(self)
    }

    /// Trust an additional DER-encoded root CA certificate.
    pub fn add_root_certificate_der(mut self, der: &[u8]) -> Result<Self, ProxyError> {
        let cert = ReqwestCertificate::from_der(der).map_err(|_| ProxyError::InvalidUrl)?;
        self.extra_roots.push(cert);
        Ok(self)
    }

    /// Attach a bounded in-memory TTL [`RevocationCache`] for CRLs, OCSP responses, and AIA certs.
    pub fn revocation_cache(mut self, cache: RevocationCache) -> Self {
        self.revocation_cache = Some(cache);
        self
    }

    /// Opt-in test-only bypass allowing loopback (`127.0.0.1` / `localhost` / `::1`) endpoints.
    /// Only available when compiled with the `test-loopback` Cargo feature.
    #[cfg(feature = "test-loopback")]
    pub fn allow_loopback_for_tests(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Build the configured pooled [`NetClient`].
    pub fn build(self) -> Result<NetClient, ProxyError> {
        let apply_roots = |mut b: reqwest::ClientBuilder| -> reqwest::ClientBuilder {
            for cert in &self.extra_roots {
                b = b.add_root_certificate(cert.clone());
            }
            b
        };

        #[cfg(feature = "test-loopback")]
        let use_public_resolver = !self.allow_loopback;
        #[cfg(not(feature = "test-loopback"))]
        let use_public_resolver = true;

        let mut http_direct_b = apply_roots(base_builder(
            false,
            self.connect_timeout,
            self.read_timeout,
            self.timeout,
        ));
        let mut https_direct_b = apply_roots(base_builder(
            true,
            self.connect_timeout,
            self.read_timeout,
            self.timeout,
        ));
        if use_public_resolver {
            let resolver = Arc::new(PublicIpResolver);
            http_direct_b = http_direct_b.dns_resolver(resolver.clone());
            https_direct_b = https_direct_b.dns_resolver(resolver);
        }
        let http_direct = http_direct_b.build().map_err(|_| ProxyError::InvalidUrl)?;
        let https_direct = https_direct_b.build().map_err(|_| ProxyError::InvalidUrl)?;

        let (http_proxied, https_proxied) = if let Some(ref cfg) = self.proxy {
            let p1 = cfg.to_reqwest_proxy()?;
            let p2 = cfg.to_reqwest_proxy()?;
            let hp = apply_roots(base_builder(
                false,
                self.connect_timeout,
                self.read_timeout,
                self.timeout,
            ))
            .proxy(p1)
            .build()
            .map_err(|_| ProxyError::InvalidUrl)?;
            let hsp = apply_roots(base_builder(
                true,
                self.connect_timeout,
                self.read_timeout,
                self.timeout,
            ))
            .proxy(p2)
            .build()
            .map_err(|_| ProxyError::InvalidUrl)?;
            (Some(hp), Some(hsp))
        } else {
            (None, None)
        };

        Ok(NetClient {
            http_direct,
            https_direct,
            proxy: self.proxy,
            http_proxied,
            https_proxied,
            revocation_cache: self.revocation_cache,
            #[cfg(feature = "test-loopback")]
            allow_loopback: self.allow_loopback,
        })
    }
}

/// Reusable SSRF-hardened HTTP/HTTPS client with connection pooling, TLS session
/// resumption, and optional TTL revocation caching across TSA, OCSP, CRL, AIA, TSL,
/// LoTE, Status List, QWAC, and LTV requests.
///
/// Cloning a `NetClient` is cheap (`Arc`-backed internal pools and cache) and shares
/// live HTTP/2 and TLS connections across tasks.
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
    #[allow(dead_code)]
    revocation_cache: Option<RevocationCache>,
    #[cfg(feature = "test-loopback")]
    #[allow(dead_code)]
    allow_loopback: bool,
}

impl NetClient {
    /// Start configuring a [`NetClient`] with custom timeouts, proxy, root CAs, or cache.
    pub fn builder() -> NetClientBuilder {
        NetClientBuilder::default()
    }

    /// Construct a pooled SSRF-hardened direct client (no ambient environment proxies).
    pub fn new() -> Result<Self, ProxyError> {
        Self::builder().build()
    }

    /// Construct a pooled SSRF-hardened client with an optional explicit [`ProxyConfig`].
    ///
    /// Hosts matching `proxy.bypasses_host(host)` automatically route through the direct
    /// [`PublicIpResolver`]-guarded pool; all other hosts route through the explicit proxy pool.
    pub fn with_proxy(proxy: Option<ProxyConfig>) -> Result<Self, ProxyError> {
        Self::builder().proxy(proxy).build()
    }

    /// Active explicit proxy configuration, if any.
    pub fn proxy(&self) -> Option<&ProxyConfig> {
        self.proxy.as_ref()
    }

    /// Attached optional in-memory TTL [`RevocationCache`], if configured.
    pub fn revocation_cache(&self) -> Option<&RevocationCache> {
        self.revocation_cache.as_ref()
    }

    #[cfg(any(
        feature = "tsa",
        feature = "tsl",
        feature = "lote",
        feature = "status-list"
    ))]
    fn select_https_client(&self, host: &str) -> &Client {
        match (&self.proxy, &self.https_proxied) {
            (Some(cfg), Some(client)) if !cfg.bypasses_host(host) => client,
            _ => &self.https_direct,
        }
    }

    #[cfg(any(feature = "revocation", feature = "tsl"))]
    fn select_http_client(&self, host: &str) -> &Client {
        match (&self.proxy, &self.http_proxied) {
            (Some(cfg), Some(client)) if !cfg.bypasses_host(host) => client,
            _ => &self.http_direct,
        }
    }

    #[cfg(feature = "tsa")]
    fn validate_tsa_for_client(&self, endpoint: &Url) -> Result<Url, crate::tsa::TsaError> {
        #[cfg(feature = "test-loopback")]
        if self.allow_loopback && endpoint.scheme() == "https" {
            return Ok(endpoint.clone());
        }
        crate::tsa::validate_tsa_url(endpoint.as_str())
    }

    #[cfg(feature = "revocation")]
    fn validate_revocation_for_client(
        &self,
        endpoint: &Url,
    ) -> Result<Url, crate::revocation::RevocationError> {
        #[cfg(feature = "test-loopback")]
        if self.allow_loopback && matches!(endpoint.scheme(), "http" | "https") {
            return Ok(endpoint.clone());
        }
        crate::revocation::validate_revocation_url(endpoint.as_str())
    }

    /// POST a DER RFC 3161 `TimeStampReq` over the pooled HTTPS client.
    #[cfg(feature = "tsa")]
    pub async fn request_timestamp(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::tsa::TsaError> {
        let endpoint = self.validate_tsa_for_client(endpoint)?;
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

    /// POST an RFC 6960 DER `OCSPRequest` over the pooled client (consulting [`RevocationCache`] if attached).
    #[cfg(feature = "revocation")]
    pub async fn fetch_ocsp(
        &self,
        endpoint: &Url,
        request_der: &[u8],
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        let endpoint = self.validate_revocation_for_client(endpoint)?;
        if request_der.is_empty() || request_der.len() > crate::revocation::MAX_OCSP_REQUEST_BYTES {
            return Err(crate::revocation::RevocationError::RequestTooLarge);
        }
        if let Some(cache) = &self.revocation_cache {
            if let Some(hit) = cache.get_ocsp(endpoint.as_str(), request_der) {
                return Ok(hit);
            }
        }
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let resp =
            crate::revocation::post_ocsp(self.select_http_client(host), &endpoint, request_der)
                .await?;
        if let Some(cache) = &self.revocation_cache {
            cache.put_ocsp(
                endpoint.as_str().to_owned(),
                request_der.to_vec(),
                resp.clone(),
            );
        }
        Ok(resp)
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
        let endpoint = self.validate_revocation_for_client(endpoint)?;
        if let Some(cache) = &self.revocation_cache {
            if let Some(hit) = cache.get_ocsp(endpoint.as_str(), request_der) {
                return Ok(hit);
            }
        }
        let full_url = crate::revocation::build_ocsp_get_url(&endpoint, request_der)?;
        let host = full_url
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let resp = crate::revocation::get_ocsp(self.select_http_client(host), &full_url).await?;
        if let Some(cache) = &self.revocation_cache {
            cache.put_ocsp(
                endpoint.as_str().to_owned(),
                request_der.to_vec(),
                resp.clone(),
            );
        }
        Ok(resp)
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

    /// GET an RFC 5280 DER CRL over the pooled client (consulting [`RevocationCache`] if attached).
    #[cfg(feature = "revocation")]
    pub async fn fetch_crl(
        &self,
        endpoint: &Url,
    ) -> Result<Vec<u8>, crate::revocation::RevocationError> {
        let endpoint = self.validate_revocation_for_client(endpoint)?;
        if let Some(cache) = &self.revocation_cache {
            if let Some(hit) = cache.get_crl(endpoint.as_str()) {
                return Ok(hit);
            }
        }
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let crl = crate::revocation::get_crl(self.select_http_client(host), &endpoint).await?;
        if let Some(cache) = &self.revocation_cache {
            cache.put_crl(endpoint.as_str().to_owned(), crl.clone());
        }
        Ok(crl)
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

    /// Fetch intermediate CA certificates from a validated public AIA `caIssuers` URL
    /// (consulting [`RevocationCache`] if attached).
    #[cfg(feature = "revocation")]
    pub async fn fetch_aia_certificates(
        &self,
        endpoint: &Url,
    ) -> Result<Vec<Vec<u8>>, crate::revocation::RevocationError> {
        let endpoint = self.validate_revocation_for_client(endpoint)?;
        if let Some(cache) = &self.revocation_cache {
            if let Some(hit) = cache.get_aia(endpoint.as_str()) {
                return Ok(hit);
            }
        }
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let body = crate::revocation::get_aia(self.select_http_client(host), &endpoint).await?;
        let certs = crate::revocation::decode_aia_certificates(&body)?;
        if let Some(cache) = &self.revocation_cache {
            cache.put_aia(endpoint.as_str().to_owned(), certs.clone());
        }
        Ok(certs)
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

    /// Download raw ETSI TS 119 612 TSL/LOTL XML bytes over the pooled client.
    #[cfg(feature = "tsl")]
    pub async fn fetch_tsl_xml(
        &self,
        endpoint: &Url,
        allow_http: bool,
    ) -> Result<Vec<u8>, crate::tsl::TslFetchError> {
        let endpoint = crate::tsl::validate_tsl_url(endpoint.as_str(), allow_http)?;
        let host = endpoint
            .host_str()
            .ok_or(crate::tsl::TslFetchError::InvalidUrl)?;
        let client = if allow_http {
            self.select_http_client(host)
        } else {
            self.select_https_client(host)
        };
        crate::tsl::get_tsl_xml(client, &endpoint).await
    }

    /// Download and XMLDSig-verify an ETSI TS 119 612 Trusted List over the pooled client.
    #[cfg(feature = "tsl")]
    pub async fn fetch_verified_trusted_list(
        &self,
        endpoint: &Url,
        trusted_signers: &[firmica_validation::TrustAnchor],
        at_time: std::time::SystemTime,
        allow_http: bool,
        verification_policy: &firmica_validation::TslVerificationPolicy,
    ) -> Result<(firmica_validation::TrustedListSummary, Vec<u8>), crate::tsl::TslFetchError> {
        let xml = self.fetch_tsl_xml(endpoint, allow_http).await?;
        let summary = firmica_validation::parse_verified_trusted_list_with_policy(
            &xml,
            trusted_signers,
            at_time,
            verification_policy,
        )?;
        Ok((summary, xml))
    }

    /// Download raw signed ETSI TS 119 602 LoTE/LoLoTE bytes over the pooled HTTPS client.
    #[cfg(feature = "lote")]
    pub async fn fetch_lote_bytes(
        &self,
        raw_url: &str,
    ) -> Result<Vec<u8>, crate::lote::LoTEFetchError> {
        let url = crate::lote::validate_lote_url(raw_url)?;
        let host = url
            .host_str()
            .ok_or(crate::lote::LoTEFetchError::InvalidUrl)?;
        crate::lote::fetch_with_client(self.select_https_client(host), url).await
    }

    /// Download and cryptographically verify a signed ETSI TS 119 602 LoTE/LoLoTE over the pooled client.
    #[cfg(feature = "lote")]
    pub async fn fetch_verified_lote(
        &self,
        raw_url: &str,
        trusted_signers: &[firmica_validation::TrustAnchor],
        at_time: std::time::SystemTime,
        policy: &firmica_validation::LoTEVerificationPolicy,
    ) -> Result<firmica_validation::LoTESummary, crate::lote::LoTEFetchError> {
        let bytes = self.fetch_lote_bytes(raw_url).await?;
        firmica_validation::parse_verified_lote_with_policy(
            &bytes,
            trusted_signers,
            at_time,
            policy,
        )
        .map_err(crate::lote::LoTEFetchError::Verification)
    }

    /// Download raw IETF Token Status List bytes over the pooled HTTPS client.
    #[cfg(feature = "status-list")]
    pub async fn fetch_status_list_bytes(
        &self,
        raw_url: &str,
    ) -> Result<Vec<u8>, crate::status_list::StatusListFetchError> {
        let url = crate::status_list::validate_status_list_url(raw_url)?;
        let host = url
            .host_str()
            .ok_or(crate::status_list::StatusListFetchError::InvalidUrl)?;
        crate::status_list::fetch_status_list_with_client(self.select_https_client(host), url).await
    }

    /// Download and verify an IETF Token Status List (JWT or CWT) over the pooled HTTPS client.
    #[cfg(feature = "status-list")]
    pub async fn fetch_verified_status_list(
        &self,
        raw_url: &str,
        fallback_issuer_cert_der: Option<&[u8]>,
    ) -> Result<firmica_eaa::TokenStatusList, crate::status_list::StatusListFetchError> {
        let bytes = self.fetch_status_list_bytes(raw_url).await?;
        firmica_eaa::verify_status_list(&bytes, fallback_issuer_cert_der).map_err(Into::into)
    }

    /// Probe an HTTPS website for its peer TLS certificate chain and optional ETSI TS 119 411-5
    /// 2-QWAC TLS Certificate Binding using this client's configured proxy (if any).
    #[cfg(feature = "qwac")]
    pub async fn probe_website_qwac(
        &self,
        raw_url: &str,
    ) -> Result<crate::qwac::QwacWebsiteProbe, crate::qwac::QwacFetchError> {
        crate::qwac::probe_website_qwac(raw_url, self.proxy.as_ref()).await
    }

    /// Fetch intermediate CA certificates via AIA `caIssuers` using this pooled client and cache.
    #[cfg(feature = "ltv")]
    pub async fn fetch_aia_intermediates(&self, seed_certs_der: &[Vec<u8>]) -> Vec<Vec<u8>> {
        crate::ltv::fetch_aia_intermediates_with_client(self, seed_certs_der).await
    }

    /// Fetch and verify OCSP/CRL revocation evidence for a certificate chain using this pooled client and cache.
    #[cfg(feature = "ltv")]
    pub async fn fetch_chain_revocations(
        &self,
        verified_chain_der: &[Vec<u8>],
        now: std::time::SystemTime,
        ocsp_out: &mut Vec<Vec<u8>>,
        crl_out: &mut Vec<Vec<u8>>,
        require_good_only: bool,
    ) {
        crate::ltv::fetch_chain_revocations_with_client(
            self,
            verified_chain_der,
            now,
            ocsp_out,
            crl_out,
            require_good_only,
        )
        .await;
    }

    /// Evaluate document trust, ETSI EN 319 102-1 validation, and optional online AIA /
    /// revocation fetching in a single document parse using this pooled client and cache.
    #[cfg(feature = "ltv")]
    pub async fn check_document_trust(
        &self,
        document_bytes: &[u8],
        options: crate::ltv::TrustCheckOptions<'_>,
    ) -> (
        firmica_engine::verification::Verification,
        firmica_engine::DocumentValidationReport,
    ) {
        crate::ltv::check_document_trust_with_client(self, document_bytes, options).await
    }

    /// Upgrade a signed document to **B-LT** (and **B-LTA** when `options.tsa_url` is set)
    /// using this pooled client and cache.
    #[cfg(feature = "ltv")]
    pub async fn upgrade_document_ltv(
        &self,
        document_bytes: &[u8],
        options: crate::ltv::LtvUpgradeOptions<'_>,
    ) -> Result<Vec<u8>, crate::ltv::OnlineLtvError> {
        crate::ltv::upgrade_document_ltv_with_client(self, document_bytes, options).await
    }
}

fn base_builder(
    https_only: bool,
    connect_timeout: Duration,
    read_timeout: Duration,
    timeout: Duration,
) -> reqwest::ClientBuilder {
    Client::builder()
        .no_proxy()
        .https_only(https_only)
        .redirect(Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .timeout(timeout)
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
        let proxied = NetClient::builder()
            .proxy(Some(proxy))
            .connect_timeout(Duration::from_secs(5))
            .read_timeout(Duration::from_secs(8))
            .timeout(Duration::from_secs(12))
            .revocation_cache(RevocationCache::new().with_max_entries(64))
            .build()
            .expect("proxied NetClient");
        assert!(proxied.proxy().is_some());
        assert!(proxied.revocation_cache().is_some());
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

    #[cfg(all(feature = "revocation", feature = "test-loopback"))]
    #[tokio::test]
    async fn revocation_cache_deduplicates_identical_crl_fetches() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = hits.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut req = [0u8; 512];
            let _ = stream.read(&mut req).await;
            let body = b"\x30\x03\x02\x01\x01";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.write_all(body).await.unwrap();
            stream.shutdown().await.unwrap();
        });

        let client = NetClient::builder()
            .allow_loopback_for_tests(true)
            .revocation_cache(RevocationCache::new().with_crl_ttl(Duration::from_secs(60)))
            .build()
            .unwrap();
        let url = Url::parse(&format!("http://{addr}/ca.crl")).unwrap();
        let first = client.fetch_crl(&url).await.unwrap();
        let second = client.fetch_crl(&url).await.unwrap();
        assert_eq!(first, second);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        server.await.unwrap();
    }
}
