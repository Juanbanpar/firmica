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
#[cfg(feature = "revocation")]
use std::time::SystemTime;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock, RwLock},
    time::{Duration, Instant},
};
use thiserror::Error;
#[cfg(any(
    feature = "tsa",
    feature = "revocation",
    feature = "tsl",
    all(
        feature = "test-loopback",
        any(feature = "lote", feature = "status-list", feature = "qwac")
    )
))]
use url::Url;

const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(20);
const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

const DEFAULT_CRL_TTL: Duration = Duration::from_secs(15 * 60);
const DEFAULT_OCSP_TTL: Duration = Duration::from_secs(5 * 60);
const DEFAULT_AIA_TTL: Duration = Duration::from_secs(60 * 60);
const DEFAULT_MAX_CACHE_ENTRIES: usize = 256;
const DEFAULT_MAX_CACHE_BYTES: usize = 64 * 1024 * 1024;

static SHARED_DIRECT_CLIENT: OnceLock<NetClient> = OnceLock::new();

/// Errors returned while configuring or building a [`NetClient`].
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum NetClientError {
    /// Explicit proxy configuration was invalid.
    #[error("invalid proxy configuration: {0}")]
    InvalidProxy(#[from] ProxyError),
    /// Supplied custom root CA certificate PEM or DER was malformed.
    #[error("invalid custom root CA certificate")]
    InvalidRootCertificate,
    /// Underlying HTTP/TLS client pool could not be initialized.
    #[error("failed to build HTTP client pool")]
    BuildFailed,
}

type OcspCacheKey = (String, Vec<u8>);
type CachedBytes = (Instant, Arc<[u8]>);
type CachedCerts = (Instant, Arc<[Vec<u8>]>);

#[derive(Debug, Default)]
struct RevocationCacheInner {
    crls: HashMap<String, CachedBytes>,
    ocsps: HashMap<OcspCacheKey, CachedBytes>,
    aia_certs: HashMap<String, CachedCerts>,
}

/// Optional thread-safe, bounded in-memory TTL cache for CRLs, OCSP responses, and
/// AIA `caIssuers` certificates shared across cloned [`NetClient`] instances.
///
/// Prevents multi-signature documents and high-throughput validation servers from
/// re-downloading identical multi-MiB CRLs or intermediate CA certificates, while
/// enforcing both per-bucket entry caps and an overall byte-size budget (default 64 MiB).
#[derive(Clone, Debug)]
pub struct RevocationCache {
    inner: Arc<RwLock<RevocationCacheInner>>,
    #[allow(dead_code)]
    crl_ttl: Duration,
    #[allow(dead_code)]
    ocsp_ttl: Duration,
    #[allow(dead_code)]
    aia_ttl: Duration,
    #[allow(dead_code)]
    max_entries: usize,
    #[allow(dead_code)]
    max_total_bytes: usize,
}

impl Default for RevocationCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationCache {
    /// Construct a cache with default TTLs (CRL: 15m, OCSP: 5m, AIA: 60m, max 256 entries per
    /// bucket, max 64 MiB total across all buckets).
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(RevocationCacheInner::default())),
            crl_ttl: DEFAULT_CRL_TTL,
            ocsp_ttl: DEFAULT_OCSP_TTL,
            aia_ttl: DEFAULT_AIA_TTL,
            max_entries: DEFAULT_MAX_CACHE_ENTRIES,
            max_total_bytes: DEFAULT_MAX_CACHE_BYTES,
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

    /// Override the total byte budget across all CRL, OCSP, and AIA cache buckets (clamped to `>= 64 KiB`).
    pub fn with_max_total_bytes(mut self, max_total_bytes: usize) -> Self {
        self.max_total_bytes = max_total_bytes.max(64 * 1024);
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
    fn compute_expiry(max_ttl: Duration, next_update: Option<SystemTime>) -> Option<Instant> {
        let now_inst = Instant::now();
        let effective = match next_update {
            Some(nu) => {
                let remaining = nu.duration_since(SystemTime::now()).ok()?;
                if remaining.is_zero() {
                    return None;
                }
                max_ttl.min(remaining)
            }
            None => max_ttl,
        };
        if effective.is_zero() {
            None
        } else {
            now_inst.checked_add(effective)
        }
    }

    #[cfg(feature = "revocation")]
    fn get_crl(&self, url: &str) -> Option<Arc<[u8]>> {
        let now = Instant::now();
        let guard = self.inner.read().ok()?;
        let (expires_at, bytes) = guard.crls.get(url)?;
        (now <= *expires_at).then(|| Arc::clone(bytes))
    }

    #[cfg(feature = "revocation")]
    fn total_bytes(guard: &RevocationCacheInner) -> usize {
        let crl_bytes: usize = guard.crls.values().map(|(_, b)| b.len()).sum();
        let ocsp_bytes: usize = guard.ocsps.values().map(|(_, b)| b.len()).sum();
        let aia_bytes: usize = guard
            .aia_certs
            .values()
            .map(|(_, cs)| cs.iter().map(Vec::len).sum::<usize>())
            .sum();
        crl_bytes
            .saturating_add(ocsp_bytes)
            .saturating_add(aia_bytes)
    }

    #[cfg(feature = "revocation")]
    fn evict_until_within_budget(&self, guard: &mut RevocationCacheInner, incoming_bytes: usize) {
        while Self::total_bytes(guard).saturating_add(incoming_bytes) > self.max_total_bytes {
            enum Victim {
                Crl(String, Instant),
                Ocsp(OcspCacheKey, Instant),
                Aia(String, Instant),
            }
            let oldest_crl = guard
                .crls
                .iter()
                .min_by_key(|(_, (exp, _))| *exp)
                .map(|(k, (exp, _))| Victim::Crl(k.clone(), *exp));
            let oldest_ocsp = guard
                .ocsps
                .iter()
                .min_by_key(|(_, (exp, _))| *exp)
                .map(|(k, (exp, _))| Victim::Ocsp(k.clone(), *exp));
            let oldest_aia = guard
                .aia_certs
                .iter()
                .min_by_key(|(_, (exp, _))| *exp)
                .map(|(k, (exp, _))| Victim::Aia(k.clone(), *exp));
            let chosen = [oldest_crl, oldest_ocsp, oldest_aia]
                .into_iter()
                .flatten()
                .min_by_key(|v| match v {
                    Victim::Crl(_, e) | Victim::Ocsp(_, e) | Victim::Aia(_, e) => *e,
                });
            match chosen {
                Some(Victim::Crl(k, _)) => {
                    guard.crls.remove(&k);
                }
                Some(Victim::Ocsp(k, _)) => {
                    guard.ocsps.remove(&k);
                }
                Some(Victim::Aia(k, _)) => {
                    guard.aia_certs.remove(&k);
                }
                None => break,
            }
        }
    }

    #[cfg(feature = "revocation")]
    fn put_crl(&self, url: String, bytes: Vec<u8>, next_update: Option<SystemTime>) {
        if bytes.len() > self.max_total_bytes {
            return;
        }
        let Some(expires_at) = Self::compute_expiry(self.crl_ttl, next_update) else {
            return;
        };
        let incoming_len = bytes.len();
        let arc: Arc<[u8]> = bytes.into();
        if let Ok(mut guard) = self.inner.write() {
            let now = Instant::now();
            guard.crls.retain(|_, (exp, _)| now <= *exp);
            guard.crls.remove(&url);
            if guard.crls.len() >= self.max_entries {
                if let Some(oldest) = guard
                    .crls
                    .iter()
                    .min_by_key(|(_, (exp, _))| *exp)
                    .map(|(k, _)| k.clone())
                {
                    guard.crls.remove(&oldest);
                }
            }
            self.evict_until_within_budget(&mut guard, incoming_len);
            guard.crls.insert(url, (expires_at, arc));
        }
    }

    #[cfg(feature = "revocation")]
    fn get_ocsp(&self, url: &str, req_der: &[u8]) -> Option<Arc<[u8]>> {
        let now = Instant::now();
        let guard = self.inner.read().ok()?;
        let key = (url.to_owned(), req_der.to_vec());
        let (expires_at, bytes) = guard.ocsps.get(&key)?;
        (now <= *expires_at).then(|| Arc::clone(bytes))
    }

    #[cfg(feature = "revocation")]
    fn put_ocsp(
        &self,
        url: String,
        req_der: Vec<u8>,
        resp_der: Vec<u8>,
        next_update: Option<SystemTime>,
    ) {
        if resp_der.len() > self.max_total_bytes {
            return;
        }
        let Some(expires_at) = Self::compute_expiry(self.ocsp_ttl, next_update) else {
            return;
        };
        let incoming_len = resp_der.len();
        let arc: Arc<[u8]> = resp_der.into();
        let key = (url, req_der);
        if let Ok(mut guard) = self.inner.write() {
            let now = Instant::now();
            guard.ocsps.retain(|_, (exp, _)| now <= *exp);
            guard.ocsps.remove(&key);
            if guard.ocsps.len() >= self.max_entries {
                if let Some(oldest) = guard
                    .ocsps
                    .iter()
                    .min_by_key(|(_, (exp, _))| *exp)
                    .map(|(k, _)| k.clone())
                {
                    guard.ocsps.remove(&oldest);
                }
            }
            self.evict_until_within_budget(&mut guard, incoming_len);
            guard.ocsps.insert(key, (expires_at, arc));
        }
    }

    #[cfg(feature = "revocation")]
    fn get_aia(&self, url: &str) -> Option<Arc<[Vec<u8>]>> {
        let now = Instant::now();
        let guard = self.inner.read().ok()?;
        let (expires_at, certs) = guard.aia_certs.get(url)?;
        (now <= *expires_at).then(|| Arc::clone(certs))
    }

    #[cfg(feature = "revocation")]
    fn put_aia(&self, url: String, certs: Vec<Vec<u8>>) {
        let incoming_len: usize = certs.iter().map(Vec::len).sum();
        if incoming_len > self.max_total_bytes {
            return;
        }
        let Some(expires_at) = Self::compute_expiry(self.aia_ttl, None) else {
            return;
        };
        let arc: Arc<[Vec<u8>]> = certs.into();
        if let Ok(mut guard) = self.inner.write() {
            let now = Instant::now();
            guard.aia_certs.retain(|_, (exp, _)| now <= *exp);
            guard.aia_certs.remove(&url);
            if guard.aia_certs.len() >= self.max_entries {
                if let Some(oldest) = guard
                    .aia_certs
                    .iter()
                    .min_by_key(|(_, (exp, _))| *exp)
                    .map(|(k, _)| k.clone())
                {
                    guard.aia_certs.remove(&oldest);
                }
            }
            self.evict_until_within_budget(&mut guard, incoming_len);
            guard.aia_certs.insert(url, (expires_at, arc));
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
    extra_root_ders: Vec<Vec<u8>>,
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
            extra_root_ders: Vec::new(),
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

    /// Set the per-read socket timeout (default: 20 seconds).
    pub fn read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Set the total end-to-end request timeout (default: 30 seconds).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Trust an additional PEM-encoded root CA certificate (for enterprise CAs, corporate
    /// TLS proxies, or local HTTPS integration tests).
    pub fn add_root_certificate_pem(mut self, pem: &[u8]) -> Result<Self, NetClientError> {
        let cert = ReqwestCertificate::from_pem(pem)
            .map_err(|_| NetClientError::InvalidRootCertificate)?;
        self.extra_roots.push(cert);
        if let Some(der) = decode_first_pem_cert_der(pem) {
            self.extra_root_ders.push(der);
        }
        Ok(self)
    }

    /// Trust an additional DER-encoded root CA certificate.
    pub fn add_root_certificate_der(mut self, der: &[u8]) -> Result<Self, NetClientError> {
        let cert = ReqwestCertificate::from_der(der)
            .map_err(|_| NetClientError::InvalidRootCertificate)?;
        self.extra_roots.push(cert);
        self.extra_root_ders.push(der.to_vec());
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
    pub fn build(self) -> Result<NetClient, NetClientError> {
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
        let http_direct = http_direct_b
            .build()
            .map_err(|_| NetClientError::BuildFailed)?;
        let https_direct = https_direct_b
            .build()
            .map_err(|_| NetClientError::BuildFailed)?;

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
            .map_err(|_| NetClientError::BuildFailed)?;
            let hsp = apply_roots(base_builder(
                true,
                self.connect_timeout,
                self.read_timeout,
                self.timeout,
            ))
            .proxy(p2)
            .build()
            .map_err(|_| NetClientError::BuildFailed)?;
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
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            timeout: self.timeout,
            extra_root_ders: Arc::new(self.extra_root_ders),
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
    connect_timeout: Duration,
    #[allow(dead_code)]
    read_timeout: Duration,
    #[allow(dead_code)]
    timeout: Duration,
    #[allow(dead_code)]
    extra_root_ders: Arc<Vec<Vec<u8>>>,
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
    pub fn new() -> Result<Self, NetClientError> {
        Self::builder().build()
    }

    /// Return a process-wide shared direct [`NetClient`] with HTTP/2 connection pooling,
    /// TLS session resumption, and a default bounded [`RevocationCache`].
    ///
    /// Prefer [`Self::for_proxy`] or [`Self::builder`] when an explicit proxy, custom
    /// root CA, or custom timeouts/cache sizing are needed.
    pub fn shared() -> Result<Self, NetClientError> {
        if let Some(client) = SHARED_DIRECT_CLIENT.get() {
            return Ok(client.clone());
        }
        let client = Self::builder()
            .revocation_cache(RevocationCache::new())
            .build()?;
        Ok(SHARED_DIRECT_CLIENT.get_or_init(|| client).clone())
    }

    /// Return [`Self::shared`] when `proxy` is `None`, or a pooled [`NetClient`]
    /// configured with `proxy` and a default [`RevocationCache`] when `Some`.
    ///
    /// Hosts matching `proxy.bypasses_host(host)` automatically route through the direct
    /// [`PublicIpResolver`]-guarded pool; all other hosts route through the explicit proxy pool.
    pub fn for_proxy(proxy: Option<ProxyConfig>) -> Result<Self, NetClientError> {
        match proxy {
            None => Self::shared(),
            Some(cfg) => Self::builder()
                .proxy(Some(cfg))
                .revocation_cache(RevocationCache::new())
                .build(),
        }
    }

    /// Active explicit proxy configuration, if any.
    pub fn proxy(&self) -> Option<&ProxyConfig> {
        self.proxy.as_ref()
    }

    /// Attached optional in-memory TTL [`RevocationCache`], if configured.
    pub fn revocation_cache(&self) -> Option<&RevocationCache> {
        self.revocation_cache.as_ref()
    }

    /// Return a direct HTTPS client guaranteed to enforce [`PublicIpResolver`]
    /// (even when `test-loopback` is enabled on this `NetClient`), so public-only
    /// subclients (CSC, OID4VC, Triphase) never lose DNS-rebinding protection.
    #[allow(dead_code)]
    pub(crate) fn public_https_direct_client(&self) -> Result<Client, ()> {
        #[cfg(feature = "test-loopback")]
        if self.allow_loopback {
            return base_builder(true, self.connect_timeout, self.read_timeout, self.timeout)
                .dns_resolver(Arc::new(PublicIpResolver))
                .build()
                .map_err(|_| ());
        }
        Ok(self.https_direct.clone())
    }

    #[allow(dead_code)]
    pub(crate) fn https_proxied_client(&self) -> Option<&Client> {
        self.https_proxied.as_ref()
    }

    #[cfg(feature = "qwac")]
    pub(crate) fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    #[cfg(feature = "qwac")]
    pub(crate) fn read_timeout(&self) -> Duration {
        self.read_timeout
    }

    #[cfg(feature = "qwac")]
    pub(crate) fn total_timeout(&self) -> Duration {
        self.timeout
    }

    #[cfg(all(feature = "qwac", feature = "test-loopback"))]
    pub(crate) fn allow_loopback(&self) -> bool {
        self.allow_loopback
    }

    #[cfg(feature = "qwac")]
    pub(crate) fn extra_root_ders(&self) -> &[Vec<u8>] {
        &self.extra_root_ders
    }

    #[cfg(any(
        feature = "tsa",
        feature = "tsl",
        feature = "lote",
        feature = "status-list",
        feature = "qwac"
    ))]
    pub(crate) fn select_https_client(&self, host: &str) -> &Client {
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
    pub(crate) fn validate_tsa_for_client(
        &self,
        endpoint: &Url,
    ) -> Result<Url, crate::tsa::TsaError> {
        #[cfg(feature = "test-loopback")]
        if self.allow_loopback && is_allowed_loopback_url(endpoint, false) {
            return Ok(endpoint.clone());
        }
        crate::tsa::validate_tsa_url(endpoint.as_str())
    }

    #[cfg(feature = "revocation")]
    pub(crate) fn validate_revocation_for_client(
        &self,
        endpoint: &Url,
    ) -> Result<Url, crate::revocation::RevocationError> {
        #[cfg(feature = "test-loopback")]
        if self.allow_loopback && is_allowed_loopback_url(endpoint, true) {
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
                return Ok(hit.to_vec());
            }
        }
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let resp =
            crate::revocation::post_ocsp(self.select_http_client(host), &endpoint, request_der)
                .await?;
        if let Some(cache) = &self.revocation_cache {
            if let Some(next_update) = firmica_validation::peek_ocsp_cache_next_update(&resp) {
                cache.put_ocsp(
                    endpoint.as_str().to_owned(),
                    request_der.to_vec(),
                    resp.clone(),
                    next_update,
                );
            }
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
                return Ok(hit.to_vec());
            }
        }
        let raw_full = crate::revocation::encode_ocsp_get_url(&endpoint, request_der)?;
        let full_url = self.validate_revocation_for_client(&raw_full)?;
        let host = full_url
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let resp = crate::revocation::get_ocsp(self.select_http_client(host), &full_url).await?;
        if let Some(cache) = &self.revocation_cache {
            if let Some(next_update) = firmica_validation::peek_ocsp_cache_next_update(&resp) {
                cache.put_ocsp(
                    endpoint.as_str().to_owned(),
                    request_der.to_vec(),
                    resp.clone(),
                    next_update,
                );
            }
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
                return Ok(hit.to_vec());
            }
        }
        let host = endpoint
            .host_str()
            .ok_or(crate::revocation::RevocationError::InvalidUrl)?;
        let crl = crate::revocation::get_crl(self.select_http_client(host), &endpoint).await?;
        if let Some(cache) = &self.revocation_cache {
            if let Some(next_update) = firmica_validation::peek_crl_cache_next_update(&crl) {
                cache.put_crl(endpoint.as_str().to_owned(), crl.clone(), next_update);
            }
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
                return Ok(hit.to_vec());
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

    #[cfg(feature = "tsl")]
    fn validate_tsl_for_client(
        &self,
        endpoint: &Url,
        allow_http: bool,
    ) -> Result<Url, crate::tsl::TslFetchError> {
        #[cfg(feature = "test-loopback")]
        if self.allow_loopback && is_allowed_loopback_url(endpoint, allow_http) {
            return Ok(endpoint.clone());
        }
        crate::tsl::validate_tsl_url(endpoint.as_str(), allow_http)
    }

    /// Download raw ETSI TS 119 612 TSL/LOTL XML bytes over the pooled client.
    #[cfg(feature = "tsl")]
    pub async fn fetch_tsl_xml(
        &self,
        endpoint: &Url,
        allow_http: bool,
    ) -> Result<Vec<u8>, crate::tsl::TslFetchError> {
        let endpoint = self.validate_tsl_for_client(endpoint, allow_http)?;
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

    /// Blocking wrapper around [`Self::fetch_verified_trusted_list`].
    #[cfg(feature = "tsl")]
    pub fn fetch_verified_trusted_list_blocking(
        &self,
        endpoint: &Url,
        trusted_signers: &[firmica_validation::TrustAnchor],
        at_time: std::time::SystemTime,
        allow_http: bool,
        verification_policy: &firmica_validation::TslVerificationPolicy,
    ) -> Result<(firmica_validation::TrustedListSummary, Vec<u8>), crate::tsl::TslFetchError> {
        crate::blocking::block_on_safe(
            self.fetch_verified_trusted_list(
                endpoint,
                trusted_signers,
                at_time,
                allow_http,
                verification_policy,
            ),
            || crate::tsl::TslFetchError::Connection,
        )
    }

    /// Perform a verified two-step **EU LOTL -> Member State TSL** download over the pooled client.
    #[cfg(feature = "tsl")]
    pub async fn fetch_member_state_tsl_via_lotl(
        &self,
        lotl_url: &Url,
        lotl_signers: &[firmica_validation::TrustAnchor],
        territory: &str,
        at_time: std::time::SystemTime,
        allow_http: bool,
        verification_policy: &firmica_validation::TslVerificationPolicy,
    ) -> Result<
        (
            firmica_validation::TrustedListSummary,
            firmica_validation::TrustedListSummary,
        ),
        crate::tsl::TslFetchError,
    > {
        let (lotl, _) = self
            .fetch_verified_trusted_list(
                lotl_url,
                lotl_signers,
                at_time,
                allow_http,
                verification_policy,
            )
            .await?;
        let ptr = lotl
            .pointer_for_territory(territory)
            .ok_or(crate::tsl::TslFetchError::TerritoryNotFound)?;
        if ptr.signing_certificates.is_empty() {
            return Err(crate::tsl::TslFetchError::Verification(
                firmica_validation::TslError::UntrustedSigner,
            ));
        }
        let parsed_ms =
            Url::parse(&ptr.tsl_location).map_err(|_| crate::tsl::TslFetchError::InvalidUrl)?;
        let ms_url = self.validate_tsl_for_client(&parsed_ms, allow_http)?;
        let (ms_tsl, _) = self
            .fetch_verified_trusted_list(
                &ms_url,
                &ptr.signing_certificates,
                at_time,
                allow_http,
                verification_policy,
            )
            .await?;
        Ok((lotl, ms_tsl))
    }

    /// Download raw signed ETSI TS 119 602 LoTE/LoLoTE bytes over the pooled HTTPS client.
    #[cfg(feature = "lote")]
    pub async fn fetch_lote_bytes(
        &self,
        raw_url: &str,
    ) -> Result<Vec<u8>, crate::lote::LoTEFetchError> {
        #[cfg(feature = "test-loopback")]
        let url = if self.allow_loopback {
            let parsed =
                Url::parse(raw_url).map_err(|_| crate::lote::LoTEFetchError::InvalidUrl)?;
            if is_allowed_loopback_url(&parsed, false) {
                parsed
            } else {
                crate::lote::validate_lote_url(raw_url)?
            }
        } else {
            crate::lote::validate_lote_url(raw_url)?
        };
        #[cfg(not(feature = "test-loopback"))]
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

    /// Blocking wrapper around [`Self::fetch_verified_lote`].
    #[cfg(feature = "lote")]
    pub fn fetch_verified_lote_blocking(
        &self,
        raw_url: &str,
        trusted_signers: &[firmica_validation::TrustAnchor],
        at_time: std::time::SystemTime,
        policy: &firmica_validation::LoTEVerificationPolicy,
    ) -> Result<firmica_validation::LoTESummary, crate::lote::LoTEFetchError> {
        crate::blocking::block_on_safe(
            self.fetch_verified_lote(raw_url, trusted_signers, at_time, policy),
            || crate::lote::LoTEFetchError::Connection,
        )
    }

    /// Download raw IETF Token Status List bytes over the pooled HTTPS client.
    #[cfg(feature = "status-list")]
    pub async fn fetch_status_list_bytes(
        &self,
        raw_url: &str,
    ) -> Result<Vec<u8>, crate::status_list::StatusListFetchError> {
        #[cfg(feature = "test-loopback")]
        let url = if self.allow_loopback {
            let parsed = Url::parse(raw_url)
                .map_err(|_| crate::status_list::StatusListFetchError::InvalidUrl)?;
            if is_allowed_loopback_url(&parsed, false) {
                parsed
            } else {
                crate::status_list::validate_status_list_url(raw_url)?
            }
        } else {
            crate::status_list::validate_status_list_url(raw_url)?
        };
        #[cfg(not(feature = "test-loopback"))]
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

    /// Blocking wrapper around [`Self::fetch_verified_status_list`].
    #[cfg(feature = "status-list")]
    pub fn fetch_verified_status_list_blocking(
        &self,
        raw_url: &str,
        fallback_issuer_cert_der: Option<&[u8]>,
    ) -> Result<firmica_eaa::TokenStatusList, crate::status_list::StatusListFetchError> {
        crate::blocking::block_on_safe(
            self.fetch_verified_status_list(raw_url, fallback_issuer_cert_der),
            || crate::status_list::StatusListFetchError::Connection,
        )
    }

    /// Probe an HTTPS website for its peer TLS certificate chain and optional ETSI TS 119 411-5
    /// 2-QWAC TLS Certificate Binding using this client's configured proxy, timeouts, extra root CAs,
    /// and pooled HTTPS clients.
    #[cfg(feature = "qwac")]
    pub async fn probe_website_qwac(
        &self,
        raw_url: &str,
    ) -> Result<crate::qwac::QwacWebsiteProbe, crate::qwac::QwacFetchError> {
        crate::qwac::probe_website_qwac_with_client(self, raw_url).await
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

#[cfg(all(
    feature = "test-loopback",
    any(
        feature = "tsa",
        feature = "revocation",
        feature = "tsl",
        feature = "lote",
        feature = "status-list",
        feature = "qwac"
    )
))]
pub(crate) fn is_allowed_loopback_url(endpoint: &Url, allow_http: bool) -> bool {
    let scheme_ok = endpoint.scheme() == "https" || (allow_http && endpoint.scheme() == "http");
    if !scheme_ok
        || endpoint.as_str().len() > 2048
        || !endpoint.username().is_empty()
        || endpoint.password().is_some()
        || endpoint.fragment().is_some()
    {
        return false;
    }
    let Some(host) = endpoint.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

fn decode_first_pem_cert_der(pem: &[u8]) -> Option<Vec<u8>> {
    let text = std::str::from_utf8(pem).ok()?;
    for (begin_marker, end_marker) in [
        ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"),
        (
            "-----BEGIN TRUSTED CERTIFICATE-----",
            "-----END TRUSTED CERTIFICATE-----",
        ),
    ] {
        if let Some(begin) = text.find(begin_marker) {
            let rest = &text[begin + begin_marker.len()..];
            if let Some(end) = rest.find(end_marker) {
                let b64: String = rest[..end]
                    .chars()
                    .filter(|c| !c.is_ascii_whitespace())
                    .collect();
                return decode_base64_std(&b64);
            }
        }
    }
    None
}

fn decode_base64_std(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let val = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let chunks = bytes.as_chunks::<4>().0;
    let last_idx = chunks.len() - 1;
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for (idx, chunk) in chunks.iter().enumerate() {
        let a = val(chunk[0])? as u32;
        let b = val(chunk[1])? as u32;
        let pad1 = chunk[2] == b'=';
        let pad2 = chunk[3] == b'=';
        if pad1 && !pad2 {
            return None;
        }
        if (pad1 || pad2) && idx != last_idx {
            return None;
        }
        let c = if pad1 { 0 } else { val(chunk[2])? as u32 };
        let d = if pad2 { 0 } else { val(chunk[3])? as u32 };
        let triple = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((triple >> 16) & 0xFF) as u8);
        if !pad1 {
            out.push(((triple >> 8) & 0xFF) as u8);
        }
        if !pad2 {
            out.push((triple & 0xFF) as u8);
        }
    }
    Some(out)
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
            // Minimal structurally valid RFC 5280 DER CertificateList with far-future nextUpdate (2099).
            // SEQUENCE {
            //   SEQUENCE {
            //     SEQUENCE { OID 1.2.840.10045.4.3.2 },
            //     SEQUENCE {},
            //     UTCTime 250101000000Z,
            //     GeneralizedTime 20990101000000Z
            //   },
            //   SEQUENCE { OID 1.2.840.10045.4.3.2 },
            //   BIT STRING { 0x00, 0x01, 0x02 }
            // }
            let body: &[u8] = &[
                0x30, 0x43, 0x30, 0x2e, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04,
                0x03, 0x02, 0x30, 0x00, 0x17, 0x0d, b'2', b'5', b'0', b'1', b'0', b'1', b'0', b'0',
                b'0', b'0', b'0', b'0', b'Z', 0x18, 0x0f, b'2', b'0', b'9', b'9', b'0', b'1', b'0',
                b'1', b'0', b'0', b'0', b'0', b'0', b'0', b'Z', 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86,
                0x48, 0xce, 0x3d, 0x04, 0x03, 0x02, 0x05, 0x00, 0x03, 0x03, 0x00, 0x01, 0x02,
            ];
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

    #[cfg(feature = "revocation")]
    #[test]
    fn revocation_cache_enforces_byte_budget_and_expiry() {
        let cache = RevocationCache::new()
            .with_crl_ttl(Duration::from_secs(60))
            .with_max_total_bytes(64 * 1024);
        let far_future = SystemTime::now() + Duration::from_secs(3600);
        let past = SystemTime::now() - Duration::from_secs(60);

        // Expired nextUpdate must never be cached.
        cache.put_crl("http://ex/expired.crl".into(), vec![1; 1024], Some(past));
        assert!(cache.get_crl("http://ex/expired.crl").is_none());

        // Single entry exceeding max_total_bytes must not be cached.
        cache.put_crl(
            "http://ex/huge.crl".into(),
            vec![2; 70 * 1024],
            Some(far_future),
        );
        assert!(cache.get_crl("http://ex/huge.crl").is_none());

        // Inserting two 40 KiB entries into a 64 KiB budget evicts the earlier-expiring one.
        let soon = SystemTime::now() + Duration::from_secs(120);
        cache.put_crl("http://ex/a.crl".into(), vec![3; 40 * 1024], Some(soon));
        cache.put_crl(
            "http://ex/b.crl".into(),
            vec![4; 40 * 1024],
            Some(far_future),
        );
        assert!(cache.get_crl("http://ex/a.crl").is_none());
        assert!(cache.get_crl("http://ex/b.crl").is_some());
    }

    #[test]
    fn base64_and_pem_decoding_rejects_malformed_padding_and_accepts_trusted_cert() {
        assert_eq!(decode_base64_std("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(decode_base64_std("AQI="), Some(vec![1, 2]));
        assert_eq!(decode_base64_std("AQ=="), Some(vec![1]));
        assert!(decode_base64_std("AQ=A").is_none());
        assert!(decode_base64_std("AQ==AQID").is_none());
        assert!(decode_base64_std("").is_none());

        let pem = b"-----BEGIN TRUSTED CERTIFICATE-----\nAQID\n-----END TRUSTED CERTIFICATE-----\n";
        assert_eq!(decode_first_pem_cert_der(pem), Some(vec![1, 2, 3]));
    }

    #[cfg(all(feature = "test-loopback", feature = "revocation"))]
    #[test]
    fn loopback_allowlist_never_permits_metadata_or_private_ips() {
        assert!(is_allowed_loopback_url(
            &Url::parse("http://127.0.0.1:8080/crl").unwrap(),
            true
        ));
        assert!(is_allowed_loopback_url(
            &Url::parse("https://[::1]:8443/tsa").unwrap(),
            false
        ));
        assert!(!is_allowed_loopback_url(
            &Url::parse("http://169.254.169.254/latest/meta-data").unwrap(),
            true
        ));
        assert!(!is_allowed_loopback_url(
            &Url::parse("http://10.0.0.1/crl").unwrap(),
            true
        ));
        assert!(!is_allowed_loopback_url(
            &Url::parse("https://user:pass@localhost/tsa").unwrap(),
            false
        ));
    }

    #[test]
    fn net_client_shared_and_for_proxy_constructors_work() {
        let shared = NetClient::shared().expect("shared direct client");
        let direct = NetClient::for_proxy(None).expect("for_proxy(None) returns shared client");
        assert!(shared.proxy.is_none());
        assert!(direct.proxy.is_none());

        let proxy = ProxyConfig::new("http://proxy.example.com:8080", Vec::new()).unwrap();
        let proxied = NetClient::for_proxy(Some(proxy)).expect("for_proxy(Some) builds client");
        assert!(proxied.proxy.is_some());
        assert!(proxied.https_proxied.is_some());
    }

    #[test]
    fn public_domain_guard_rejects_single_label_local_and_ip_lookalikes() {
        use crate::public_ip::is_public_domain;
        for bad in [
            "",
            ".",
            "..",
            "intranet",
            "metadata",
            ".intranet",
            ".metadata",
            "foo..bar",
            "foo.bar..",
            "127.0.0.1",
            "127.0.0.1.",
            "127.0.0.1..",
            "169.254.169.254..",
            "10.0.0.1..",
            "host.1234",
            "localhost",
            "foo.localhost",
            "printer.local",
            "host.localdomain",
            "service.internal",
            "router.home.arpa",
            "HOST.LOCALDOMAIN.",
        ] {
            assert!(
                !is_public_domain(bad),
                "domain '{bad}' must be rejected as non-public"
            );
        }
        for good in ["tsa.example.com", "ec.europa.eu", "a.b.co.uk."] {
            assert!(
                is_public_domain(good),
                "domain '{good}' must be accepted as public"
            );
        }

        // End-to-end check: url::Url parses `127.0.0.1..` and `.intranet` as Host::Domain,
        // and every URL validator must reject them.
        for bad_url in [
            "https://127.0.0.1../tsr",
            "https://169.254.169.254../latest",
            "https://.intranet/tsr",
            "https://foo.bar../endpoint",
            "https://router.home.arpa/endpoint",
        ] {
            #[cfg(feature = "tsa")]
            assert!(crate::tsa::validate_tsa_url(bad_url).is_err(), "{bad_url}");
            #[cfg(feature = "revocation")]
            assert!(
                crate::revocation::validate_revocation_url(bad_url).is_err(),
                "{bad_url}"
            );
            #[cfg(feature = "tsl")]
            assert!(
                crate::tsl::validate_tsl_url(bad_url, false).is_err(),
                "{bad_url}"
            );
            #[cfg(feature = "lote")]
            assert!(
                crate::lote::validate_lote_url(bad_url).is_err(),
                "{bad_url}"
            );
            #[cfg(feature = "qwac")]
            assert!(
                crate::qwac::validate_qwac_url(bad_url).is_err(),
                "{bad_url}"
            );
            #[cfg(feature = "status-list")]
            assert!(
                crate::status_list::validate_status_list_url(bad_url).is_err(),
                "{bad_url}"
            );
            #[cfg(feature = "oid4vc")]
            assert!(
                crate::oid4vc::validate_oid4vc_url(bad_url).is_err(),
                "{bad_url}"
            );
            #[cfg(feature = "csc")]
            assert!(
                crate::csc::validate_csc_base_url(bad_url).is_err(),
                "{bad_url}"
            );
            #[cfg(feature = "triphase")]
            assert!(
                crate::triphase::validate_triphase_url(bad_url).is_err(),
                "{bad_url}"
            );
        }
    }
}
