//! Opt-in SSRF-hardened HTTPS loader, `NextUpdate`-aware disk cache, and
//! `LoTEValidationJob` for signed ETSI TS 119 602 Lists of Trusted Entities (LoTE & LoLoTE).
//!
//! Callers must obtain explicit user consent before performing any network I/O and
//! must supply pinned scheme-operator signing certificates (`TrustAnchor`s).
//!
//! Security boundaries:
//! - Mandatory `https://` by default; rejects credentials, fragments, control characters,
//!   loopback/private/link-local literal IPs, and non-public DNS resolutions via
//!   [`crate::is_public_ip`].
//! - Disables HTTP redirects and ambient environment proxies; honors explicit [`ProxyConfig`].
//! - Always cryptographically re-verifies every downloaded or cached LoTE via
//!   [`firmica_validation::parse_verified_lote_with_policy`] before accepting or returning it.

use crate::{
    http::pooled_tsl_direct_client, proxy::ProxyConfig, public_ip::is_public,
    resolver::is_non_public_ip_error,
};
use firmica_validation::{
    parse_verified_lote_with_policy, LoTEError, LoTESummary, LoTEVerificationPolicy, TrustAnchor,
    MAX_LOTE_BYTES,
};
use reqwest::{header::ACCEPT, redirect::Policy, Client, StatusCode};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write as _,
    net::IpAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, SystemTime},
};
use url::{Host, Url};

static LOTE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Maximum accepted LoTE / LoLoTE URL length.
pub const MAX_LOTE_URL_LEN: usize = 1024;

/// Maximum accepted LoTE / LoLoTE download byte length (16 MiB).
pub const MAX_LOTE_DOWNLOAD_BYTES: usize = MAX_LOTE_BYTES;

/// Maximum number of child LoTEs fetched during one [`run_lote_validation_job`].
pub const MAX_JOB_POINTERS: usize = 64;

const DEFAULT_JOB_CONCURRENCY: usize = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Options controlling SSRF-hardened LoTE/LoLoTE downloading and verification.
#[derive(Clone, Debug, Default)]
pub struct LoTEFetchOptions {
    /// Optional explicit HTTP/HTTPS proxy configuration (ambient env proxies are never read).
    pub proxy: Option<ProxyConfig>,
    /// Cryptographic and freshness policy passed to [`parse_verified_lote_with_policy`].
    pub verification_policy: LoTEVerificationPolicy,
}

/// Static failures from LoTE URL validation, bounded HTTPS fetching, caching, or verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum LoTEFetchError {
    /// URL failed scheme (`https://`), syntax, credential, or public-host validation.
    #[error("LoTE URL must be a valid public HTTPS endpoint")]
    InvalidUrl,
    /// DNS resolution returned a non-public IP or too many addresses.
    #[error("LoTE host resolved to a non-public address")]
    NonPublicAddress,
    /// Network request timed out.
    #[error("LoTE download timed out")]
    Timeout,
    /// TCP or TLS connection failed.
    #[error("LoTE connection failed")]
    Connection,
    /// Endpoint returned a non-200 HTTP status code.
    #[error("LoTE endpoint returned HTTP status {0}")]
    HttpStatus(u16),
    /// Redirect, empty body, or oversized response.
    #[error("LoTE endpoint returned an invalid or oversized response")]
    InvalidResponse,
    /// Parsing, JAdES/XAdES signature verification, signer trust, or `NextUpdate` check failed.
    #[error("LoTE verification failed: {0}")]
    Verification(#[from] LoTEError),
    /// Disk cache directory creation or atomic file write failed.
    #[error("LoTE disk cache I/O failed")]
    CacheIo,
}

/// Validate a user-authorized public `https://` LoTE or LoLoTE URL.
pub fn validate_lote_url(raw: &str) -> Result<Url, LoTEFetchError> {
    if raw.is_empty()
        || raw.len() > MAX_LOTE_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(LoTEFetchError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| LoTEFetchError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(LoTEFetchError::InvalidUrl);
    }
    match url.host().ok_or(LoTEFetchError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(LoTEFetchError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(LoTEFetchError::InvalidUrl);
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
                return Err(LoTEFetchError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// Download raw signed LoTE bytes from a validated public `https://` URL.
pub async fn fetch_lote_bytes(
    raw_url: &str,
    options: &LoTEFetchOptions,
) -> Result<Vec<u8>, LoTEFetchError> {
    let url = validate_lote_url(raw_url)?;
    let host = url.host_str().ok_or(LoTEFetchError::InvalidUrl)?;

    if let Some(proxy_cfg) = options.proxy.as_ref().filter(|p| !p.bypasses_host(host)) {
        let reqwest_proxy = proxy_cfg
            .to_reqwest_proxy()
            .map_err(|_| LoTEFetchError::Connection)?;
        let client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .https_only(true)
            .retry(reqwest::retry::never())
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .proxy(reqwest_proxy)
            .build()
            .map_err(|_| LoTEFetchError::Connection)?;
        fetch_with_client(&client, url).await
    } else {
        let client = pooled_tsl_direct_client(true).map_err(|()| LoTEFetchError::Connection)?;
        fetch_with_client(client, url).await
    }
}

/// Download **and** cryptographically verify a signed JSON or XML LoTE/LoLoTE from a public
/// `https://` endpoint against `trusted_signers` at `at_time`.
pub async fn fetch_verified_lote(
    raw_url: &str,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    options: &LoTEFetchOptions,
) -> Result<LoTESummary, LoTEFetchError> {
    let bytes = fetch_lote_bytes(raw_url, options).await?;
    parse_verified_lote_with_policy(
        &bytes,
        trusted_signers,
        at_time,
        &options.verification_policy,
    )
    .map_err(LoTEFetchError::Verification)
}

/// Blocking convenience wrapper around [`fetch_verified_lote`].
pub fn fetch_verified_lote_blocking(
    raw_url: &str,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    options: &LoTEFetchOptions,
) -> Result<LoTESummary, LoTEFetchError> {
    crate::blocking::block_on_safe(
        fetch_verified_lote(raw_url, trusted_signers, at_time, options),
        || LoTEFetchError::Connection,
    )
}

/// Private, `NextUpdate`-aware disk cache for signed ETSI TS 119 602 LoTE/LoLoTE documents.
///
/// Every cached document is re-verified cryptographically via
/// [`parse_verified_lote_with_policy`] on read so a corrupted or tampered cache file is
/// never trusted. Files are written atomically with `0600` permissions on Unix.
#[derive(Clone, Debug)]
pub struct LoTEDiskCache {
    dir: PathBuf,
}

impl LoTEDiskCache {
    /// Create a cache rooted at `dir`.
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: dir.as_ref().to_path_buf(),
        }
    }

    fn cache_path(&self, url: &str) -> PathBuf {
        let mut h = Sha256::new();
        h.update(url.as_bytes());
        let digest = h.finalize();
        let mut name = String::with_capacity(64 + 5);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(name, "{b:02x}");
        }
        name.push_str(".lote");
        self.dir.join(name)
    }

    /// Load and cryptographically verify a cached LoTE for `url` at `at_time`.
    /// Returns `Ok(None)` on cache miss, expiration, or verification failure.
    pub fn load_verified(
        &self,
        url: &str,
        trusted_signers: &[TrustAnchor],
        at_time: SystemTime,
        policy: &LoTEVerificationPolicy,
    ) -> Result<Option<LoTESummary>, LoTEFetchError> {
        let path = self.cache_path(url);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(LoTEFetchError::CacheIo),
        };
        match parse_verified_lote_with_policy(&bytes, trusted_signers, at_time, policy) {
            Ok(summary) => Ok(Some(summary)),
            Err(_) => Ok(None),
        }
    }

    /// Store raw signed LoTE bytes only after confirming they verify cleanly at `at_time`.
    pub fn store_verified(
        &self,
        url: &str,
        raw_bytes: &[u8],
        trusted_signers: &[TrustAnchor],
        at_time: SystemTime,
        policy: &LoTEVerificationPolicy,
    ) -> Result<LoTESummary, LoTEFetchError> {
        let summary = parse_verified_lote_with_policy(raw_bytes, trusted_signers, at_time, policy)?;
        fs::create_dir_all(&self.dir).map_err(|_| LoTEFetchError::CacheIo)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700));
        }
        let target = self.cache_path(url);
        let uniq = LOTE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "{}.{}-{}.tmp",
            target
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("lote"),
            std::process::id(),
            uniq
        );
        let tmp = self.dir.join(tmp_name);
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp).map_err(|_| LoTEFetchError::CacheIo)?;
        if file
            .write_all(raw_bytes)
            .and_then(|_| file.sync_all())
            .is_err()
        {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(LoTEFetchError::CacheIo);
        }
        drop(file);
        fs::rename(&tmp, &target).map_err(|_| {
            let _ = fs::remove_file(&tmp);
            LoTEFetchError::CacheIo
        })?;
        Ok(summary)
    }
}

/// Configuration for [`run_lote_validation_job`].
#[derive(Clone, Debug)]
pub struct LoTEValidationJobConfig {
    /// Root LoTE or LoLoTE `https://` URL.
    pub root_url: String,
    /// Pinned scheme-operator signing certificates for verifying `root_url`.
    pub root_signers: Vec<TrustAnchor>,
    /// Optional disk cache for offline reuse before `NextUpdate`.
    pub cache: Option<LoTEDiskCache>,
    /// Optional territory filter (e.g. `Some(vec!["ES".into(), "EU".into()])`); `None` fetches all pointers.
    pub territories: Option<Vec<String>>,
    /// Fetch and verification options.
    pub fetch_options: LoTEFetchOptions,
}

/// Per-LoTE outcome recorded by [`run_lote_validation_job`].
#[derive(Clone, Debug)]
pub struct LoTEJobItem {
    /// Source URL.
    pub url: String,
    /// Verified summary, if download and cryptographic verification succeeded.
    pub summary: Option<LoTESummary>,
    /// Static failure if this LoTE could not be refreshed or verified.
    pub error: Option<LoTEFetchError>,
    /// Whether this entry was served from a verified local [`LoTEDiskCache`].
    pub from_cache: bool,
}

/// Aggregated result of running a LoLoTE / LoTE refresh job.
#[derive(Clone, Debug)]
pub struct LoTEValidationJobSummary {
    /// Root LoTE / LoLoTE result.
    pub root: LoTEJobItem,
    /// Child LoTEs resolved from `PointersToOtherLoTE` when `root` is a LoLoTE.
    pub children: Vec<LoTEJobItem>,
}

impl LoTEValidationJobSummary {
    /// Collect all cryptographically verified [`LoTESummary`] documents (root + children).
    pub fn verified_lotes(&self) -> Vec<&LoTESummary> {
        let mut out = Vec::new();
        if let Some(ref s) = self.root.summary {
            out.push(s);
        }
        for child in &self.children {
            if let Some(ref s) = child.summary {
                out.push(s);
            }
        }
        out
    }
}

/// Execute an opt-in, SSRF-hardened ETSI TS 119 602 LoTE / LoLoTE refresh job.
///
/// Downloads (or loads from [`LoTEDiskCache`]) and verifies the root LoTE/LoLoTE; if the
/// verified root contains `PointersToOtherLoTE`, resolves and verifies up to
/// [`MAX_JOB_POINTERS`] child LoTEs using each pointer's embedded signing certificates.
pub async fn run_lote_validation_job(
    config: &LoTEValidationJobConfig,
    at_time: SystemTime,
) -> LoTEValidationJobSummary {
    let root = fetch_one_with_cache(
        &config.root_url,
        &config.root_signers,
        at_time,
        config.cache.as_ref(),
        &config.fetch_options,
    )
    .await;

    let mut children = Vec::new();
    if let Some(ref root_summary) = root.summary {
        let semaphore = Arc::new(tokio::sync::Semaphore::new(DEFAULT_JOB_CONCURRENCY));
        let mut join_set = tokio::task::JoinSet::new();
        for ptr in root_summary.other_pointers.iter().take(MAX_JOB_POINTERS) {
            if let Some(ref filter) = config.territories {
                let matches_territory = ptr
                    .scheme_territory
                    .as_deref()
                    .is_some_and(|t| filter.iter().any(|f| f.eq_ignore_ascii_case(t)));
                if !matches_territory {
                    continue;
                }
            }
            let location = ptr.location.clone();
            let signers = ptr.signer_trust_anchors();
            let cache = config.cache.clone();
            let options = config.fetch_options.clone();
            let sem = semaphore.clone();
            join_set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                if signers.is_empty() {
                    LoTEJobItem {
                        url: location,
                        summary: None,
                        error: Some(LoTEFetchError::Verification(LoTEError::UntrustedSigner)),
                        from_cache: false,
                    }
                } else {
                    fetch_one_with_cache(&location, &signers, at_time, cache.as_ref(), &options)
                        .await
                }
            });
        }
        children.reserve(join_set.len());
        while let Some(res) = join_set.join_next().await {
            if let Ok(item) = res {
                children.push(item);
            }
        }
    }

    LoTEValidationJobSummary { root, children }
}

async fn fetch_one_with_cache(
    url: &str,
    signers: &[TrustAnchor],
    at_time: SystemTime,
    cache: Option<&LoTEDiskCache>,
    options: &LoTEFetchOptions,
) -> LoTEJobItem {
    if let Some(c) = cache {
        if let Ok(Some(cached)) =
            c.load_verified(url, signers, at_time, &options.verification_policy)
        {
            return LoTEJobItem {
                url: url.to_string(),
                summary: Some(cached),
                error: None,
                from_cache: true,
            };
        }
    }
    match fetch_lote_bytes(url, options).await {
        Ok(raw) => {
            let verified = if let Some(c) = cache {
                c.store_verified(url, &raw, signers, at_time, &options.verification_policy)
            } else {
                parse_verified_lote_with_policy(
                    &raw,
                    signers,
                    at_time,
                    &options.verification_policy,
                )
                .map_err(LoTEFetchError::Verification)
            };
            match verified {
                Ok(summary) => LoTEJobItem {
                    url: url.to_string(),
                    summary: Some(summary),
                    error: None,
                    from_cache: false,
                },
                Err(err) => LoTEJobItem {
                    url: url.to_string(),
                    summary: None,
                    error: Some(err),
                    from_cache: false,
                },
            }
        }
        Err(err) => LoTEJobItem {
            url: url.to_string(),
            summary: None,
            error: Some(err),
            from_cache: false,
        },
    }
}

pub(crate) async fn fetch_with_client(
    client: &Client,
    url: Url,
) -> Result<Vec<u8>, LoTEFetchError> {
    let mut response = client
        .get(url)
        .header(
            ACCEPT,
            "application/jose, application/json, application/xml, */*;q=0.1",
        )
        .send()
        .await
        .map_err(|err| {
            if is_non_public_ip_error(&err) {
                LoTEFetchError::NonPublicAddress
            } else if err.is_timeout() {
                LoTEFetchError::Timeout
            } else {
                LoTEFetchError::Connection
            }
        })?;
    if response.status() != StatusCode::OK {
        return Err(LoTEFetchError::HttpStatus(response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|len| len as usize > MAX_LOTE_DOWNLOAD_BYTES)
    {
        return Err(LoTEFetchError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        if err.is_timeout() {
            LoTEFetchError::Timeout
        } else {
            LoTEFetchError::InvalidResponse
        }
    })? {
        if body.len().saturating_add(chunk.len()) > MAX_LOTE_DOWNLOAD_BYTES {
            return Err(LoTEFetchError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(LoTEFetchError::InvalidResponse);
    }
    Ok(body)
}
