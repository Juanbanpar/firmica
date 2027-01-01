//! Opt-in SSRF-hardened HTTPS/HTTP loader and `NextUpdate`-aware disk cache for
//! signed ETSI TS 119 612 EU Trusted Lists (TSL) and the EU List of Trusted Lists (LOTL).
//!
//! Callers must obtain explicit user authorization before performing any network
//! fetch and must supply pinned LOTL/TSL signing certificates (`TrustAnchor`s).
//!
//! Security boundaries:
//! - Rejects non-HTTPS URLs by default (`allow_http: false`); `allow_http: true` may be
//!   enabled for Member State TSL pointers that still serve XML over plain HTTP because
//!   every downloaded TSL is cryptographically verified via XMLDSig before acceptance or caching.
//! - Resolves DNS up front, verifies every IP is globally routable ([`crate::is_public_ip`]),
//!   pins connections to resolved addresses when not using an explicit [`ProxyConfig`],
//!   disables HTTP redirects and ambient environment proxies, and bounds downloads to 16 MiB.
//! - Cache entries are always re-verified cryptographically via
//!   [`firmica_validation::parse_verified_trusted_list_with_policy`] on read so a tampered or
//!   expired cache file is never trusted.

use crate::{proxy::ProxyConfig, public_ip::is_public};
use firmica_validation::{
    parse_verified_trusted_list_with_policy, TrustAnchor, TrustedListSummary, TslError,
    TslVerificationPolicy, TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LOTL,
};
use reqwest::{header::ACCEPT, redirect::Policy, Client, StatusCode};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write as _,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use url::{Host, Url};

/// Official European Commission EU List of Trusted Lists (LOTL) XML endpoint.
pub const EU_LOTL_URL: &str = "https://ec.europa.eu/tools/lotl/eu-lotl.xml";

/// Maximum accepted length of a TSL or LOTL endpoint URL.
pub const MAX_TSL_URL_LEN: usize = 1024;

/// Maximum accepted byte length of a downloaded Trusted List XML document (16 MiB).
pub const MAX_TSL_DOWNLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Maximum number of ETSI TS 119 612 pivot-LOTL hops followed during OJ certificate rotation.
pub const MAX_PIVOT_HOPS: usize = 32;

const MAX_ADDRESSES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Options controlling SSRF-hardened TSL/LOTL fetching and verification.
#[derive(Clone, Debug, Default)]
pub struct TslFetchOptions {
    /// Permit `http://` TSL endpoints in addition to `https://` (useful for Member State TSLs
    /// whose LOTL pointer uses HTTP while the XML itself is XMLDSig-verified). Defaults to `false`.
    pub allow_http: bool,
    /// Optional explicit HTTP/HTTPS proxy configuration (ambient env proxies are never read).
    pub proxy: Option<ProxyConfig>,
    /// Policy passed to [`parse_verified_trusted_list_with_policy`].
    pub verification_policy: TslVerificationPolicy,
}

/// Static failures from TSL/LOTL URL validation, bounded download, caching, or XMLDSig verification.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum TslFetchError {
    /// Endpoint URL failed scheme, syntax, credential, or public-host checks.
    #[error("TSL URL must be a valid public endpoint")]
    InvalidUrl,
    /// DNS resolution returned a non-public IP or too many addresses.
    #[error("TSL host resolved to a non-public address")]
    NonPublicAddress,
    /// Network request timed out.
    #[error("TSL download timed out")]
    Timeout,
    /// TCP or TLS connection failed.
    #[error("TSL connection failed")]
    Connection,
    /// Endpoint returned a non-200 HTTP status code.
    #[error("TSL endpoint returned HTTP status {0}")]
    HttpStatus(u16),
    /// Redirect, empty body, or response exceeding [`MAX_TSL_DOWNLOAD_BYTES`].
    #[error("TSL endpoint returned an invalid or oversized response")]
    InvalidResponse,
    /// XML parsing, XMLDSig verification, signer trust, or `NextUpdate` check failed.
    #[error("TSL verification failed: {0}")]
    Verification(#[from] TslError),
    /// The verified LOTL contained no `OtherTSLPointer` for the requested territory code.
    #[error("requested territory was not found in the verified LOTL")]
    TerritoryNotFound,
    /// Disk cache directory creation or atomic file write failed.
    #[error("TSL disk cache I/O failed")]
    CacheIo,
}

/// Validate a user-authorized public TSL/LOTL URL.
///
/// Requires `https://` unless `allow_http` is `true`, and rejects embedded credentials,
/// fragments, control characters, private/loopback literal IPs, and `.local`/`.internal`/`.localhost`.
pub fn validate_tsl_url(raw: &str, allow_http: bool) -> Result<Url, TslFetchError> {
    if raw.is_empty()
        || raw.len() > MAX_TSL_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(TslFetchError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| TslFetchError::InvalidUrl)?;
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => allow_http,
        _ => false,
    };
    if !scheme_ok
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(TslFetchError::InvalidUrl);
    }
    match url.host().ok_or(TslFetchError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(TslFetchError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(TslFetchError::InvalidUrl);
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
                return Err(TslFetchError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// Download raw TSL/LOTL XML bytes from a validated public URL with SSRF protection
/// and a strict 16 MiB bound. Does **not** verify XMLDSig; prefer [`fetch_verified_trusted_list`].
pub async fn fetch_tsl_xml(
    endpoint: &Url,
    options: &TslFetchOptions,
) -> Result<Vec<u8>, TslFetchError> {
    let endpoint = validate_tsl_url(endpoint.as_str(), options.allow_http)?;
    let client = build_tsl_client(&endpoint, options.proxy.as_ref()).await?;
    get_tsl_xml(&client, &endpoint).await
}

/// Download an ETSI TS 119 612 Trusted List or EU LOTL XML document and cryptographically
/// verify its enveloped XMLDSig signature against `trusted_signers` at `at_time`.
///
/// Returns `(verified_summary, raw_xml_bytes)` only when XMLDSig verification, signer
/// authorization, and policy checks (`NextUpdate`) succeed.
pub async fn fetch_verified_trusted_list(
    endpoint: &Url,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    options: &TslFetchOptions,
) -> Result<(TrustedListSummary, Vec<u8>), TslFetchError> {
    let xml = fetch_tsl_xml(endpoint, options).await?;
    let summary = parse_verified_trusted_list_with_policy(
        &xml,
        trusted_signers,
        at_time,
        &options.verification_policy,
    )?;
    Ok((summary, xml))
}

/// Perform a verified two-step **EU LOTL → Member State TSL** download:
/// 1. Download and XMLDSig-verify the EU LOTL against caller-pinned `lotl_signers` (OJ pivot certs).
/// 2. Locate `territory` (e.g. `"ES"`) in `PointersToOtherTSL` and extract its endorsed signing certificates.
/// 3. Download and XMLDSig-verify that Member State's TSL against the LOTL-endorsed signing certificates.
///
/// Returns `(verified_lotl_summary, verified_member_state_summary)`.
pub async fn fetch_member_state_tsl_via_lotl(
    lotl_url: &Url,
    lotl_signers: &[TrustAnchor],
    territory: &str,
    at_time: SystemTime,
    options: &TslFetchOptions,
) -> Result<(TrustedListSummary, TrustedListSummary), TslFetchError> {
    let (lotl, _) = fetch_verified_trusted_list(lotl_url, lotl_signers, at_time, options).await?;
    let ptr = lotl
        .pointer_for_territory(territory)
        .ok_or(TslFetchError::TerritoryNotFound)?;
    if ptr.signing_certificates.is_empty() {
        return Err(TslFetchError::Verification(TslError::UntrustedSigner));
    }
    let ms_url = validate_tsl_url(&ptr.tsl_location, options.allow_http)?;
    let (ms_tsl, _) =
        fetch_verified_trusted_list(&ms_url, &ptr.signing_certificates, at_time, options).await?;
    Ok((lotl, ms_tsl))
}

/// Blocking wrapper around [`fetch_verified_trusted_list`].
pub fn fetch_verified_trusted_list_blocking(
    endpoint: &Url,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    options: &TslFetchOptions,
) -> Result<(TrustedListSummary, Vec<u8>), TslFetchError> {
    crate::blocking::block_on_safe(
        fetch_verified_trusted_list(endpoint, trusted_signers, at_time, options),
        || TslFetchError::Connection,
    )
}

/// Private-permission, `NextUpdate`-aware disk cache for signed ETSI TS 119 612 Trusted Lists.
///
/// Every read re-verifies the cached XML's enveloped XMLDSig signature and `NextUpdate`
/// against the caller-supplied `trusted_signers` and clock, so tampered or stale cache
/// entries are automatically rejected and refreshed.
#[derive(Clone, Debug)]
pub struct TslDiskCache {
    dir: PathBuf,
}

impl TslDiskCache {
    /// Create a disk cache rooted at `dir`. The directory is created on first write
    /// with owner-only permissions (`0700` on Unix).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Cache root directory path.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Return the cache file path for `url` (`<dir>/<sha256_hex>.xml`).
    pub fn cache_path(&self, url: &Url) -> PathBuf {
        let digest = Sha256::digest(url.as_str().as_bytes());
        let mut hex = String::with_capacity(64 + 4);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(hex, "{b:02x}");
        }
        hex.push_str(".xml");
        self.dir.join(hex)
    }

    /// Read and cryptographically verify a cached TSL/LOTL XML file for `url` at `at_time`.
    ///
    /// Returns `None` if absent, unreadable, tampered, signed by an untrusted signer, or
    /// expired past `NextUpdate` (under `policy`).
    pub fn get_verified(
        &self,
        url: &Url,
        trusted_signers: &[TrustAnchor],
        at_time: SystemTime,
        policy: &TslVerificationPolicy,
    ) -> Option<TrustedListSummary> {
        let path = self.cache_path(url);
        let meta = fs::metadata(&path).ok()?;
        if !meta.is_file() || meta.len() > MAX_TSL_DOWNLOAD_BYTES as u64 {
            return None;
        }
        let xml = fs::read(&path).ok()?;
        parse_verified_trusted_list_with_policy(&xml, trusted_signers, at_time, policy).ok()
    }

    /// Atomically persist verified TSL XML bytes into the cache with owner-only permissions.
    pub fn store(&self, url: &Url, xml_bytes: &[u8]) -> Result<(), TslFetchError> {
        if xml_bytes.is_empty() || xml_bytes.len() > MAX_TSL_DOWNLOAD_BYTES {
            return Err(TslFetchError::InvalidResponse);
        }
        create_private_dir(&self.dir)?;
        let final_path = self.cache_path(url);
        let tmp_path = final_path.with_extension("xml.tmp");
        write_private_file(&tmp_path, xml_bytes)?;
        fs::rename(&tmp_path, &final_path).map_err(|_| {
            let _ = fs::remove_file(&tmp_path);
            TslFetchError::CacheIo
        })
    }

    /// Load a verified, fresh TSL/LOTL from cache if available; otherwise fetch over the
    /// network, verify XMLDSig + `NextUpdate`, persist atomically to cache, and return.
    pub async fn load_or_fetch_verified(
        &self,
        url: &Url,
        trusted_signers: &[TrustAnchor],
        at_time: SystemTime,
        options: &TslFetchOptions,
    ) -> Result<TrustedListSummary, TslFetchError> {
        if let Some(cached) =
            self.get_verified(url, trusted_signers, at_time, &options.verification_policy)
        {
            return Ok(cached);
        }
        let (summary, xml) =
            fetch_verified_trusted_list(url, trusted_signers, at_time, options).await?;
        self.store(url, &xml)?;
        Ok(summary)
    }

    /// Cached two-step **EU LOTL → Member State TSL** loader.
    ///
    /// Both the LOTL and the Member State TSL are verified and cached independently; each
    /// refreshes automatically once its `NextUpdate` expires.
    pub async fn load_or_fetch_member_state_via_lotl(
        &self,
        lotl_url: &Url,
        lotl_signers: &[TrustAnchor],
        territory: &str,
        at_time: SystemTime,
        options: &TslFetchOptions,
    ) -> Result<(TrustedListSummary, TrustedListSummary), TslFetchError> {
        let lotl = self
            .load_or_fetch_verified(lotl_url, lotl_signers, at_time, options)
            .await?;
        let ptr = lotl
            .pointer_for_territory(territory)
            .ok_or(TslFetchError::TerritoryNotFound)?;
        if ptr.signing_certificates.is_empty() {
            return Err(TslFetchError::Verification(TslError::UntrustedSigner));
        }
        let ms_url = validate_tsl_url(&ptr.tsl_location, options.allow_http)?;
        let ms_tsl = self
            .load_or_fetch_verified(&ms_url, &ptr.signing_certificates, at_time, options)
            .await?;
        Ok((lotl, ms_tsl))
    }

    /// Strictly offline **EU LOTL → Member State TSL** lookup from disk cache only.
    ///
    /// Never performs network I/O. Re-verifies XMLDSig and `NextUpdate` (per `policy`) on
    /// both the cached LOTL and the cached Member State TSL.
    pub fn get_member_state_via_lotl_cached(
        &self,
        lotl_url: &Url,
        lotl_signers: &[TrustAnchor],
        territory: &str,
        at_time: SystemTime,
        allow_http_ms: bool,
        policy: &TslVerificationPolicy,
    ) -> Result<(TrustedListSummary, TrustedListSummary), TslFetchError> {
        let lotl = self
            .get_verified(lotl_url, lotl_signers, at_time, policy)
            .ok_or(TslFetchError::CacheIo)?;
        let ptr = lotl
            .pointer_for_territory(territory)
            .ok_or(TslFetchError::TerritoryNotFound)?;
        if ptr.signing_certificates.is_empty() {
            return Err(TslFetchError::Verification(TslError::UntrustedSigner));
        }
        let ms_url = validate_tsl_url(&ptr.tsl_location, allow_http_ms)?;
        let ms_tsl = self
            .get_verified(&ms_url, &ptr.signing_certificates, at_time, policy)
            .ok_or(TslFetchError::CacheIo)?;
        Ok((lotl, ms_tsl))
    }

    /// Cached **OJ Pivot Chain → EU LOTL → Member State TSL** loader per ETSI TS 119 612.
    ///
    /// Starting from `initial_signers` (pinned Official Journal LOTL signing certificates),
    /// verifies and caches each ordered `pivot_urls` snapshot (without `NextUpdate` expiry
    /// failure, as historical pivots are archived snapshots), rolls over the active LOTL
    /// signing certificates from each pivot's self-referencing EU LOTL `OtherTSLPointer`,
    /// and then verifies and caches the live `lotl_url` and `territory` Member State TSL.
    pub async fn load_or_fetch_member_state_via_lotl_with_pivots(
        &self,
        lotl_url: &Url,
        initial_signers: &[TrustAnchor],
        pivot_urls: &[Url],
        territory: &str,
        at_time: SystemTime,
        options: &TslFetchOptions,
    ) -> Result<(TrustedListSummary, TrustedListSummary), TslFetchError> {
        if pivot_urls.len() > MAX_PIVOT_HOPS || initial_signers.is_empty() {
            return Err(TslFetchError::Verification(TslError::UntrustedSigner));
        }
        let mut active_signers: Vec<TrustAnchor> = initial_signers.to_vec();
        let mut pivot_opts = options.clone();
        pivot_opts.verification_policy.enforce_next_update = false;

        for pivot_url in pivot_urls {
            let pivot_summary = self
                .load_or_fetch_verified(pivot_url, &active_signers, at_time, &pivot_opts)
                .await?;
            active_signers = extract_next_lotl_signers(&pivot_summary)?;
        }

        self.load_or_fetch_member_state_via_lotl(
            lotl_url,
            &active_signers,
            territory,
            at_time,
            options,
        )
        .await
    }
}

/// Offline ETSI TS 119 612 Official Journal (OJ) pivot-LOTL certificate rotation.
///
/// Given a pinned `initial_signers` set (e.g. from the EU Official Journal) and an ordered
/// sequence of historical pivot LOTL XML documents (`pivot_xmls`), cryptographically verifies
/// each pivot's enveloped XMLDSig signature against the previous signer set and extracts the
/// rotated LOTL signing certificates published in its EU LOTL `OtherTSLPointer`.
///
/// Fails closed if any pivot signature is invalid, signed by an untrusted key, exceeds
/// [`MAX_PIVOT_HOPS`], or omits rotated LOTL signing certificates.
pub fn resolve_lotl_pivot_chain(
    initial_signers: &[TrustAnchor],
    pivot_xmls: &[&[u8]],
    at_time: SystemTime,
) -> Result<Vec<TrustAnchor>, TslFetchError> {
    if initial_signers.is_empty() || pivot_xmls.len() > MAX_PIVOT_HOPS {
        return Err(TslFetchError::Verification(TslError::UntrustedSigner));
    }
    let pivot_policy = TslVerificationPolicy {
        enforce_next_update: false,
        allow_sha1_reference_digest: false,
        ..TslVerificationPolicy::default()
    };
    let mut active_signers: Vec<TrustAnchor> = initial_signers.to_vec();
    for pivot_xml in pivot_xmls {
        let summary = parse_verified_trusted_list_with_policy(
            pivot_xml,
            &active_signers,
            at_time,
            &pivot_policy,
        )?;
        active_signers = extract_next_lotl_signers(&summary)?;
    }
    Ok(active_signers)
}

/// Discover candidate pivot-LOTL XML URLs advertised inside a parsed LOTL's
/// `SchemeInformationURI` entries (ETSI TS 119 612 pivot-LOTL mechanism).
pub fn discover_lotl_pivot_urls(lotl: &TrustedListSummary) -> Vec<Url> {
    let mut urls = Vec::new();
    for raw in &lotl.scheme_information_uris {
        let lower = raw.to_ascii_lowercase();
        if !lower.ends_with(".xml") || (!lower.contains("lotl") && !lower.contains("pivot")) {
            continue;
        }
        if let Ok(url) = validate_tsl_url(raw, false) {
            if !urls.contains(&url) {
                urls.push(url);
                if urls.len() >= MAX_PIVOT_HOPS {
                    break;
                }
            }
        }
    }
    urls
}

/// Configuration for [`run_tl_validation_job`] (concurrent multi-territory LOTL + TSL sync).
#[derive(Clone, Debug)]
pub struct TlValidationJobConfig {
    /// EU LOTL XML endpoint URL (defaults to [`EU_LOTL_URL`]).
    pub lotl_url: Url,
    /// Pinned Official Journal LOTL signing certificates (initial trust anchors).
    pub lotl_signers: Vec<TrustAnchor>,
    /// Optional ordered pivot LOTL URLs traversed before verifying `lotl_url`.
    pub pivot_urls: Vec<Url>,
    /// Specific two-letter territories to synchronize (e.g. `["ES", "FR", "DE"]`).
    /// When empty, synchronizes all `EUgeneric` (or MRA-equipped) pointers in the LOTL.
    pub territories: Vec<String>,
    /// Maximum number of concurrent Member State TSL downloads (clamped to `1..=16`).
    pub max_concurrency: usize,
    /// Reference clock instant for XMLDSig & `NextUpdate` verification.
    pub validation_time: SystemTime,
    /// SSRF/proxy/HTTP/verification options for downloads.
    pub fetch_options: TslFetchOptions,
    /// Optional `NextUpdate`-aware disk cache directory.
    pub cache: Option<TslDiskCache>,
}

/// Per-TSL execution record within a [`TlValidationJobSummary`].
#[derive(Clone, Debug)]
pub struct TlJobInfo {
    /// Two-letter territory code (e.g. `"ES"`).
    pub territory: String,
    /// Target TSL URL from the LOTL pointer.
    pub url: String,
    /// True when the TSL XML downloaded/loaded, parsed, and verified cleanly.
    pub verified: bool,
    /// True when served from disk cache without a network round-trip.
    pub from_cache: bool,
    /// True when the LOTL pointer carried an eIDAS Art. 14 Mutual Recognition Agreement.
    pub has_mra: bool,
    /// Parsed TSL sequence number, when verified.
    pub sequence_number: Option<u64>,
    /// Number of granted trust anchors extracted (post-MRA translation when applicable).
    pub anchor_count: usize,
    /// Verified [`TrustedListSummary`], when successful.
    pub summary: Option<TrustedListSummary>,
    /// Error encountered, if download/parse/verification failed.
    pub error: Option<TslFetchError>,
}

/// LOTL-level execution record within a [`TlValidationJobSummary`].
#[derive(Clone, Debug)]
pub struct LotlJobInfo {
    /// LOTL endpoint URL.
    pub url: String,
    /// Number of OJ pivot LOTLs verified before the current LOTL.
    pub pivots_verified: usize,
    /// Pivot URLs discovered inside the LOTL's `SchemeInformationURI`.
    pub discovered_pivot_urls: Vec<Url>,
    /// True when the LOTL verified cleanly.
    pub verified: bool,
    /// Parsed LOTL sequence number, when verified.
    pub sequence_number: Option<u64>,
    /// Number of `OtherTSLPointer` entries parsed.
    pub pointer_count: usize,
    /// Verified LOTL summary, when successful.
    pub summary: Option<TrustedListSummary>,
    /// Error encountered, if LOTL verification failed.
    pub error: Option<TslFetchError>,
}

/// Structured result of [`run_tl_validation_job`] (mirroring EU DSS `TLValidationJobSummary`).
#[derive(Clone, Debug)]
pub struct TlValidationJobSummary {
    /// LOTL synchronization status and discovered pivots.
    pub lotl: LotlJobInfo,
    /// Per-territory Member State / MRA TSL synchronization results.
    pub trusted_lists: Vec<TlJobInfo>,
}

impl TlValidationJobSummary {
    /// Collect all verified [`TrustedListSummary`] entries across all territories.
    pub fn verified_trusted_lists(&self) -> Vec<TrustedListSummary> {
        self.trusted_lists
            .iter()
            .filter_map(|tl| tl.summary.clone())
            .collect()
    }
}

/// Execute a concurrent multi-territory **LOTL → Member State / MRA TSL** synchronization job
/// (matching EU DSS `TLValidationJob`), honoring disk caching, pivot rotation, bounded
/// concurrency, and automatic MRA equivalence translation.
pub async fn run_tl_validation_job(config: &TlValidationJobConfig) -> TlValidationJobSummary {
    let mut lotl_info = LotlJobInfo {
        url: config.lotl_url.as_str().to_owned(),
        pivots_verified: 0,
        discovered_pivot_urls: Vec::new(),
        verified: false,
        sequence_number: None,
        pointer_count: 0,
        summary: None,
        error: None,
    };

    if config.lotl_signers.is_empty() || config.pivot_urls.len() > MAX_PIVOT_HOPS {
        lotl_info.error = Some(TslFetchError::Verification(TslError::UntrustedSigner));
        return TlValidationJobSummary {
            lotl: lotl_info,
            trusted_lists: Vec::new(),
        };
    }

    // 1. Traverse any configured OJ pivot URLs first.
    let mut active_signers = config.lotl_signers.clone();
    let mut pivot_opts = config.fetch_options.clone();
    pivot_opts.verification_policy.enforce_next_update = false;

    for pivot_url in &config.pivot_urls {
        let pivot_res = match &config.cache {
            Some(cache) => {
                cache
                    .load_or_fetch_verified(
                        pivot_url,
                        &active_signers,
                        config.validation_time,
                        &pivot_opts,
                    )
                    .await
            }
            None => fetch_verified_trusted_list(
                pivot_url,
                &active_signers,
                config.validation_time,
                &pivot_opts,
            )
            .await
            .map(|(s, _)| s),
        };
        match pivot_res.and_then(|s| extract_next_lotl_signers(&s)) {
            Ok(next) => {
                active_signers = next;
                lotl_info.pivots_verified += 1;
            }
            Err(err) => {
                lotl_info.error = Some(err);
                return TlValidationJobSummary {
                    lotl: lotl_info,
                    trusted_lists: Vec::new(),
                };
            }
        }
    }

    // 2. Load/fetch & verify the main LOTL.
    let lotl_res = match &config.cache {
        Some(cache) => {
            cache
                .load_or_fetch_verified(
                    &config.lotl_url,
                    &active_signers,
                    config.validation_time,
                    &config.fetch_options,
                )
                .await
        }
        None => fetch_verified_trusted_list(
            &config.lotl_url,
            &active_signers,
            config.validation_time,
            &config.fetch_options,
        )
        .await
        .map(|(s, _)| s),
    };
    let lotl = match lotl_res {
        Ok(sum) => sum,
        Err(err) => {
            lotl_info.error = Some(err);
            return TlValidationJobSummary {
                lotl: lotl_info,
                trusted_lists: Vec::new(),
            };
        }
    };

    lotl_info.verified = true;
    lotl_info.sequence_number = lotl.sequence_number;
    lotl_info.pointer_count = lotl.pointers.len();
    lotl_info.discovered_pivot_urls = discover_lotl_pivot_urls(&lotl);

    // 3. Select target pointers and synchronize concurrently with bounded semaphore.
    let target_pointers: Vec<_> = lotl
        .pointers
        .iter()
        .filter(|ptr| {
            let Some(territory) = ptr.scheme_territory.as_deref() else {
                return false;
            };
            if !config.territories.is_empty() {
                config
                    .territories
                    .iter()
                    .any(|t| t.eq_ignore_ascii_case(territory))
            } else {
                ptr.tsl_type.as_deref() == Some(TSL_TYPE_EU_GENERIC) || ptr.mra.is_some()
            }
        })
        .cloned()
        .collect();

    lotl_info.summary = Some(lotl);

    let max_conc = config.max_concurrency.clamp(1, 16);
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(max_conc));
    let mut handles = Vec::with_capacity(target_pointers.len());

    for ptr in target_pointers {
        let sem = semaphore.clone();
        let cache = config.cache.clone();
        let fetch_options = config.fetch_options.clone();
        let validation_time = config.validation_time;
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await;
            let territory = ptr.scheme_territory.clone().unwrap_or_default();
            let has_mra = ptr.mra.is_some();
            if ptr.signing_certificates.is_empty() {
                return TlJobInfo {
                    territory,
                    url: ptr.tsl_location,
                    verified: false,
                    from_cache: false,
                    has_mra,
                    sequence_number: None,
                    anchor_count: 0,
                    summary: None,
                    error: Some(TslFetchError::Verification(TslError::UntrustedSigner)),
                };
            }
            let url = match validate_tsl_url(&ptr.tsl_location, fetch_options.allow_http) {
                Ok(u) => u,
                Err(err) => {
                    return TlJobInfo {
                        territory,
                        url: ptr.tsl_location,
                        verified: false,
                        from_cache: false,
                        has_mra,
                        sequence_number: None,
                        anchor_count: 0,
                        summary: None,
                        error: Some(err),
                    };
                }
            };
            let mut from_cache = false;
            let fetched = if let Some(c) = &cache {
                if let Some(hit) = c.get_verified(
                    &url,
                    &ptr.signing_certificates,
                    validation_time,
                    &fetch_options.verification_policy,
                ) {
                    from_cache = true;
                    Ok(hit)
                } else {
                    c.load_or_fetch_verified(
                        &url,
                        &ptr.signing_certificates,
                        validation_time,
                        &fetch_options,
                    )
                    .await
                }
            } else {
                fetch_verified_trusted_list(
                    &url,
                    &ptr.signing_certificates,
                    validation_time,
                    &fetch_options,
                )
                .await
                .map(|(s, _)| s)
            };
            match fetched {
                Ok(mut summary) => {
                    if let Some(mra) = &ptr.mra {
                        summary = summary.apply_mra(mra, validation_time);
                    }
                    let seq = summary.sequence_number;
                    let anchor_count = summary.anchors.len();
                    TlJobInfo {
                        territory,
                        url: ptr.tsl_location,
                        verified: true,
                        from_cache,
                        has_mra,
                        sequence_number: seq,
                        anchor_count,
                        summary: Some(summary),
                        error: None,
                    }
                }
                Err(err) => TlJobInfo {
                    territory,
                    url: ptr.tsl_location,
                    verified: false,
                    from_cache,
                    has_mra,
                    sequence_number: None,
                    anchor_count: 0,
                    summary: None,
                    error: Some(err),
                },
            }
        }));
    }

    let mut trusted_lists = Vec::with_capacity(handles.len());
    for handle in handles {
        if let Ok(info) = handle.await {
            trusted_lists.push(info);
        }
    }

    TlValidationJobSummary {
        lotl: lotl_info,
        trusted_lists,
    }
}

fn extract_next_lotl_signers(
    pivot: &TrustedListSummary,
) -> Result<Vec<TrustAnchor>, TslFetchError> {
    let next_ptr = pivot
        .pointers
        .iter()
        .find(|p| {
            p.tsl_type.as_deref() == Some(TSL_TYPE_EU_LOTL)
                || p.scheme_territory
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case("EU"))
        })
        .ok_or(TslFetchError::Verification(TslError::UntrustedSigner))?;
    if next_ptr.signing_certificates.is_empty() {
        return Err(TslFetchError::Verification(TslError::UntrustedSigner));
    }
    Ok(next_ptr.signing_certificates.clone())
}

async fn build_tsl_client(
    endpoint: &Url,
    proxy: Option<&ProxyConfig>,
) -> Result<Client, TslFetchError> {
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .read_timeout(READ_TIMEOUT)
        .timeout(TOTAL_TIMEOUT)
        .pool_max_idle_per_host(0);

    let host_str = endpoint.host_str().unwrap_or_default();
    let use_proxy = proxy.filter(|cfg| !cfg.bypasses_host(host_str));

    if let Some(cfg) = use_proxy {
        let req_proxy = cfg
            .to_reqwest_proxy()
            .map_err(|_| TslFetchError::Connection)?;
        builder = builder.proxy(req_proxy);
    } else {
        let addrs = resolve_public_addresses(endpoint).await?;
        if let Some(Host::Domain(domain)) = endpoint.host() {
            builder = builder.resolve_to_addrs(domain, &addrs);
        }
    }

    builder.build().map_err(|_| TslFetchError::Connection)
}

async fn resolve_public_addresses(endpoint: &Url) -> Result<Vec<SocketAddr>, TslFetchError> {
    let host = endpoint.host().ok_or(TslFetchError::InvalidUrl)?;
    let port = endpoint
        .port_or_known_default()
        .ok_or(TslFetchError::InvalidUrl)?;
    let addrs: Vec<SocketAddr> = match host {
        Host::Ipv4(ip) => vec![SocketAddr::new(IpAddr::V4(ip), port)],
        Host::Ipv6(ip) => vec![SocketAddr::new(IpAddr::V6(ip), port)],
        Host::Domain(domain) => tokio::net::lookup_host((domain, port))
            .await
            .map_err(|_| TslFetchError::Connection)?
            .take(MAX_ADDRESSES + 1)
            .collect(),
    };
    if addrs.is_empty() || addrs.len() > MAX_ADDRESSES {
        return Err(TslFetchError::NonPublicAddress);
    }
    if addrs.iter().any(|addr| !is_public(addr.ip())) {
        return Err(TslFetchError::NonPublicAddress);
    }
    Ok(addrs)
}

async fn get_tsl_xml(client: &Client, endpoint: &Url) -> Result<Vec<u8>, TslFetchError> {
    let mut response = client
        .get(endpoint.clone())
        .header(
            ACCEPT,
            "application/vnd.etsi.tsl+xml, application/xml, text/xml",
        )
        .send()
        .await
        .map_err(classify_error)?;
    if response.status() != StatusCode::OK {
        return Err(TslFetchError::HttpStatus(response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|len| len > MAX_TSL_DOWNLOAD_BYTES as u64)
    {
        return Err(TslFetchError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(classify_error)? {
        if body
            .len()
            .checked_add(chunk.len())
            .is_none_or(|total| total > MAX_TSL_DOWNLOAD_BYTES)
        {
            return Err(TslFetchError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(TslFetchError::InvalidResponse);
    }
    Ok(body)
}

fn classify_error(err: reqwest::Error) -> TslFetchError {
    if err.is_timeout() {
        TslFetchError::Timeout
    } else {
        TslFetchError::Connection
    }
}

fn create_private_dir(dir: &Path) -> Result<(), TslFetchError> {
    fs::create_dir_all(dir).map_err(|_| TslFetchError::CacheIo)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), TslFetchError> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| TslFetchError::CacheIo)?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .map_err(|_| TslFetchError::CacheIo)?;
    file.write_all(bytes).map_err(|_| TslFetchError::CacheIo)?;
    file.sync_all().map_err(|_| TslFetchError::CacheIo)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use bergshamra_c14n::{canonicalize, C14nMode};
    use firmica_validation::{
        format_iso8601_time, SERVICE_STATUS_GRANTED, SERVICE_TYPE_CA_QC, TSL_TYPE_EU_GENERIC,
        TSL_TYPE_EU_LOTL,
    };
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        hash::MessageDigest,
        nid::Nid,
        pkey::{PKey, Private},
        rsa::Rsa,
        sign::Signer,
        x509::{extension::BasicConstraints, X509Builder, X509NameBuilder},
    };
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

    fn build_self_signed(cn: &str, serial: u32, key: &PKey<Private>) -> Vec<u8> {
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
        let name = name.build();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
        b.set_serial_number(&sn).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        b.sign(key, MessageDigest::sha256()).unwrap();
        b.build().to_der().unwrap()
    }

    fn sign_tsl_xml(unsigned_xml: &str, cert_der: &[u8], key: &PKey<Private>) -> Vec<u8> {
        let root_c14n = canonicalize::<&str>(unsigned_xml, C14nMode::Exclusive, None, &[]).unwrap();
        let root_digest = B64.encode(Sha256::digest(&root_c14n));
        let signed_info = format!(
            concat!(
                r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
                r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
                r#"<ds:Reference URI=""><ds:Transforms>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
                r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"</ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<ds:DigestValue>{root_digest}</ds:DigestValue></ds:Reference></ds:SignedInfo>"#
            ),
            root_digest = root_digest
        );
        let si_c14n = canonicalize::<&str>(&signed_info, C14nMode::Exclusive, None, &[]).unwrap();
        let mut signer = Signer::new(MessageDigest::sha256(), key).unwrap();
        signer.update(&si_c14n).unwrap();
        let sig_val = B64.encode(signer.sign_to_vec().unwrap());
        let sig_block = format!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">{signed_info}<ds:SignatureValue>{sig_val}</ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>"#,
            cert = B64.encode(cert_der)
        );
        let pos = unsigned_xml.rfind("</TrustServiceStatusList>").unwrap();
        let mut out = String::with_capacity(unsigned_xml.len() + sig_block.len());
        out.push_str(&unsigned_xml[..pos]);
        out.push_str(&sig_block);
        out.push_str("</TrustServiceStatusList>");
        out.into_bytes()
    }

    #[test]
    fn validates_tsl_urls_strictly_against_ssrf() {
        assert!(validate_tsl_url(EU_LOTL_URL, false).is_ok());
        assert_eq!(
            validate_tsl_url("http://tsl.example.eu/tsl.xml", false),
            Err(TslFetchError::InvalidUrl)
        );
        assert!(validate_tsl_url("http://tsl.example.eu/tsl.xml", true).is_ok());
        assert_eq!(
            validate_tsl_url("https://127.0.0.1/tsl.xml", true),
            Err(TslFetchError::InvalidUrl)
        );
        assert_eq!(
            validate_tsl_url("https://localhost/tsl.xml", true),
            Err(TslFetchError::InvalidUrl)
        );
        assert_eq!(
            validate_tsl_url("https://tsl.internal/tsl.xml", true),
            Err(TslFetchError::InvalidUrl)
        );
        assert_eq!(
            validate_tsl_url("https://user:pass@ec.europa.eu/tsl.xml", true),
            Err(TslFetchError::InvalidUrl)
        );
    }

    #[tokio::test]
    async fn fetches_verifies_and_caches_signed_tsl_and_rejects_tampered_cache() {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let cert_der = build_self_signed("Mock TSL Signer", 1, &key);
        let ca_der = build_self_signed("Mock CA/QC", 2, &key);
        let now = SystemTime::now() + Duration::from_secs(60);
        let next_up = format_iso8601_time(now + Duration::from_secs(86_400 * 5));

        let unsigned_tsl = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>42</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_GENERIC}</TSLType>
    <SchemeTerritory>ES</SchemeTerritory>
    <NextUpdate><dateTime>{next_up}</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="en">Mock QTSP</Name></TSPName></TSPInformation>
      <TSPServices><TSPService><ServiceInformation>
        <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
        <ServiceName><Name xml:lang="en">Mock CA/QC</Name></ServiceName>
        <ServiceDigitalIdentity><DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId></ServiceDigitalIdentity>
        <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
      </ServiceInformation></TSPService></TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#,
            ca = B64.encode(&ca_der)
        );
        let signed_tsl = sign_tsl_xml(&unsigned_tsl, &cert_der, &key);
        let signed_clone = signed_tsl.clone();

        // Local loopback HTTP test server exercising get_tsl_xml + redirect rejection.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // 1. Valid 200 TSL response
            {
                let (stream, _) = listener.accept().await.unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                reader.read_line(&mut line).await.unwrap();
                assert!(line.starts_with("GET /es-tsl.xml HTTP/1.1"));
                loop {
                    line.clear();
                    reader.read_line(&mut line).await.unwrap();
                    if line == "\r\n" {
                        break;
                    }
                }
                let resp = [
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.etsi.tsl+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        signed_clone.len()
                    )
                    .into_bytes(),
                    signed_clone,
                ]
                .concat();
                reader.get_mut().write_all(&resp).await.unwrap();
                reader.get_mut().shutdown().await.unwrap();
            }
            // 2. Redirect rejected
            {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 256];
                let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut buf)
                    .await
                    .unwrap();
                stream
                    .write_all(b"HTTP/1.1 302 Found\r\nLocation: http://other.example/tsl.xml\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                stream.shutdown().await.unwrap();
            }
        });

        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .build()
            .unwrap();
        let url = Url::parse(&format!("http://{addr}/es-tsl.xml")).unwrap();
        let fetched = get_tsl_xml(&client, &url).await.unwrap();
        assert_eq!(fetched, signed_tsl);

        // Redirect fails closed with structured HTTP status.
        assert_eq!(
            get_tsl_xml(&client, &url).await,
            Err(TslFetchError::HttpStatus(302))
        );
        server.await.unwrap();

        // Disk cache: store verified TSL, read back verified, reject tampered or expired cache.
        let tmp = tempfile::tempdir().unwrap();
        let cache = TslDiskCache::new(tmp.path().join("tsl-cache"));
        let logical_url = Url::parse("https://sede.example.es/tsl.xml").unwrap();
        let signer_anchor = TrustAnchor::from_der(cert_der).unwrap();

        assert!(cache
            .get_verified(
                &logical_url,
                std::slice::from_ref(&signer_anchor),
                now,
                &TslVerificationPolicy::default()
            )
            .is_none());

        cache.store(&logical_url, &fetched).unwrap();
        let verified = cache
            .get_verified(
                &logical_url,
                std::slice::from_ref(&signer_anchor),
                now,
                &TslVerificationPolicy::default(),
            )
            .unwrap();
        assert!(verified.signature_verified);
        assert_eq!(verified.scheme_territory.as_deref(), Some("ES"));
        assert_eq!(verified.anchors.len(), 1);

        // Expired clock past NextUpdate -> cache miss (forces refresh).
        assert!(cache
            .get_verified(
                &logical_url,
                std::slice::from_ref(&signer_anchor),
                now + Duration::from_secs(86_400 * 10),
                &TslVerificationPolicy::default(),
            )
            .is_none());

        // Tamper with cached XML on disk -> rejected immediately!
        let tampered = String::from_utf8(fetched)
            .unwrap()
            .replace("Mock CA/QC", "Tampered CA");
        fs::write(cache.cache_path(&logical_url), tampered.as_bytes()).unwrap();
        assert!(cache
            .get_verified(
                &logical_url,
                std::slice::from_ref(&signer_anchor),
                now,
                &TslVerificationPolicy::default(),
            )
            .is_none());

        // Two-step cached LOTL -> ES TSL resolution offline once both are in cache.
        let lotl_url = Url::parse(EU_LOTL_URL).unwrap();
        let unsigned_lotl = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>350</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_LOTL}</TSLType>
    <SchemeTerritory>EU</SchemeTerritory>
    <NextUpdate><dateTime>{next_up}</dateTime></NextUpdate>
    <PointersToOtherTSL><OtherTSLPointer>
      <ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId>
        <X509Certificate>{signer}</X509Certificate>
      </DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>
      <TSLLocation>https://sede.example.es/tsl.xml</TSLLocation>
      <AdditionalInformation><OtherInformation><SchemeTerritory>ES</SchemeTerritory></OtherInformation></AdditionalInformation>
    </OtherTSLPointer></PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#,
            signer = B64.encode(&signer_anchor.certificate_der)
        );
        let signed_lotl = sign_tsl_xml(&unsigned_lotl, &signer_anchor.certificate_der, &key);
        cache.store(&lotl_url, &signed_lotl).unwrap();
        cache.store(&logical_url, &signed_tsl).unwrap();

        let (lotl_sum, es_sum) = cache
            .load_or_fetch_member_state_via_lotl(
                &lotl_url,
                std::slice::from_ref(&signer_anchor),
                "ES",
                now,
                &TslFetchOptions::default(),
            )
            .await
            .unwrap();
        assert!(lotl_sum.signature_verified);
        assert!(es_sum.signature_verified);
        assert_eq!(es_sum.anchors.len(), 1);

        // Strictly offline cache-only lookup works identically.
        let (cached_lotl, cached_es) = cache
            .get_member_state_via_lotl_cached(
                &lotl_url,
                std::slice::from_ref(&signer_anchor),
                "ES",
                now,
                false,
                &TslVerificationPolicy::default(),
            )
            .unwrap();
        assert!(cached_lotl.signature_verified);
        assert_eq!(cached_es.anchors.len(), 1);
    }

    fn make_self_signed_cert(cn: &str) -> (PKey<Private>, TrustAnchor) {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let der = build_self_signed(cn, 1, &key);
        let anchor = TrustAnchor::from_der(der).unwrap();
        (key, anchor)
    }

    #[tokio::test]
    async fn resolves_two_hop_oj_lotl_pivot_rotation_and_rejects_tampered_or_rogue_pivots() {
        let (key1, anchor1) = make_self_signed_cert("EU OJ LOTL Signer 1");
        let (key2, anchor2) = make_self_signed_cert("EU OJ LOTL Signer 2");
        let (key3, anchor3) = make_self_signed_cert("EU OJ LOTL Signer 3");
        let (rogue_key, rogue_anchor) = make_self_signed_cert("Rogue Signer");
        let (_, es_ca_anchor) = make_self_signed_cert("ES Qualified CA");
        let now = SystemTime::now();
        let past = format_iso8601_time(now - Duration::from_secs(86_400 * 30));
        let future = format_iso8601_time(now + Duration::from_secs(86_400 * 7));

        let build_pivot = |seq: u32, next_signer_der: &[u8]| {
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>{seq}</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_LOTL}</TSLType>
    <SchemeTerritory>EU</SchemeTerritory>
    <NextUpdate><dateTime>{past}</dateTime></NextUpdate>
    <PointersToOtherTSL><OtherTSLPointer>
      <ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId>
        <X509Certificate>{next}</X509Certificate>
      </DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>
      <TSLLocation>{EU_LOTL_URL}</TSLLocation>
      <AdditionalInformation>
        <OtherInformation><TSLType>{TSL_TYPE_EU_LOTL}</TSLType></OtherInformation>
        <OtherInformation><SchemeTerritory>EU</SchemeTerritory></OtherInformation>
      </AdditionalInformation>
    </OtherTSLPointer></PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#,
                next = B64.encode(next_signer_der)
            )
        };

        // Pivot 1 (signed by OJ key 1, rotates to key 2) & Pivot 2 (signed by key 2, rotates to key 3)
        let pivot1 = sign_tsl_xml(
            &build_pivot(301, &anchor2.certificate_der),
            &anchor1.certificate_der,
            &key1,
        );
        let pivot2 = sign_tsl_xml(
            &build_pivot(302, &anchor3.certificate_der),
            &anchor2.certificate_der,
            &key2,
        );

        let rotated = resolve_lotl_pivot_chain(
            std::slice::from_ref(&anchor1),
            &[pivot1.as_slice(), pivot2.as_slice()],
            now,
        )
        .unwrap();
        assert_eq!(rotated.len(), 1);
        assert_eq!(rotated[0].certificate_der, anchor3.certificate_der);

        // Rogue pivot signed by unauthorized key fails closed.
        let rogue_pivot = sign_tsl_xml(
            &build_pivot(302, &rogue_anchor.certificate_der),
            &rogue_anchor.certificate_der,
            &rogue_key,
        );
        assert_eq!(
            resolve_lotl_pivot_chain(
                std::slice::from_ref(&anchor1),
                &[pivot1.as_slice(), rogue_pivot.as_slice()],
                now,
            ),
            Err(TslFetchError::Verification(TslError::UntrustedSigner))
        );

        // Tampered pivot XML fails closed (target the element explicitly so random base64
        // characters in `<ds:X509Certificate>` are never mutated by accident).
        let tampered_pivot = String::from_utf8(pivot1.clone()).unwrap().replacen(
            "<TSLSequenceNumber>301</TSLSequenceNumber>",
            "<TSLSequenceNumber>999</TSLSequenceNumber>",
            1,
        );
        assert_eq!(
            resolve_lotl_pivot_chain(
                std::slice::from_ref(&anchor1),
                &[tampered_pivot.as_bytes()],
                now,
            ),
            Err(TslFetchError::Verification(TslError::InvalidSignature))
        );

        // End-to-end cached pivot -> LOTL -> ES TSL lookup via TslDiskCache.
        let tmp = tempfile::tempdir().unwrap();
        let cache = TslDiskCache::new(tmp.path().join("pivot-cache"));
        let p1_url = Url::parse("https://ec.europa.eu/tools/lotl/pivot-301.xml").unwrap();
        let p2_url = Url::parse("https://ec.europa.eu/tools/lotl/pivot-302.xml").unwrap();
        let lotl_url = Url::parse(EU_LOTL_URL).unwrap();
        let es_url = Url::parse("https://sede.example.es/tsl-es.xml").unwrap();

        let unsigned_lotl = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>360</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_LOTL}</TSLType>
    <SchemeTerritory>EU</SchemeTerritory>
    <NextUpdate><dateTime>{future}</dateTime></NextUpdate>
    <PointersToOtherTSL><OtherTSLPointer>
      <ServiceDigitalIdentities><ServiceDigitalIdentity><DigitalId>
        <X509Certificate>{es_signer}</X509Certificate>
      </DigitalId></ServiceDigitalIdentity></ServiceDigitalIdentities>
      <TSLLocation>{es_url}</TSLLocation>
      <AdditionalInformation><OtherInformation><SchemeTerritory>ES</SchemeTerritory></OtherInformation></AdditionalInformation>
    </OtherTSLPointer></PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#,
            es_signer = B64.encode(&anchor3.certificate_der)
        );
        let signed_lotl = sign_tsl_xml(&unsigned_lotl, &anchor3.certificate_der, &key3);

        let unsigned_es = format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>42</TSLSequenceNumber>
    <SchemeTerritory>ES</SchemeTerritory>
    <NextUpdate><dateTime>{future}</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList><TrustServiceProvider>
    <TSPInformation><TSPName><Name xml:lang="es">ES QTSP</Name></TSPName></TSPInformation>
    <TSPServices><TSPService><ServiceInformation>
      <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
      <ServiceName><Name xml:lang="es">ES Qualified CA</Name></ServiceName>
      <ServiceDigitalIdentity><DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId></ServiceDigitalIdentity>
      <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
      <StatusStartingTime>2024-01-01T00:00:00Z</StatusStartingTime>
    </ServiceInformation></TSPService></TSPServices>
  </TrustServiceProvider></TrustServiceProviderList>
</TrustServiceStatusList>"#,
            ca = B64.encode(&es_ca_anchor.certificate_der)
        );
        let signed_es = sign_tsl_xml(&unsigned_es, &anchor3.certificate_der, &key3);

        cache.store(&p1_url, &pivot1).unwrap();
        cache.store(&p2_url, &pivot2).unwrap();
        cache.store(&lotl_url, &signed_lotl).unwrap();
        cache.store(&es_url, &signed_es).unwrap();

        let (lotl_sum, es_sum) = cache
            .load_or_fetch_member_state_via_lotl_with_pivots(
                &lotl_url,
                std::slice::from_ref(&anchor1),
                &[p1_url, p2_url],
                "ES",
                now,
                &TslFetchOptions::default(),
            )
            .await
            .unwrap();
        assert!(lotl_sum.signature_verified);
        assert!(es_sum.signature_verified);
        assert_eq!(es_sum.anchors.len(), 1);
        assert_eq!(
            es_sum.anchors[0].certificate_der,
            es_ca_anchor.certificate_der
        );
    }
}
