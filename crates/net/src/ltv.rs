//! Async, SSRF-hardened online trust validation (AIA `caIssuers`, OCSP/CRL, eIDAS TSL)
//! and LTV (**B-LT** / **B-LTA**) upgrade orchestration bridging `firmica-engine` and
//! `firmica-net`.
//!
//! Never performs unsolicited network requests: online AIA, OCSP, CRL, and TSA
//! exchanges execute only when explicitly enabled by the caller.
//!
//! Prefer reusing a [`NetClient`] (optionally configured with a [`crate::RevocationCache`])
//! via [`NetClient::check_document_trust`] and [`NetClient::upgrade_document_ltv`] for
//! pooled HTTP/2 keep-alive, TLS session resumption, and CRL/AIA deduplication.

use crate::{
    blocking::block_on_safe,
    http::{NetClient, RevocationCache},
    ProxyConfig,
};
use firmica_engine::{
    extract_embedded_certificates_for_verified,
    ltv::{self as engine_ltv, ValidationMaterial},
    validate_verified_document,
    verification::{
        evaluate_signature_trust, verify_at_with_password, DocumentSignature, SignatureFormat,
        TrustVerificationOptions, Verification,
    },
    DocumentValidationReport, EtsiValidationPolicy, Integrity, TrustAnchor, TrustAnchorPool,
    TrustedListSummary,
};
use firmica_signing::DigestAlgorithm;
use firmica_validation::{
    assess_document_signing, build_ocsp_request, build_ocsp_request_sha1, current_time,
    parse_iso8601_time, parse_trusted_list, verify_certificate_chain_with_pool, verify_crl,
    verify_ocsp_response, RevocationStatus, ValidationModel,
};
use secrecy::SecretString;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    sync::{Arc, OnceLock},
    time::SystemTime,
};
use url::Url;

pub use firmica_engine::ltv::{collect_revocation_urls, load_trust_anchors};

const MAX_AIA_CONCURRENCY: usize = 4;
const MAX_REVOCATION_CONCURRENCY: usize = 4;

const DEFAULT_LTV_CACHE_ENTRIES: usize = 64;
const DEFAULT_LTV_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;

static DEFAULT_LTV_CLIENT: OnceLock<NetClient> = OnceLock::new();

fn default_ltv_revocation_cache() -> RevocationCache {
    RevocationCache::new()
        .with_max_entries(DEFAULT_LTV_CACHE_ENTRIES)
        .with_max_total_bytes(DEFAULT_LTV_CACHE_MAX_BYTES)
}

fn resolve_client(proxy: Option<&ProxyConfig>) -> Result<NetClient, OnlineLtvError> {
    if let Some(cfg) = proxy {
        return NetClient::builder()
            .proxy(Some(cfg.clone()))
            .revocation_cache(default_ltv_revocation_cache())
            .build()
            .map_err(|_| OnlineLtvError::NetworkFailed);
    }
    if let Some(client) = DEFAULT_LTV_CLIENT.get() {
        return Ok(client.clone());
    }
    let built = NetClient::builder()
        .revocation_cache(default_ltv_revocation_cache())
        .build()
        .map_err(|_| OnlineLtvError::NetworkFailed)?;
    Ok(DEFAULT_LTV_CLIENT.get_or_init(|| built).clone())
}

/// Failure during consent-gated online trust checking or LTV upgrade.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum OnlineLtvError {
    /// Trust anchor or TSL XML input could not be parsed.
    #[error("invalid trust anchor or Trusted List file")]
    InvalidAnchors,
    /// Document has no valid signature eligible for LTV upgrade.
    #[error("no valid signature eligible for LTV upgrade")]
    NoEligibleSignature,
    /// Format does not support LTV embedding.
    #[error("LTV upgrade is not supported for this signature format")]
    UnsupportedFormat,
    /// Outbound OCSP, CRL, or TSA network request failed.
    #[error("revocation or timestamp network request failed")]
    NetworkFailed,
    /// Embedding LTV validation data or generating a cryptographic nonce failed.
    #[error("failed to embed LTV validation data")]
    EncodingFailed,
    /// Input document or validation material exceeded supported size limits.
    #[error("document or LTV material exceeds size limits")]
    InputTooLarge,
    /// Document profile cannot be upgraded (e.g. encrypted PDF without password or DocMDP `/P 1`).
    #[error("document profile does not permit LTV upgrade")]
    UnsupportedProfile,
}

/// Options controlling online/offline trust evaluation and ETSI EN 319 102-1 document validation.
#[derive(Clone, Debug, Default)]
pub struct TrustCheckOptions<'a> {
    /// Original detached content bytes when validating a detached signature.
    pub original_bytes: Option<&'a [u8]>,
    /// Optional external detached RFC 4998 / RFC 6283 Evidence Records.
    pub external_evidence_records: &'a [&'a [u8]],
    /// Additional trust anchors merged with `etsi_policy.trust_anchors` and acceptable TSLs.
    pub trust_anchors: Vec<TrustAnchor>,
    /// Optional pre-parsed, subject-indexed [`TrustAnchorPool`] shared across requests.
    pub trust_anchor_pool: Option<Arc<TrustAnchorPool>>,
    /// ETSI EN 319 102-1 validation policy (borrowed via [`Cow::Borrowed`] to avoid
    /// cloning loaded EU TSLs across requests, or owned via [`Cow::Owned`]).
    pub etsi_policy: Cow<'a, EtsiValidationPolicy>,
    /// When `true`, fetch OCSP responses (preferred) or CRLs for valid signer and TSA chains.
    pub fetch_online_revocation: bool,
    /// When `true`, follow bounded AIA `caIssuers` pointers to complete intermediate CA chains.
    pub fetch_aia: bool,
    /// Optional user/owner password for encrypted PDF inputs.
    pub pdf_password: Option<SecretString>,
    /// Optional explicit validation reference instant; defaults to `current_time()`.
    pub validation_time: Option<SystemTime>,
}

/// Options controlling B-LT (and optional B-LTA) Long-Term Validation upgrades.
#[derive(Clone, Debug)]
pub struct LtvUpgradeOptions<'a> {
    /// Original detached content bytes when upgrading a detached signature.
    pub original_bytes: Option<&'a [u8]>,
    /// Trust anchors used to build full signer chains for embedding.
    pub trust_anchors: &'a [TrustAnchor],
    /// Optional pre-parsed [`TrustAnchorPool`] reused across calls without re-parsing DER.
    pub trust_anchor_pool: Option<Arc<TrustAnchorPool>>,
    /// When `true`, fetch AIA intermediates and `Good` OCSP/CRL revocation responses before embedding.
    pub fetch_online_revocation: bool,
    /// Optional authorized HTTPS RFC 3161 TSA endpoint to upgrade further to **B-LTA**.
    pub tsa_url: Option<&'a str>,
    /// Hash algorithm for the RFC 3161 `TimeStampReq` message imprint (default: SHA-256).
    pub tsa_digest: DigestAlgorithm,
    /// Optional user/owner password for encrypted PDF inputs.
    pub pdf_password: Option<SecretString>,
}

impl Default for LtvUpgradeOptions<'_> {
    fn default() -> Self {
        Self {
            original_bytes: None,
            trust_anchors: &[],
            trust_anchor_pool: None,
            fetch_online_revocation: false,
            tsa_url: None,
            tsa_digest: DigestAlgorithm::Sha256,
            pdf_password: None,
        }
    }
}

/// Generate a cryptographically random non-zero 64-bit RFC 3161 TSA nonce using
/// the operating system CSPRNG (`getrandom`), with zero OpenSSL dependency.
pub fn random_tsa_nonce() -> Result<u64, OnlineLtvError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|_| OnlineLtvError::EncodingFailed)?;
    let n = u64::from_be_bytes(bytes);
    Ok(if n == 0 { 1 } else { n })
}

/// Load trust anchors AND any full ETSI TS 119 612 [`TrustedListSummary`]
/// (preserving `ServiceHistory` and `Qualifications`) from PEM/DER certificates
/// or an EU eIDAS Trusted List XML file.
pub fn load_trust_anchors_and_tsls(
    raw: &[u8],
) -> Result<(Vec<TrustAnchor>, Vec<TrustedListSummary>), OnlineLtvError> {
    let trimmed = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    if trimmed.starts_with(b"<") {
        let summary = parse_trusted_list(raw).map_err(|_| OnlineLtvError::InvalidAnchors)?;
        if summary.anchors.is_empty() {
            return Err(OnlineLtvError::InvalidAnchors);
        }
        let anchors = summary.anchors.clone();
        return Ok((anchors, vec![summary]));
    }
    let anchors = load_trust_anchors(raw).map_err(|_| OnlineLtvError::InvalidAnchors)?;
    Ok((anchors, Vec::new()))
}

/// Opt-in bounded AIA `caIssuers` intermediate certificate fetcher (max 4 hops,
/// max 16 distinct URLs, SSRF-hardened) using a shared pooled client.
pub async fn fetch_aia_intermediates(
    seed_certs_der: &[Vec<u8>],
    proxy: Option<&ProxyConfig>,
) -> Vec<Vec<u8>> {
    let Ok(client) = resolve_client(proxy) else {
        return Vec::new();
    };
    fetch_aia_intermediates_with_client(&client, seed_certs_der).await
}

pub(crate) async fn fetch_aia_intermediates_with_client(
    client: &NetClient,
    seed_certs_der: &[Vec<u8>],
) -> Vec<Vec<u8>> {
    let now = current_time();
    let mut fetched: Vec<Vec<u8>> = Vec::new();
    let mut known_certs: HashSet<Vec<u8>> = seed_certs_der.iter().cloned().collect();
    let mut queue: Vec<Vec<u8>> = seed_certs_der.to_vec();
    let mut visited_urls: HashSet<String> = HashSet::new();
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_AIA_CONCURRENCY));

    for _depth in 0..4 {
        let mut urls_this_hop = Vec::new();
        for cert_der in &queue {
            let Ok(assessment) = assess_document_signing(cert_der, now) else {
                continue;
            };
            for url_str in assessment.ca_issuer_urls() {
                if visited_urls.len() >= 16 || !visited_urls.insert(url_str.clone()) {
                    continue;
                }
                if let Ok(parsed) = Url::parse(url_str) {
                    if let Ok(url) = client.validate_revocation_for_client(&parsed) {
                        urls_this_hop.push(url);
                    }
                }
            }
        }
        if urls_this_hop.is_empty() {
            break;
        }
        let mut join_set = tokio::task::JoinSet::new();
        for url in urls_this_hop {
            let c = client.clone();
            let s = sem.clone();
            join_set.spawn(async move {
                let _permit = s.acquire_owned().await;
                c.fetch_aia_certificates(&url).await.ok()
            });
        }
        let mut next_queue = Vec::new();
        while let Some(res) = join_set.join_next().await {
            if let Ok(Some(certs)) = res {
                for cert in certs {
                    if known_certs.insert(cert.clone()) {
                        fetched.push(cert.clone());
                        next_queue.push(cert);
                    }
                }
            }
        }
        if next_queue.is_empty() {
            break;
        }
        queue = next_queue;
    }
    fetched
}

/// Fetch and cryptographically verify OCSP responses (preferred) or CRLs for every
/// non-root certificate in `verified_chain_der` (ordered `[leaf, intermediate_1, ..., root]`).
pub async fn fetch_chain_revocations(
    verified_chain_der: &[Vec<u8>],
    now: SystemTime,
    proxy: Option<&ProxyConfig>,
    ocsp_out: &mut Vec<Vec<u8>>,
    crl_out: &mut Vec<Vec<u8>>,
    require_good_only: bool,
) {
    let Ok(client) = resolve_client(proxy) else {
        return;
    };
    fetch_chain_revocations_with_client(
        &client,
        verified_chain_der,
        now,
        ocsp_out,
        crl_out,
        require_good_only,
    )
    .await;
}

pub(crate) async fn fetch_chain_revocations_with_client(
    client: &NetClient,
    verified_chain_der: &[Vec<u8>],
    now: SystemTime,
    ocsp_out: &mut Vec<Vec<u8>>,
    crl_out: &mut Vec<Vec<u8>>,
    require_good_only: bool,
) {
    let pairs: Vec<(Vec<u8>, Vec<u8>)> = verified_chain_der
        .windows(2)
        .map(|pair| (pair[0].clone(), pair[1].clone()))
        .collect();
    fetch_pairs_revocations_concurrent(client, pairs, now, ocsp_out, crl_out, require_good_only)
        .await;
}

type CrlInFlightMap =
    Arc<tokio::sync::Mutex<HashMap<String, Arc<tokio::sync::OnceCell<Option<Arc<[u8]>>>>>>>;

async fn fetch_single_cert_revocation(
    client: &NetClient,
    subject_der: &[u8],
    issuer_der: &[u8],
    now: SystemTime,
    require_good_only: bool,
    crl_in_flight: &CrlInFlightMap,
) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let Ok(assessment) = assess_document_signing(subject_der, now) else {
        return (None, None);
    };
    for url in assessment.ocsp_urls() {
        let Ok(raw_url) = Url::parse(url) else {
            continue;
        };
        let Ok(parsed_url) = client.validate_revocation_for_client(&raw_url) else {
            continue;
        };
        for req in [
            build_ocsp_request_sha1(subject_der, issuer_der).ok(),
            build_ocsp_request(subject_der, issuer_der, DigestAlgorithm::Sha256).ok(),
        ]
        .into_iter()
        .flatten()
        {
            if let Ok(resp) = client.fetch_ocsp(&parsed_url, &req).await {
                let status = verify_ocsp_response(&resp, subject_der, issuer_der, now);
                let accept = if require_good_only {
                    matches!(status, RevocationStatus::Good { .. })
                } else {
                    matches!(
                        status,
                        RevocationStatus::Good { .. }
                            | RevocationStatus::Revoked { .. }
                            | RevocationStatus::OnHold { .. }
                    )
                };
                if accept {
                    return (Some(resp), None);
                }
            }
        }
    }
    for url in assessment.crl_urls() {
        let Ok(raw_url) = Url::parse(url) else {
            continue;
        };
        let Ok(parsed_url) = client.validate_revocation_for_client(&raw_url) else {
            continue;
        };
        let cell = {
            let mut map = crl_in_flight.lock().await;
            map.entry(parsed_url.as_str().to_owned())
                .or_insert_with(|| Arc::new(tokio::sync::OnceCell::new()))
                .clone()
        };
        let crl_opt = cell
            .get_or_init(|| async {
                client
                    .fetch_crl(&parsed_url)
                    .await
                    .ok()
                    .map(Arc::<[u8]>::from)
            })
            .await;
        if let Some(crl) = crl_opt.as_deref() {
            let status = verify_crl(crl, subject_der, issuer_der, now);
            let accept = if require_good_only {
                matches!(status, RevocationStatus::Good { .. })
            } else {
                matches!(
                    status,
                    RevocationStatus::Good { .. } | RevocationStatus::Revoked { .. }
                )
            };
            if accept {
                return (None, Some(crl.to_vec()));
            }
        }
    }
    (None, None)
}

/// Evaluate document trust, ETSI EN 319 102-1 / TS 119 172-4 validation, optional
/// external Evidence Records, and optional consent-gated online AIA + OCSP/CRL fetches
/// in a **single** cryptographic document parse.
pub async fn check_document_trust(
    document_bytes: &[u8],
    options: TrustCheckOptions<'_>,
    proxy: Option<&ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let client = match resolve_client(proxy) {
        Ok(c) => c,
        Err(_) => {
            // Fall back to pure offline evaluation when proxy setup fails, still merging
            // caller anchors/pool and evaluating per-signature trust consistently.
            return check_document_trust_offline(document_bytes, options);
        }
    };
    check_document_trust_with_client(&client, document_bytes, options).await
}

fn check_document_trust_offline(
    document_bytes: &[u8],
    mut options: TrustCheckOptions<'_>,
) -> (Verification, DocumentValidationReport) {
    let now = options.validation_time.unwrap_or_else(current_time);
    let mut base = verify_at_with_password(
        document_bytes,
        options.original_bytes,
        now,
        options.pdf_password.as_ref(),
    );
    merge_caller_anchors_and_pool(&mut options);
    let anchor_pool = options.etsi_policy.effective_anchor_pool_at(now, now);

    let Verification::Signatures(ref mut sigs) = base else {
        let etsi = validate_verified_document(
            base.clone(),
            document_bytes,
            options.original_bytes,
            options.external_evidence_records,
            &options.etsi_policy,
            now,
            options.pdf_password.as_ref(),
        );
        return (base, etsi);
    };

    let mut all_intermediates = extract_embedded_certificates_for_verified(
        sigs,
        document_bytes,
        options.original_bytes,
        options.pdf_password.as_ref(),
    );
    for extra in &options.etsi_policy.extra_certificates_der {
        if !all_intermediates.contains(extra) {
            all_intermediates.push(extra.clone());
        }
    }

    let etsi = validate_verified_document(
        Verification::Signatures(sigs.clone()),
        document_bytes,
        options.original_bytes,
        options.external_evidence_records,
        &options.etsi_policy,
        now,
        options.pdf_password.as_ref(),
    );
    let trust_opts = TrustVerificationOptions {
        trust_anchors: Vec::new(),
        trust_anchor_pool: Some(anchor_pool),
        extra_certificates_der: all_intermediates,
        ocsp_responses_der: options.etsi_policy.extra_ocsps_der.clone(),
        crls_der: options.etsi_policy.extra_crls_der.clone(),
        reference_time: now,
    };
    for sig in sigs.iter_mut() {
        sig.trust = evaluate_signature_trust(sig, &trust_opts);
    }
    (base, etsi)
}

fn merge_caller_anchors_and_pool(options: &mut TrustCheckOptions<'_>) {
    if !options.trust_anchors.is_empty() {
        let policy = options.etsi_policy.to_mut();
        let mut index_by_der: HashMap<Vec<u8>, usize> = policy
            .trust_anchors
            .iter()
            .enumerate()
            .map(|(i, a)| (a.certificate_der.clone(), i))
            .collect();
        for anchor in std::mem::take(&mut options.trust_anchors) {
            if let Some(&idx) = index_by_der.get(&anchor.certificate_der) {
                if policy.trust_anchors[idx].qualified_service_type.is_none()
                    && anchor.qualified_service_type.is_some()
                {
                    policy.trust_anchors[idx].qualified_service_type =
                        anchor.qualified_service_type;
                    if anchor.label.is_some() {
                        policy.trust_anchors[idx].label = anchor.label;
                    }
                } else if policy.trust_anchors[idx].label.is_none() && anchor.label.is_some() {
                    policy.trust_anchors[idx].label = anchor.label;
                }
            } else {
                let idx = policy.trust_anchors.len();
                index_by_der.insert(anchor.certificate_der.clone(), idx);
                policy.trust_anchors.push(anchor);
            }
        }
    }
    if let Some(pool) = options.trust_anchor_pool.take() {
        let policy = options.etsi_policy.to_mut();
        if let Some(existing) = &policy.trust_anchor_pool {
            let mut combined = (**existing).clone();
            combined.extend(pool.anchors());
            policy.trust_anchor_pool = Some(Arc::new(combined));
        } else {
            policy.trust_anchor_pool = Some(pool);
        }
    }
}

async fn fetch_pairs_revocations_concurrent(
    client: &NetClient,
    pairs: Vec<(Vec<u8>, Vec<u8>)>,
    now: SystemTime,
    ocsp_out: &mut Vec<Vec<u8>>,
    crl_out: &mut Vec<Vec<u8>>,
    require_good_only: bool,
) {
    if pairs.is_empty() {
        return;
    }
    let sem = Arc::new(tokio::sync::Semaphore::new(MAX_REVOCATION_CONCURRENCY));
    let crl_in_flight: CrlInFlightMap = Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    // `JoinSet` automatically aborts all in-flight tasks if the caller drops/cancels this future.
    let mut join_set = tokio::task::JoinSet::new();
    for (subject_der, issuer_der) in pairs {
        let c = client.clone();
        let s = sem.clone();
        let inflight = crl_in_flight.clone();
        join_set.spawn(async move {
            let _permit = s.acquire_owned().await;
            fetch_single_cert_revocation(
                &c,
                &subject_der,
                &issuer_der,
                now,
                require_good_only,
                &inflight,
            )
            .await
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Ok((ocsp_opt, crl_opt)) = res {
            if let Some(resp) = ocsp_opt {
                if !ocsp_out.contains(&resp) {
                    ocsp_out.push(resp);
                }
            }
            if let Some(crl) = crl_opt {
                if !crl_out.contains(&crl) {
                    crl_out.push(crl);
                }
            }
        }
    }
}

fn resolve_chain_for_revocation(
    leaf_der: &[u8],
    intermediates: &[Vec<u8>],
    anchor_pool: &TrustAnchorPool,
    primary_time: SystemTime,
    fallback_time: Option<SystemTime>,
    model: ValidationModel,
) -> Vec<Vec<u8>> {
    let chain = verify_certificate_chain_with_pool(
        leaf_der,
        intermediates,
        anchor_pool,
        primary_time,
        model,
    );
    if !chain.verified_chain_der.is_empty() {
        return chain.verified_chain_der;
    }
    if let Some(fb) = fallback_time.filter(|&t| t != primary_time) {
        let chain_fb =
            verify_certificate_chain_with_pool(leaf_der, intermediates, anchor_pool, fb, model);
        if !chain_fb.verified_chain_der.is_empty() {
            return chain_fb.verified_chain_der;
        }
    }
    Vec::new()
}

pub(crate) async fn check_document_trust_with_client(
    client: &NetClient,
    document_bytes: &[u8],
    mut options: TrustCheckOptions<'_>,
) -> (Verification, DocumentValidationReport) {
    let now = options.validation_time.unwrap_or_else(current_time);
    let mut base = verify_at_with_password(
        document_bytes,
        options.original_bytes,
        now,
        options.pdf_password.as_ref(),
    );

    merge_caller_anchors_and_pool(&mut options);
    // Use policy's single-source-of-truth TSL acceptability rules (honoring
    // `require_trusted_list_signature`, `tl_not_expired`, `tl_freshness`, `tl_version`).
    let anchor_pool = options.etsi_policy.effective_anchor_pool_at(now, now);

    let Verification::Signatures(ref mut sigs) = base else {
        let etsi = validate_verified_document(
            base.clone(),
            document_bytes,
            options.original_bytes,
            options.external_evidence_records,
            &options.etsi_policy,
            now,
            options.pdf_password.as_ref(),
        );
        return (base, etsi);
    };

    let mut all_intermediates = extract_embedded_certificates_for_verified(
        sigs,
        document_bytes,
        options.original_bytes,
        options.pdf_password.as_ref(),
    );
    let mut inter_seen: HashSet<Vec<u8>> = all_intermediates.iter().cloned().collect();
    for extra in &options.etsi_policy.extra_certificates_der {
        if inter_seen.insert(extra.clone()) {
            all_intermediates.push(extra.clone());
        }
    }
    if options.fetch_aia {
        let fetched_aia = fetch_aia_intermediates_with_client(client, &all_intermediates).await;
        if !fetched_aia.is_empty() {
            let policy = options.etsi_policy.to_mut();
            for c in fetched_aia {
                if inter_seen.insert(c.clone()) {
                    all_intermediates.push(c.clone());
                }
                if !policy.extra_certificates_der.contains(&c) {
                    policy.extra_certificates_der.push(c);
                }
            }
        }
    }

    let mut ocsp_responses_der = options.etsi_policy.extra_ocsps_der.clone();
    let mut crls_der = options.etsi_policy.extra_crls_der.clone();

    if options.fetch_online_revocation {
        // Deduplicate all (subject, issuer) pairs across all signatures & TSA chains so
        // shared intermediate CAs are fetched concurrently and at most once.
        let mut pair_seen: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();
        let mut pairs_to_fetch: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        for sig in sigs.iter() {
            if sig.check.status != Integrity::Valid {
                continue;
            }
            let gen_time = sig
                .check
                .timestamp
                .as_ref()
                .and_then(|ts| ts.gen_time.as_deref())
                .and_then(parse_iso8601_time);
            let model = options.etsi_policy.validation_model;
            if let Some(leaf_der) = sig.check.certificate_der.as_deref() {
                let chain = resolve_chain_for_revocation(
                    leaf_der,
                    &all_intermediates,
                    &anchor_pool,
                    now,
                    gen_time,
                    model,
                );
                for pair in chain.windows(2) {
                    let key = (pair[0].clone(), pair[1].clone());
                    if pair_seen.insert(key.clone()) {
                        pairs_to_fetch.push(key);
                    }
                }
            }
            if let Some(tsa_der) = sig
                .check
                .timestamp
                .as_ref()
                .and_then(|ts| ts.certificate_der.as_deref())
            {
                let tsa_chain = resolve_chain_for_revocation(
                    tsa_der,
                    &all_intermediates,
                    &anchor_pool,
                    gen_time.unwrap_or(now),
                    Some(now),
                    model,
                );
                for pair in tsa_chain.windows(2) {
                    let key = (pair[0].clone(), pair[1].clone());
                    if pair_seen.insert(key.clone()) {
                        pairs_to_fetch.push(key);
                    }
                }
            }
        }
        let prev_ocsp_len = ocsp_responses_der.len();
        let prev_crl_len = crls_der.len();
        fetch_pairs_revocations_concurrent(
            client,
            pairs_to_fetch,
            now,
            &mut ocsp_responses_der,
            &mut crls_der,
            false,
        )
        .await;
        if ocsp_responses_der.len() > prev_ocsp_len || crls_der.len() > prev_crl_len {
            let policy = options.etsi_policy.to_mut();
            policy.extra_ocsps_der = ocsp_responses_der.clone();
            policy.extra_crls_der = crls_der.clone();
        }
    }

    // Reuse the single already-verified `sigs` slice for both ETSI validation and trust summary.
    let etsi = validate_verified_document(
        Verification::Signatures(sigs.clone()),
        document_bytes,
        options.original_bytes,
        options.external_evidence_records,
        &options.etsi_policy,
        now,
        options.pdf_password.as_ref(),
    );

    let trust_opts = TrustVerificationOptions {
        trust_anchors: Vec::new(),
        trust_anchor_pool: Some(anchor_pool),
        extra_certificates_der: all_intermediates,
        ocsp_responses_der,
        crls_der,
        reference_time: now,
    };
    for sig in sigs.iter_mut() {
        sig.trust = evaluate_signature_trust(sig, &trust_opts);
    }

    (base, etsi)
}

/// Upgrade a signed PAdES, CAdES, XAdES, ASiC-S/E, JAdES, or CB-AdES document to
/// **B-LT** (and **B-LTA** when `options.tsa_url` is set) using a pooled HTTP client.
pub async fn upgrade_document_ltv(
    document_bytes: &[u8],
    options: LtvUpgradeOptions<'_>,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, OnlineLtvError> {
    let client = resolve_client(proxy)?;
    upgrade_document_ltv_with_client(&client, document_bytes, options).await
}

pub(crate) async fn upgrade_document_ltv_with_client(
    client: &NetClient,
    document_bytes: &[u8],
    options: LtvUpgradeOptions<'_>,
) -> Result<Vec<u8>, OnlineLtvError> {
    let now = current_time();
    let base = verify_at_with_password(
        document_bytes,
        options.original_bytes,
        now,
        options.pdf_password.as_ref(),
    );
    let Verification::Signatures(sigs) = base else {
        return Err(OnlineLtvError::NoEligibleSignature);
    };
    let valid_sigs: Vec<&DocumentSignature> = sigs
        .iter()
        .filter(|s| s.check.status == Integrity::Valid)
        .collect();
    if valid_sigs.is_empty() {
        return Err(OnlineLtvError::NoEligibleSignature);
    }
    let format = valid_sigs[0].format;
    if !matches!(
        format,
        SignatureFormat::Pades
            | SignatureFormat::Cades
            | SignatureFormat::Xades
            | SignatureFormat::AsicS
            | SignatureFormat::AsicE
            | SignatureFormat::Jades
            | SignatureFormat::Cbades
    ) {
        return Err(OnlineLtvError::UnsupportedFormat);
    }

    let mut embedded_certs = extract_embedded_certificates_for_verified(
        &sigs,
        document_bytes,
        options.original_bytes,
        options.pdf_password.as_ref(),
    );
    if options.fetch_online_revocation {
        for cert in fetch_aia_intermediates_with_client(client, &embedded_certs).await {
            if !embedded_certs.contains(&cert) {
                embedded_certs.push(cert);
            }
        }
    }
    let mut certificates: Vec<Vec<u8>> = embedded_certs.clone();
    let mut ocsps: Vec<Vec<u8>> = Vec::new();
    let mut crls: Vec<Vec<u8>> = Vec::new();
    let mut owned_pool = None;
    let anchor_pool: &TrustAnchorPool = match options.trust_anchor_pool.as_deref() {
        Some(p) if options.trust_anchors.is_empty() => p,
        Some(p) => {
            let mut merged = p.clone();
            merged.extend(options.trust_anchors.iter().cloned());
            owned_pool.insert(merged)
        }
        None => owned_pool.insert(TrustAnchorPool::from_anchors(options.trust_anchors)),
    };

    let mut pair_seen: HashSet<(Vec<u8>, Vec<u8>)> = HashSet::new();
    let mut pairs_to_fetch: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for sig in &valid_sigs {
        let gen_time = sig
            .check
            .timestamp
            .as_ref()
            .and_then(|ts| ts.gen_time.as_deref())
            .and_then(parse_iso8601_time);
        if let Some(leaf_der) = sig.check.certificate_der.as_deref() {
            if !certificates.iter().any(|c| c.as_slice() == leaf_der) {
                certificates.push(leaf_der.to_vec());
            }
            let chain = resolve_chain_for_revocation(
                leaf_der,
                &embedded_certs,
                anchor_pool,
                now,
                gen_time,
                ValidationModel::Shell,
            );
            for cert in &chain {
                if !certificates.contains(cert) {
                    certificates.push(cert.clone());
                }
            }
            if options.fetch_online_revocation {
                for pair in chain.windows(2) {
                    let key = (pair[0].clone(), pair[1].clone());
                    if pair_seen.insert(key.clone()) {
                        pairs_to_fetch.push(key);
                    }
                }
            }
        }
        // Also collect embedded signature-timestamp TSA chains & revocations so B-LT
        // upgrades satisfy strict `tsa_revocation_level == Fail`.
        if let Some(tsa_der) = sig
            .check
            .timestamp
            .as_ref()
            .and_then(|ts| ts.certificate_der.as_deref())
        {
            if !certificates.iter().any(|c| c.as_slice() == tsa_der) {
                certificates.push(tsa_der.to_vec());
            }
            let tsa_chain = resolve_chain_for_revocation(
                tsa_der,
                &embedded_certs,
                anchor_pool,
                gen_time.unwrap_or(now),
                Some(now),
                ValidationModel::Shell,
            );
            for cert in &tsa_chain {
                if !certificates.contains(cert) {
                    certificates.push(cert.clone());
                }
            }
            if options.fetch_online_revocation {
                for pair in tsa_chain.windows(2) {
                    let key = (pair[0].clone(), pair[1].clone());
                    if pair_seen.insert(key.clone()) {
                        pairs_to_fetch.push(key);
                    }
                }
            }
        }
    }
    if options.fetch_online_revocation {
        fetch_pairs_revocations_concurrent(
            client,
            pairs_to_fetch,
            now,
            &mut ocsps,
            &mut crls,
            true,
        )
        .await;
    }

    let material = ValidationMaterial {
        certificates,
        crls,
        ocsps,
    };
    let mut upgraded = engine_ltv::embed_validation_data_with_pdf_password(
        document_bytes,
        options.original_bytes,
        &material,
        options.pdf_password.as_ref(),
    )
    .map_err(map_engine_ltv_error)?;

    if let Some(url) = options.tsa_url {
        let parsed_tsa = Url::parse(url).map_err(|_| OnlineLtvError::NetworkFailed)?;
        let validated_tsa = client
            .validate_tsa_for_client(&parsed_tsa)
            .map_err(|_| OnlineLtvError::NetworkFailed)?;
        let nonce = random_tsa_nonce()?;
        let pooled_client = client.clone();
        let orig_owned = options.original_bytes.map(ToOwned::to_owned);
        let pdf_password = options.pdf_password;
        let tsa_digest = options.tsa_digest;
        upgraded = tokio::task::spawn_blocking(move || {
            engine_ltv::upgrade_archive_timestamp_with_pdf_password(
                &upgraded,
                orig_owned.as_deref(),
                tsa_digest,
                nonce,
                pdf_password.as_ref(),
                |req_der| {
                    block_on_safe(
                        pooled_client.request_timestamp(&validated_tsa, req_der),
                        || crate::TsaError::Connection,
                    )
                    .map_err(|_| engine_ltv::LtvError::TimestampFailed)
                },
            )
        })
        .await
        .map_err(|_| OnlineLtvError::NetworkFailed)?
        .map_err(map_engine_ltv_error)?;
    }

    Ok(upgraded)
}

fn map_engine_ltv_error(error: engine_ltv::LtvError) -> OnlineLtvError {
    match error {
        engine_ltv::LtvError::InvalidAnchors => OnlineLtvError::InvalidAnchors,
        engine_ltv::LtvError::NoEligibleSignature => OnlineLtvError::NoEligibleSignature,
        engine_ltv::LtvError::UnsupportedFormat => OnlineLtvError::UnsupportedFormat,
        engine_ltv::LtvError::InputTooLarge => OnlineLtvError::InputTooLarge,
        engine_ltv::LtvError::UnsupportedProfile => OnlineLtvError::UnsupportedProfile,
        engine_ltv::LtvError::TimestampFailed => OnlineLtvError::NetworkFailed,
        engine_ltv::LtvError::EncodingFailed | _ => OnlineLtvError::EncodingFailed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_tsa_nonce_is_non_zero_and_varies() {
        let a = random_tsa_nonce().expect("nonce a");
        let b = random_tsa_nonce().expect("nonce b");
        assert_ne!(a, 0);
        assert_ne!(b, 0);
        assert_ne!(a, b);
    }
}
