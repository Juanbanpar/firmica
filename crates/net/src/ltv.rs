//! Async, SSRF-hardened online trust validation (AIA `caIssuers`, OCSP/CRL, eIDAS TSL)
//! and LTV (**B-LT** / **B-LTA**) upgrade orchestration bridging `firmica-engine` and
//! `firmica-net`.
//!
//! Never performs unsolicited network requests: online AIA, OCSP, CRL, and TSA
//! exchanges execute only when explicitly enabled by the caller.

use crate::{
    blocking::block_on_safe,
    revocation::{
        fetch_aia_certificates_with_proxy, fetch_crl_with_proxy, fetch_ocsp_with_proxy,
        validate_revocation_url,
    },
    tsa::{request_timestamp_with_proxy, validate_tsa_url},
    ProxyConfig,
};
use firmica_engine::{
    extract_embedded_certificates,
    ltv::{self as engine_ltv, ValidationMaterial},
    validate_document_with_evidence_records,
    verification::{
        verify_at, verify_at_with_password, verify_with_trust, DocumentSignature, SignatureFormat,
        TrustVerificationOptions, Verification,
    },
    DocumentValidationReport, EtsiValidationPolicy, Integrity, TrustAnchor, TrustedListSummary,
};
use firmica_signing::DigestAlgorithm;
use firmica_validation::{
    assess_document_signing, build_ocsp_request, build_ocsp_request_sha1, current_time,
    parse_trusted_list, verify_certificate_chain, verify_crl, verify_ocsp_response,
    RevocationStatus,
};
use secrecy::SecretString;
use std::time::SystemTime;

pub use firmica_engine::ltv::{collect_revocation_urls, load_trust_anchors};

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
/// max 16 distinct URLs, SSRF-hardened).
pub async fn fetch_aia_intermediates(
    seed_certs_der: &[Vec<u8>],
    proxy: Option<&ProxyConfig>,
) -> Vec<Vec<u8>> {
    let now = current_time();
    let mut fetched: Vec<Vec<u8>> = Vec::new();
    let mut queue: Vec<Vec<u8>> = seed_certs_der.to_vec();
    let mut visited_urls: Vec<String> = Vec::new();
    for _depth in 0..4 {
        let mut next_queue = Vec::new();
        for cert_der in &queue {
            let Ok(assessment) = assess_document_signing(cert_der, now) else {
                continue;
            };
            for url_str in assessment.ca_issuer_urls() {
                if visited_urls.iter().any(|u| u == url_str) || visited_urls.len() >= 16 {
                    continue;
                }
                visited_urls.push(url_str.clone());
                let Ok(url) = validate_revocation_url(url_str) else {
                    continue;
                };
                if let Ok(certs) = fetch_aia_certificates_with_proxy(&url, proxy).await {
                    for c in certs {
                        if !fetched.contains(&c) && !seed_certs_der.contains(&c) {
                            fetched.push(c.clone());
                            next_queue.push(c);
                        }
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
///
/// When `require_good_only` is `true` (used during LTV embedding), only `Good`
/// revocation responses are collected; otherwise both `Good` and `Revoked` responses
/// are retained for validation reporting.
pub async fn fetch_chain_revocations(
    verified_chain_der: &[Vec<u8>],
    now: SystemTime,
    proxy: Option<&ProxyConfig>,
    ocsp_out: &mut Vec<Vec<u8>>,
    crl_out: &mut Vec<Vec<u8>>,
    require_good_only: bool,
) {
    for pair in verified_chain_der.windows(2) {
        let subject_der = &pair[0];
        let issuer_der = &pair[1];
        let Ok(assessment) = assess_document_signing(subject_der, now) else {
            continue;
        };
        let mut fetched_ocsp = false;
        for url in assessment.ocsp_urls() {
            let Ok(parsed_url) = validate_revocation_url(url) else {
                continue;
            };
            for req in [
                build_ocsp_request_sha1(subject_der, issuer_der).ok(),
                build_ocsp_request(subject_der, issuer_der, DigestAlgorithm::Sha256).ok(),
            ]
            .into_iter()
            .flatten()
            {
                if let Ok(resp) = fetch_ocsp_with_proxy(&parsed_url, &req, proxy).await {
                    let status = verify_ocsp_response(&resp, subject_der, issuer_der, now);
                    let accept = if require_good_only {
                        matches!(status, RevocationStatus::Good { .. })
                    } else {
                        matches!(
                            status,
                            RevocationStatus::Good { .. } | RevocationStatus::Revoked { .. }
                        )
                    };
                    if accept {
                        if !ocsp_out.contains(&resp) {
                            ocsp_out.push(resp);
                        }
                        fetched_ocsp = true;
                        break;
                    }
                }
            }
            if fetched_ocsp {
                break;
            }
        }
        if !fetched_ocsp {
            for url in assessment.crl_urls() {
                let Ok(parsed_url) = validate_revocation_url(url) else {
                    continue;
                };
                if let Ok(crl) = fetch_crl_with_proxy(&parsed_url, proxy).await {
                    let status = verify_crl(&crl, subject_der, issuer_der, now);
                    let accept = if require_good_only {
                        matches!(status, RevocationStatus::Good { .. })
                    } else {
                        matches!(
                            status,
                            RevocationStatus::Good { .. } | RevocationStatus::Revoked { .. }
                        )
                    };
                    if accept {
                        if !crl_out.contains(&crl) {
                            crl_out.push(crl);
                        }
                        break;
                    }
                }
            }
        }
    }
}

/// Run trust-chain, ETSI EN 319 102-1 / TS 119 172-4 validation, eIDAS TSL
/// qualification, optional external Evidence Records, and optional consent-gated online
/// OCSP/CRL + AIA fetches on `document_bytes` under an explicit [`EtsiValidationPolicy`].
///
/// Feeds AIA-fetched intermediate certificates consistently into both `verify_with_trust`
/// and `EtsiValidationPolicy`, and fetches revocation evidence for both signer chains
/// and embedded signature-timestamp TSA chains when `fetch_online_revocation` is `true`.
#[allow(clippy::too_many_arguments)]
pub async fn check_document_trust_with_policy_and_er(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    external_evidence_records: &[&[u8]],
    trust_anchors: Vec<TrustAnchor>,
    mut etsi_policy: EtsiValidationPolicy,
    fetch_online_revocation: bool,
    fetch_aia: bool,
    proxy: Option<&ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let now = current_time();
    let base = verify_at(document_bytes, original_bytes, now);
    // Merge caller-supplied trust anchors without clobbering anchors already in `etsi_policy`.
    for anchor in &trust_anchors {
        if !etsi_policy
            .trust_anchors
            .iter()
            .any(|existing| existing.certificate_der == anchor.certificate_der)
        {
            etsi_policy.trust_anchors.push(anchor.clone());
        }
    }
    let mut effective_anchors = etsi_policy.trust_anchors.clone();
    for tsl in &etsi_policy.trusted_lists {
        for anchor in tsl.anchors_at(now) {
            if !effective_anchors
                .iter()
                .any(|existing| existing.certificate_der == anchor.certificate_der)
            {
                effective_anchors.push(anchor);
            }
        }
    }

    let mut all_intermediates = extract_embedded_certificates(document_bytes, original_bytes);
    for extra in &etsi_policy.extra_certificates_der {
        if !all_intermediates.contains(extra) {
            all_intermediates.push(extra.clone());
        }
    }
    if fetch_aia {
        for c in fetch_aia_intermediates(&all_intermediates, proxy).await {
            if !all_intermediates.contains(&c) {
                all_intermediates.push(c.clone());
            }
            if !etsi_policy.extra_certificates_der.contains(&c) {
                etsi_policy.extra_certificates_der.push(c);
            }
        }
    }

    let Verification::Signatures(ref sigs) = base else {
        let etsi = validate_document_with_evidence_records(
            document_bytes,
            original_bytes,
            external_evidence_records,
            &etsi_policy,
        );
        return (base, etsi);
    };

    let mut ocsp_responses_der = etsi_policy.extra_ocsps_der.clone();
    let mut crls_der = etsi_policy.extra_crls_der.clone();

    if fetch_online_revocation {
        for sig in sigs {
            if sig.check.status != Integrity::Valid {
                continue;
            }
            let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
                continue;
            };
            let chain =
                verify_certificate_chain(leaf_der, &all_intermediates, &effective_anchors, now);
            fetch_chain_revocations(
                &chain.verified_chain_der,
                now,
                proxy,
                &mut ocsp_responses_der,
                &mut crls_der,
                false,
            )
            .await;
            if let Some(tsa_der) = sig
                .check
                .timestamp
                .as_ref()
                .and_then(|ts| ts.certificate_der.as_deref())
            {
                let tsa_chain =
                    verify_certificate_chain(tsa_der, &all_intermediates, &effective_anchors, now);
                fetch_chain_revocations(
                    &tsa_chain.verified_chain_der,
                    now,
                    proxy,
                    &mut ocsp_responses_der,
                    &mut crls_der,
                    false,
                )
                .await;
            }
        }
    }

    etsi_policy.extra_ocsps_der = ocsp_responses_der.clone();
    etsi_policy.extra_crls_der = crls_der.clone();
    let etsi = validate_document_with_evidence_records(
        document_bytes,
        original_bytes,
        external_evidence_records,
        &etsi_policy,
    );

    let opts = TrustVerificationOptions {
        trust_anchors: effective_anchors,
        extra_certificates_der: all_intermediates,
        ocsp_responses_der,
        crls_der,
        reference_time: now,
    };
    let verification = verify_with_trust(document_bytes, original_bytes, &opts);
    (verification, etsi)
}

/// Convenience wrapper around [`check_document_trust_with_policy_and_er`] without
/// external Evidence Records.
#[allow(clippy::too_many_arguments)]
pub async fn check_document_trust_with_policy(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    trust_anchors: Vec<TrustAnchor>,
    etsi_policy: EtsiValidationPolicy,
    fetch_online_revocation: bool,
    fetch_aia: bool,
    proxy: Option<&ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    check_document_trust_with_policy_and_er(
        document_bytes,
        original_bytes,
        &[],
        trust_anchors,
        etsi_policy,
        fetch_online_revocation,
        fetch_aia,
        proxy,
    )
    .await
}

/// Convenience wrapper using the default [`EtsiValidationPolicy`] with supplied
/// trust anchors and Trusted Lists.
pub async fn check_document_trust_with_etsi(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    trust_anchors: Vec<TrustAnchor>,
    trusted_lists: Vec<TrustedListSummary>,
    fetch_online_revocation: bool,
    proxy: Option<&ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let base_policy = EtsiValidationPolicy {
        trust_anchors: trust_anchors.clone(),
        trusted_lists,
        ..EtsiValidationPolicy::default()
    };
    check_document_trust_with_policy(
        document_bytes,
        original_bytes,
        trust_anchors,
        base_policy,
        fetch_online_revocation,
        false,
        proxy,
    )
    .await
}

/// Upgrade a signed PAdES, CAdES, XAdES, ASiC-S/E, JAdES, or CB-AdES document to
/// **B-LT** (and **B-LTA** when an authorized HTTPS `tsa_url` is supplied) by
/// embedding certificates, optional consent-gated OCSP/CRL responses, and an
/// optional archive/document RFC 3161 timestamp.
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_document_ltv(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    trust_anchors: &[TrustAnchor],
    fetch_online_revocation: bool,
    tsa_url: Option<&str>,
    tsa_digest: DigestAlgorithm,
    proxy: Option<&ProxyConfig>,
) -> Result<Vec<u8>, OnlineLtvError> {
    upgrade_document_ltv_with_pdf_password(
        document_bytes,
        original_bytes,
        trust_anchors,
        fetch_online_revocation,
        tsa_url,
        tsa_digest,
        proxy,
        None,
    )
    .await
}

/// Password-aware variant of [`upgrade_document_ltv`] supporting encrypted PDFs.
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_document_ltv_with_pdf_password(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    trust_anchors: &[TrustAnchor],
    fetch_online_revocation: bool,
    tsa_url: Option<&str>,
    tsa_digest: DigestAlgorithm,
    proxy: Option<&ProxyConfig>,
    pdf_password: Option<SecretString>,
) -> Result<Vec<u8>, OnlineLtvError> {
    let now = current_time();
    let base = verify_at_with_password(document_bytes, original_bytes, now, pdf_password.as_ref());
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

    let mut embedded_certs = extract_embedded_certificates(document_bytes, original_bytes);
    if fetch_online_revocation {
        for cert in fetch_aia_intermediates(&embedded_certs, proxy).await {
            if !embedded_certs.contains(&cert) {
                embedded_certs.push(cert);
            }
        }
    }
    let mut certificates: Vec<Vec<u8>> = embedded_certs.clone();
    let mut ocsps: Vec<Vec<u8>> = Vec::new();
    let mut crls: Vec<Vec<u8>> = Vec::new();

    for sig in &valid_sigs {
        let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
            continue;
        };
        if !certificates.iter().any(|c| c.as_slice() == leaf_der) {
            certificates.push(leaf_der.to_vec());
        }
        let chain = verify_certificate_chain(leaf_der, &embedded_certs, trust_anchors, now);
        for cert in &chain.verified_chain_der {
            if !certificates.contains(cert) {
                certificates.push(cert.clone());
            }
        }
        if fetch_online_revocation {
            fetch_chain_revocations(
                &chain.verified_chain_der,
                now,
                proxy,
                &mut ocsps,
                &mut crls,
                true,
            )
            .await;
        }
    }

    let material = ValidationMaterial {
        certificates,
        crls,
        ocsps,
    };
    let mut upgraded = engine_ltv::embed_validation_data_with_pdf_password(
        document_bytes,
        original_bytes,
        &material,
        pdf_password.as_ref(),
    )
    .map_err(map_engine_ltv_error)?;

    if let Some(url) = tsa_url {
        let validated_tsa = validate_tsa_url(url).map_err(|_| OnlineLtvError::NetworkFailed)?;
        let nonce = random_tsa_nonce()?;
        let proxy_owned = proxy.cloned();
        let orig_owned = original_bytes.map(ToOwned::to_owned);
        upgraded = tokio::task::spawn_blocking(move || {
            engine_ltv::upgrade_archive_timestamp_with_pdf_password(
                &upgraded,
                orig_owned.as_deref(),
                tsa_digest,
                nonce,
                pdf_password.as_ref(),
                |req_der| {
                    block_on_safe(
                        request_timestamp_with_proxy(&validated_tsa, req_der, proxy_owned.as_ref()),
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
