//! Pure-Rust (zero OpenSSL) opt-in trust verification, EU LOTL sync, LTV (B-LT / B-LTA)
//! upgrade, and live QWAC probing helpers for Firmica Mobile (Android & iOS).
//!
//! Never performs unsolicited network requests: OCSP, CRL, AIA, TSA, LOTL, and QWAC
//! requests execute only when explicitly requested by the user.

use firmica_core::verification::{
    extract_embedded_certificates, parse_trusted_list, validate_document, verify,
    verify_with_trust, DocumentValidationReport, EtsiValidationPolicy, SignatureFormat,
    TrustAnchor, TrustVerificationOptions, TrustedListSummary, Verification,
};
use firmica_engine::ltv::{self as engine_ltv, ValidationMaterial};
use firmica_net::{
    fetch_aia_certificates_with_proxy, fetch_crl_with_proxy, fetch_ocsp_with_proxy,
    probe_website_qwac, request_timestamp_with_proxy, validate_revocation_url, validate_tsa_url,
    ProxyConfig, QwacFetchError,
};
use firmica_signing::{verification::Integrity, DigestAlgorithm};
use firmica_validation::{
    assess_document_signing, build_ocsp_request, build_ocsp_request_sha1, verify_certificate_chain,
    verify_crl, verify_ocsp_response, RevocationStatus,
};
use std::time::SystemTime;

pub use firmica_engine::ltv::load_trust_anchors;

/// Error returned by mobile trust anchor loading or LTV upgrade helpers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MobileVerifyError {
    /// Trust anchor or Trusted List input could not be parsed.
    #[error("invalid trust anchor or Trusted List file")]
    InvalidAnchors,
    /// Document is ineligible or LTV/TSA upgrade failed.
    #[error("LTV upgrade failed")]
    UpgradeFailed,
}

/// Load trust anchors and optional ETSI TS 119 612 `TrustedListSummary` from PEM/DER or XML.
pub fn load_trust_anchors_and_tsls(
    raw: &[u8],
) -> Result<(Vec<TrustAnchor>, Vec<TrustedListSummary>), MobileVerifyError> {
    let trimmed = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    if trimmed.starts_with(b"<") {
        let summary = parse_trusted_list(raw).map_err(|_| MobileVerifyError::InvalidAnchors)?;
        if summary.anchors.is_empty() {
            return Err(MobileVerifyError::InvalidAnchors);
        }
        let anchors = summary.anchors.clone();
        return Ok((anchors, vec![summary]));
    }
    let anchors = load_trust_anchors(raw).map_err(|_| MobileVerifyError::InvalidAnchors)?;
    Ok((anchors, Vec::new()))
}

/// Bounded AIA `caIssuers` intermediate CA fetcher (pure Rust / rustls).
pub async fn fetch_aia_intermediates(
    seed_certs_der: &[Vec<u8>],
    proxy: Option<ProxyConfig>,
) -> Vec<Vec<u8>> {
    let now = SystemTime::now();
    let mut fetched = Vec::new();
    let mut queue = seed_certs_der.to_vec();
    let mut visited = Vec::new();
    for _depth in 0..4 {
        let mut next = Vec::new();
        for cert_der in &queue {
            let Ok(assessment) = assess_document_signing(cert_der, now) else {
                continue;
            };
            for url_str in assessment.ca_issuer_urls() {
                if visited.iter().any(|u| u == url_str) || visited.len() >= 16 {
                    continue;
                }
                visited.push(url_str.clone());
                let Ok(url) = validate_revocation_url(url_str) else {
                    continue;
                };
                if let Ok(certs) = fetch_aia_certificates_with_proxy(&url, proxy.as_ref()).await {
                    for c in certs {
                        if !fetched.contains(&c) && !seed_certs_der.contains(&c) {
                            fetched.push(c.clone());
                            next.push(c);
                        }
                    }
                }
            }
        }
        if next.is_empty() {
            break;
        }
        queue = next;
    }
    fetched
}

/// Evaluate trust chain, ETSI validation report, optional AIA intermediate fetch, and
/// optional consent-gated online OCSP/CRL revocation status.
#[allow(clippy::too_many_arguments)]
pub async fn check_document_trust(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    trust_anchors: Vec<TrustAnchor>,
    mut etsi_policy: EtsiValidationPolicy,
    fetch_online_revocation: bool,
    fetch_aia: bool,
    proxy: Option<ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let now = SystemTime::now();
    let base = verify(&document_bytes, original_bytes.as_deref());
    etsi_policy.validation_time = now;
    etsi_policy.trust_anchors = trust_anchors.clone();
    let mut embedded_certs =
        extract_embedded_certificates(&document_bytes, original_bytes.as_deref());
    if fetch_aia {
        for c in fetch_aia_intermediates(&embedded_certs, proxy.clone()).await {
            if !embedded_certs.contains(&c) {
                embedded_certs.push(c.clone());
            }
            if !etsi_policy.extra_certificates_der.contains(&c) {
                etsi_policy.extra_certificates_der.push(c);
            }
        }
    }
    let Verification::Signatures(ref sigs) = base else {
        let etsi = validate_document(&document_bytes, original_bytes.as_deref(), &etsi_policy);
        return (base, etsi);
    };

    let mut ocsp_responses_der = Vec::new();
    let mut crls_der = Vec::new();
    if fetch_online_revocation {
        for sig in sigs {
            if sig.check.status != Integrity::Valid {
                continue;
            }
            let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
                continue;
            };
            let chain = verify_certificate_chain(leaf_der, &embedded_certs, &trust_anchors, now);
            fetch_chain_revocations(
                &chain.verified_chain_der,
                now,
                proxy.as_ref(),
                &mut ocsp_responses_der,
                &mut crls_der,
                false,
            )
            .await;
        }
    }
    etsi_policy.extra_ocsps_der = ocsp_responses_der.clone();
    etsi_policy.extra_crls_der = crls_der.clone();
    let etsi = validate_document(&document_bytes, original_bytes.as_deref(), &etsi_policy);
    let opts = TrustVerificationOptions {
        trust_anchors,
        extra_certificates_der: embedded_certs,
        ocsp_responses_der,
        crls_der,
        reference_time: now,
    };
    let verification = verify_with_trust(&document_bytes, original_bytes.as_deref(), &opts);
    (verification, etsi)
}

async fn fetch_chain_revocations(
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

/// Pure-Rust B-LT / B-LTA document upgrade on mobile (no OpenSSL).
#[allow(clippy::too_many_arguments)]
pub async fn upgrade_document_ltv(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    trust_anchors: Vec<TrustAnchor>,
    fetch_online_revocation: bool,
    tsa_url: Option<String>,
    tsa_digest: DigestAlgorithm,
    proxy: Option<ProxyConfig>,
) -> Result<Vec<u8>, MobileVerifyError> {
    let now = SystemTime::now();
    let Verification::Signatures(sigs) = verify(&document_bytes, original_bytes.as_deref()) else {
        return Err(MobileVerifyError::UpgradeFailed);
    };
    let valid_sigs: Vec<_> = sigs
        .iter()
        .filter(|s| s.check.status == Integrity::Valid)
        .collect();
    if valid_sigs.is_empty() {
        return Err(MobileVerifyError::UpgradeFailed);
    }
    if !matches!(
        valid_sigs[0].format,
        SignatureFormat::Pades
            | SignatureFormat::Cades
            | SignatureFormat::Xades
            | SignatureFormat::AsicS
            | SignatureFormat::AsicE
            | SignatureFormat::Jades
    ) {
        return Err(MobileVerifyError::UpgradeFailed);
    }

    let mut embedded_certs =
        extract_embedded_certificates(&document_bytes, original_bytes.as_deref());
    if fetch_online_revocation {
        for c in fetch_aia_intermediates(&embedded_certs, proxy.clone()).await {
            if !embedded_certs.contains(&c) {
                embedded_certs.push(c);
            }
        }
    }
    let mut certificates = embedded_certs.clone();
    let mut ocsps = Vec::new();
    let mut crls = Vec::new();
    for sig in &valid_sigs {
        let Some(leaf_der) = sig.check.certificate_der.as_deref() else {
            continue;
        };
        if !certificates.iter().any(|c| c.as_slice() == leaf_der) {
            certificates.push(leaf_der.to_vec());
        }
        let chain = verify_certificate_chain(leaf_der, &embedded_certs, &trust_anchors, now);
        for cert in &chain.verified_chain_der {
            if !certificates.contains(cert) {
                certificates.push(cert.clone());
            }
        }
        if fetch_online_revocation {
            fetch_chain_revocations(
                &chain.verified_chain_der,
                now,
                proxy.as_ref(),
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
    let mut upgraded =
        engine_ltv::embed_validation_data(&document_bytes, original_bytes.as_deref(), &material)
            .map_err(|_| MobileVerifyError::UpgradeFailed)?;

    if let Some(url) = tsa_url.as_deref() {
        let validated_tsa = validate_tsa_url(url).map_err(|_| MobileVerifyError::UpgradeFailed)?;
        let nonce = random_tsa_nonce();
        let proxy_ref = proxy.clone();
        let orig_owned = original_bytes;
        let handle = tokio::runtime::Handle::current();
        upgraded = tokio::task::spawn_blocking(move || {
            engine_ltv::upgrade_archive_timestamp(
                &upgraded,
                orig_owned.as_deref(),
                tsa_digest,
                nonce,
                |req_der| {
                    handle
                        .block_on(request_timestamp_with_proxy(
                            &validated_tsa,
                            req_der,
                            proxy_ref.as_ref(),
                        ))
                        .map_err(|_| engine_ltv::LtvError::TimestampFailed)
                },
            )
        })
        .await
        .map_err(|_| MobileVerifyError::UpgradeFailed)?
        .map_err(|_| MobileVerifyError::UpgradeFailed)?;
    }
    Ok(upgraded)
}

/// Generate a non-zero 64-bit RFC 3161 TSA nonce without OpenSSL.
pub fn random_tsa_nonce() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let mix = nanos ^ (nanos.rotate_left(29)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    mix.max(1)
}

/// Live QWAC probe helper for Mobile `VerificationPage`.
pub async fn probe_qwac(
    website_url: &str,
    trust_material: Option<&[u8]>,
    require_revocation: bool,
    proxy: Option<&ProxyConfig>,
) -> Result<
    (
        firmica_core::verification::QwacValidationReport,
        Option<String>,
    ),
    QwacFetchError,
> {
    let probe = probe_website_qwac(website_url, proxy).await?;
    let mut policy = EtsiValidationPolicy {
        require_revocation_check: require_revocation,
        ..EtsiValidationPolicy::default()
    };
    if let Some(raw_trust) = trust_material {
        if let Ok((anchors, tsls)) = load_trust_anchors_and_tsls(raw_trust) {
            policy.trust_anchors = anchors;
            policy.trusted_lists = tsls;
        }
    }
    let input = firmica_core::verification::QwacValidationInput {
        website_url: Some(probe.website_url),
        tls_cert_chain_der: probe.tls_cert_chain_der,
        tls_binding_jws: probe.tls_binding_jws,
        tls_binding_url: probe.tls_binding_url.clone(),
        ..firmica_core::verification::QwacValidationInput::default()
    };
    let report = firmica_core::verification::validate_qwac(&input, &policy);
    Ok((report, probe.tls_binding_url))
}
