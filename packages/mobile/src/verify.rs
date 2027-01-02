//! Pure-Rust (zero OpenSSL) opt-in trust verification, EU LOTL sync, LTV (B-LT / B-LTA)
//! upgrade, and live QWAC probing helpers for Firmica Mobile (Android & iOS).
//!
//! Delegates trust/AIA/OCSP/CRL/LTV orchestration to [`firmica_net::ltv`].
//! Never performs unsolicited network requests: OCSP, CRL, AIA, TSA, LOTL, and QWAC
//! requests execute only when explicitly requested by the user.

use firmica_core::verification::{
    DocumentValidationReport, EtsiValidationPolicy, TrustAnchor, TrustedListSummary, Verification,
};
use firmica_net::{ltv as net_ltv, NetClient, ProxyConfig, QwacFetchError};
use firmica_signing::DigestAlgorithm;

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
    net_ltv::load_trust_anchors_and_tsls(raw).map_err(|_| MobileVerifyError::InvalidAnchors)
}

/// Bounded AIA `caIssuers` intermediate CA fetcher (pure Rust / rustls).
pub async fn fetch_aia_intermediates(
    seed_certs_der: &[Vec<u8>],
    proxy: Option<ProxyConfig>,
) -> Vec<Vec<u8>> {
    let Ok(client) = NetClient::for_proxy(proxy) else {
        return Vec::new();
    };
    client.fetch_aia_intermediates(seed_certs_der).await
}

/// Evaluate trust chain, ETSI validation report, optional AIA intermediate fetch, and
/// optional consent-gated online OCSP/CRL revocation status.
#[allow(clippy::too_many_arguments)]
pub async fn check_document_trust(
    document_bytes: Vec<u8>,
    original_bytes: Option<Vec<u8>>,
    trust_anchors: Vec<TrustAnchor>,
    etsi_policy: EtsiValidationPolicy,
    fetch_online_revocation: bool,
    fetch_aia: bool,
    proxy: Option<ProxyConfig>,
) -> (Verification, DocumentValidationReport) {
    let client = NetClient::for_proxy(proxy).unwrap_or_else(|_| {
        NetClient::shared().expect("default direct NetClient pool initialization")
    });
    client
        .check_document_trust(
            &document_bytes,
            net_ltv::TrustCheckOptions {
                original_bytes: original_bytes.as_deref(),
                trust_anchors: trust_anchors.into(),
                etsi_policy: std::borrow::Cow::Owned(etsi_policy),
                fetch_online_revocation,
                fetch_aia,
                ..Default::default()
            },
        )
        .await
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
    let client = NetClient::for_proxy(proxy).map_err(|_| MobileVerifyError::UpgradeFailed)?;
    client
        .upgrade_document_ltv(
            &document_bytes,
            net_ltv::LtvUpgradeOptions {
                original_bytes: original_bytes.as_deref(),
                trust_anchors: trust_anchors.into(),
                fetch_online_revocation,
                tsa_url: tsa_url.as_deref(),
                tsa_digest,
                pdf_password: None,
            },
        )
        .await
        .map_err(|_| MobileVerifyError::UpgradeFailed)
}

/// Generate a cryptographically random non-zero 64-bit RFC 3161 TSA nonce without OpenSSL.
pub fn random_tsa_nonce() -> u64 {
    net_ltv::random_tsa_nonce().unwrap_or(1)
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
    let client = NetClient::for_proxy(proxy.cloned()).map_err(|_| QwacFetchError::Connection)?;
    let probe = client.probe_website_qwac(website_url).await?;
    let mut policy = EtsiValidationPolicy {
        require_revocation_check: require_revocation,
        ..EtsiValidationPolicy::default()
    };
    if let Some(raw_trust) = trust_material {
        if let Ok((anchors, tsls)) = load_trust_anchors_and_tsls(raw_trust) {
            policy.trust_anchors = anchors.into();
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
