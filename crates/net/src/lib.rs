//! SSRF-hardened, explicit-consent HTTP/HTTPS transport for RFC 3161 timestamp
//! authorities (TSA), RFC 6960 OCSP responders, RFC 5280 CRL distribution points,
//! and explicit user-configured HTTP/HTTPS proxies.
//!
//! This crate is an optional pure-Rust (`rustls` + `webpki-roots`) networking
//! companion to the sans-IO `firmica-engine` and `firmica-validation` crates:
//!
//! - `tsa` (feature `tsa`): bounded `https://` RFC 3161 `TimeStampReq` / `TimeStampResp` exchange.
//! - `revocation` (feature `revocation`): bounded `http://` / `https://` RFC 6960 OCSP and RFC 5280 CRL fetching.
//! - `tsl` (feature `tsl`): bounded, XMLDSig-verified ETSI TS 119 612 EU LOTL / Member State TSL downloading
//!   and `NextUpdate`-aware private disk caching.
//! - [`proxy`]: validated explicit HTTP/HTTPS proxy configuration with `no_proxy` bypass
//!   matching and redacted `Debug` output; ambient environment proxies are never consulted.
//! - [`http`]: reusable pooled [`NetClient`] / [`NetClientBuilder`] and optional bounded
//!   in-memory TTL [`RevocationCache`].
//! - [`is_public_ip`]: globally-routable unicast IP predicate used to block SSRF against
//!   loopback, private, link-local, CGNAT, ULA, documentation, and multicast addresses.
//!
//! # Examples
//!
//! ```
//! # #[cfg(all(feature = "tsa", feature = "revocation"))]
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! use firmica_net::{is_public_ip, validate_revocation_url, validate_tsa_url, ProxyConfig};
//!
//! let tsa_url = validate_tsa_url("https://tsa.example.org/tsr")?;
//! let ocsp_url = validate_revocation_url("http://ocsp.example.org/ocsp")?;
//! let proxy = ProxyConfig::new(
//!     "https://alice:secret@proxy.corp.example:8443",
//!     vec![".corp.example".into(), "10.0.0.0/8".into()],
//! )?;
//!
//! assert_eq!(tsa_url.host_str(), Some("tsa.example.org"));
//! assert_eq!(ocsp_url.scheme(), "http");
//! assert!(!proxy.redacted_url().contains("secret"));
//! assert!(proxy.bypasses_host("ca.corp.example"));
//! assert!(proxy.bypasses_host("localhost"));
//! assert!(is_public_ip("1.1.1.1".parse().unwrap()));
//! assert!(!is_public_ip("127.0.0.1".parse().unwrap()));
//! # Ok(())
//! # }
//! # #[cfg(not(all(feature = "tsa", feature = "revocation")))]
//! # fn main() {}
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[allow(dead_code)]
mod blocking;
#[cfg(feature = "csc")]
pub mod csc;
pub mod http;
#[cfg(feature = "lote")]
pub mod lote;
#[cfg(feature = "ltv")]
pub mod ltv;
#[cfg(feature = "oid4vc")]
pub mod oid4vc;
pub mod proxy;
mod public_ip;
#[cfg(feature = "qwac")]
pub mod qwac;
pub mod resolver;
#[cfg(feature = "revocation")]
pub mod revocation;
#[cfg(feature = "status-list")]
pub mod status_list;
#[cfg(feature = "triphase")]
pub mod triphase;
#[cfg(feature = "tsa")]
pub mod tsa;
#[cfg(feature = "tsl")]
pub mod tsl;

#[cfg(test)]
#[path = "../tests/support/tls.rs"]
mod test_tls;

#[cfg(feature = "csc")]
pub use csc::{
    authorize_and_connect_with_browser, build_authorization_url, build_credential_rar,
    connect_with_bearer_token, csc_oid_to_signature_algorithms, digest_algorithm_to_csc_oid,
    discover_rssp, generate_pkce_pair, parse_oauth_callback_request_line, resolve_oauth_config,
    signature_algorithm_to_csc_oid, validate_csc_base_url, ActiveCscSession, BlockingCscHashSigner,
    CscAuthInfo, CscAuthorizeRequest, CscAuthorizeResponse, CscCertInfo, CscClient,
    CscCredentialInfoRequest, CscCredentialInfoResponse, CscCredentialsListRequest,
    CscCredentialsListResponse, CscDocumentDigest, CscError, CscHashSigner, CscInfoResponse,
    CscKeyInfo, CscOAuthConfig, CscOAuthTokenResponse, CscParResponse, CscPkceChallenge,
    CscProfileConfig, CscRarAuthorizationDetail, CscRemoteCredential, CscSessionError,
    CscSignDocItem, CscSignDocRequest, CscSignDocResponse, CscSignHashRequest, CscSignHashResponse,
    CscSignatureActivation, CscTimestampRequest, CscTimestampResponse, RemoteCscSigningKey,
    MAX_CSC_RESPONSE_BYTES, MAX_CSC_URL_LEN,
};
pub use http::{NetClient, NetClientBuilder, NetClientError, RevocationCache};
#[cfg(feature = "lote")]
pub use lote::{
    fetch_lote_bytes, fetch_verified_lote, fetch_verified_lote_blocking, run_lote_validation_job,
    validate_lote_url, LoTEDiskCache, LoTEFetchError, LoTEFetchOptions, LoTEJobItem,
    LoTEValidationJobConfig, LoTEValidationJobSummary, MAX_JOB_POINTERS, MAX_LOTE_DOWNLOAD_BYTES,
    MAX_LOTE_URL_LEN,
};
#[cfg(feature = "ltv")]
pub use ltv::{
    check_document_trust, fetch_aia_intermediates, fetch_chain_revocations,
    load_trust_anchors_and_tsls, random_tsa_nonce, upgrade_document_ltv, LtvUpgradeOptions,
    OnlineLtvError, TrustCheckOptions,
};
#[cfg(feature = "oid4vc")]
pub use oid4vc::{
    fetch_credential_offer, fetch_issuer_metadata, fetch_vp_request_object, post_vp_response,
    request_c_nonce, request_credential, validate_oid4vc_url, Oid4vcClient, Oid4vcNetError,
    VpDirectPostResult, MAX_OID4VC_RESPONSE_BYTES, MAX_OID4VC_URL_LEN,
};
pub use proxy::{ProxyConfig, ProxyError};
pub use public_ip::is_public as is_public_ip;
#[cfg(feature = "qwac")]
pub use qwac::{
    parse_tls_binding_link_header, probe_website_qwac, validate_qwac_url, QwacFetchError,
    QwacWebsiteProbe, MAX_QWAC_BINDING_BYTES, MAX_QWAC_URL_LEN,
};
pub use resolver::PublicIpResolver;
#[cfg(feature = "revocation")]
pub use revocation::{
    build_ocsp_get_url, decode_aia_certificates, fetch_aia_certificates,
    fetch_aia_certificates_blocking, fetch_aia_certificates_blocking_with_proxy,
    fetch_aia_certificates_with_proxy, fetch_crl, fetch_crl_blocking,
    fetch_crl_blocking_with_proxy, fetch_crl_with_proxy, fetch_ocsp, fetch_ocsp_blocking,
    fetch_ocsp_blocking_with_proxy, fetch_ocsp_get, fetch_ocsp_get_blocking,
    fetch_ocsp_get_blocking_with_proxy, fetch_ocsp_get_with_proxy, fetch_ocsp_with_proxy,
    validate_revocation_url, RevocationError, MAX_AIA_CERTIFICATES, MAX_AIA_RESPONSE_BYTES,
    MAX_OCSP_GET_REQUEST_BYTES,
};
#[cfg(feature = "status-list")]
pub use status_list::{
    fetch_status_list_bytes, fetch_verified_status_list, fetch_verified_status_list_blocking,
    validate_status_list_url, StatusListFetchError, MAX_STATUS_LIST_DOWNLOAD_BYTES,
    MAX_STATUS_LIST_URL_LEN,
};
#[cfg(feature = "triphase")]
pub use triphase::{
    encode_cert_chain_b64url, parse_presign_batch_json, parse_triphase_xml,
    serialize_triphase_json, serialize_triphase_xml, validate_triphase_url, BatchDataResult,
    PresignBatch, TriSign, TriphaseBatchClient, TriphaseBatchFormat, TriphaseData, TriphaseError,
    MAX_TRIPHASE_PRESIGN_BYTES, MAX_TRIPHASE_RESPONSE_BYTES, MAX_TRIPHASE_SIGNS,
    MAX_TRIPHASE_URL_LEN,
};
#[cfg(feature = "tsa")]
pub use tsa::{
    request_timestamp, request_timestamp_blocking, request_timestamp_blocking_with_proxy,
    request_timestamp_with_proxy, validate_tsa_url, TsaError,
};
#[cfg(feature = "tsl")]
pub use tsl::{
    discover_lotl_pivot_urls, fetch_member_state_tsl_via_lotl, fetch_tsl_xml,
    fetch_verified_trusted_list, fetch_verified_trusted_list_blocking, resolve_lotl_pivot_chain,
    run_tl_validation_job, validate_tsl_url, LotlJobInfo, TlJobInfo, TlValidationJobConfig,
    TlValidationJobSummary, TslDiskCache, TslFetchError, TslFetchOptions, EU_LOTL_URL,
    MAX_PIVOT_HOPS, MAX_TSL_DOWNLOAD_BYTES, MAX_TSL_URL_LEN,
};
