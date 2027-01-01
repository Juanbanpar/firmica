//! Cloud Signature Consortium (**CSC**) API v2.0.0.2 & ETSI TS 119 432 remote QES
//! signing client with OAuth 2.0 PKCE (`S256`), Pushed Authorization Requests (PAR,
//! RFC 9126), Rich Authorization Requests (RAR, RFC 9396), and **SCAL2** Signature
//! Activation Data (SAD) digest binding.
//!
//! Security invariants:
//! - Mandatory public `https://` endpoints with SSRF IP enforcement ([`validate_csc_base_url`]).
//! - Zero ambient environment proxies; honors explicit [`crate::ProxyConfig`].
//! - HTTP redirects are disabled.
//! - All OAuth2 tokens, PKCE `code_verifier`, PINs, OTPs, and SADs are wrapped in
//!   [`secrecy::SecretString`] and are never formatted in `Debug` or error strings.

mod client;
mod oauth;
pub mod session;
mod signer;
mod types;

pub use client::{validate_csc_base_url, CscClient, MAX_CSC_RESPONSE_BYTES, MAX_CSC_URL_LEN};
pub use oauth::{
    build_authorization_url, build_credential_rar, generate_pkce_pair, CscDocumentDigest,
    CscOAuthConfig, CscOAuthTokenResponse, CscParResponse, CscPkceChallenge,
    CscRarAuthorizationDetail,
};
pub use session::{
    authorize_and_connect_with_browser, clone_secret, connect_with_bearer_token,
    csc_oid_to_signature_algorithms, discover_rssp, parse_oauth_callback_request_line,
    resolve_oauth_config, ActiveCscSession, CscProfileConfig, CscRemoteCredential, CscSessionError,
};
pub use signer::{BlockingCscHashSigner, CscHashSigner, RemoteCscSigningKey};
pub use types::{
    digest_algorithm_to_csc_oid, signature_algorithm_to_csc_oid, CscAuthInfo, CscAuthorizeRequest,
    CscAuthorizeResponse, CscCertInfo, CscCredentialInfoRequest, CscCredentialInfoResponse,
    CscCredentialsListRequest, CscCredentialsListResponse, CscError, CscInfoResponse, CscKeyInfo,
    CscSignDocItem, CscSignDocRequest, CscSignDocResponse, CscSignHashRequest, CscSignHashResponse,
    CscSignatureActivation, CscTimestampRequest, CscTimestampResponse,
};
