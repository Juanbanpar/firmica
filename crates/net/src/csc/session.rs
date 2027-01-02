//! Pure-Rust CSC API v2.0.0.2 remote QES session state, browser-callback-agnostic
//! loopback OAuth 2.0 PKCE (`S256`) + PAR authorization, and credential discovery.
//!
//! Security invariants:
//! - Access tokens, PKCE verifiers, PINs, OTPs, and SCAL2 SADs live strictly in memory
//!   wrapped in [`secrecy::SecretString`] and are never logged or persisted.
//! - The loopback OAuth 2.0 callback binds strictly to `127.0.0.1`, verifies exact CSRF
//!   `state` equality in constant time, serves a single callback within a bounded timeout,
//!   and rejects malformed or oversized HTTP requests.
//! - All outbound QTSP requests use [`CscClient`] with public `https://` SSRF enforcement
//!   and explicit [`ProxyConfig`] support.

use crate::{
    csc::{
        build_authorization_url, generate_pkce_pair, validate_csc_base_url, CscClient,
        CscCredentialInfoRequest, CscCredentialInfoResponse, CscCredentialsListRequest, CscError,
        CscInfoResponse, CscOAuthConfig, CscOAuthTokenResponse,
    },
    proxy::ProxyConfig,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use der::{asn1::ObjectIdentifier, Decode};
use firmica_signing::SignatureAlgorithm;
use firmica_validation::assess_document_signing;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use std::{
    fmt,
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use x509_cert::Certificate;

const MAX_CALLBACK_REQUEST_BYTES: usize = 8 * 1024;
const OAUTH_CALLBACK_TIMEOUT: Duration = Duration::from_secs(180);

const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_SECP384R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_SECP521R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
const OID_ML_DSA_44: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.17");
const OID_ML_DSA_65: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.18");
const OID_ML_DSA_87: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19");

/// Non-secret CSC API v2.0.0.2 remote QES provider profile parameters required to
/// run an OAuth 2.0 loopback session or connect with a bearer token.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CscProfileConfig {
    /// Stable profile identifier.
    pub id: String,
    /// Human-readable provider display name.
    pub name: String,
    /// Validated public `https://` CSC API v2 base URL.
    pub base_url: String,
    /// Registered OAuth 2.0 `client_id`.
    pub client_id: String,
    /// Optional explicit OAuth 2.0 authorization endpoint (`https://...`).
    pub oauth_authorize_url: Option<String>,
    /// Optional explicit OAuth 2.0 token endpoint (`https://...`).
    pub oauth_token_url: Option<String>,
    /// Optional explicit RFC 9126 PAR endpoint (`https://...`).
    pub oauth_par_url: Option<String>,
    /// Requested OAuth 2.0 scope (e.g. `"service"`).
    pub scope: String,
    /// Optional fixed loopback TCP port for `http://127.0.0.1:<port>/callback`.
    pub redirect_port: Option<u16>,
}

/// One remote QES / AdES credential discovered from an authenticated CSC API v2 RSSP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CscRemoteCredential {
    /// Owning profile identifier.
    pub profile_id: String,
    /// Owning profile display name.
    pub profile_name: String,
    /// Validated public `https://` base URL of the RSSP.
    pub base_url: String,
    /// CSC `credentialID` string.
    pub credential_id: String,
    /// Optional human-readable credential description returned by the RSSP.
    pub description: Option<String>,
    /// DER-encoded leaf X.509 certificate.
    pub certificate_der: Vec<u8>,
    /// Additional DER-encoded CA chain certificates returned by the RSSP.
    pub additional_certificates_der: Vec<Vec<u8>>,
    /// Firmica [`SignatureAlgorithm`]s mapped from the credential's advertised CSC OIDs.
    pub algorithms: Vec<SignatureAlgorithm>,
    /// Signature Activation Level (`"1"` or `"2"`).
    pub scal: Option<String>,
    /// Authorization mode (`"explicit"`, `"oauth2code"`, `"implicit"`).
    pub auth_mode: Option<String>,
    /// Optional explicit authorization expression (e.g. `"PIN"`, `"PIN AND OTP"`).
    pub auth_expression: Option<String>,
    /// Subject display name extracted from the leaf X.509 certificate or RSSP metadata.
    pub subject_display: String,
    /// Issuer display name extracted from the leaf X.509 certificate or RSSP metadata.
    pub issuer_display: String,
    /// SHA-256 fingerprint of the leaf X.509 certificate.
    pub fingerprint: [u8; 32],
}

impl CscRemoteCredential {
    /// Whether this credential advertises explicit PIN/OTP authorization via
    /// `/csc/v2/credentials/authorize`.
    pub fn requires_explicit_auth(&self) -> bool {
        self.auth_mode
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("explicit"))
    }

    /// Whether the credential's authorization expression mentions a PIN.
    pub fn expects_pin(&self) -> bool {
        if !self.requires_explicit_auth() {
            return false;
        }
        self.auth_expression
            .as_deref()
            .is_none_or(|expr| expr.to_ascii_uppercase().contains("PIN"))
    }

    /// Whether the credential's authorization expression mentions an OTP.
    pub fn expects_otp(&self) -> bool {
        if !self.requires_explicit_auth() {
            return false;
        }
        self.auth_expression
            .as_deref()
            .is_some_and(|expr| expr.to_ascii_uppercase().contains("OTP"))
    }
}

/// Active, strictly in-memory authenticated session with one CSC API v2 RSSP.
/// `Debug` redacts the bearer access token.
#[derive(Clone)]
pub struct ActiveCscSession {
    /// Owning profile identifier.
    pub profile_id: String,
    /// Owning profile display name.
    pub profile_name: String,
    /// Validated public `https://` base URL.
    pub base_url: String,
    /// RSSP discovery metadata from `/csc/v2/info`.
    pub info: CscInfoResponse,
    /// Short-lived OAuth 2.0 bearer access token (redacted, never persisted).
    pub access_token: SecretString,
    /// Discovered remote signing credentials.
    pub credentials: Vec<CscRemoteCredential>,
}

impl fmt::Debug for ActiveCscSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveCscSession")
            .field("profile_id", &self.profile_id)
            .field("profile_name", &self.profile_name)
            .field("base_url", &self.base_url)
            .field("access_token", &"[REDACTED]")
            .field("credential_count", &self.credentials.len())
            .finish()
    }
}

/// Errors from CSC API v2 OAuth 2.0 authorization or session discovery.
#[non_exhaustive]
#[derive(Debug, Clone, Eq, PartialEq, thiserror::Error)]
pub enum CscSessionError {
    /// Underlying CSC HTTPS client or SSRF validation error.
    #[error("{0}")]
    Client(#[from] CscError),
    /// Could not bind the local `127.0.0.1` loopback callback socket or obtain CSPRNG entropy.
    #[error("could not start loopback OAuth2 callback listener")]
    LoopbackBind,
    /// Caller's browser-launch callback failed to open the authorization URL.
    #[error("could not open system browser for QTSP authorization")]
    BrowserLaunch,
    /// OAuth 2.0 callback timed out before receiving an authorization code.
    #[error("OAuth2 authorization timed out waiting for browser callback")]
    CallbackTimeout,
    /// OAuth 2.0 callback returned an error, missing code, or mismatched CSRF `state`.
    #[error("OAuth2 callback rejected or failed CSRF state verification")]
    CallbackRejected,
    /// No valid X.509 signing credentials were returned by the RSSP.
    #[error("no eligible remote credentials returned by the RSSP")]
    NoCredentials,
}

/// Query `POST /csc/v2/info` on a validated public `https://` RSSP base URL.
pub async fn discover_rssp(
    base_url: &str,
    proxy: Option<ProxyConfig>,
) -> Result<CscInfoResponse, CscSessionError> {
    let client = CscClient::new(base_url, proxy)?;
    Ok(client.info().await?)
}

/// Resolve OAuth 2.0 endpoints for `profile` using explicit profile overrides or `/csc/v2/info`.
pub fn resolve_oauth_config(
    profile: &CscProfileConfig,
    info: &CscInfoResponse,
    redirect_uri: String,
) -> Result<CscOAuthConfig, CscError> {
    let oauth_base = info
        .oauth2
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(profile.base_url.as_str())
        .trim_end_matches('/');

    let authorization_endpoint = match profile.oauth_authorize_url.as_deref() {
        Some(custom) => {
            validate_csc_base_url(custom)?;
            custom.to_owned()
        }
        None => {
            let derived = format!("{oauth_base}/oauth2/authorize");
            validate_csc_base_url(&derived)?;
            derived
        }
    };
    let token_endpoint = match profile.oauth_token_url.as_deref() {
        Some(custom) => {
            validate_csc_base_url(custom)?;
            custom.to_owned()
        }
        None => {
            let derived = format!("{oauth_base}/oauth2/token");
            validate_csc_base_url(&derived)?;
            derived
        }
    };
    let par_endpoint = match profile.oauth_par_url.as_deref() {
        Some(custom) => {
            validate_csc_base_url(custom)?;
            Some(custom.to_owned())
        }
        None => None,
    };

    Ok(CscOAuthConfig {
        client_id: profile.client_id.clone(),
        redirect_uri,
        authorization_endpoint,
        token_endpoint,
        par_endpoint,
        scope: profile.scope.clone(),
    })
}

/// Perform interactive OAuth 2.0 Authorization Code + PKCE (`S256`) (+ optional RFC 9126 PAR)
/// via an ephemeral or configured `127.0.0.1` loopback listener, invoking `open_browser`
/// with the validated `https://` authorization URL, then loading remote signing credentials.
pub async fn authorize_and_connect_with_browser<F>(
    profile: &CscProfileConfig,
    proxy: Option<ProxyConfig>,
    spanish: bool,
    open_browser: F,
) -> Result<ActiveCscSession, CscSessionError>
where
    F: FnOnce(&str) -> Result<(), CscSessionError>,
{
    let client = CscClient::new(&profile.base_url, proxy.clone())?;
    let info = client.info().await?;

    let bind_port = profile.redirect_port.unwrap_or(0);
    let listener = TcpListener::bind(("127.0.0.1", bind_port))
        .await
        .map_err(|_| CscSessionError::LoopbackBind)?;
    let local_port = listener
        .local_addr()
        .map_err(|_| CscSessionError::LoopbackBind)?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{local_port}/callback");
    let oauth = resolve_oauth_config(profile, &info, redirect_uri)?;

    let mut pkce_seed = [0u8; 32];
    getrandom::fill(&mut pkce_seed).map_err(|_| CscSessionError::LoopbackBind)?;
    let pkce = generate_pkce_pair(pkce_seed);

    let mut state_bytes = [0u8; 24];
    getrandom::fill(&mut state_bytes).map_err(|_| CscSessionError::LoopbackBind)?;
    let expected_state = B64_URL.encode(state_bytes);

    let par_request_uri = if oauth.par_endpoint.is_some() {
        let par = client
            .push_authorization_request(&oauth, &expected_state, &pkce, None)
            .await?;
        Some(par.request_uri)
    } else {
        None
    };

    let auth_url = build_authorization_url(
        &oauth,
        &expected_state,
        &pkce,
        None,
        par_request_uri.as_deref(),
    )?;

    validate_csc_base_url(auth_url.as_str())?;
    open_browser(auth_url.as_str())?;

    let code = await_loopback_code(listener, &expected_state, spanish).await?;
    let token: CscOAuthTokenResponse = client
        .exchange_authorization_code(&oauth, &code, &pkce)
        .await?;

    connect_with_bearer_token_and_client(client, profile, info, token.access_token).await
}

/// Connect to an RSSP using an already-obtained bearer access token and discover all
/// available remote signing credentials.
pub async fn connect_with_bearer_token(
    profile: &CscProfileConfig,
    info: CscInfoResponse,
    access_token: SecretString,
    proxy: Option<ProxyConfig>,
) -> Result<ActiveCscSession, CscSessionError> {
    let client = CscClient::new(&profile.base_url, proxy)?;
    connect_with_bearer_token_and_client(client, profile, info, access_token).await
}

async fn connect_with_bearer_token_and_client(
    client: CscClient,
    profile: &CscProfileConfig,
    info: CscInfoResponse,
    access_token: SecretString,
) -> Result<ActiveCscSession, CscSessionError> {
    let list = client
        .credentials_list(
            &access_token,
            &CscCredentialsListRequest {
                user_id: None,
                certificates: Some("chain".to_owned()),
                only_valid: Some(true),
            },
        )
        .await?;

    let mut credentials = Vec::new();
    if !list.credential_infos.is_empty() {
        for (idx, ci) in list.credential_infos.into_iter().enumerate() {
            let fallback_id = list.credential_ids.get(idx).cloned();
            if let Some(cred) = parse_remote_credential(profile, fallback_id, ci) {
                credentials.push(cred);
            }
        }
    } else {
        for cred_id in list.credential_ids.into_iter().take(32) {
            let ci = client
                .credential_info(
                    &access_token,
                    &CscCredentialInfoRequest {
                        credential_id: cred_id.clone(),
                        certificates: Some("chain".to_owned()),
                        cert_info: Some(true),
                        auth_info: Some(true),
                    },
                )
                .await?;
            if let Some(cred) = parse_remote_credential(profile, Some(cred_id), ci) {
                credentials.push(cred);
            }
        }
    }

    if credentials.is_empty() {
        return Err(CscSessionError::NoCredentials);
    }

    Ok(ActiveCscSession {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        base_url: profile.base_url.clone(),
        info,
        access_token,
        credentials,
    })
}

fn parse_remote_credential(
    profile: &CscProfileConfig,
    fallback_id: Option<String>,
    ci: CscCredentialInfoResponse,
) -> Option<CscRemoteCredential> {
    let credential_id = ci.credential_id.or(fallback_id)?;
    let (certificate_der, additional_certificates_der) = ci.cert.decode_certificates_der().ok()?;
    let fingerprint: [u8; 32] = Sha256::digest(&certificate_der).into();
    let assessment = assess_document_signing(&certificate_der, SystemTime::now()).ok();

    let subject_display = assessment
        .as_ref()
        .and_then(|a| {
            a.subject_name()
                .filter(|s| !s.is_empty())
                .or_else(|| (!a.subject().is_empty()).then_some(a.subject()))
        })
        .map(ToOwned::to_owned)
        .or_else(|| ci.cert.subject_dn.clone())
        .or_else(|| ci.description.clone())
        .unwrap_or_else(|| credential_id.clone());

    let issuer_display = assessment
        .as_ref()
        .and_then(|a| {
            a.issuer_name()
                .filter(|s| !s.is_empty())
                .or_else(|| (!a.issuer().is_empty()).then_some(a.issuer()))
        })
        .map(ToOwned::to_owned)
        .or_else(|| ci.cert.issuer_dn.clone())
        .unwrap_or_default();

    let mut algorithms = Vec::new();
    for oid in &ci.key.algo {
        for alg in csc_oid_to_signature_algorithms(oid) {
            if !algorithms.contains(&alg) {
                algorithms.push(alg);
            }
        }
    }
    if algorithms.is_empty() {
        algorithms = infer_algorithms_from_cert(&certificate_der);
    }

    let (auth_mode, auth_expression) = match ci.auth {
        Some(auth) => (
            (!auth.mode.trim().is_empty()).then_some(auth.mode),
            auth.expression,
        ),
        None => (None, None),
    };

    Some(CscRemoteCredential {
        profile_id: profile.id.clone(),
        profile_name: profile.name.clone(),
        base_url: profile.base_url.clone(),
        credential_id,
        description: ci.description,
        certificate_der,
        additional_certificates_der,
        algorithms,
        scal: ci.scal,
        auth_mode,
        auth_expression,
        subject_display,
        issuer_display,
        fingerprint,
    })
}

/// Map a CSC API v2 `key.algo` OID string to supported Firmica [`SignatureAlgorithm`]s.
pub fn csc_oid_to_signature_algorithms(oid: &str) -> Vec<SignatureAlgorithm> {
    match oid.trim() {
        "1.2.840.113549.1.1.11" => vec![SignatureAlgorithm::RsaPkcs1v15Sha256],
        "1.2.840.113549.1.1.12" => vec![SignatureAlgorithm::RsaPkcs1v15Sha384],
        "1.2.840.113549.1.1.13" => vec![SignatureAlgorithm::RsaPkcs1v15Sha512],
        "1.2.840.113549.1.1.10" => vec![
            SignatureAlgorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPssSha384,
            SignatureAlgorithm::RsaPssSha512,
        ],
        "1.2.840.113549.1.1.1" => vec![
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SignatureAlgorithm::RsaPkcs1v15Sha384,
            SignatureAlgorithm::RsaPkcs1v15Sha512,
            SignatureAlgorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPssSha384,
            SignatureAlgorithm::RsaPssSha512,
        ],
        "1.2.840.10045.4.3.2" => vec![SignatureAlgorithm::EcdsaP256Sha256],
        "1.2.840.10045.4.3.3" => vec![SignatureAlgorithm::EcdsaP384Sha384],
        "1.2.840.10045.4.3.4" => vec![SignatureAlgorithm::EcdsaP521Sha512],
        "1.3.101.112" => vec![SignatureAlgorithm::Ed25519],
        "1.3.101.113" => vec![SignatureAlgorithm::Ed448],
        "2.16.840.1.101.3.4.3.17" => vec![SignatureAlgorithm::MlDsa44],
        "2.16.840.1.101.3.4.3.18" => vec![SignatureAlgorithm::MlDsa65],
        "2.16.840.1.101.3.4.3.19" => vec![SignatureAlgorithm::MlDsa87],
        _ => Vec::new(),
    }
}

fn infer_algorithms_from_cert(cert_der: &[u8]) -> Vec<SignatureAlgorithm> {
    let Ok(cert) = Certificate::from_der(cert_der) else {
        return Vec::new();
    };
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let oid = spki.algorithm.oid;
    if oid == OID_RSA_ENCRYPTION {
        return vec![
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SignatureAlgorithm::RsaPkcs1v15Sha384,
            SignatureAlgorithm::RsaPkcs1v15Sha512,
            SignatureAlgorithm::RsaPssSha256,
        ];
    }
    if oid == OID_EC_PUBLIC_KEY {
        if let Some(params) = &spki.algorithm.parameters {
            if let Ok(curve_oid) = params.decode_as::<ObjectIdentifier>() {
                if curve_oid == OID_SECP256R1 {
                    return vec![SignatureAlgorithm::EcdsaP256Sha256];
                }
                if curve_oid == OID_SECP384R1 {
                    return vec![SignatureAlgorithm::EcdsaP384Sha384];
                }
                if curve_oid == OID_SECP521R1 {
                    return vec![SignatureAlgorithm::EcdsaP521Sha512];
                }
            }
        }
        return vec![SignatureAlgorithm::EcdsaP256Sha256];
    }
    if oid == OID_ED25519 {
        return vec![SignatureAlgorithm::Ed25519];
    }
    if oid == OID_ED448 {
        return vec![SignatureAlgorithm::Ed448];
    }
    if oid == OID_ML_DSA_44 {
        return vec![SignatureAlgorithm::MlDsa44];
    }
    if oid == OID_ML_DSA_65 {
        return vec![SignatureAlgorithm::MlDsa65];
    }
    if oid == OID_ML_DSA_87 {
        return vec![SignatureAlgorithm::MlDsa87];
    }
    Vec::new()
}

async fn await_loopback_code(
    listener: TcpListener,
    expected_state: &str,
    spanish: bool,
) -> Result<String, CscSessionError> {
    let accept = tokio::time::timeout(OAUTH_CALLBACK_TIMEOUT, listener.accept())
        .await
        .map_err(|_| CscSessionError::CallbackTimeout)?
        .map_err(|_| CscSessionError::CallbackRejected)?;
    let (mut stream, _) = accept;

    let mut buf = vec![0u8; MAX_CALLBACK_REQUEST_BYTES];
    let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut buf))
        .await
        .map_err(|_| CscSessionError::CallbackTimeout)?
        .map_err(|_| CscSessionError::CallbackRejected)?;
    let raw = String::from_utf8_lossy(&buf[..n]);
    let first_line = raw.lines().next().unwrap_or("");
    let parsed = parse_oauth_callback_request_line(first_line, expected_state);

    let (status_line, body) = match &parsed {
        Ok(_) if spanish => (
            "HTTP/1.1 200 OK",
            "<!doctype html><html lang=\"es\"><meta charset=\"utf-8\"><title>Firmica</title><body style=\"font-family:sans-serif;max-width:480px;margin:48px auto\"><h2>Autorización recibida</h2><p>Ya puedes cerrar esta pestaña y volver a Firmica.</p></body></html>",
        ),
        Ok(_) => (
            "HTTP/1.1 200 OK",
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Firmica</title><body style=\"font-family:sans-serif;max-width:480px;margin:48px auto\"><h2>Authorization received</h2><p>You may close this tab and return to Firmica.</p></body></html>",
        ),
        Err(_) if spanish => (
            "HTTP/1.1 400 Bad Request",
            "<!doctype html><html lang=\"es\"><meta charset=\"utf-8\"><title>Firmica</title><body style=\"font-family:sans-serif;max-width:480px;margin:48px auto\"><h2>Autorización rechazada</h2><p>La respuesta OAuth 2.0 no es válida o no coincide el parámetro state.</p></body></html>",
        ),
        Err(_) => (
            "HTTP/1.1 400 Bad Request",
            "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>Firmica</title><body style=\"font-family:sans-serif;max-width:480px;margin:48px auto\"><h2>Authorization rejected</h2><p>The OAuth 2.0 callback was invalid or failed CSRF state validation.</p></body></html>",
        ),
    };
    let response = format!(
        "{status_line}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
    parsed
}

/// Parse an HTTP request line `GET /callback?code=...&state=... HTTP/1.1` and strictly verify
/// that `state` matches `expected_state` in constant time and `error` is absent.
pub fn parse_oauth_callback_request_line(
    first_line: &str,
    expected_state: &str,
) -> Result<String, CscSessionError> {
    let mut parts = first_line.split_whitespace();
    let method = parts.next().ok_or(CscSessionError::CallbackRejected)?;
    let target = parts.next().ok_or(CscSessionError::CallbackRejected)?;
    if method != "GET" {
        return Err(CscSessionError::CallbackRejected);
    }
    let (path, query) = target
        .split_once('?')
        .ok_or(CscSessionError::CallbackRejected)?;
    if path != "/callback" {
        return Err(CscSessionError::CallbackRejected);
    }

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    for pair in query.split('&') {
        let Some((raw_k, raw_v)) = pair.split_once('=') else {
            continue;
        };
        let k = percent_decode_query(raw_k).ok_or(CscSessionError::CallbackRejected)?;
        let v = percent_decode_query(raw_v).ok_or(CscSessionError::CallbackRejected)?;
        match k.as_str() {
            "error" => return Err(CscSessionError::CallbackRejected),
            "code" if !v.is_empty() => code = Some(v),
            "state" if !v.is_empty() => state = Some(v),
            _ => {}
        }
    }

    let returned_state = state.ok_or(CscSessionError::CallbackRejected)?;
    if !constant_time_eq(returned_state.as_bytes(), expected_state.as_bytes()) {
        return Err(CscSessionError::CallbackRejected);
    }
    code.ok_or(CscSessionError::CallbackRejected)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn percent_decode_query(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return None;
                }
                let hi = (bytes[i + 1] as char).to_digit(16)?;
                let lo = (bytes[i + 2] as char).to_digit(16)?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Duplicate a `SecretString` across owned in-memory session boundaries without logging.
pub fn clone_secret(secret: &SecretString) -> SecretString {
    SecretString::from(secret.expose_secret().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_callback_parser_validates_csrf_state_and_rejects_errors() {
        assert_eq!(
            parse_oauth_callback_request_line(
                "GET /callback?code=abc123&state=xyz789 HTTP/1.1",
                "xyz789"
            ),
            Ok("abc123".to_owned())
        );
        assert_eq!(
            parse_oauth_callback_request_line(
                "GET /callback?code=abc123&state=wrong HTTP/1.1",
                "xyz789"
            ),
            Err(CscSessionError::CallbackRejected)
        );
        assert_eq!(
            parse_oauth_callback_request_line(
                "GET /callback?error=access_denied&state=xyz789 HTTP/1.1",
                "xyz789"
            ),
            Err(CscSessionError::CallbackRejected)
        );
        assert_eq!(
            parse_oauth_callback_request_line(
                "POST /callback?code=abc123&state=xyz789 HTTP/1.1",
                "xyz789"
            ),
            Err(CscSessionError::CallbackRejected)
        );
        assert_eq!(
            parse_oauth_callback_request_line(
                "GET /other?code=abc123&state=xyz789 HTTP/1.1",
                "xyz789"
            ),
            Err(CscSessionError::CallbackRejected)
        );
    }

    #[test]
    fn maps_csc_oids_including_ecdsa_rsa_eddsa_and_mldsa() {
        assert_eq!(
            csc_oid_to_signature_algorithms("1.2.840.10045.4.3.2"),
            vec![SignatureAlgorithm::EcdsaP256Sha256]
        );
        assert_eq!(
            csc_oid_to_signature_algorithms("1.2.840.113549.1.1.11"),
            vec![SignatureAlgorithm::RsaPkcs1v15Sha256]
        );
        assert_eq!(
            csc_oid_to_signature_algorithms("1.3.101.112"),
            vec![SignatureAlgorithm::Ed25519]
        );
        assert_eq!(
            csc_oid_to_signature_algorithms("2.16.840.1.101.3.4.3.18"),
            vec![SignatureAlgorithm::MlDsa65]
        );
        assert!(csc_oid_to_signature_algorithms("1.2.3.4.5").is_empty());
    }

    #[test]
    fn resolves_oauth_endpoints_from_info_or_overrides() {
        let profile = CscProfileConfig {
            id: "demo".into(),
            name: "Demo QTSP".into(),
            base_url: "https://qtsp.example.eu".into(),
            client_id: "firmica".into(),
            oauth_authorize_url: None,
            oauth_token_url: None,
            oauth_par_url: Some("https://auth.example.eu/par".into()),
            scope: "service".into(),
            redirect_port: None,
        };
        let info = CscInfoResponse {
            oauth2: Some("https://auth.example.eu".into()),
            ..CscInfoResponse::default()
        };
        let resolved =
            resolve_oauth_config(&profile, &info, "http://127.0.0.1:41234/callback".into())
                .expect("resolved oauth config");
        assert_eq!(
            resolved.authorization_endpoint,
            "https://auth.example.eu/oauth2/authorize"
        );
        assert_eq!(
            resolved.token_endpoint,
            "https://auth.example.eu/oauth2/token"
        );
        assert_eq!(
            resolved.par_endpoint.as_deref(),
            Some("https://auth.example.eu/par")
        );
    }
}
