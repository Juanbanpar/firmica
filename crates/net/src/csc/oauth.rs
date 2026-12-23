//! OAuth 2.0 Authorization Code + PKCE (`S256`, RFC 7636) + Pushed Authorization Requests
//! (PAR, RFC 9126) + Rich Authorization Requests (RAR, RFC 9396 `type: "credential"`)
//! helpers for CSC API v2.0.0.2 remote QES authorization.

use crate::csc::types::CscError;
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use url::Url;

/// OAuth 2.0 client configuration for a remote CSC API v2.0.0.2 QTSP.
/// Never carries long-lived access tokens or SADs on disk.
#[derive(Clone, Debug)]
pub struct CscOAuthConfig {
    /// OAuth 2.0 client identifier registered with the QTSP.
    pub client_id: String,
    /// Redirect URI (e.g. loopback `http://127.0.0.1:<port>/callback` or custom URI scheme).
    pub redirect_uri: String,
    /// Authorization endpoint (`https://...`).
    pub authorization_endpoint: String,
    /// Token endpoint (`https://...`).
    pub token_endpoint: String,
    /// Optional Pushed Authorization Request endpoint (RFC 9126, `https://...`).
    pub par_endpoint: Option<String>,
    /// Requested OAuth2 scope (typically `"service"` or `"credential"`).
    pub scope: String,
}

/// PKCE `S256` verifier/challenge pair (RFC 7636). `Debug` redacts `code_verifier`.
pub struct CscPkceChallenge {
    /// Secret high-entropy verifier (43–128 URL-safe chars; never logged).
    pub code_verifier: SecretString,
    /// `BASE64URL(SHA256(code_verifier))` sent in the authorization/PAR request.
    pub code_challenge: String,
}

impl CscPkceChallenge {
    /// Expose the secret `code_verifier` solely when posting to the OAuth2 token endpoint.
    pub fn expose_verifier(&self) -> &str {
        self.code_verifier.expose_secret()
    }
}

impl fmt::Debug for CscPkceChallenge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CscPkceChallenge")
            .field("code_verifier", &"[REDACTED]")
            .field("code_challenge", &self.code_challenge)
            .finish()
    }
}

/// Generate a deterministic or caller-supplied-entropy PKCE `S256` pair from 32 random bytes.
pub fn generate_pkce_pair(random_32_bytes: [u8; 32]) -> CscPkceChallenge {
    let verifier = B64_URL.encode(random_32_bytes);
    let challenge = B64_URL.encode(Sha256::digest(verifier.as_bytes()));
    CscPkceChallenge {
        code_verifier: SecretString::from(verifier),
        code_challenge: challenge,
    }
}

/// One document digest entry inside an RFC 9396 / CSC v2 RAR `credential` authorization detail.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct CscDocumentDigest {
    /// Base64-encoded document or TBS hash.
    pub hash: String,
    /// Human-readable document label shown in the QTSP's sole-control consent UI.
    pub label: String,
}

/// RFC 9396 Rich Authorization Request (`authorization_details`) object for CSC API v2.0.0.2
/// `credential` sole-control (SCAL2) remote signing.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct CscRarAuthorizationDetail {
    /// Always `"credential"` per CSC API v2.0.0.2 §8.2.
    #[serde(rename = "type")]
    pub detail_type: String,
    /// Target remote credential ID (optional when user chooses at QTSP).
    #[serde(rename = "credentialID", skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// Optional signature qualifier URI (e.g. `"eu_eidas_qes"`).
    #[serde(rename = "signatureQualifier", skip_serializing_if = "Option::is_none")]
    pub signature_qualifier: Option<String>,
    /// Number of signatures authorized.
    #[serde(rename = "numSignatures", skip_serializing_if = "Option::is_none")]
    pub num_signatures: Option<u32>,
    /// Digest algorithm OID matching `document_digests`.
    #[serde(rename = "hashAlgorithmOID")]
    pub hash_algorithm_oid: String,
    /// Exact document/TBS digests bound into the QTSP's sole-control prompt.
    #[serde(rename = "documentDigests")]
    pub document_digests: Vec<CscDocumentDigest>,
}

/// Build an RFC 9396 / CSC API v2.0.0.2 `"credential"` RAR object binding exact raw digests.
pub fn build_credential_rar(
    credential_id: Option<String>,
    signature_qualifier: Option<String>,
    hash_algorithm_oid: impl Into<String>,
    digests_with_labels: &[(&[u8], &str)],
) -> CscRarAuthorizationDetail {
    let document_digests = digests_with_labels
        .iter()
        .map(|(hash, label)| CscDocumentDigest {
            hash: B64_STD.encode(hash),
            label: (*label).to_string(),
        })
        .collect::<Vec<_>>();
    CscRarAuthorizationDetail {
        detail_type: "credential".into(),
        credential_id,
        signature_qualifier,
        num_signatures: Some(document_digests.len().max(1) as u32),
        hash_algorithm_oid: hash_algorithm_oid.into(),
        document_digests,
    }
}

/// Pushed Authorization Request (RFC 9126) response returned by the QTSP PAR endpoint.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct CscParResponse {
    /// Opaque `request_uri` to pass to the authorization endpoint.
    pub request_uri: String,
    /// Lifetime of `request_uri` in seconds.
    pub expires_in: u64,
}

/// OAuth 2.0 token response containing redacted `access_token` (or SCAL2 SAD token)
/// and optional `refresh_token`.
pub struct CscOAuthTokenResponse {
    /// Bearer access token (also used as SAD in `oauth2code` credential scope).
    pub access_token: SecretString,
    /// Token type (typically `"Bearer"`).
    pub token_type: String,
    /// Optional expiration lifetime in seconds.
    pub expires_in: Option<u64>,
    /// Optional refresh token (never logged).
    pub refresh_token: Option<SecretString>,
    /// Optional granted scope.
    pub scope: Option<String>,
}

impl CscOAuthTokenResponse {
    /// Expose the secret bearer access token solely for attaching an HTTP `Authorization` header.
    pub fn expose_access_token(&self) -> &str {
        self.access_token.expose_secret()
    }
}

impl fmt::Debug for CscOAuthTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CscOAuthTokenResponse")
            .field("access_token", &"[REDACTED]")
            .field("token_type", &self.token_type)
            .field("expires_in", &self.expires_in)
            .field(
                "refresh_token",
                &self.refresh_token.as_ref().map(|_| "[REDACTED]"),
            )
            .field("scope", &self.scope)
            .finish()
    }
}

/// Construct the browser authorization URL with PKCE `S256`, `state`, and either a PAR
/// `request_uri` (preferred per RFC 9126) or inline `authorization_details` (RFC 9396).
pub fn build_authorization_url(
    config: &CscOAuthConfig,
    state: &str,
    pkce: &CscPkceChallenge,
    rar_details: Option<&[CscRarAuthorizationDetail]>,
    par_request_uri: Option<&str>,
) -> Result<Url, CscError> {
    let mut url = Url::parse(&config.authorization_endpoint).map_err(|_| CscError::InvalidUrl)?;
    if url.scheme() != "https" {
        return Err(CscError::InvalidUrl);
    }
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("client_id", &config.client_id);
        if let Some(req_uri) = par_request_uri {
            pairs.append_pair("request_uri", req_uri);
        } else {
            pairs.append_pair("response_type", "code");
            pairs.append_pair("redirect_uri", &config.redirect_uri);
            pairs.append_pair("scope", &config.scope);
            pairs.append_pair("state", state);
            pairs.append_pair("code_challenge", &pkce.code_challenge);
            pairs.append_pair("code_challenge_method", "S256");
            if let Some(details) = rar_details {
                let json = serde_json::to_string(details).map_err(|_| CscError::InvalidResponse)?;
                pairs.append_pair("authorization_details", &json);
            }
        }
    }
    Ok(url)
}
