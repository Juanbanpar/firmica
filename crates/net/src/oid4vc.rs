//! Opt-in SSRF-hardened HTTPS transport for **eIDAS 2.0 OpenID4VCI** and **OpenID4VP**.
//!
//! Callers must obtain explicit user consent before contacting any remote issuer or verifier
//! endpoint. Enforces public `https://` URLs, blocks credentials/fragments/non-public IPs and
//! DNS rebinding, disables HTTP redirects and ambient environment proxies, honors explicit
//! [`ProxyConfig`], caps response sizes to [`MAX_OID4VC_RESPONSE_BYTES`], and delegates
//! protocol parsing/validation to `firmica-eaa`.

use crate::{
    proxy::ProxyConfig,
    public_ip::is_public,
    resolver::{is_non_public_ip_error, PublicIpResolver},
};
use firmica_eaa::{
    build_issuer_metadata_url, parse_vp_request_object, CredentialIssuerMetadata, CredentialOffer,
    CredentialRequest, CredentialResponse, EaaError, NonceResponse, VerifiedVpRequestObject,
    VpTokenResponse, MAX_OID4VCI_URL_LEN,
};
use reqwest::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    redirect::Policy,
    Client, StatusCode,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{net::IpAddr, sync::Arc, time::Duration};
use url::{Host, Url};

/// Maximum accepted OpenID4VC HTTPS endpoint URL length.
pub const MAX_OID4VC_URL_LEN: usize = MAX_OID4VCI_URL_LEN;
/// Maximum accepted OpenID4VC HTTP response body size (4 MiB).
pub const MAX_OID4VC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Static errors from OpenID4VCI / OpenID4VP URL validation, bounded HTTPS transport, or
/// protocol parsing. Never includes bearer tokens, pre-authorized codes, or credentials.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum Oid4vcNetError {
    /// Endpoint URL failed `https://`, syntax, credential, fragment, or public-host validation.
    #[error("OpenID4VC URL must be a valid public HTTPS endpoint")]
    InvalidUrl,
    /// DNS resolution returned a non-public IP address.
    #[error("OpenID4VC host resolved to a non-public address")]
    NonPublicAddress,
    /// Request timed out.
    #[error("OpenID4VC request timed out")]
    Timeout,
    /// TCP/TLS connection failed.
    #[error("OpenID4VC connection failed")]
    Connection,
    /// Remote server returned 401/403 authorization error.
    #[error("OpenID4VC server rejected authorization")]
    Unauthorized,
    /// Remote server returned an unexpected HTTP status code (e.g. 302, 400, 500).
    #[error("OpenID4VC endpoint returned unexpected HTTP status {0}")]
    HttpStatus(u16),
    /// Remote server returned an oversized or malformed response.
    #[error("OpenID4VC endpoint returned an invalid or oversized response")]
    InvalidResponse,
    /// Underlying `firmica-eaa` OpenID4VCI / OpenID4VP protocol or cryptographic failure.
    #[error("OpenID4VC protocol error: {0}")]
    Protocol(#[from] EaaError),
}

/// Optional JSON body returned by an OpenID4VP `direct_post` verifier endpoint (OID4VP 1.0 §8.2).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VpDirectPostResult {
    /// Optional public `https://` redirect URI for continuing the user's browser session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
}

/// Validate a user-authorized public `https://` OpenID4VCI or OpenID4VP endpoint URL.
///
/// Rejects non-HTTPS schemes, userinfo (`user:pass@`), fragments, whitespace/control chars,
/// non-public IPv4/IPv6 literals, and `localhost`/`.local`/`.internal` hostnames.
pub fn validate_oid4vc_url(raw: &str) -> Result<Url, Oid4vcNetError> {
    if raw.is_empty()
        || raw.len() > MAX_OID4VC_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(Oid4vcNetError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| Oid4vcNetError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(Oid4vcNetError::InvalidUrl);
    }
    match url.host().ok_or(Oid4vcNetError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(Oid4vcNetError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(Oid4vcNetError::InvalidUrl);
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
                return Err(Oid4vcNetError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// SSRF-hardened asynchronous OpenID4VCI / OpenID4VP client with connection pooling
/// backed by [`PublicIpResolver`] and explicit proxy support.
#[derive(Clone, Debug)]
pub struct Oid4vcClient {
    proxy: Option<ProxyConfig>,
    direct_client: Option<Client>,
    proxied_client: Option<Client>,
    #[cfg(test)]
    test_client: Option<Client>,
}

impl Default for Oid4vcClient {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Oid4vcClient {
    /// Construct an OpenID4VC client sharing a preconfigured [`crate::NetClient`]
    /// (reusing its connection pool, custom root CAs, timeouts, and proxy).
    pub fn with_net_client(net_client: &crate::http::NetClient) -> Self {
        Self {
            proxy: net_client.proxy().cloned(),
            direct_client: Some(net_client.https_direct_client().clone()),
            proxied_client: net_client.https_proxied_client().cloned(),
            #[cfg(test)]
            test_client: None,
        }
    }

    /// Construct a new OpenID4VC client using an optional explicit [`ProxyConfig`].
    pub fn new(proxy: Option<ProxyConfig>) -> Self {
        let direct_client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(PublicIpResolver))
            .redirect(Policy::none())
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .build()
            .ok();
        let proxied_client = proxy.as_ref().and_then(|cfg| {
            let req_proxy = cfg.to_reqwest_proxy().ok()?;
            Client::builder()
                .no_proxy()
                .proxy(req_proxy)
                .redirect(Policy::none())
                .https_only(true)
                .connect_timeout(CONNECT_TIMEOUT)
                .read_timeout(READ_TIMEOUT)
                .timeout(TOTAL_TIMEOUT)
                .build()
                .ok()
        });
        Self {
            proxy,
            direct_client,
            proxied_client,
            #[cfg(test)]
            test_client: None,
        }
    }

    async fn build_client_for_url(&self, url: &Url) -> Result<Client, Oid4vcNetError> {
        #[cfg(test)]
        if let Some(ref c) = self.test_client {
            return Ok(c.clone());
        }

        let use_proxy = self
            .proxy
            .as_ref()
            .is_some_and(|cfg| url.host_str().is_none_or(|host| !cfg.bypasses_host(host)));

        if use_proxy {
            return self
                .proxied_client
                .clone()
                .ok_or(Oid4vcNetError::InvalidUrl);
        }
        self.direct_client.clone().ok_or(Oid4vcNetError::Connection)
    }

    fn resolve_url(&self, raw: &str) -> Result<Url, Oid4vcNetError> {
        #[cfg(test)]
        if self.test_client.is_some() {
            return Url::parse(raw).map_err(|_| Oid4vcNetError::InvalidUrl);
        }
        validate_oid4vc_url(raw)
    }

    /// Fetch and validate a by-reference OpenID4VCI [`CredentialOffer`] from `credential_offer_uri`.
    pub async fn fetch_credential_offer(
        &self,
        credential_offer_uri: &str,
    ) -> Result<CredentialOffer, Oid4vcNetError> {
        let url = self.resolve_url(credential_offer_uri)?;
        let client = self.build_client_for_url(&url).await?;
        let resp = client
            .get(url)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let bytes = read_bounded_response(resp, false).await?;
        CredentialOffer::from_json(&bytes).map_err(Into::into)
    }

    /// Fetch and validate OpenID4VCI [`CredentialIssuerMetadata`] from
    /// `/.well-known/openid-credential-issuer` per RFC 8414 / OID4VCI §11.2.2.
    pub async fn fetch_issuer_metadata(
        &self,
        credential_issuer: &str,
    ) -> Result<CredentialIssuerMetadata, Oid4vcNetError> {
        let well_known =
            build_issuer_metadata_url(credential_issuer).map_err(|_| Oid4vcNetError::InvalidUrl)?;
        let url = validate_oid4vc_url(&well_known)?;
        self.fetch_issuer_metadata_from_url(url, Some(credential_issuer))
            .await
    }

    async fn fetch_issuer_metadata_from_url(
        &self,
        url: Url,
        expected_issuer: Option<&str>,
    ) -> Result<CredentialIssuerMetadata, Oid4vcNetError> {
        let client = self.build_client_for_url(&url).await?;
        let resp = client
            .get(url)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let bytes = read_bounded_response(resp, false).await?;
        let meta = CredentialIssuerMetadata::from_json(&bytes)?;
        meta.validate(expected_issuer)?;
        Ok(meta)
    }

    /// Request a fresh `c_nonce` challenge from the issuer's `nonce_endpoint` (OID4VCI 1.0 §7).
    pub async fn request_c_nonce(
        &self,
        nonce_endpoint: &str,
    ) -> Result<NonceResponse, Oid4vcNetError> {
        let url = self.resolve_url(nonce_endpoint)?;
        let client = self.build_client_for_url(&url).await?;
        let resp = client
            .post(url)
            .header(ACCEPT, "application/json")
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let bytes = read_bounded_response(resp, false).await?;
        NonceResponse::from_json(&bytes).map_err(Into::into)
    }

    /// Submit a bounded JSON [`CredentialRequest`] with a redacted bearer access token to
    /// `credential_endpoint` (accepting HTTP `200 OK` immediate or `202 Accepted` deferred).
    pub async fn request_credential(
        &self,
        credential_endpoint: &str,
        access_token: &SecretString,
        request: &CredentialRequest,
    ) -> Result<CredentialResponse, Oid4vcNetError> {
        let url = self.resolve_url(credential_endpoint)?;
        let body_bytes = request.to_json_bytes()?;
        let client = self.build_client_for_url(&url).await?;
        let resp = client
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .header(
                AUTHORIZATION,
                format!("Bearer {}", access_token.expose_secret()),
            )
            .body(body_bytes)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let bytes = read_bounded_response(resp, false).await?;
        CredentialResponse::from_json(&bytes).map_err(Into::into)
    }

    /// Fetch and verify an OpenID4VP Request Object (`oauth-authz-req+jwt` or JSON) from
    /// `request_uri`, enforcing `expected_client_id` (from the outer `openid4vp://` URI) and
    /// per-scheme signing-key binding rules.
    pub async fn fetch_vp_request_object(
        &self,
        request_uri: &str,
        expected_client_id: &str,
        method: Option<&str>,
        wallet_metadata: Option<&Value>,
        fallback_verifier_cert_der: Option<&[u8]>,
    ) -> Result<VerifiedVpRequestObject, Oid4vcNetError> {
        let url = self.resolve_url(request_uri)?;
        let client = self.build_client_for_url(&url).await?;
        let req = match method.unwrap_or("get") {
            "get" => client
                .get(url)
                .header(ACCEPT, "application/oauth-authz-req+jwt, application/json"),
            "post" => {
                let mut pairs: Vec<(&str, String)> = Vec::new();
                if let Some(meta) = wallet_metadata {
                    let json =
                        serde_json::to_string(meta).map_err(|_| Oid4vcNetError::InvalidResponse)?;
                    pairs.push(("wallet_metadata", json));
                }
                let encoded: String = url::form_urlencoded::Serializer::new(String::new())
                    .extend_pairs(pairs.iter().map(|(k, v)| (*k, v.as_str())))
                    .finish();
                client
                    .post(url)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(ACCEPT, "application/oauth-authz-req+jwt, application/json")
                    .body(encoded)
            }
            _ => return Err(Oid4vcNetError::Protocol(EaaError::InvalidProtocolRequest)),
        };

        let resp = req.send().await.map_err(map_reqwest_err)?;
        let bytes = read_bounded_response(resp, false).await?;
        let text = std::str::from_utf8(&bytes).map_err(|_| Oid4vcNetError::InvalidResponse)?;
        parse_vp_request_object(text, expected_client_id, fallback_verifier_cert_der)
            .map_err(Into::into)
    }

    /// Submit a [`VpTokenResponse`] via OpenID4VP `direct_post` (`application/x-www-form-urlencoded`)
    /// to `response_uri`.
    pub async fn post_vp_response(
        &self,
        response_uri: &str,
        response: &VpTokenResponse,
    ) -> Result<VpDirectPostResult, Oid4vcNetError> {
        let url = self.resolve_url(response_uri)?;
        let form_params = response.to_form_params()?;
        let encoded: String = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form_params.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .finish();
        let client = self.build_client_for_url(&url).await?;
        let resp = client
            .post(url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(encoded)
            .send()
            .await
            .map_err(map_reqwest_err)?;
        let bytes = read_bounded_response(resp, true).await?;
        if bytes.is_empty() {
            return Ok(VpDirectPostResult::default());
        }
        let result: VpDirectPostResult =
            serde_json::from_slice(&bytes).map_err(|_| Oid4vcNetError::InvalidResponse)?;
        if let Some(ref redir) = result.redirect_uri {
            validate_oid4vc_url(redir)?;
        }
        Ok(result)
    }
}

/// Fetch and validate a by-reference OpenID4VCI [`CredentialOffer`] from a public `https://` URL.
pub async fn fetch_credential_offer(
    credential_offer_uri: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<CredentialOffer, Oid4vcNetError> {
    Oid4vcClient::new(proxy.cloned())
        .fetch_credential_offer(credential_offer_uri)
        .await
}

/// Fetch and validate OpenID4VCI [`CredentialIssuerMetadata`] from
/// `/.well-known/openid-credential-issuer` per RFC 8414 / OID4VCI §11.2.2.
pub async fn fetch_issuer_metadata(
    credential_issuer: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<CredentialIssuerMetadata, Oid4vcNetError> {
    Oid4vcClient::new(proxy.cloned())
        .fetch_issuer_metadata(credential_issuer)
        .await
}

/// Request a fresh `c_nonce` from an issuer's public `https://` `nonce_endpoint`.
pub async fn request_c_nonce(
    nonce_endpoint: &str,
    proxy: Option<&ProxyConfig>,
) -> Result<NonceResponse, Oid4vcNetError> {
    Oid4vcClient::new(proxy.cloned())
        .request_c_nonce(nonce_endpoint)
        .await
}

/// Submit an OpenID4VCI [`CredentialRequest`] to a public `https://` `credential_endpoint`.
pub async fn request_credential(
    credential_endpoint: &str,
    access_token: &SecretString,
    request: &CredentialRequest,
    proxy: Option<&ProxyConfig>,
) -> Result<CredentialResponse, Oid4vcNetError> {
    Oid4vcClient::new(proxy.cloned())
        .request_credential(credential_endpoint, access_token, request)
        .await
}

/// Fetch and verify an OpenID4VP Request Object (`oauth-authz-req+jwt` or JSON) from
/// `request_uri`, enforcing `expected_client_id` and per-scheme cryptographic binding.
pub async fn fetch_vp_request_object(
    request_uri: &str,
    expected_client_id: &str,
    method: Option<&str>,
    wallet_metadata: Option<&Value>,
    fallback_verifier_cert_der: Option<&[u8]>,
    proxy: Option<&ProxyConfig>,
) -> Result<VerifiedVpRequestObject, Oid4vcNetError> {
    Oid4vcClient::new(proxy.cloned())
        .fetch_vp_request_object(
            request_uri,
            expected_client_id,
            method,
            wallet_metadata,
            fallback_verifier_cert_der,
        )
        .await
}

/// Submit an OpenID4VP [`VpTokenResponse`] via `direct_post` to a public `https://` `response_uri`.
pub async fn post_vp_response(
    response_uri: &str,
    response: &VpTokenResponse,
    proxy: Option<&ProxyConfig>,
) -> Result<VpDirectPostResult, Oid4vcNetError> {
    Oid4vcClient::new(proxy.cloned())
        .post_vp_response(response_uri, response)
        .await
}

fn map_reqwest_err(e: reqwest::Error) -> Oid4vcNetError {
    if is_non_public_ip_error(&e) {
        Oid4vcNetError::NonPublicAddress
    } else if e.is_timeout() {
        Oid4vcNetError::Timeout
    } else {
        Oid4vcNetError::Connection
    }
}

async fn read_bounded_response(
    mut resp: reqwest::Response,
    allow_empty: bool,
) -> Result<Vec<u8>, Oid4vcNetError> {
    match resp.status() {
        StatusCode::OK | StatusCode::CREATED | StatusCode::ACCEPTED => {}
        StatusCode::NO_CONTENT if allow_empty => return Ok(Vec::new()),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
            return Err(Oid4vcNetError::Unauthorized);
        }
        status => return Err(Oid4vcNetError::HttpStatus(status.as_u16())),
    }
    if resp
        .content_length()
        .is_some_and(|len| len as usize > MAX_OID4VC_RESPONSE_BYTES)
    {
        return Err(Oid4vcNetError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| Oid4vcNetError::Connection)? {
        if body.len().saturating_add(chunk.len()) > MAX_OID4VC_RESPONSE_BYTES {
            return Err(Oid4vcNetError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() && !allow_empty {
        return Err(Oid4vcNetError::InvalidResponse);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_eaa::{CredentialFormat, CredentialProof};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn mock_oid4vc_end_to_end_offer_metadata_nonce_credential_request_and_direct_post() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 16_384];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");

                let (status, body) = if first_line.contains("/offer/1") {
                    (
                        "200 OK",
                        json!({
                            "credential_issuer": "https://issuer.example.eu",
                            "credential_configuration_ids": ["eu_pid_sd_jwt"],
                            "grants": {
                                "urn:ietf:params:oauth:grant-type:pre-authorized_code": {
                                    "pre-authorized_code": "pre-code-42",
                                    "tx_code": { "input_mode": "numeric", "length": 6 }
                                }
                            }
                        })
                        .to_string(),
                    )
                } else if first_line.contains("/.well-known/openid-credential-issuer") {
                    (
                        "200 OK",
                        json!({
                            "credential_issuer": "https://issuer.example.eu",
                            "authorization_servers": ["https://auth.example.eu"],
                            "credential_endpoint": "https://issuer.example.eu/credential",
                            "nonce_endpoint": "https://issuer.example.eu/nonce",
                            "deferred_credential_endpoint": "https://issuer.example.eu/deferred",
                            "credential_configurations_supported": {
                                "eu_pid_sd_jwt": {
                                    "format": "dc+sd-jwt",
                                    "vct": "urn:eudi:pid:1"
                                },
                                "eu_pid_mdoc": {
                                    "format": "mso_mdoc",
                                    "doctype": "eu.europa.ec.eudi.pid.1"
                                }
                            }
                        })
                        .to_string(),
                    )
                } else if first_line.contains("/nonce") {
                    assert!(first_line.starts_with("POST "));
                    (
                        "200 OK",
                        json!({
                            "c_nonce": "fresh-nonce-abc",
                            "c_nonce_expires_in": 300
                        })
                        .to_string(),
                    )
                } else if first_line.contains("/credential") {
                    assert!(req
                        .to_ascii_lowercase()
                        .contains("authorization: bearer tok-oid4vci-secret"));
                    assert!(req.contains("eu_pid_sd_jwt"));
                    (
                        "200 OK",
                        json!({
                            "credentials": [
                                { "credential": "eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ1cm46ZXVkaTpwaWQ6MSJ9.c2ln~" }
                            ]
                        })
                        .to_string(),
                    )
                } else if first_line.contains("/vp/request/1") {
                    (
                        "200 OK",
                        json!({
                            "response_type": "vp_token",
                            "response_mode": "direct_post",
                            "client_id": "redirect_uri:https://verifier.example.eu/vp/response",
                            "response_uri": "https://verifier.example.eu/vp/response",
                            "nonce": "vp-nonce-777",
                            "state": "vp-state-888",
                            "dcql_query": {
                                "credentials": [{
                                    "id": "pid_cred",
                                    "format": "dc+sd-jwt",
                                    "meta": { "vct_values": ["urn:eudi:pid:1"] },
                                    "claims": [{ "path": ["given_name"] }]
                                }]
                            }
                        })
                        .to_string(),
                    )
                } else if first_line.contains("/vp/response") {
                    assert!(first_line.starts_with("POST "));
                    assert!(req
                        .to_ascii_lowercase()
                        .contains("application/x-www-form-urlencoded"));
                    assert!(req.contains("vp_token="));
                    assert!(req.contains("state=vp-state-888"));
                    (
                        "200 OK",
                        json!({
                            "redirect_uri": "https://verifier.example.eu/done"
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", "{}".to_string())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = Oid4vcClient {
            proxy: None,
            direct_client: None,
            proxied_client: None,
            test_client: Some(Client::builder().no_proxy().build().unwrap()),
        };

        // 1. fetch_credential_offer
        let offer = client
            .fetch_credential_offer(&format!("http://{addr}/offer/1"))
            .await
            .unwrap();
        assert_eq!(offer.credential_issuer, "https://issuer.example.eu");
        assert_eq!(offer.credential_configuration_ids, vec!["eu_pid_sd_jwt"]);

        // 2. fetch_issuer_metadata
        let meta = client
            .fetch_issuer_metadata_from_url(
                Url::parse(&format!(
                    "http://{addr}/.well-known/openid-credential-issuer"
                ))
                .unwrap(),
                Some("https://issuer.example.eu"),
            )
            .await
            .unwrap();
        assert_eq!(
            meta.credential_configurations_supported["eu_pid_sd_jwt"].format,
            CredentialFormat::DcSdJwt
        );
        assert_eq!(
            meta.credential_configurations_supported["eu_pid_mdoc"].format,
            CredentialFormat::MsoMdoc
        );

        // 3. request_c_nonce
        let nonce = client
            .request_c_nonce(&format!("http://{addr}/nonce"))
            .await
            .unwrap();
        assert_eq!(nonce.c_nonce, "fresh-nonce-abc");

        // 4. request_credential
        let cred_req = CredentialRequest {
            credential_configuration_id: Some("eu_pid_sd_jwt".into()),
            proof: Some(CredentialProof {
                proof_type: "jwt".into(),
                jwt: Some("hdr.pay.sig".into()),
            }),
            ..Default::default()
        };
        let cred_resp = client
            .request_credential(
                &format!("http://{addr}/credential"),
                &SecretString::from("tok-oid4vci-secret"),
                &cred_req,
            )
            .await
            .unwrap();
        assert!(!cred_resp.is_deferred());
        assert_eq!(cred_resp.credential_strings().len(), 1);

        // 5. fetch_vp_request_object
        let vp_obj = client
            .fetch_vp_request_object(
                &format!("http://{addr}/vp/request/1"),
                "redirect_uri:https://verifier.example.eu/vp/response",
                None,
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(
            vp_obj.request.client_id,
            "redirect_uri:https://verifier.example.eu/vp/response"
        );
        assert_eq!(vp_obj.request.nonce.as_deref(), Some("vp-nonce-777"));

        // 6. post_vp_response (direct_post)
        let mut vp_resp = VpTokenResponse::new(Some("vp-state-888".into()));
        vp_resp.add_sd_jwt("pid_cred", "eyJ.eyJ.c2ln~".into());
        let post_res = client
            .post_vp_response(&format!("http://{addr}/vp/response"), &vp_resp)
            .await
            .unwrap();
        assert_eq!(
            post_res.redirect_uri.as_deref(),
            Some("https://verifier.example.eu/done")
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn post_vp_response_rejects_non_public_redirect_uri() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            let body = r#"{"redirect_uri":"http://127.0.0.1/evil"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let client = Oid4vcClient {
            proxy: None,
            direct_client: None,
            proxied_client: None,
            test_client: Some(Client::builder().no_proxy().build().unwrap()),
        };
        let mut vp_resp = VpTokenResponse::new(None);
        vp_resp.add_sd_jwt("pid_cred", "eyJ.eyJ.c2ln~".into());
        let err = client
            .post_vp_response(&format!("http://{addr}/vp/response"), &vp_resp)
            .await
            .unwrap_err();
        assert_eq!(err, Oid4vcNetError::InvalidUrl);
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fetch_vp_request_object_rejects_mismatched_client_id_and_unsigned_x509() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 4096];
                let _ = sock.read(&mut buf).await.unwrap();
                let body = json!({
                    "response_type": "vp_token",
                    "response_mode": "direct_post",
                    "client_id": "redirect_uri:https://verifier.example.eu/vp/response",
                    "response_uri": "https://verifier.example.eu/vp/response",
                    "nonce": "vp-nonce-1",
                    "dcql_query": {
                        "credentials": [{
                            "id": "pid_cred",
                            "format": "dc+sd-jwt",
                            "meta": { "vct_values": ["urn:eudi:pid:1"] }
                        }]
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let client = Oid4vcClient {
            proxy: None,
            direct_client: None,
            proxied_client: None,
            test_client: Some(Client::builder().no_proxy().build().unwrap()),
        };
        // Mismatched outer client_id MUST fail closed
        assert_eq!(
            client
                .fetch_vp_request_object(
                    &format!("http://{addr}/vp/req"),
                    "redirect_uri:https://other.example.eu/vp/response",
                    None,
                    None,
                    None,
                )
                .await
                .unwrap_err(),
            Oid4vcNetError::Protocol(EaaError::InvalidKeyBinding)
        );
        // Matching outer client_id succeeds
        assert!(client
            .fetch_vp_request_object(
                &format!("http://{addr}/vp/req"),
                "redirect_uri:https://verifier.example.eu/vp/response",
                None,
                None,
                None,
            )
            .await
            .is_ok());
        server.await.unwrap();
    }
}
