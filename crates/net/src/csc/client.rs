//! SSRF-hardened HTTPS client for CSC API v2.0.0.2 & ETSI TS 119 432 remote QES signing.

use crate::{
    csc::{
        oauth::{
            CscOAuthConfig, CscOAuthTokenResponse, CscParResponse, CscPkceChallenge,
            CscRarAuthorizationDetail,
        },
        types::{
            CscAuthorizeRequest, CscAuthorizeResponse, CscCredentialInfoRequest,
            CscCredentialInfoResponse, CscCredentialsListRequest, CscCredentialsListResponse,
            CscError, CscInfoResponse, CscSignDocRequest, CscSignDocResponse, CscSignHashRequest,
            CscSignHashResponse, CscTimestampRequest, CscTimestampResponse,
        },
    },
    proxy::ProxyConfig,
    public_ip::is_public,
    resolver::{is_non_public_ip_error, PublicIpResolver},
};
use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
use reqwest::{
    header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE},
    redirect::Policy,
    Client, StatusCode,
};
use secrecy::{ExposeSecret, SecretString};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::{net::IpAddr, sync::Arc, time::Duration};
use url::{Host, Url};

/// Maximum accepted CSC API v2 URL length.
pub const MAX_CSC_URL_LEN: usize = 1024;
/// Maximum accepted CSC API v2 JSON response size (8 MiB).
pub const MAX_CSC_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(45);

/// Validate a user-authorized public `https://` CSC API v2 base or OAuth2 endpoint URL.
pub fn validate_csc_base_url(raw: &str) -> Result<Url, CscError> {
    if raw.is_empty()
        || raw.len() > MAX_CSC_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(CscError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| CscError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(CscError::InvalidUrl);
    }
    match url.host().ok_or(CscError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(CscError::InvalidUrl);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(CscError::InvalidUrl);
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
                return Err(CscError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// SSRF-hardened asynchronous CSC API v2.0.0.2 client with connection pooling
/// backed by [`PublicIpResolver`].
#[derive(Clone, Debug)]
pub struct CscClient {
    base_url: Url,
    proxy: Option<ProxyConfig>,
    direct_client: Client,
    proxied_client: Option<Client>,
    #[cfg(test)]
    test_client: Option<Client>,
}

impl CscClient {
    /// Construct a CSC API v2 client sharing a preconfigured [`crate::NetClient`]
    /// (reusing its connection pool, custom root CAs, timeouts, and proxy).
    pub fn with_net_client(
        base_url: &str,
        net_client: &crate::http::NetClient,
    ) -> Result<Self, CscError> {
        let mut parsed = validate_csc_base_url(base_url)?;
        let trimmed = parsed.path().trim_end_matches('/').to_string();
        parsed.set_path(&trimmed);
        Ok(Self {
            base_url: parsed,
            proxy: net_client.proxy().cloned(),
            direct_client: net_client
                .public_https_direct_client()
                .map_err(|()| CscError::Connection)?,
            proxied_client: net_client.https_proxied_client().cloned(),
            #[cfg(test)]
            test_client: None,
        })
    }

    /// Construct a new CSC API v2 client bound to a validated public `https://` base URL
    /// (e.g. `"https://qtsp.example.eu"`).
    pub fn new(base_url: &str, proxy: Option<ProxyConfig>) -> Result<Self, CscError> {
        let mut parsed = validate_csc_base_url(base_url)?;
        // Strip trailing slash so endpoint joins are deterministic.
        let trimmed = parsed.path().trim_end_matches('/').to_string();
        parsed.set_path(&trimmed);
        let direct_client = Client::builder()
            .no_proxy()
            .dns_resolver(Arc::new(PublicIpResolver))
            .redirect(Policy::none())
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .build()
            .map_err(|_| CscError::Connection)?;
        let proxied_client = match &proxy {
            Some(cfg) => {
                let req_proxy = cfg.to_reqwest_proxy().map_err(|_| CscError::InvalidUrl)?;
                Some(
                    Client::builder()
                        .no_proxy()
                        .proxy(req_proxy)
                        .redirect(Policy::none())
                        .https_only(true)
                        .connect_timeout(CONNECT_TIMEOUT)
                        .read_timeout(READ_TIMEOUT)
                        .timeout(TOTAL_TIMEOUT)
                        .build()
                        .map_err(|_| CscError::Connection)?,
                )
            }
            None => None,
        };
        Ok(Self {
            base_url: parsed,
            proxy,
            direct_client,
            proxied_client,
            #[cfg(test)]
            test_client: None,
        })
    }

    /// Configured validated base URL.
    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    fn endpoint_url(&self, path: &str) -> Result<Url, CscError> {
        let joined = format!("{}{}", self.base_url.as_str().trim_end_matches('/'), path);
        Url::parse(&joined).map_err(|_| CscError::InvalidUrl)
    }

    fn client_for_url(&self, url: &Url) -> Client {
        #[cfg(test)]
        if let Some(ref c) = self.test_client {
            return c.clone();
        }

        let use_proxy = self
            .proxy
            .as_ref()
            .is_some_and(|cfg| url.host_str().is_none_or(|host| !cfg.bypasses_host(host)));
        if use_proxy {
            if let Some(ref c) = self.proxied_client {
                return c.clone();
            }
        }
        self.direct_client.clone()
    }

    async fn post_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        url: Url,
        bearer: Option<&SecretString>,
        body: &Req,
    ) -> Result<Resp, CscError> {
        let client = self.client_for_url(&url);
        let body_bytes = serde_json::to_vec(body).map_err(|_| CscError::InvalidResponse)?;
        let mut req = client
            .post(url)
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json")
            .body(body_bytes);
        if let Some(token) = bearer {
            req = req.header(AUTHORIZATION, format!("Bearer {}", token.expose_secret()));
        }
        let resp = req.send().await.map_err(map_csc_reqwest_err)?;
        let bytes = read_bounded_response(resp).await?;
        serde_json::from_slice(&bytes).map_err(|_| CscError::InvalidResponse)
    }

    async fn post_form<Resp: DeserializeOwned>(
        &self,
        url: Url,
        params: &[(&str, String)],
    ) -> Result<Resp, CscError> {
        let client = self.client_for_url(&url);
        let encoded: String = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(params.iter().map(|(k, v)| (*k, v.as_str())))
            .finish();
        let resp = client
            .post(url)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "application/json")
            .body(encoded)
            .send()
            .await
            .map_err(map_csc_reqwest_err)?;
        let bytes = read_bounded_response(resp).await?;
        serde_json::from_slice(&bytes).map_err(|_| CscError::InvalidResponse)
    }

    /// `POST /csc/v2/info`: Discover RSSP capabilities, OAuth2 endpoint, and methods.
    pub async fn info(&self) -> Result<CscInfoResponse, CscError> {
        let url = self.endpoint_url("/csc/v2/info")?;
        self.post_json(url, None, &json!({})).await
    }

    /// RFC 9126 Pushed Authorization Request (PAR) with PKCE `S256` and optional RFC 9396 RAR.
    pub async fn push_authorization_request(
        &self,
        oauth: &CscOAuthConfig,
        state: &str,
        pkce: &CscPkceChallenge,
        rar_details: Option<&[CscRarAuthorizationDetail]>,
    ) -> Result<CscParResponse, CscError> {
        let raw_par = oauth.par_endpoint.as_deref().ok_or(CscError::InvalidUrl)?;
        let par_url = self.validated_oauth_url(raw_par)?;
        let mut params = vec![
            ("client_id", oauth.client_id.clone()),
            ("response_type", "code".to_string()),
            ("redirect_uri", oauth.redirect_uri.clone()),
            ("scope", oauth.scope.clone()),
            ("state", state.to_string()),
            ("code_challenge", pkce.code_challenge.clone()),
            ("code_challenge_method", "S256".to_string()),
        ];
        if let Some(details) = rar_details {
            let json_str = serde_json::to_string(details).map_err(|_| CscError::InvalidResponse)?;
            params.push(("authorization_details", json_str));
        }
        self.post_form(par_url, &params).await
    }

    /// Exchange an OAuth 2.0 authorization code + PKCE `code_verifier` for a bearer access
    /// token (or SCAL2 SAD access token when `scope="credential"` + RAR was used).
    pub async fn exchange_authorization_code(
        &self,
        oauth: &CscOAuthConfig,
        code: &str,
        pkce: &CscPkceChallenge,
    ) -> Result<CscOAuthTokenResponse, CscError> {
        let token_url = self.validated_oauth_url(&oauth.token_endpoint)?;
        let params = vec![
            ("grant_type", "authorization_code".to_string()),
            ("client_id", oauth.client_id.clone()),
            ("redirect_uri", oauth.redirect_uri.clone()),
            ("code", code.to_string()),
            ("code_verifier", pkce.expose_verifier().to_string()),
        ];
        #[derive(Deserialize)]
        struct RawTokenResp {
            access_token: String,
            #[serde(default = "default_bearer")]
            token_type: String,
            expires_in: Option<u64>,
            refresh_token: Option<String>,
            scope: Option<String>,
        }
        fn default_bearer() -> String {
            "Bearer".into()
        }
        let raw: RawTokenResp = self.post_form(token_url, &params).await?;
        if raw.access_token.is_empty() {
            return Err(CscError::InvalidResponse);
        }
        Ok(CscOAuthTokenResponse {
            access_token: SecretString::from(raw.access_token),
            token_type: raw.token_type,
            expires_in: raw.expires_in,
            refresh_token: raw.refresh_token.map(SecretString::from),
            scope: raw.scope,
        })
    }

    /// `POST /csc/v2/credentials/list`: List remote credentials owned by the authenticated user.
    pub async fn credentials_list(
        &self,
        access_token: &SecretString,
        req: &CscCredentialsListRequest,
    ) -> Result<CscCredentialsListResponse, CscError> {
        let url = self.endpoint_url("/csc/v2/credentials/list")?;
        self.post_json(url, Some(access_token), req).await
    }

    /// `POST /csc/v2/credentials/info`: Retrieve certificate chain, algorithms, and SCAL level.
    pub async fn credential_info(
        &self,
        access_token: &SecretString,
        req: &CscCredentialInfoRequest,
    ) -> Result<CscCredentialInfoResponse, CscError> {
        let url = self.endpoint_url("/csc/v2/credentials/info")?;
        self.post_json(url, Some(access_token), req).await
    }

    /// `POST /csc/v2/credentials/authorize`: Obtain a hash-bound SCAL2 SAD via explicit PIN/OTP.
    pub async fn credentials_authorize(
        &self,
        access_token: &SecretString,
        req: &CscAuthorizeRequest,
    ) -> Result<CscAuthorizeResponse, CscError> {
        let url = self.endpoint_url("/csc/v2/credentials/authorize")?;
        let b64_hashes: Vec<String> = req.hashes.iter().map(|h| B64_STD.encode(h)).collect();
        let mut payload = json!({
            "credentialID": req.credential_id,
            "numSignatures": req.num_signatures,
            "hashes": b64_hashes,
            "hashAlgorithmOID": req.hash_algorithm_oid,
        });
        if let Some(ref pin) = req.pin {
            payload["PIN"] = Value::String(pin.expose_secret().to_string());
        }
        if let Some(ref otp) = req.otp {
            payload["OTP"] = Value::String(otp.expose_secret().to_string());
        }
        if let Some(ref desc) = req.description {
            payload["description"] = Value::String(desc.clone());
        }
        #[derive(Deserialize)]
        struct RawAuthResp {
            #[serde(rename = "SAD")]
            sad: String,
            #[serde(default = "default_sad_ttl", rename = "expiresIn")]
            expires_in: u64,
        }
        fn default_sad_ttl() -> u64 {
            3600
        }
        let raw: RawAuthResp = self.post_json(url, Some(access_token), &payload).await?;
        if raw.sad.is_empty() {
            return Err(CscError::InvalidResponse);
        }
        Ok(CscAuthorizeResponse {
            sad: SecretString::from(raw.sad),
            expires_in: raw.expires_in,
        })
    }

    /// `POST /csc/v2/signatures/signHash`: Sign one or more hashes remotely using an authorized SAD.
    pub async fn sign_hash(
        &self,
        access_token: &SecretString,
        req: &CscSignHashRequest,
    ) -> Result<CscSignHashResponse, CscError> {
        let url = self.endpoint_url("/csc/v2/signatures/signHash")?;
        let b64_hashes: Vec<String> = req.hashes.iter().map(|h| B64_STD.encode(h)).collect();
        let mut payload = json!({
            "credentialID": req.credential_id,
            "SAD": req.sad.expose_secret(),
            "hashes": b64_hashes,
            "hashAlgorithmOID": req.hash_algorithm_oid,
            "signAlgo": req.sign_algo_oid,
        });
        if let Some(ref params) = req.sign_algo_params {
            payload["signAlgoParams"] = Value::String(params.clone());
        }
        #[derive(Deserialize)]
        struct RawSignHashResp {
            signatures: Vec<String>,
        }
        let raw: RawSignHashResp = self.post_json(url, Some(access_token), &payload).await?;
        if raw.signatures.len() != req.hashes.len() {
            return Err(CscError::InvalidResponse);
        }
        let mut signatures = Vec::with_capacity(raw.signatures.len());
        for s in raw.signatures {
            let decoded = B64_STD
                .decode(s.trim())
                .map_err(|_| CscError::InvalidResponse)?;
            signatures.push(decoded);
        }
        Ok(CscSignHashResponse { signatures })
    }

    /// `POST /csc/v2/signatures/signDoc`: Delegate full AdES document signing to the QTSP.
    pub async fn sign_doc(
        &self,
        access_token: &SecretString,
        req: &CscSignDocRequest,
    ) -> Result<CscSignDocResponse, CscError> {
        let url = self.endpoint_url("/csc/v2/signatures/signDoc")?;
        let payload = json!({
            "credentialID": req.credential_id,
            "SAD": req.sad.expose_secret(),
            "documents": req.document_digests_or_docs,
        });
        #[derive(Deserialize)]
        struct RawSignDocResp {
            #[serde(default, rename = "DocumentWithSignature")]
            document_with_signature: Vec<String>,
        }
        let raw: RawSignDocResp = self.post_json(url, Some(access_token), &payload).await?;
        let mut docs = Vec::with_capacity(raw.document_with_signature.len());
        for d in raw.document_with_signature {
            docs.push(
                B64_STD
                    .decode(d.trim())
                    .map_err(|_| CscError::InvalidResponse)?,
            );
        }
        Ok(CscSignDocResponse {
            document_with_signature: docs,
        })
    }

    /// `POST /csc/v2/signatures/timestamp`: Request an RFC 3161 qualified timestamp token over CSC.
    pub async fn timestamp(
        &self,
        access_token: Option<&SecretString>,
        req: &CscTimestampRequest,
    ) -> Result<CscTimestampResponse, CscError> {
        let url = self.endpoint_url("/csc/v2/signatures/timestamp")?;
        #[derive(Deserialize)]
        struct RawTsResp {
            timestamp: String,
        }
        let raw: RawTsResp = self.post_json(url, access_token, req).await?;
        let der = B64_STD
            .decode(raw.timestamp.trim())
            .map_err(|_| CscError::InvalidResponse)?;
        Ok(CscTimestampResponse {
            timestamp_token_der: der,
        })
    }

    fn validated_oauth_url(&self, raw: &str) -> Result<Url, CscError> {
        #[cfg(test)]
        if self.test_client.is_some() {
            return Url::parse(raw).map_err(|_| CscError::InvalidUrl);
        }
        validate_csc_base_url(raw)
    }
}

fn map_csc_reqwest_err(e: reqwest::Error) -> CscError {
    if is_non_public_ip_error(&e) {
        CscError::NonPublicAddress
    } else if e.is_timeout() {
        CscError::Timeout
    } else {
        CscError::Connection
    }
}

async fn read_bounded_response(mut resp: reqwest::Response) -> Result<Vec<u8>, CscError> {
    match resp.status() {
        StatusCode::OK | StatusCode::CREATED => {}
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => return Err(CscError::Unauthorized),
        status => return Err(CscError::HttpStatus(status.as_u16())),
    }
    if resp
        .content_length()
        .is_some_and(|len| len as usize > MAX_CSC_RESPONSE_BYTES)
    {
        return Err(CscError::InvalidResponse);
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|_| CscError::Connection)? {
        if body.len().saturating_add(chunk.len()) > MAX_CSC_RESPONSE_BYTES {
            return Err(CscError::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    if body.is_empty() {
        return Err(CscError::InvalidResponse);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::csc::oauth::{build_credential_rar, generate_pkce_pair};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn mock_csc_v2_end_to_end_info_par_token_list_authorize_sign_hash() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            for _ in 0..6 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");

                let body = if first_line.contains("/csc/v2/info") {
                    r#"{"specs":"2.0.0.2","name":"Mock EU QTSP","region":"ES","authType":["oauth2code"],"methods":["credentials/list","credentials/info","credentials/authorize","signatures/signHash"]}"#.to_string()
                } else if first_line.contains("/oauth2/par") {
                    r#"{"request_uri":"urn:ietf:params:oauth:request_uri:mock-123","expires_in":90}"#
                        .to_string()
                } else if first_line.contains("/oauth2/token") {
                    r#"{"access_token":"tok-secret-123","token_type":"Bearer","expires_in":300,"scope":"credential"}"#
                        .to_string()
                } else if first_line.contains("/csc/v2/credentials/list") {
                    assert!(req
                        .to_ascii_lowercase()
                        .contains("authorization: bearer tok-secret-123"));
                    r#"{"credentialIDs":["cred-qes-1"]}"#.to_string()
                } else if first_line.contains("/csc/v2/credentials/authorize") {
                    r#"{"SAD":"sad-scal2-xyz","expiresIn":120}"#.to_string()
                } else if first_line.contains("/csc/v2/signatures/signHash") {
                    assert!(req.contains("sad-scal2-xyz"));
                    format!(
                        r#"{{"signatures":["{}"]}}"#,
                        B64_STD.encode(b"mock-sig-bytes")
                    )
                } else {
                    "{}".to_string()
                };

                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });

        let direct_client = Client::builder().no_proxy().build().unwrap();
        let client = CscClient {
            base_url: Url::parse(&format!("http://{addr}")).unwrap(),
            proxy: None,
            direct_client: direct_client.clone(),
            proxied_client: None,
            test_client: Some(direct_client),
        };

        let info = client.info().await.unwrap();
        assert_eq!(info.specs, "2.0.0.2");
        assert_eq!(info.region, "ES");

        let oauth = CscOAuthConfig {
            client_id: "firmica-desktop".into(),
            redirect_uri: "http://127.0.0.1:43210/callback".into(),
            authorization_endpoint: "https://qtsp.example.eu/oauth2/authorize".to_string(),
            token_endpoint: format!("http://{addr}/oauth2/token"),
            par_endpoint: Some(format!("http://{addr}/oauth2/par")),
            scope: "credential".into(),
        };
        let pkce = generate_pkce_pair([0x42u8; 32]);
        let rar = build_credential_rar(
            Some("cred-qes-1".into()),
            Some("eu_eidas_qes".into()),
            "2.16.840.1.101.3.4.2.1",
            &[(&[0xAAu8; 32], "contract.pdf")],
        );

        let par = client
            .push_authorization_request(&oauth, "state-1", &pkce, Some(&[rar]))
            .await
            .unwrap();
        assert_eq!(
            par.request_uri,
            "urn:ietf:params:oauth:request_uri:mock-123"
        );

        let tok = client
            .exchange_authorization_code(&oauth, "auth-code-9", &pkce)
            .await
            .unwrap();
        assert_eq!(tok.expose_access_token(), "tok-secret-123");

        let list = client
            .credentials_list(&tok.access_token, &CscCredentialsListRequest::default())
            .await
            .unwrap();
        assert_eq!(list.credential_ids, vec!["cred-qes-1"]);

        let auth = client
            .credentials_authorize(
                &tok.access_token,
                &CscAuthorizeRequest {
                    credential_id: "cred-qes-1".into(),
                    num_signatures: 1,
                    hashes: vec![vec![0xAAu8; 32]],
                    hash_algorithm_oid: "2.16.840.1.101.3.4.2.1".into(),
                    pin: Some(SecretString::from("123456")),
                    otp: Some(SecretString::from("654321")),
                    description: Some("Sign contract.pdf".into()),
                },
            )
            .await
            .unwrap();
        assert_eq!(auth.expires_in, 120);

        let signed = client
            .sign_hash(
                &tok.access_token,
                &CscSignHashRequest {
                    credential_id: "cred-qes-1".into(),
                    sad: auth.sad,
                    hashes: vec![vec![0xAAu8; 32]],
                    hash_algorithm_oid: "2.16.840.1.101.3.4.2.1".into(),
                    sign_algo_oid: "1.2.840.10045.4.3.2".into(),
                    sign_algo_params: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(signed.signatures, vec![b"mock-sig-bytes".to_vec()]);
        server.await.unwrap();
    }
}
