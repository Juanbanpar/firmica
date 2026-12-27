//! **eIDAS 2.0 OpenID4VP** (OpenID for Verifiable Presentations 1.0 / Draft 24+ / EUDI Wallet ARF)
//! sans-IO protocol models, `openid4vp://` URI parsing/building, **DCQL** (Digital Credentials
//! Query Language) deterministic credential matcher, and `vp_token` holder-bound cryptographic
//! verification (`kb+jwt` for SD-JWT VC and `DeviceSigned` over `OpenID4VPHandover` for mdoc).

use crate::{
    mdoc::{verify_mdoc, VerifiedMdoc, TAG_EMBEDDED_CBOR},
    oid4vci::{verify_jwk_signature, CredentialFormat},
    sd_jwt::{verify_sd_jwt, VerifiedSdJwt},
    status_list::{parse_jws_alg_str, resolve_alg_for_cert},
    uri::{
        extract_custom_scheme_query, is_valid_public_dns_name, parse_query_pairs,
        percent_encode_query_component, validate_public_https_url,
    },
    EaaError, MAX_EAA_INPUT_BYTES,
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use ciborium::Value as CborValue;
use der::{asn1::ObjectIdentifier, Decode};
use firmica_cbades::cose::{
    as_i128, build_sig_structure_sign1, cbor_int, decode_cbor_bounded, encode_cbor,
    encode_cose_signature, map_get_text, ALG_ES256, ALG_ES384, ALG_ES512, HDR_ALG, TAG_COSE_SIGN1,
};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    DigestAlgorithm, SignatureAlgorithm, SigningCapability, SigningKey,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Number, Value};
use std::collections::{BTreeMap, HashSet};
use x509_cert::{
    ext::pkix::{name::GeneralName, SubjectAltName},
    Certificate,
};

/// Custom URI scheme for OpenID4VP Authorization Requests (`openid4vp://`).
pub const OID4VP_URI_SCHEME: &str = "openid4vp";
/// Required `response_type` value for OpenID4VP presentations.
pub const OID4VP_RESPONSE_TYPE_VP_TOKEN: &str = "vp_token";
/// JWS `typ` value for signed OpenID4VP Request Objects (RFC 9101 / OID4VP §5.8).
pub const OID4VP_REQUEST_OBJECT_TYP: &str = "oauth-authz-req+jwt";

/// Maximum accepted `openid4vp://` URI length (16 KiB).
pub const MAX_OID4VP_URI_LEN: usize = 16 * 1024;
/// Maximum accepted OpenID4VP HTTPS URL length (2 KiB).
pub const MAX_OID4VP_URL_LEN: usize = 2048;
/// Maximum accepted OpenID4VP JSON / request object payload (1 MiB).
pub const MAX_OID4VP_JSON_BYTES: usize = 1024 * 1024;
/// Maximum credential queries inside a single [`DcqlQuery`].
pub const MAX_DCQL_CREDENTIALS: usize = 32;
/// Maximum claim queries inside a single [`CredentialQuery`].
pub const MAX_DCQL_CLAIMS: usize = 64;
/// Maximum path depth for a [`ClaimQuery`].
pub const MAX_DCQL_CLAIM_PATH_LEN: usize = 16;
/// Maximum credential set queries inside a [`DcqlQuery`].
pub const MAX_DCQL_SETS: usize = 16;
/// Maximum credential entries inside a [`VpTokenResponse`].
pub const MAX_VP_TOKEN_ENTRIES: usize = 32;

/// OpenID4VP `response_mode` values (OID4VP 1.0 §8.2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseMode {
    /// Wallet HTTP POSTs `vp_token` directly to `response_uri` (`direct_post`).
    DirectPost,
    /// Wallet HTTP POSTs JWE-encrypted `response` JWT to `response_uri` (`direct_post.jwt`).
    DirectPostJwt,
    /// Wallet returns `vp_token` via URI fragment redirect (`fragment`).
    Fragment,
}

impl ResponseMode {
    /// Canonical wire string representation.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectPost => "direct_post",
            Self::DirectPostJwt => "direct_post.jwt",
            Self::Fragment => "fragment",
        }
    }

    /// Parse from wire string.
    pub fn parse(s: &str) -> Result<Self, EaaError> {
        match s {
            "direct_post" => Ok(Self::DirectPost),
            "direct_post.jwt" => Ok(Self::DirectPostJwt),
            "fragment" => Ok(Self::Fragment),
            _ => Err(EaaError::InvalidProtocolRequest),
        }
    }
}

impl Serialize for ResponseMode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ResponseMode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(|_| serde::de::Error::custom("unsupported response_mode"))
    }
}

/// Parsed OpenID4VP 1.0 §5.9.3 `client_id` with its Client Identifier Prefix.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ClientIdScheme {
    /// `redirect_uri:<https-uri>` — verifier identified by its exact response/redirect URI.
    RedirectUri(String),
    /// `x509_san_dns:<dns-name>` — verifier authenticated by X.509 certificate `dNSName` SAN.
    X509SanDns(String),
    /// `x509_hash:<base64url-sha256>` — verifier authenticated by leaf certificate SHA-256 hash.
    X509Hash(String),
    /// `verifier_attestation:<id>` — verifier authenticated by a signed Verifier Attestation JWT.
    VerifierAttestation(String),
    /// Bare pre-registered client identifier without a `<prefix>:` scheme.
    PreRegistered(String),
}

impl ClientIdScheme {
    /// Parse and validate an OpenID4VP 1.0 `client_id` string.
    ///
    /// Recognizes `redirect_uri:`, `x509_san_dns:`, `x509_hash:`, `verifier_attestation:`, and
    /// bare pre-registered client IDs (without `:`). Rejects unknown `<prefix>:` schemes
    /// fail-closed.
    pub fn parse(raw: &str) -> Result<Self, EaaError> {
        if raw.is_empty()
            || raw.len() > MAX_OID4VP_URL_LEN
            || raw.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(EaaError::InvalidProtocolRequest);
        }
        if let Some(uri) = raw.strip_prefix("redirect_uri:") {
            validate_public_https_url(uri, MAX_OID4VP_URL_LEN, false)?;
            return Ok(Self::RedirectUri(uri.to_string()));
        }
        if let Some(dns) = raw.strip_prefix("x509_san_dns:") {
            if !is_valid_public_dns_name(dns) {
                return Err(EaaError::InvalidProtocolRequest);
            }
            return Ok(Self::X509SanDns(dns.to_string()));
        }
        if let Some(hash) = raw.strip_prefix("x509_hash:") {
            let decoded = B64_URL
                .decode(hash)
                .map_err(|_| EaaError::InvalidProtocolRequest)?;
            if decoded.len() != 32 {
                return Err(EaaError::InvalidProtocolRequest);
            }
            return Ok(Self::X509Hash(hash.to_string()));
        }
        if let Some(att) = raw.strip_prefix("verifier_attestation:") {
            if att.is_empty() {
                return Err(EaaError::InvalidProtocolRequest);
            }
            return Ok(Self::VerifierAttestation(att.to_string()));
        }
        if raw.contains(':') {
            // Unknown or unsupported client_id prefix: fail closed.
            return Err(EaaError::InvalidProtocolRequest);
        }
        Ok(Self::PreRegistered(raw.to_string()))
    }

    /// Reconstruct the wire `client_id` string.
    pub fn to_client_id_string(&self) -> String {
        match self {
            Self::RedirectUri(v) => format!("redirect_uri:{v}"),
            Self::X509SanDns(v) => format!("x509_san_dns:{v}"),
            Self::X509Hash(v) => format!("x509_hash:{v}"),
            Self::VerifierAttestation(v) => format!("verifier_attestation:{v}"),
            Self::PreRegistered(v) => v.clone(),
        }
    }
}

/// One segment in a DCQL claim path (OID4VP 1.0 §7.1).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum ClaimPathSegment {
    /// Object key (or mdoc namespace / element identifier).
    Key(String),
    /// Non-negative JSON array element index.
    Index(usize),
    /// `null` wildcard matching every element of an array.
    All,
}

impl Serialize for ClaimPathSegment {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Key(k) => serializer.serialize_str(k),
            Self::Index(i) => serializer.serialize_u64(*i as u64),
            Self::All => serializer.serialize_none(),
        }
    }
}

impl<'de> Deserialize<'de> for ClaimPathSegment {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let v = Value::deserialize(deserializer)?;
        match v {
            Value::String(s) if !s.is_empty() => Ok(Self::Key(s)),
            Value::Number(n) => {
                let idx = n
                    .as_u64()
                    .and_then(|u| usize::try_from(u).ok())
                    .ok_or_else(|| serde::de::Error::custom("claim path index must be >= 0"))?;
                Ok(Self::Index(idx))
            }
            Value::Null => Ok(Self::All),
            _ => Err(serde::de::Error::custom(
                "DCQL claim path segment must be non-empty string, non-negative integer, or null",
            )),
        }
    }
}

/// Format-specific metadata constraints inside a DCQL [`CredentialQuery`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialQueryMeta {
    /// Allowed Verifiable Credential Type URIs (`vct_values`) for `dc+sd-jwt` / `vc+sd-jwt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vct_values: Option<Vec<String>>,
    /// Required ISO/IEC 18013-5 document type (`doctype_value`) for `mso_mdoc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctype_value: Option<String>,
}

/// One requested claim inside a DCQL [`CredentialQuery`] (OID4VP 1.0 §6.3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClaimQuery {
    /// Optional identifier referenced by `CredentialQuery.claim_sets`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Non-empty claim path (e.g. `["given_name"]` or `["eu.europa.ec.eudi.pid.1", "family_name"]`).
    pub path: Vec<ClaimPathSegment>,
    /// Optional set of acceptable claim values (exact JSON match).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<Value>>,
    /// Optional ISO/IEC 18013-5 `intent_to_retain` flag for mdoc claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_to_retain: Option<bool>,
}

/// One credential requirement inside a [`DcqlQuery`] (OID4VP 1.0 §6.1).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialQuery {
    /// Unique identifier (`[A-Za-z0-9_-]+`) echoed as the key in `vp_token`.
    pub id: String,
    /// Required credential format (`dc+sd-jwt`, `vc+sd-jwt`, `mso_mdoc`).
    pub format: CredentialFormat,
    /// Optional format-specific metadata (`vct_values` / `doctype_value`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<CredentialQueryMeta>,
    /// Optional list of requested claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Vec<ClaimQuery>>,
    /// Optional alternative combinations of `ClaimQuery.id` values (evaluated in preference order).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_sets: Option<Vec<Vec<String>>>,
    /// Whether multiple credentials matching this query may be returned.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub multiple: Option<bool>,
    /// Whether cryptographic holder binding (`kb+jwt` / `DeviceSigned`) is required (default `true`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_cryptographic_holder_binding: Option<bool>,
}

fn default_true() -> bool {
    true
}

/// Combination constraint over [`CredentialQuery`] IDs (OID4VP 1.0 §6.2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialSetQuery {
    /// Non-empty list of alternative options; each option is a list of `CredentialQuery.id`s
    /// that must all be presented together.
    pub options: Vec<Vec<String>>,
    /// Whether this credential set is mandatory (defaults to `true`).
    #[serde(default = "default_true")]
    pub required: bool,
    /// Optional human-readable purpose metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<Value>,
}

/// **DCQL** (Digital Credentials Query Language) query object (OID4VP 1.0 §6).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcqlQuery {
    /// Non-empty list of requested credentials.
    pub credentials: Vec<CredentialQuery>,
    /// Optional boolean/set combinations over `credentials` IDs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_sets: Option<Vec<CredentialSetQuery>>,
}

impl DcqlQuery {
    /// Validate DCQL structural invariants (unique valid IDs, bounded sizes, valid references).
    pub fn validate(&self) -> Result<(), EaaError> {
        if self.credentials.is_empty() || self.credentials.len() > MAX_DCQL_CREDENTIALS {
            return Err(EaaError::InvalidProtocolRequest);
        }
        let mut query_ids = HashSet::new();
        for cq in &self.credentials {
            if !is_valid_dcql_id(&cq.id) || !query_ids.insert(cq.id.as_str()) {
                return Err(EaaError::InvalidProtocolRequest);
            }
            if let Some(ref meta) = cq.meta {
                if let Some(ref vcts) = meta.vct_values {
                    if vcts.is_empty() || vcts.iter().any(|v| v.is_empty()) {
                        return Err(EaaError::InvalidProtocolRequest);
                    }
                }
                if let Some(ref dt) = meta.doctype_value {
                    if dt.is_empty() {
                        return Err(EaaError::InvalidProtocolRequest);
                    }
                }
            }
            let mut claim_ids = HashSet::new();
            if let Some(ref claims) = cq.claims {
                if claims.len() > MAX_DCQL_CLAIMS {
                    return Err(EaaError::InputTooLarge);
                }
                for cl in claims {
                    if cl.path.is_empty() || cl.path.len() > MAX_DCQL_CLAIM_PATH_LEN {
                        return Err(EaaError::InvalidProtocolRequest);
                    }
                    if let Some(ref cid) = cl.id {
                        if !is_valid_dcql_id(cid) || !claim_ids.insert(cid.as_str()) {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                    if let Some(ref vals) = cl.values {
                        if vals.is_empty() {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                }
            }
            if let Some(ref sets) = cq.claim_sets {
                if sets.is_empty() || cq.claims.is_none() {
                    return Err(EaaError::InvalidProtocolRequest);
                }
                for set in sets {
                    if set.is_empty() {
                        return Err(EaaError::InvalidProtocolRequest);
                    }
                    for cid in set {
                        if !claim_ids.contains(cid.as_str()) {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                }
            }
        }
        if let Some(ref sets) = self.credential_sets {
            if sets.is_empty() || sets.len() > MAX_DCQL_SETS {
                return Err(EaaError::InvalidProtocolRequest);
            }
            for set in sets {
                if set.options.is_empty() {
                    return Err(EaaError::InvalidProtocolRequest);
                }
                for option in &set.options {
                    if option.is_empty() {
                        return Err(EaaError::InvalidProtocolRequest);
                    }
                    for qid in option {
                        if !query_ids.contains(qid.as_str()) {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn is_valid_dcql_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// OpenID4VP 1.0 Authorization Request (inline or by-reference `request_uri`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationRequest {
    /// Must be `"vp_token"` for inline requests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_type: Option<String>,
    /// Delivery mode (`direct_post`, `direct_post.jwt`, or `fragment`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_mode: Option<ResponseMode>,
    /// Verifier identifier with OID4VP 1.0 prefix (`redirect_uri:`, `x509_san_dns:`, etc.).
    pub client_id: String,
    /// Verifier endpoint receiving `direct_post` / `direct_post.jwt` responses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_uri: Option<String>,
    /// Optional redirect URI when `response_mode == fragment`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_uri: Option<String>,
    /// Unpredictable verifier challenge bound into `kb+jwt` / `DeviceSigned`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
    /// Optional opaque verifier state echoed back in [`VpTokenResponse`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    /// Optional public `https://` URL referencing a signed/JSON Request Object (JAR).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_uri: Option<String>,
    /// Optional HTTP method for retrieving `request_uri` (`"get"` or `"post"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_uri_method: Option<String>,
    /// DCQL query specifying the requested credentials and claims.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dcql_query: Option<DcqlQuery>,
    /// Optional verifier `client_metadata` JSON object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_metadata: Option<Value>,
}

impl AuthorizationRequest {
    /// Parse the `client_id` into its typed [`ClientIdScheme`].
    pub fn parsed_client_id(&self) -> Result<ClientIdScheme, EaaError> {
        ClientIdScheme::parse(&self.client_id)
    }

    /// Validate all OpenID4VP 1.0 structural, scheme, and URL invariants.
    pub fn validate(&self) -> Result<(), EaaError> {
        let parsed_cid = ClientIdScheme::parse(&self.client_id)?;

        if let Some(ref st) = self.state {
            if st.is_empty() || st.len() > 512 {
                return Err(EaaError::InvalidProtocolRequest);
            }
        }
        if let Some(ref method) = self.request_uri_method {
            if !matches!(method.as_str(), "get" | "post") {
                return Err(EaaError::InvalidProtocolRequest);
            }
        }

        if let Some(ref req_uri) = self.request_uri {
            validate_public_https_url(req_uri, MAX_OID4VP_URL_LEN, true)?;
            // RFC 9101 / OID4VP: request_uri must not be combined with inline dcql_query.
            if self.dcql_query.is_some() {
                return Err(EaaError::InvalidProtocolRequest);
            }
            return Ok(());
        }

        // Inline Authorization Request requirements.
        if self.response_type.as_deref() != Some(OID4VP_RESPONSE_TYPE_VP_TOKEN) {
            return Err(EaaError::InvalidProtocolRequest);
        }
        let mode = self.response_mode.ok_or(EaaError::InvalidProtocolRequest)?;
        let nonce = self
            .nonce
            .as_deref()
            .ok_or(EaaError::InvalidProtocolRequest)?;
        if nonce.is_empty() || nonce.len() > 512 {
            return Err(EaaError::InvalidProtocolRequest);
        }
        let dcql = self
            .dcql_query
            .as_ref()
            .ok_or(EaaError::InvalidProtocolRequest)?;
        dcql.validate()?;

        match mode {
            ResponseMode::DirectPost | ResponseMode::DirectPostJwt => {
                let resp_uri = self
                    .response_uri
                    .as_deref()
                    .ok_or(EaaError::InvalidProtocolRequest)?;
                validate_public_https_url(resp_uri, MAX_OID4VP_URL_LEN, false)?;
                if self.redirect_uri.is_some() {
                    return Err(EaaError::InvalidProtocolRequest);
                }
                if let ClientIdScheme::RedirectUri(ref cid_uri) = parsed_cid {
                    if resp_uri != cid_uri {
                        return Err(EaaError::InvalidProtocolRequest);
                    }
                }
            }
            ResponseMode::Fragment => {
                if self.response_uri.is_some() {
                    return Err(EaaError::InvalidProtocolRequest);
                }
                if let Some(ref redir) = self.redirect_uri {
                    validate_public_https_url(redir, MAX_OID4VP_URL_LEN, false)?;
                    if let ClientIdScheme::RedirectUri(ref cid_uri) = parsed_cid {
                        if redir != cid_uri {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Parse and validate a bounded JSON [`AuthorizationRequest`].
    pub fn from_json(raw: &[u8]) -> Result<Self, EaaError> {
        if raw.is_empty() || raw.len() > MAX_OID4VP_JSON_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        let req: Self =
            serde_json::from_slice(raw).map_err(|_| EaaError::InvalidProtocolRequest)?;
        req.validate()?;
        Ok(req)
    }

    /// Serialize this validated request into an `openid4vp://?...` URI.
    pub fn to_uri(&self) -> Result<String, EaaError> {
        self.validate()?;
        let mut params: Vec<(&str, String)> = Vec::new();
        params.push(("client_id", self.client_id.clone()));
        if let Some(ref req_uri) = self.request_uri {
            params.push(("request_uri", req_uri.clone()));
            if let Some(ref method) = self.request_uri_method {
                params.push(("request_uri_method", method.clone()));
            }
        } else {
            if let Some(ref rt) = self.response_type {
                params.push(("response_type", rt.clone()));
            }
            if let Some(mode) = self.response_mode {
                params.push(("response_mode", mode.as_str().into()));
            }
            if let Some(ref uri) = self.response_uri {
                params.push(("response_uri", uri.clone()));
            }
            if let Some(ref uri) = self.redirect_uri {
                params.push(("redirect_uri", uri.clone()));
            }
            if let Some(ref nonce) = self.nonce {
                params.push(("nonce", nonce.clone()));
            }
            if let Some(ref state) = self.state {
                params.push(("state", state.clone()));
            }
            if let Some(ref dcql) = self.dcql_query {
                let json =
                    serde_json::to_string(dcql).map_err(|_| EaaError::InvalidProtocolRequest)?;
                params.push(("dcql_query", json));
            }
            if let Some(ref meta) = self.client_metadata {
                let json =
                    serde_json::to_string(meta).map_err(|_| EaaError::InvalidProtocolRequest)?;
                params.push(("client_metadata", json));
            }
        }

        let query = params
            .into_iter()
            .map(|(k, v)| format!("{k}={}", percent_encode_query_component(&v)))
            .collect::<Vec<_>>()
            .join("&");
        let uri = format!("{OID4VP_URI_SCHEME}://?{query}");
        if uri.len() > MAX_OID4VP_URI_LEN {
            return Err(EaaError::InputTooLarge);
        }
        Ok(uri)
    }
}

/// Parse and validate an `openid4vp://?...` Authorization Request URI.
pub fn parse_oid4vp_uri(uri: &str) -> Result<AuthorizationRequest, EaaError> {
    let query = extract_custom_scheme_query(uri, OID4VP_URI_SCHEME, MAX_OID4VP_URI_LEN)?;
    let pairs = parse_query_pairs(query)?;
    let mut seen = HashSet::new();
    let mut req = AuthorizationRequest::default();

    for (k, v) in pairs {
        if !seen.insert(k.clone()) {
            return Err(EaaError::InvalidUri);
        }
        match k.as_str() {
            "client_id" => req.client_id = v,
            "response_type" => req.response_type = Some(v),
            "response_mode" => req.response_mode = Some(ResponseMode::parse(&v)?),
            "response_uri" => req.response_uri = Some(v),
            "redirect_uri" => req.redirect_uri = Some(v),
            "nonce" => req.nonce = Some(v),
            "state" => req.state = Some(v),
            "request_uri" => req.request_uri = Some(v),
            "request_uri_method" => req.request_uri_method = Some(v),
            "dcql_query" => {
                let dcql: DcqlQuery =
                    serde_json::from_str(&v).map_err(|_| EaaError::InvalidProtocolRequest)?;
                req.dcql_query = Some(dcql);
            }
            "client_metadata" => {
                let meta: Value =
                    serde_json::from_str(&v).map_err(|_| EaaError::InvalidProtocolRequest)?;
                req.client_metadata = Some(meta);
            }
            // Ignore unknown extension parameters unless they violate syntax.
            _ => {}
        }
    }

    req.validate()?;
    Ok(req)
}

/// Cryptographically verified signer material for an OpenID4VP Request Object.
///
/// Offline parsing validates cryptographic signature and scheme-specific identity binding
/// (`dNSName` SAN for `x509_san_dns:`, SHA-256 leaf DER hash for `x509_hash:`). Callers MUST
/// still validate CA trust-anchor chains and revocation status for `X509Chain` signers before
/// presenting trust indicators to the user.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VpRequestSigner {
    /// Unsigned JSON Request Object (permitted only for `redirect_uri:` and `pre_registered`).
    Unsigned,
    /// Verified X.509 certificate chain (`x5c`, leaf first) bound to `x509_san_dns:` or `x509_hash:`.
    X509Chain(Vec<Vec<u8>>),
    /// Verified public JWK or caller-pinned fallback certificate for `pre_registered` verifiers.
    Key {
        /// Public JWK from header `jwk`, if verified via JWK.
        jwk: Option<Value>,
        /// Caller-supplied certificate DER, if verified via `fallback_verifier_cert_der`.
        cert_der: Option<Vec<u8>>,
    },
}

/// Verified OpenID4VP Request Object paired with its authenticated verifier signer identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedVpRequestObject {
    /// Validated inline [`AuthorizationRequest`].
    pub request: AuthorizationRequest,
    /// Signer material that authenticated this request object.
    pub signer: VpRequestSigner,
}

const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");

/// Parse and cryptographically verify an OpenID4VP Request Object retrieved from `request_uri`,
/// binding its `client_id` to both `expected_client_id` (from the outer `openid4vp://` URI)
/// and the signing key required by its [`ClientIdScheme`] (OID4VP 1.0 §5.9.3 / RFC 9101).
///
/// Security invariants enforced fail-closed:
/// - `request.client_id` MUST equal `expected_client_id`.
/// - `x509_san_dns:<dns>`: MUST be a signed `oauth-authz-req+jwt` carrying `x5c` (never bare `jwk`
///   or unsigned JSON); the leaf certificate MUST NOT be self-signed (`issuer != subject`) and
///   MUST contain an exact `dNSName` SAN matching `<dns>`. (Callers must still validate the
///   returned [`VpRequestSigner::X509Chain`] against their trust store.)
/// - `x509_hash:<b64url-sha256>`: MUST be a signed `oauth-authz-req+jwt` carrying `x5c` (never
///   bare `jwk` or unsigned JSON) whose leaf certificate DER SHA-256 equals `<b64url-sha256>`.
/// - `verifier_attestation:`: fails closed (`UnsupportedAlgorithm`) until attestation JWT chain
///   verification is implemented.
/// - `redirect_uri:`: MUST be an unsigned JSON object (signed request objects are rejected per
///   OID4VP 1.0 §5.9.3).
/// - `PreRegistered`: accepts either unsigned JSON or JWS signed by `fallback_verifier_cert_der`,
///   `x5c`, or `jwk`.
pub fn parse_vp_request_object(
    raw: &str,
    expected_client_id: &str,
    fallback_verifier_cert_der: Option<&[u8]>,
) -> Result<VerifiedVpRequestObject, EaaError> {
    if expected_client_id.is_empty() {
        return Err(EaaError::InvalidOptions);
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_OID4VP_JSON_BYTES {
        return Err(EaaError::InputTooLarge);
    }

    if trimmed.starts_with('{') {
        let req = AuthorizationRequest::from_json(trimmed.as_bytes())?;
        if req.request_uri.is_some() || req.client_id != expected_client_id {
            return Err(EaaError::InvalidKeyBinding);
        }
        return match req.parsed_client_id()? {
            ClientIdScheme::RedirectUri(_) | ClientIdScheme::PreRegistered(_) => {
                Ok(VerifiedVpRequestObject {
                    request: req,
                    signer: VpRequestSigner::Unsigned,
                })
            }
            // OID4VP 1.0 §5.9.3: x509_* and verifier_attestation MUST be cryptographically signed.
            ClientIdScheme::X509SanDns(_)
            | ClientIdScheme::X509Hash(_)
            | ClientIdScheme::VerifierAttestation(_) => Err(EaaError::InvalidKeyBinding),
        };
    }

    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(EaaError::InvalidFormat);
    }
    let header_bytes = B64_URL
        .decode(parts[0])
        .map_err(|_| EaaError::InvalidFormat)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidProtocolRequest)?;
    if !typ.eq_ignore_ascii_case(OID4VP_REQUEST_OBJECT_TYP)
        && !typ.eq_ignore_ascii_case("application/oauth-authz-req+jwt")
    {
        return Err(EaaError::InvalidProtocolRequest);
    }
    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidFormat)?;
    let base_alg = parse_jws_alg_str(alg_str).ok_or(EaaError::UnsupportedAlgorithm)?;

    let payload_bytes = B64_URL
        .decode(parts[1])
        .map_err(|_| EaaError::InvalidFormat)?;
    let req = AuthorizationRequest::from_json(&payload_bytes)?;
    // A resolved request object must carry an inline query and match the outer client_id.
    if req.request_uri.is_some() || req.client_id != expected_client_id {
        return Err(EaaError::InvalidKeyBinding);
    }

    let sig_bytes = B64_URL
        .decode(parts[2])
        .map_err(|_| EaaError::InvalidSignature)?;
    let signing_input = format!("{}.{}", parts[0], parts[1]);

    let signer = match req.parsed_client_id()? {
        ClientIdScheme::RedirectUri(_) => {
            // OID4VP 1.0 §5.9.3: signed request objects MUST NOT be used with `redirect_uri:`.
            return Err(EaaError::InvalidKeyBinding);
        }
        ClientIdScheme::VerifierAttestation(_) => {
            // Fail closed: verifier_attestation JWT chain verification is not yet implemented.
            return Err(EaaError::UnsupportedAlgorithm);
        }
        ClientIdScheme::X509SanDns(expected_dns) => {
            if header.get("jwk").is_some() {
                return Err(EaaError::InvalidKeyBinding);
            }
            let chain = decode_x5c_chain(&header)?;
            let leaf = Certificate::from_der(&chain[0]).map_err(|_| EaaError::InvalidFormat)?;
            // Reject unchained self-signed certificates claiming an arbitrary DNS SAN.
            if leaf.tbs_certificate.issuer == leaf.tbs_certificate.subject {
                return Err(EaaError::InvalidKeyBinding);
            }
            verify_jws_with_cert(&leaf, base_alg, signing_input.as_bytes(), &sig_bytes)?;
            let dns_sans = extract_cert_dns_sans(&leaf)?;
            if !dns_sans
                .iter()
                .any(|san| san.eq_ignore_ascii_case(&expected_dns))
            {
                return Err(EaaError::InvalidKeyBinding);
            }
            VpRequestSigner::X509Chain(chain)
        }
        ClientIdScheme::X509Hash(expected_hash) => {
            if header.get("jwk").is_some() {
                return Err(EaaError::InvalidKeyBinding);
            }
            let chain = decode_x5c_chain(&header)?;
            let actual_hash = B64_URL.encode(firmica_signing::certificate_fingerprint(&chain[0]));
            if actual_hash != expected_hash {
                return Err(EaaError::InvalidKeyBinding);
            }
            let leaf = Certificate::from_der(&chain[0]).map_err(|_| EaaError::InvalidFormat)?;
            verify_jws_with_cert(&leaf, base_alg, signing_input.as_bytes(), &sig_bytes)?;
            VpRequestSigner::X509Chain(chain)
        }
        ClientIdScheme::PreRegistered(_) => {
            if let Some(cert_der) = fallback_verifier_cert_der {
                let cert = Certificate::from_der(cert_der).map_err(|_| EaaError::InvalidFormat)?;
                verify_jws_with_cert(&cert, base_alg, signing_input.as_bytes(), &sig_bytes)?;
                VpRequestSigner::Key {
                    jwk: None,
                    cert_der: Some(cert_der.to_vec()),
                }
            } else if header.get("x5c").is_some() {
                let chain = decode_x5c_chain(&header)?;
                let leaf = Certificate::from_der(&chain[0]).map_err(|_| EaaError::InvalidFormat)?;
                verify_jws_with_cert(&leaf, base_alg, signing_input.as_bytes(), &sig_bytes)?;
                VpRequestSigner::X509Chain(chain)
            } else if let Some(jwk) = header.get("jwk") {
                verify_jwk_signature(jwk, base_alg, alg_str, signing_input.as_bytes(), &sig_bytes)?;
                VpRequestSigner::Key {
                    jwk: Some(jwk.clone()),
                    cert_der: None,
                }
            } else {
                return Err(EaaError::InvalidKeyBinding);
            }
        }
    };

    Ok(VerifiedVpRequestObject {
        request: req,
        signer,
    })
}

fn decode_x5c_chain(header: &Value) -> Result<Vec<Vec<u8>>, EaaError> {
    let arr = header
        .get("x5c")
        .and_then(Value::as_array)
        .ok_or(EaaError::InvalidKeyBinding)?;
    if arr.is_empty() || arr.len() > 16 {
        return Err(EaaError::InvalidKeyBinding);
    }
    let mut chain = Vec::with_capacity(arr.len());
    for item in arr {
        let b64 = item.as_str().ok_or(EaaError::InvalidKeyBinding)?;
        let der = B64_STD.decode(b64).map_err(|_| EaaError::InvalidFormat)?;
        if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
            return Err(EaaError::InvalidFormat);
        }
        chain.push(der);
    }
    if let Some(x5t) = header.get("x5t#S256").and_then(Value::as_str) {
        let actual = B64_URL.encode(firmica_signing::certificate_fingerprint(&chain[0]));
        if actual != x5t {
            return Err(EaaError::InvalidSignature);
        }
    }
    Ok(chain)
}

fn verify_jws_with_cert(
    cert: &Certificate,
    base_alg: SignatureAlgorithm,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<(), EaaError> {
    let resolved = resolve_alg_for_cert(base_alg, cert);
    let check = check_signature(
        cert,
        resolved,
        signing_input,
        sig_bytes,
        resolved.ecdsa_coord_len().is_some(),
    );
    if check.status != Integrity::Valid {
        return Err(EaaError::InvalidSignature);
    }
    Ok(())
}

fn extract_cert_dns_sans(cert: &Certificate) -> Result<Vec<String>, EaaError> {
    let Some(ref exts) = cert.tbs_certificate.extensions else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for ext in exts {
        if ext.extn_id == OID_SUBJECT_ALT_NAME {
            let san = SubjectAltName::from_der(ext.extn_value.as_bytes())
                .map_err(|_| EaaError::InvalidFormat)?;
            for name in san.0 {
                if let GeneralName::DnsName(dns) = name {
                    out.push(dns.as_str().to_string());
                }
            }
        }
    }
    Ok(out)
}

/// Candidate parsed credential held in the wallet for deterministic DCQL matching.
#[derive(Clone, Debug)]
pub enum WalletCredential<'a> {
    /// Verified RFC 9901 SD-JWT VC (`dc+sd-jwt` / `vc+sd-jwt`).
    SdJwt(&'a VerifiedSdJwt),
    /// Verified ISO/IEC 18013-5 mdoc document (`mso_mdoc`).
    Mdoc(&'a VerifiedMdoc),
}

/// One deterministic credential match against a [`CredentialQuery`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DcqlCredentialMatch {
    /// Matched `CredentialQuery.id`.
    pub query_id: String,
    /// Zero-based index into the caller-provided candidate slice.
    pub credential_index: usize,
    /// Claim paths (in query/claim-set order) satisfied by this credential.
    pub matched_claims: Vec<Vec<ClaimPathSegment>>,
}

/// Deterministic result of evaluating a [`DcqlQuery`] against candidate wallet credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DcqlEvaluation {
    /// `true` iff all required credential queries / credential sets are satisfied.
    pub satisfied: bool,
    /// Map from `CredentialQuery.id` -> matching credentials in deterministic candidate order.
    pub matches: BTreeMap<String, Vec<DcqlCredentialMatch>>,
    /// Required `CredentialQuery.id` values that had no matching candidate.
    pub missing_query_ids: Vec<String>,
}

/// Deterministically evaluate a **DCQL** query against parsed `firmica-eaa` SD-JWT VC and
/// ISO/IEC 18013-5 mdoc credentials.
pub fn evaluate_dcql_query(
    query: &DcqlQuery,
    credentials: &[WalletCredential<'_>],
) -> Result<DcqlEvaluation, EaaError> {
    query.validate()?;
    let mut matches: BTreeMap<String, Vec<DcqlCredentialMatch>> = BTreeMap::new();

    for cq in &query.credentials {
        let mut cq_matches = Vec::new();
        for (idx, cred) in credentials.iter().enumerate() {
            if let Some(matched_claims) = match_credential_query(cq, cred) {
                cq_matches.push(DcqlCredentialMatch {
                    query_id: cq.id.clone(),
                    credential_index: idx,
                    matched_claims,
                });
            }
        }
        matches.insert(cq.id.clone(), cq_matches);
    }

    let mut missing_set = HashSet::new();
    let satisfied = if let Some(ref sets) = query.credential_sets {
        let mut all_required_ok = true;
        for set in sets {
            if !set.required {
                continue;
            }
            let set_ok = set.options.iter().any(|opt| {
                opt.iter()
                    .all(|qid| matches.get(qid).is_some_and(|m| !m.is_empty()))
            });
            if !set_ok {
                all_required_ok = false;
                if let Some(first_opt) = set.options.first() {
                    for qid in first_opt {
                        if matches.get(qid).is_none_or(Vec::is_empty) {
                            missing_set.insert(qid.clone());
                        }
                    }
                }
            }
        }
        all_required_ok
    } else {
        for cq in &query.credentials {
            if matches.get(&cq.id).is_none_or(Vec::is_empty) {
                missing_set.insert(cq.id.clone());
            }
        }
        missing_set.is_empty()
    };

    let mut missing_query_ids: Vec<String> = missing_set.into_iter().collect();
    missing_query_ids.sort();

    Ok(DcqlEvaluation {
        satisfied,
        matches,
        missing_query_ids,
    })
}

fn match_credential_query(
    cq: &CredentialQuery,
    cred: &WalletCredential<'_>,
) -> Option<Vec<Vec<ClaimPathSegment>>> {
    match (&cq.format, cred) {
        (CredentialFormat::DcSdJwt | CredentialFormat::VcSdJwt, WalletCredential::SdJwt(sd)) => {
            if let Some(ref typ) = sd.typ {
                let want = cq.format.as_str();
                if !typ.eq_ignore_ascii_case(want) {
                    return None;
                }
            }
            if let Some(ref meta) = cq.meta {
                if let Some(ref vcts) = meta.vct_values {
                    let actual_vct = sd.vct.as_deref()?;
                    if !vcts.iter().any(|v| v == actual_vct) {
                        return None;
                    }
                }
            }
            if cq.require_cryptographic_holder_binding == Some(true) && sd.holder_jwk.is_none() {
                return None;
            }
            let root = Value::Object(sd.disclosed_claims.clone());
            match_claims_and_sets(cq, |claim| sd_jwt_claim_matches(&root, claim))
        }
        (CredentialFormat::MsoMdoc, WalletCredential::Mdoc(mdoc)) => {
            if let Some(ref meta) = cq.meta {
                if let Some(ref dt) = meta.doctype_value {
                    if mdoc.doc_type != *dt {
                        return None;
                    }
                }
            }
            match_claims_and_sets(cq, |claim| mdoc_claim_matches(mdoc, claim))
        }
        _ => None,
    }
}

fn match_claims_and_sets<F>(
    cq: &CredentialQuery,
    mut predicate: F,
) -> Option<Vec<Vec<ClaimPathSegment>>>
where
    F: FnMut(&ClaimQuery) -> bool,
{
    let Some(ref claims) = cq.claims else {
        return Some(Vec::new());
    };
    if let Some(ref claim_sets) = cq.claim_sets {
        for set in claim_sets {
            let mut matched = Vec::with_capacity(set.len());
            let mut all_ok = true;
            for cid in set {
                let Some(claim) = claims
                    .iter()
                    .find(|c| c.id.as_deref() == Some(cid.as_str()))
                else {
                    all_ok = false;
                    break;
                };
                if predicate(claim) {
                    matched.push(claim.path.clone());
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                return Some(matched);
            }
        }
        None
    } else {
        let mut matched = Vec::with_capacity(claims.len());
        for claim in claims {
            if !predicate(claim) {
                return None;
            }
            matched.push(claim.path.clone());
        }
        Some(matched)
    }
}

fn sd_jwt_claim_matches(root: &Value, claim: &ClaimQuery) -> bool {
    let mut current: Vec<&Value> = vec![root];
    for seg in &claim.path {
        let mut next = Vec::new();
        for node in current {
            match (seg, node) {
                (ClaimPathSegment::Key(k), Value::Object(map)) => {
                    if let Some(v) = map.get(k) {
                        next.push(v);
                    }
                }
                (ClaimPathSegment::Index(i), Value::Array(arr)) => {
                    if let Some(v) = arr.get(*i) {
                        next.push(v);
                    }
                }
                (ClaimPathSegment::All, Value::Array(arr)) => {
                    next.extend(arr.iter());
                }
                _ => {}
            }
        }
        if next.is_empty() {
            return false;
        }
        current = next;
    }
    if let Some(ref allowed) = claim.values {
        current.iter().any(|v| allowed.iter().any(|a| a == *v))
    } else {
        !current.is_empty()
    }
}

fn mdoc_claim_matches(mdoc: &VerifiedMdoc, claim: &ClaimQuery) -> bool {
    // OID4VP 1.0 Appendix B.2.3: mdoc claim paths begin with [namespace, element_identifier].
    if claim.path.len() < 2 {
        return false;
    }
    let (ClaimPathSegment::Key(ns), ClaimPathSegment::Key(elem_id)) =
        (&claim.path[0], &claim.path[1])
    else {
        return false;
    };
    let Some(attr) = mdoc
        .attributes
        .iter()
        .find(|a| a.namespace == *ns && a.element_identifier == *elem_id)
    else {
        return false;
    };
    let json_val = cbor_to_json(&attr.element_value);
    if claim.path.len() == 2 {
        if let Some(ref allowed) = claim.values {
            allowed.iter().any(|a| a == &json_val)
        } else {
            true
        }
    } else {
        let sub_claim = ClaimQuery {
            id: None,
            path: claim.path[2..].to_vec(),
            values: claim.values.clone(),
            intent_to_retain: claim.intent_to_retain,
        };
        sd_jwt_claim_matches(&json_val, &sub_claim)
    }
}

fn cbor_to_json(val: &CborValue) -> Value {
    match val {
        CborValue::Null => Value::Null,
        CborValue::Bool(b) => Value::Bool(*b),
        CborValue::Integer(_) => {
            if let Some(n) = as_i128(val) {
                if let Ok(u) = u64::try_from(n) {
                    Value::Number(u.into())
                } else if let Ok(i) = i64::try_from(n) {
                    Value::Number(i.into())
                } else {
                    Value::String(n.to_string())
                }
            } else {
                Value::Null
            }
        }
        CborValue::Float(f) => Number::from_f64(*f).map_or(Value::Null, Value::Number),
        CborValue::Text(s) => Value::String(s.clone()),
        CborValue::Bytes(b) => Value::String(B64_URL.encode(b)),
        CborValue::Array(arr) => Value::Array(arr.iter().map(cbor_to_json).collect()),
        CborValue::Map(entries) => {
            let mut map = Map::new();
            for (k, v) in entries {
                if let Some(ks) = k.as_text() {
                    map.insert(ks.to_string(), cbor_to_json(v));
                }
            }
            Value::Object(map)
        }
        CborValue::Tag(_, inner) => cbor_to_json(inner),
        _ => Value::Null,
    }
}

/// Build the deterministic **OID4VP 1.0 Appendix B.2.6.1** `SessionTranscript` CBOR binding
/// `client_id`, `nonce`, optional `jwk_thumbprint`, and `response_uri` into an ISO 18013-5
/// `OpenID4VPHandover`.
///
/// ```text
/// SessionTranscript = [null, null, ["OpenID4VPHandover", SHA-256(CBOR([client_id, nonce, jwk_thumbprint, response_uri]))]]
/// ```
pub fn build_openid4vp_session_transcript(
    client_id: &str,
    nonce: &str,
    response_uri: &str,
    jwk_thumbprint: Option<&[u8]>,
) -> Result<Vec<u8>, EaaError> {
    if client_id.is_empty() || nonce.is_empty() || response_uri.is_empty() {
        return Err(EaaError::InvalidOptions);
    }
    let handover_info = CborValue::Array(vec![
        CborValue::Text(client_id.into()),
        CborValue::Text(nonce.into()),
        match jwk_thumbprint {
            Some(tp) => CborValue::Bytes(tp.to_vec()),
            None => CborValue::Null,
        },
        CborValue::Text(response_uri.into()),
    ]);
    let handover_info_cbor = encode_cbor(&handover_info).map_err(|_| EaaError::InvalidMdoc)?;
    let handover_hash = DigestAlgorithm::Sha256.digest(&handover_info_cbor);
    let handover = CborValue::Array(vec![
        CborValue::Text("OpenID4VPHandover".into()),
        CborValue::Bytes(handover_hash),
    ]);
    let transcript = CborValue::Array(vec![CborValue::Null, CborValue::Null, handover]);
    encode_cbor(&transcript).map_err(|_| EaaError::InvalidMdoc)
}

/// Sign an ISO/IEC 18013-5 `DeviceSigned` over `session_transcript_cbor` for an issued mdoc
/// `Document` CBOR and wrap it into a `DeviceResponse` ready for OpenID4VP presentation.
pub fn present_mdoc_device_response(
    mdoc_document_cbor: &[u8],
    device_key: &mut dyn SigningKey,
    device_algorithm: SignatureAlgorithm,
    session_transcript_cbor: &[u8],
) -> Result<Vec<u8>, EaaError> {
    let mut doc_map = decode_cbor_bounded(mdoc_document_cbor)
        .map_err(|_| EaaError::InvalidMdoc)?
        .into_map()
        .map_err(|_| EaaError::InvalidMdoc)?;
    let doc_type = map_get_text(&doc_map, "docType")
        .and_then(CborValue::as_text)
        .ok_or(EaaError::InvalidMdoc)?
        .to_string();

    let cose_alg = match device_algorithm {
        SignatureAlgorithm::EcdsaP256Sha256 => ALG_ES256,
        SignatureAlgorithm::EcdsaP384Sha384 => ALG_ES384,
        SignatureAlgorithm::EcdsaP521Sha512 => ALG_ES512,
        _ => return Err(EaaError::UnsupportedAlgorithm),
    };

    let transcript_val =
        decode_cbor_bounded(session_transcript_cbor).map_err(|_| EaaError::InvalidOptions)?;
    let empty_dev_ns = CborValue::Tag(
        TAG_EMBEDDED_CBOR,
        Box::new(CborValue::Bytes(
            encode_cbor(&CborValue::Map(Vec::new())).map_err(|_| EaaError::InvalidMdoc)?,
        )),
    );
    let dev_auth_struct = CborValue::Array(vec![
        CborValue::Text("DeviceAuthentication".into()),
        transcript_val,
        CborValue::Text(doc_type),
        empty_dev_ns.clone(),
    ]);
    let dev_auth_tagged = encode_cbor(&CborValue::Tag(
        TAG_EMBEDDED_CBOR,
        Box::new(CborValue::Bytes(
            encode_cbor(&dev_auth_struct).map_err(|_| EaaError::InvalidMdoc)?,
        )),
    ))
    .map_err(|_| EaaError::InvalidMdoc)?;

    let protected_bytes = encode_cbor(&CborValue::Map(vec![(
        cbor_int(HDR_ALG),
        cbor_int(cose_alg),
    )]))
    .map_err(|_| EaaError::InvalidMdoc)?;
    let sig_structure = build_sig_structure_sign1(&protected_bytes, &[], &dev_auth_tagged)
        .map_err(|_| EaaError::InvalidMdoc)?;
    let input_kind =
        SigningCapability::preferred_input(device_key.capabilities(), device_algorithm)
            .ok_or(firmica_signing::SigningError::UnsupportedOperation)?;
    let raw_sig = input_kind.sign_message(device_key, device_algorithm, &sig_structure)?;
    let cose_sig = encode_cose_signature(device_algorithm, &raw_sig.value)
        .map_err(|_| EaaError::InvalidSignature)?;

    let dev_cose_sign1 = CborValue::Tag(
        TAG_COSE_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_bytes),
            CborValue::Map(Vec::new()),
            CborValue::Null,
            CborValue::Bytes(cose_sig),
        ])),
    );
    let device_signed = CborValue::Map(vec![
        (CborValue::Text("nameSpaces".into()), empty_dev_ns),
        (
            CborValue::Text("deviceAuth".into()),
            CborValue::Map(vec![(
                CborValue::Text("deviceSignature".into()),
                dev_cose_sign1,
            )]),
        ),
    ]);

    doc_map.retain(|(k, _)| k.as_text() != Some("deviceSigned"));
    doc_map.push((CborValue::Text("deviceSigned".into()), device_signed));

    let device_response = CborValue::Map(vec![
        (
            CborValue::Text("version".into()),
            CborValue::Text("1.0".into()),
        ),
        (
            CborValue::Text("documents".into()),
            CborValue::Array(vec![CborValue::Map(doc_map)]),
        ),
        (CborValue::Text("status".into()), cbor_int(0)),
    ]);
    encode_cbor(&device_response).map_err(|_| EaaError::InvalidMdoc)
}

/// OpenID4VP 1.0 Presentation Response (`vp_token` map + optional `state`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct VpTokenResponse {
    /// Map from DCQL `CredentialQuery.id` -> presented credential strings (compact SD-JWT VC or
    /// base64url-encoded ISO 18013-5 `DeviceResponse` CBOR).
    pub vp_token: BTreeMap<String, Vec<String>>,
    /// Optional verifier `state` echoed back unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
}

impl VpTokenResponse {
    /// Create an empty [`VpTokenResponse`] with optional echoed `state`.
    pub fn new(state: Option<String>) -> Self {
        Self {
            vp_token: BTreeMap::new(),
            state,
        }
    }

    /// Append a compact SD-JWT VC presentation under DCQL `query_id`.
    pub fn add_sd_jwt(&mut self, query_id: impl Into<String>, presentation: String) {
        self.vp_token
            .entry(query_id.into())
            .or_default()
            .push(presentation);
    }

    /// Base64URL-encode and append an ISO/IEC 18013-5 `DeviceResponse` CBOR presentation under `query_id`.
    pub fn add_mdoc_cbor(&mut self, query_id: impl Into<String>, device_response_cbor: &[u8]) {
        self.vp_token
            .entry(query_id.into())
            .or_default()
            .push(B64_URL.encode(device_response_cbor));
    }

    /// Encode `vp_token` (and optional `state`) as `application/x-www-form-urlencoded` pairs
    /// suitable for OpenID4VP `direct_post`.
    pub fn to_form_params(&self) -> Result<Vec<(String, String)>, EaaError> {
        if self.vp_token.is_empty() || self.vp_token.len() > MAX_VP_TOKEN_ENTRIES {
            return Err(EaaError::InvalidProtocolRequest);
        }
        let vp_json =
            serde_json::to_string(&self.vp_token).map_err(|_| EaaError::InvalidProtocolRequest)?;
        if vp_json.len() > MAX_EAA_INPUT_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        let mut params = vec![("vp_token".to_string(), vp_json)];
        if let Some(ref st) = self.state {
            params.push(("state".to_string(), st.clone()));
        }
        Ok(params)
    }

    /// Parse a JSON [`VpTokenResponse`], accepting both OID4VP 1.0 array values (`{"q1": ["..."]}`)
    /// and Draft 24 single-string values (`{"q1": "..."}`).
    pub fn from_json(raw: &[u8]) -> Result<Self, EaaError> {
        if raw.is_empty() || raw.len() > MAX_EAA_INPUT_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        let val: Value =
            serde_json::from_slice(raw).map_err(|_| EaaError::InvalidProtocolRequest)?;
        let obj = val.as_object().ok_or(EaaError::InvalidProtocolRequest)?;
        let vp_map = obj
            .get("vp_token")
            .and_then(Value::as_object)
            .ok_or(EaaError::InvalidProtocolRequest)?;
        if vp_map.is_empty() || vp_map.len() > MAX_VP_TOKEN_ENTRIES {
            return Err(EaaError::InvalidProtocolRequest);
        }
        let mut vp_token = BTreeMap::new();
        for (k, v) in vp_map {
            let entries = match v {
                Value::String(s) if !s.is_empty() => vec![s.clone()],
                Value::Array(arr) if !arr.is_empty() && arr.len() <= MAX_VP_TOKEN_ENTRIES => {
                    let mut list = Vec::with_capacity(arr.len());
                    for item in arr {
                        let s = item.as_str().ok_or(EaaError::InvalidProtocolRequest)?;
                        if s.is_empty() {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                        list.push(s.to_string());
                    }
                    list
                }
                _ => return Err(EaaError::InvalidProtocolRequest),
            };
            vp_token.insert(k.clone(), entries);
        }
        let state = obj
            .get("state")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        Ok(Self { vp_token, state })
    }
}

/// Verification parameters binding a [`VpTokenResponse`] to the verifier's exact session.
#[derive(Clone, Debug)]
pub struct VpVerificationOptions<'a> {
    /// Expected verifier `client_id` (verified against SD-JWT `kb+jwt` `aud` and mdoc `SessionTranscript`).
    pub expected_client_id: &'a str,
    /// Expected verifier challenge `nonce` (verified against SD-JWT `kb+jwt` `nonce` and mdoc `SessionTranscript`).
    pub expected_nonce: &'a str,
    /// Expected `response_uri` (used to build the OID4VP 1.0 `OpenID4VPHandover` `SessionTranscript` for mdoc).
    pub expected_response_uri: Option<&'a str>,
    /// Optional expected `state` echoed by the wallet.
    pub expected_state: Option<&'a str>,
    /// Optional JWK thumbprint bound into mdoc `OpenID4VPHandover` for `direct_post.jwt`.
    pub jwk_thumbprint: Option<&'a [u8]>,
    /// Optional caller-supplied `SessionTranscript` CBOR overriding the default OID4VP 1.0 handover.
    pub custom_session_transcript_cbor: Option<&'a [u8]>,
    /// Optional fallback issuer certificate DER when `x5c` / `x5chain` is omitted.
    pub fallback_issuer_cert_der: Option<&'a [u8]>,
}

/// One cryptographically verified presentation inside a [`VerifiedVpTokenResponse`].
#[derive(Clone, Debug, PartialEq)]
pub enum VerifiedVpCredential {
    /// Verified RFC 9901 SD-JWT VC with holder `kb+jwt` binding.
    SdJwt(VerifiedSdJwt),
    /// Verified ISO/IEC 18013-5 mdoc with holder `DeviceSigned` binding.
    Mdoc(VerifiedMdoc),
}

/// Result of cryptographically verifying a [`VpTokenResponse`] against session `nonce`/`aud`
/// and optional [`DcqlQuery`].
#[derive(Clone, Debug)]
pub struct VerifiedVpTokenResponse {
    /// Verified credentials grouped by DCQL `CredentialQuery.id`.
    pub presentations: BTreeMap<String, Vec<VerifiedVpCredential>>,
    /// DCQL evaluation result when a [`DcqlQuery`] was provided.
    pub dcql_evaluation: Option<DcqlEvaluation>,
    /// Echoed `state`, if present.
    pub state: Option<String>,
}

/// Cryptographically verify a [`VpTokenResponse`], enforcing `nonce` and `aud` (`client_id`)
/// holder key-binding on every SD-JWT VC (`kb+jwt`) and ISO/IEC 18013-5 mdoc (`DeviceSigned`),
/// and optionally confirming that all presented credentials satisfy `dcql_query`.
///
/// Fails closed if `kb+jwt` or `DeviceSigned` is missing (unless the matching `CredentialQuery`
/// explicitly sets `require_cryptographic_holder_binding: Some(false)`), or if `nonce`, `aud`,
/// `response_uri`, or `state` does not match.
pub fn verify_vp_token_response(
    response: &VpTokenResponse,
    dcql_query: Option<&DcqlQuery>,
    options: &VpVerificationOptions<'_>,
) -> Result<VerifiedVpTokenResponse, EaaError> {
    if options.expected_client_id.is_empty() || options.expected_nonce.is_empty() {
        return Err(EaaError::InvalidOptions);
    }
    if let Some(expected_state) = options.expected_state {
        if response.state.as_deref() != Some(expected_state) {
            return Err(EaaError::InvalidKeyBinding);
        }
    }
    if response.vp_token.is_empty() || response.vp_token.len() > MAX_VP_TOKEN_ENTRIES {
        return Err(EaaError::InvalidProtocolRequest);
    }
    if let Some(q) = dcql_query {
        q.validate()?;
    }

    let mut presentations: BTreeMap<String, Vec<VerifiedVpCredential>> = BTreeMap::new();
    let mut total_count = 0usize;

    for (query_id, raw_tokens) in &response.vp_token {
        if raw_tokens.is_empty() {
            return Err(EaaError::InvalidProtocolRequest);
        }
        total_count = total_count.saturating_add(raw_tokens.len());
        if total_count > MAX_VP_TOKEN_ENTRIES {
            return Err(EaaError::InputTooLarge);
        }

        let cq_opt = dcql_query.and_then(|q| q.credentials.iter().find(|c| c.id == *query_id));
        if dcql_query.is_some() && cq_opt.is_none() {
            return Err(EaaError::DcqlMismatch);
        }
        let require_binding =
            cq_opt.and_then(|c| c.require_cryptographic_holder_binding) != Some(false);

        let mut verified_list = Vec::with_capacity(raw_tokens.len());
        for raw_token in raw_tokens {
            let is_mdoc = match cq_opt.map(|c| &c.format) {
                Some(CredentialFormat::MsoMdoc) => true,
                Some(CredentialFormat::DcSdJwt | CredentialFormat::VcSdJwt) => false,
                _ => !raw_token.contains('~'),
            };

            if is_mdoc {
                let cbor = B64_URL
                    .decode(raw_token.trim())
                    .map_err(|_| EaaError::InvalidMdoc)?;
                let transcript = if let Some(custom) = options.custom_session_transcript_cbor {
                    Some(custom.to_vec())
                } else if let Some(resp_uri) = options.expected_response_uri {
                    Some(build_openid4vp_session_transcript(
                        options.expected_client_id,
                        options.expected_nonce,
                        resp_uri,
                        options.jwk_thumbprint,
                    )?)
                } else if require_binding {
                    return Err(EaaError::InvalidOptions);
                } else {
                    None
                };

                let docs = verify_mdoc(
                    &cbor,
                    transcript.as_deref(),
                    options.fallback_issuer_cert_der,
                )?;
                if docs.is_empty() {
                    return Err(EaaError::InvalidMdoc);
                }
                for doc in docs {
                    if require_binding && doc.device_signed_verified != Some(true) {
                        return Err(EaaError::InvalidKeyBinding);
                    }
                    verified_list.push(VerifiedVpCredential::Mdoc(doc));
                }
            } else {
                let verified = verify_sd_jwt(
                    raw_token,
                    Some(options.expected_client_id),
                    Some(options.expected_nonce),
                    options.fallback_issuer_cert_der,
                )?;
                if require_binding && verified.key_binding.is_none() {
                    return Err(EaaError::InvalidKeyBinding);
                }
                verified_list.push(VerifiedVpCredential::SdJwt(verified));
            }
        }
        presentations.insert(query_id.clone(), verified_list);
    }

    let dcql_evaluation = if let Some(q) = dcql_query {
        // Ensure every presented entry actually satisfies its targeted CredentialQuery,
        // and evaluate the full DCQL query (including credential_sets).
        for (qid, creds) in &presentations {
            let cq = q
                .credentials
                .iter()
                .find(|c| c.id == *qid)
                .ok_or(EaaError::DcqlMismatch)?;
            if cq.multiple != Some(true) && creds.len() > 1 {
                return Err(EaaError::DcqlMismatch);
            }
            for vc in creds {
                let wc = match vc {
                    VerifiedVpCredential::SdJwt(sd) => WalletCredential::SdJwt(sd),
                    VerifiedVpCredential::Mdoc(md) => WalletCredential::Mdoc(md),
                };
                if match_credential_query(cq, &wc).is_none() {
                    return Err(EaaError::DcqlMismatch);
                }
            }
        }
        let all_candidates: Vec<WalletCredential<'_>> = presentations
            .values()
            .flat_map(|v| v.iter())
            .map(|vc| match vc {
                VerifiedVpCredential::SdJwt(sd) => WalletCredential::SdJwt(sd),
                VerifiedVpCredential::Mdoc(md) => WalletCredential::Mdoc(md),
            })
            .collect();
        let eval = evaluate_dcql_query(q, &all_candidates)?;
        if !eval.satisfied {
            return Err(EaaError::DcqlMismatch);
        }
        Some(eval)
    } else {
        None
    };

    Ok(VerifiedVpTokenResponse {
        presentations,
        dcql_evaluation,
        state: response.state.clone(),
    })
}
