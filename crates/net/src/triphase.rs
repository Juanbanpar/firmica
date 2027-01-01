//! SSRF-hardened AutoFirma remote triphase batch client (`batchpresignerurl` /
//! `batchpostsignerurl`) matching pinned upstream `ctt-gob-es/clienteafirma@0d7f3cf`
//! (`BatchSigner.java`, `TriphaseDataParser.java`, `JSONPreSignBatchParser.java`,
//! `TriphaseDataSigner.java`).
//!
//! Security boundaries:
//! - Production clients require `https://` URLs with no embedded credentials or fragments,
//!   resolve DNS up front, verify every IP is globally routable ([`crate::is_public_ip`]),
//!   disable redirects and ambient proxies, and enforce strict timeouts and size limits.
//! - Bounds the number of pre-signed blobs ([`MAX_TRIPHASE_SIGNS`]) and individual `PRE`
//!   sizes ([`MAX_TRIPHASE_PRESIGN_BYTES`]) so a hostile server cannot force unbounded
//!   private-key operations.

use crate::{
    proxy::ProxyConfig,
    public_ip::is_public,
    resolver::{is_non_public_ip_error, PublicIpResolver},
};
use base64::{
    engine::general_purpose::{STANDARD as B64, URL_SAFE as B64URL},
    Engine,
};
use firmica_signing::{SignatureAlgorithm, SigningInput, SigningKey};
use reqwest::{
    header::{ACCEPT, CONTENT_TYPE},
    redirect::Policy,
    Client, StatusCode,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::IpAddr, sync::Arc, time::Duration};
use thiserror::Error;
use url::{Host, Url};

/// Maximum accepted length of a remote triphase endpoint URL.
pub const MAX_TRIPHASE_URL_LEN: usize = 2048;
/// Maximum accepted HTTP response body from pre-sign or post-sign (8 MiB).
pub const MAX_TRIPHASE_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of `TriSign` entries accepted in one triphase batch response.
pub const MAX_TRIPHASE_SIGNS: usize = 100;
/// Maximum decoded byte size of a single `PRE` blob to sign locally (1 MiB).
pub const MAX_TRIPHASE_PRESIGN_BYTES: usize = 1024 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(20);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30);

const PROP_PRESIGN: &str = "PRE";
const PROP_PKCS1: &str = "PK1";
const PROP_NEED_PRE: &str = "NEED_PRE";

/// Wire format of a remote AutoFirma triphase batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TriphaseBatchFormat {
    /// JSON batch (`json=<b64url>&certs=<certs>`).
    Json,
    /// XML batch (`xml=<b64url>&certs=<certs>`).
    Xml,
}

/// Errors from validating or executing a remote AutoFirma triphase batch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[non_exhaustive]
pub enum TriphaseError {
    /// Endpoint URL is not a valid public `https://` URL.
    #[error("triphase endpoint URL must be a valid public https:// URL")]
    InvalidUrl,
    /// Endpoint host resolved to a loopback, private, or non-public IP address.
    #[error("triphase endpoint resolved to a non-public address")]
    NonPublicAddress,
    /// Network request timed out.
    #[error("triphase batch request timed out")]
    Timeout,
    /// TCP or TLS connection failed.
    #[error("triphase batch connection failed")]
    Connection,
    /// Server returned an unexpected HTTP status code (e.g. 302, 400, 500).
    #[error("triphase batch server returned unexpected HTTP status {0}")]
    HttpStatus(u16),
    /// Server returned an oversized or empty HTTP response.
    #[error("triphase batch server returned an invalid or oversized response")]
    HttpResponse,
    /// Malformed or oversized `TriphaseData` / `PresignBatch` payload.
    #[error("malformed or oversized triphase batch response")]
    MalformedPayload,
    /// Local private-key signing failed or the selected key does not support the batch algorithm.
    #[error("local signing failed during triphase batch execution")]
    SigningFailed,
    /// Operation was cancelled by the user or session closed.
    #[error("triphase batch operation was cancelled")]
    Cancelled,
}

/// One individual signature entry inside [`TriphaseData`] (`TriphaseData.TriSign`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TriSign {
    /// Batch item identifier (`id` / `Id`).
    pub id: String,
    /// Optional sub-signature identifier (`signid`, used for countersignatures).
    pub sign_id: Option<String>,
    /// Key-value properties (`PRE`, `PK1`, `NEED_PRE`, server-side session state, etc.).
    pub params: BTreeMap<String, String>,
}

/// Parsed AutoFirma `TriphaseData` container.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TriphaseData {
    /// Optional format name reported by the server.
    pub format: Option<String>,
    /// Ordered list of individual signature entries.
    pub signs: Vec<TriSign>,
}

/// One partial pre-sign error item returned in a JSON `PresignBatch` (`results[]`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BatchDataResult {
    /// Batch item identifier.
    pub id: String,
    /// AutoFirma status string (e.g. `ERROR_PRE`, `DONE_AND_SAVED`, `SKIPPED`).
    pub result: String,
    /// Optional diagnostic description.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Parsed JSON pre-sign batch response (`{"td": ..., "results": [...]}`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PresignBatch {
    /// Triphase data to sign locally, if at least one item succeeded pre-signing.
    pub td: Option<TriphaseData>,
    /// Optional list of items that failed during server-side pre-signing.
    pub errors: Vec<BatchDataResult>,
}

/// Validate a public `https://` AutoFirma triphase batch endpoint URL.
pub fn validate_triphase_url(raw: &str) -> Result<Url, TriphaseError> {
    if raw.is_empty()
        || raw.len() > MAX_TRIPHASE_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(TriphaseError::InvalidUrl);
    }
    let url = Url::parse(raw).map_err(|_| TriphaseError::InvalidUrl)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(TriphaseError::InvalidUrl);
    }
    match url.host().ok_or(TriphaseError::InvalidUrl)? {
        Host::Ipv4(ip) => {
            if !is_public(IpAddr::V4(ip)) {
                return Err(TriphaseError::NonPublicAddress);
            }
        }
        Host::Ipv6(ip) => {
            if !is_public(IpAddr::V6(ip)) {
                return Err(TriphaseError::NonPublicAddress);
            }
        }
        Host::Domain(domain) => {
            let lowered = domain.trim_end_matches('.').to_ascii_lowercase();
            if lowered.is_empty()
                || !lowered.contains('.')
                || lowered == "localhost"
                || lowered.ends_with(".localhost")
                || lowered.ends_with(".local")
                || lowered.ends_with(".localdomain")
                || lowered.ends_with(".internal")
            {
                return Err(TriphaseError::InvalidUrl);
            }
        }
    }
    Ok(url)
}

/// Encode a certificate chain in AutoFirma's `BatchSigner.getCertChainAsBase64` wire format:
/// semicolon-separated URL-safe Base64 DER certificates (`leaf[;ca1;ca2...]`).
pub fn encode_cert_chain_b64url(chain_der: &[Vec<u8>]) -> Result<String, TriphaseError> {
    if chain_der.is_empty() || chain_der.len() > 32 {
        return Err(TriphaseError::MalformedPayload);
    }
    let mut out = String::new();
    for (idx, cert) in chain_der.iter().enumerate() {
        if cert.is_empty() {
            return Err(TriphaseError::MalformedPayload);
        }
        if idx > 0 {
            out.push(';');
        }
        out.push_str(&B64URL.encode(cert));
    }
    Ok(out)
}

/// Parse an AutoFirma JSON `PresignBatch` response (`{"td": ..., "results": [...]}`).
pub fn parse_presign_batch_json(raw: &[u8]) -> Result<PresignBatch, TriphaseError> {
    if raw.is_empty() || raw.len() > MAX_TRIPHASE_RESPONSE_BYTES {
        return Err(TriphaseError::MalformedPayload);
    }
    let root: serde_json::Value =
        serde_json::from_slice(raw).map_err(|_| TriphaseError::MalformedPayload)?;
    let obj = root.as_object().ok_or(TriphaseError::MalformedPayload)?;

    let td = match obj.get("td") {
        Some(val) if !val.is_null() => Some(parse_triphase_json_value(val)?),
        _ => None,
    };

    let mut errors = Vec::new();
    if let Some(res_val) = obj.get("results") {
        let arr = res_val.as_array().ok_or(TriphaseError::MalformedPayload)?;
        if arr.len() > MAX_TRIPHASE_SIGNS {
            return Err(TriphaseError::MalformedPayload);
        }
        for item in arr {
            let entry: BatchDataResult = serde_json::from_value(item.clone())
                .map_err(|_| TriphaseError::MalformedPayload)?;
            if entry.id.is_empty() || entry.result.is_empty() {
                return Err(TriphaseError::MalformedPayload);
            }
            errors.push(entry);
        }
    }

    Ok(PresignBatch { td, errors })
}

fn parse_triphase_json_value(val: &serde_json::Value) -> Result<TriphaseData, TriphaseError> {
    let obj = val.as_object().ok_or(TriphaseError::MalformedPayload)?;
    let format = obj
        .get("format")
        .and_then(|v| v.as_str())
        .map(ToOwned::to_owned);

    let mut signs = Vec::new();
    if let Some(signs_arr) = obj.get("signs").and_then(|v| v.as_array()) {
        for outer in signs_arr {
            let infos = outer
                .get("signinfo")
                .and_then(|v| v.as_array())
                .ok_or(TriphaseError::MalformedPayload)?;
            for info in infos {
                if signs.len() >= MAX_TRIPHASE_SIGNS {
                    return Err(TriphaseError::MalformedPayload);
                }
                signs.push(parse_tri_sign_json(info)?);
            }
        }
    } else if let Some(infos) = obj.get("signinfo").and_then(|v| v.as_array()) {
        for info in infos {
            if signs.len() >= MAX_TRIPHASE_SIGNS {
                return Err(TriphaseError::MalformedPayload);
            }
            signs.push(parse_tri_sign_json(info)?);
        }
    } else {
        return Err(TriphaseError::MalformedPayload);
    }

    Ok(TriphaseData { format, signs })
}

fn parse_tri_sign_json(info: &serde_json::Value) -> Result<TriSign, TriphaseError> {
    let obj = info.as_object().ok_or(TriphaseError::MalformedPayload)?;
    let id = obj
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or(TriphaseError::MalformedPayload)?
        .to_owned();
    let sign_id = obj
        .get("signid")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let params_obj = obj
        .get("params")
        .and_then(|v| v.as_object())
        .ok_or(TriphaseError::MalformedPayload)?;
    if params_obj.len() > 64 {
        return Err(TriphaseError::MalformedPayload);
    }
    let mut params = BTreeMap::new();
    for (k, v) in params_obj {
        let s = v.as_str().ok_or(TriphaseError::MalformedPayload)?;
        params.insert(k.clone(), s.to_owned());
    }
    Ok(TriSign {
        id,
        sign_id,
        params,
    })
}

/// Serialize [`TriphaseData`] into AutoFirma's `TriphaseDataParser.triphaseDataToJsonString` JSON format.
pub fn serialize_triphase_json(td: &TriphaseData) -> Result<String, TriphaseError> {
    let mut signinfo = Vec::with_capacity(td.signs.len());
    for sign in &td.signs {
        let mut entry = serde_json::Map::new();
        entry.insert("id".to_owned(), serde_json::Value::String(sign.id.clone()));
        if let Some(ref sid) = sign.sign_id {
            entry.insert("signid".to_owned(), serde_json::Value::String(sid.clone()));
        }
        let mut params = serde_json::Map::new();
        for (k, v) in &sign.params {
            params.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        entry.insert("params".to_owned(), serde_json::Value::Object(params));
        signinfo.push(serde_json::Value::Object(entry));
    }
    let mut root = serde_json::Map::new();
    if let Some(ref fmt) = td.format {
        root.insert("format".to_owned(), serde_json::Value::String(fmt.clone()));
    }
    root.insert("signinfo".to_owned(), serde_json::Value::Array(signinfo));
    serde_json::to_string(&serde_json::Value::Object(root))
        .map_err(|_| TriphaseError::MalformedPayload)
}

/// Parse an AutoFirma XML `TriphaseData` document (`<xml><firmas><firma>...</firma></firmas></xml>`).
pub fn parse_triphase_xml(raw: &[u8]) -> Result<TriphaseData, TriphaseError> {
    if raw.is_empty() || raw.len() > MAX_TRIPHASE_RESPONSE_BYTES {
        return Err(TriphaseError::MalformedPayload);
    }
    let text = std::str::from_utf8(raw).map_err(|_| TriphaseError::MalformedPayload)?;
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 8192,
        ..Default::default()
    };
    let doc = roxmltree::Document::parse_with_options(text, opts)
        .map_err(|_| TriphaseError::MalformedPayload)?;
    let root = doc.root_element();
    let firmas = if root.tag_name().name().eq_ignore_ascii_case("firmas") {
        root
    } else {
        root.children()
            .find(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("firmas"))
            .ok_or(TriphaseError::MalformedPayload)?
    };
    let format = firmas.attribute("format").map(ToOwned::to_owned);

    let mut signs = Vec::new();
    for firma in firmas
        .children()
        .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("firma"))
    {
        if signs.len() >= MAX_TRIPHASE_SIGNS {
            return Err(TriphaseError::MalformedPayload);
        }
        let id = firma
            .attribute("Id")
            .or_else(|| firma.attribute("id"))
            .filter(|s| !s.is_empty())
            .ok_or(TriphaseError::MalformedPayload)?
            .to_owned();
        let sign_id = firma
            .attribute("signid")
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let mut params = BTreeMap::new();
        for param in firma
            .children()
            .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("param"))
        {
            if params.len() >= 64 {
                return Err(TriphaseError::MalformedPayload);
            }
            let key = param
                .attribute("n")
                .filter(|s| !s.is_empty())
                .ok_or(TriphaseError::MalformedPayload)?;
            let val = param.text().unwrap_or_default();
            params.insert(key.to_owned(), val.to_owned());
        }
        signs.push(TriSign {
            id,
            sign_id,
            params,
        });
    }
    if signs.is_empty() {
        return Err(TriphaseError::MalformedPayload);
    }

    Ok(TriphaseData { format, signs })
}

/// Serialize [`TriphaseData`] into AutoFirma's `TriphaseData.toString()` XML format.
pub fn serialize_triphase_xml(td: &TriphaseData) -> String {
    let mut out = String::from("<xml>\n <firmas");
    if let Some(ref fmt) = td.format {
        out.push_str(" format=\"");
        push_xml_escaped(&mut out, fmt);
        out.push('"');
    }
    out.push_str(">\n");
    for sign in &td.signs {
        out.push_str("  <firma Id=\"");
        push_xml_escaped(&mut out, &sign.id);
        out.push('"');
        if let Some(ref sid) = sign.sign_id {
            out.push_str(" signid=\"");
            push_xml_escaped(&mut out, sid);
            out.push('"');
        }
        out.push_str(">\n");
        for (k, v) in &sign.params {
            out.push_str("   <param n=\"");
            push_xml_escaped(&mut out, k);
            out.push_str("\">");
            push_xml_escaped(&mut out, v);
            out.push_str("</param>\n");
        }
        out.push_str("  </firma>\n");
    }
    out.push_str(" </firmas>\n</xml>");
    out
}

fn push_xml_escaped(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
}

/// Sign every `TriSign.params["PRE"]` locally with `key` and `algorithm`, storing `PK1`
/// and removing `PRE` unless `NEED_PRE == "true"` (matching `TriphaseDataSigner.doSign`).
pub fn sign_triphase_data(
    td: &mut TriphaseData,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    cancelled: &dyn Fn() -> bool,
) -> Result<(), TriphaseError> {
    if td.signs.is_empty() || td.signs.len() > MAX_TRIPHASE_SIGNS {
        return Err(TriphaseError::MalformedPayload);
    }
    for sign in &mut td.signs {
        if cancelled() {
            return Err(TriphaseError::Cancelled);
        }
        let pre_b64 = sign
            .params
            .get(PROP_PRESIGN)
            .ok_or(TriphaseError::MalformedPayload)?;
        let pre_bytes = decode_flexible_b64(pre_b64)?;
        if pre_bytes.is_empty() || pre_bytes.len() > MAX_TRIPHASE_PRESIGN_BYTES {
            return Err(TriphaseError::MalformedPayload);
        }

        let effective_alg = resolve_key_algorithm(key, algorithm);
        let sig = key
            .sign(effective_alg, SigningInput::Message(&pre_bytes))
            .map_err(|_| TriphaseError::SigningFailed)?;
        sign.params
            .insert(PROP_PKCS1.to_owned(), B64.encode(&sig.value));

        let keep_pre = sign
            .params
            .get(PROP_NEED_PRE)
            .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if !keep_pre {
            sign.params.remove(PROP_PRESIGN);
        }
    }
    Ok(())
}

/// Match AutoFirma's `AOSignConstants.composeSignatureAlgorithmName(algorithm, key.getAlgorithm())`
/// when a batch specifies e.g. `SHA256` (parsed as RSA-SHA256) but the selected certificate is ECDSA.
fn resolve_key_algorithm(
    key: &dyn SigningKey,
    requested: SignatureAlgorithm,
) -> SignatureAlgorithm {
    if key.capabilities().iter().any(|c| c.algorithm == requested) {
        return requested;
    }
    let wanted_digest = requested.digest();
    key.capabilities()
        .iter()
        .find(|c| c.algorithm.digest() == wanted_digest)
        .map(|c| c.algorithm)
        .unwrap_or(requested)
}

fn decode_flexible_b64(raw: &str) -> Result<Vec<u8>, TriphaseError> {
    let cleaned: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let std_b64 = cleaned.replace('-', "+").replace('_', "/");
    let padded = match std_b64.len() % 4 {
        0 => std_b64,
        2 => format!("{std_b64}=="),
        3 => format!("{std_b64}="),
        _ => return Err(TriphaseError::MalformedPayload),
    };
    B64.decode(padded)
        .map_err(|_| TriphaseError::MalformedPayload)
}

/// SSRF-hardened client executing AutoFirma's 3-phase remote batch protocol
/// with connection pooling backed by [`PublicIpResolver`].
#[derive(Clone, Debug)]
pub struct TriphaseBatchClient {
    proxy: Option<ProxyConfig>,
    direct_client: Option<Client>,
    proxied_client: Option<Client>,
    #[cfg(any(test, feature = "test-loopback"))]
    allow_loopback_http: bool,
}

impl Default for TriphaseBatchClient {
    fn default() -> Self {
        Self::new(None)
    }
}

impl TriphaseBatchClient {
    /// Construct a triphase batch client sharing a preconfigured [`crate::NetClient`]
    /// (reusing its connection pool, custom root CAs, timeouts, and proxy).
    pub fn with_net_client(net_client: &crate::http::NetClient) -> Self {
        Self {
            proxy: net_client.proxy().cloned(),
            direct_client: Some(net_client.https_direct_client().clone()),
            proxied_client: net_client.https_proxied_client().cloned(),
            #[cfg(any(test, feature = "test-loopback"))]
            allow_loopback_http: false,
        }
    }

    /// Construct a production SSRF-hardened client (requires public `https://` endpoints).
    pub fn new(proxy: Option<ProxyConfig>) -> Self {
        let direct_client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PublicIpResolver))
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .build()
            .ok();
        let proxied_client = proxy.as_ref().and_then(|cfg| {
            let reqwest_proxy = cfg.to_reqwest_proxy().ok()?;
            Client::builder()
                .redirect(Policy::none())
                .no_proxy()
                .proxy(reqwest_proxy)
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
            #[cfg(any(test, feature = "test-loopback"))]
            allow_loopback_http: false,
        }
    }

    /// Test-only client allowing `http://127.0.0.1:<port>` loopback mock servers.
    #[cfg(any(test, feature = "test-loopback"))]
    pub fn new_loopback_for_tests() -> Self {
        let direct_client = Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .build()
            .ok();
        Self {
            proxy: None,
            direct_client,
            proxied_client: None,
            allow_loopback_http: true,
        }
    }

    /// Execute the full 3-phase remote batch flow (pre-sign -> local PKCS#1/ECDSA sign -> post-sign)
    /// blocking on a dedicated single-thread Tokio runtime (matching `firmica-net` blocking helpers).
    #[allow(clippy::too_many_arguments)]
    pub fn execute_remote_batch_blocking(
        &self,
        format: TriphaseBatchFormat,
        raw_batch: &[u8],
        presigner_url: &str,
        postsigner_url: &str,
        algorithm: SignatureAlgorithm,
        key: &mut dyn SigningKey,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<u8>, TriphaseError> {
        if cancelled() {
            return Err(TriphaseError::Cancelled);
        }
        let pre_url = self.validate_url(presigner_url)?;
        let post_url = self.validate_url(postsigner_url)?;

        let mut chain = vec![key.identity().certificate_der.clone()];
        chain.extend(key.identity().additional_certificates.iter().cloned());
        let certs_param = encode_cert_chain_b64url(&chain)?;
        let mut batch_b64url = B64URL.encode(raw_batch);

        // Phase 1: Pre-sign
        let field_name = match format {
            TriphaseBatchFormat::Json => "json",
            TriphaseBatchFormat::Xml => "xml",
        };
        let pre_body = format!("{field_name}={batch_b64url}&certs={certs_param}");
        let pre_resp = crate::blocking::block_on_safe(self.post_form(&pre_url, &pre_body), || {
            TriphaseError::Connection
        })?;
        if cancelled() {
            return Err(TriphaseError::Cancelled);
        }

        // Phase 2: Parse pre-sign output + local signing
        let tridata_b64url = match format {
            TriphaseBatchFormat::Json => {
                let presign = parse_presign_batch_json(&pre_resp)?;
                let Some(mut td) = presign.td else {
                    // All items failed server-side pre-signing -> return JSON result directly.
                    let payload = serde_json::json!({ "signs": presign.errors });
                    return serde_json::to_vec(&payload)
                        .map_err(|_| TriphaseError::MalformedPayload);
                };
                if !presign.errors.is_empty() {
                    batch_b64url = inject_presign_errors_json(raw_batch, &presign.errors)?;
                }
                sign_triphase_data(&mut td, key, algorithm, cancelled)?;
                let td_json = serialize_triphase_json(&td)?;
                B64URL.encode(td_json.as_bytes())
            }
            TriphaseBatchFormat::Xml => {
                let mut td = parse_triphase_xml(&pre_resp)?;
                sign_triphase_data(&mut td, key, algorithm, cancelled)?;
                let td_xml = serialize_triphase_xml(&td);
                B64URL.encode(td_xml.as_bytes())
            }
        };

        if cancelled() {
            return Err(TriphaseError::Cancelled);
        }

        // Phase 3: Post-sign
        let post_body =
            format!("{field_name}={batch_b64url}&certs={certs_param}&tridata={tridata_b64url}");
        crate::blocking::block_on_safe(self.post_form(&post_url, &post_body), || {
            TriphaseError::Connection
        })
    }

    fn validate_url(&self, raw: &str) -> Result<Url, TriphaseError> {
        #[cfg(any(test, feature = "test-loopback"))]
        if self.allow_loopback_http {
            let url = Url::parse(raw).map_err(|_| TriphaseError::InvalidUrl)?;
            if matches!(url.scheme(), "http" | "https")
                && matches!(url.host(), Some(Host::Ipv4(ip)) if ip.is_loopback())
            {
                return Ok(url);
            }
        }
        validate_triphase_url(raw)
    }

    async fn post_form(&self, url: &Url, form_body: &str) -> Result<Vec<u8>, TriphaseError> {
        let client = self.build_client_for(url).await?;
        let resp = client
            .post(url.clone())
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ACCEPT, "*/*")
            .body(form_body.to_owned())
            .send()
            .await
            .map_err(|e| {
                if is_non_public_ip_error(&e) {
                    TriphaseError::NonPublicAddress
                } else if e.is_timeout() {
                    TriphaseError::Timeout
                } else {
                    TriphaseError::Connection
                }
            })?;
        if resp.status() != StatusCode::OK {
            return Err(TriphaseError::HttpStatus(resp.status().as_u16()));
        }
        if resp
            .content_length()
            .is_some_and(|len| len as usize > MAX_TRIPHASE_RESPONSE_BYTES)
        {
            return Err(TriphaseError::HttpResponse);
        }
        let mut resp = resp;
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| TriphaseError::Connection)? {
            if out.len().saturating_add(chunk.len()) > MAX_TRIPHASE_RESPONSE_BYTES {
                return Err(TriphaseError::HttpResponse);
            }
            out.extend_from_slice(&chunk);
        }
        if out.is_empty() {
            return Err(TriphaseError::HttpResponse);
        }
        Ok(out)
    }

    async fn build_client_for(&self, url: &Url) -> Result<Client, TriphaseError> {
        #[cfg(any(test, feature = "test-loopback"))]
        if self.allow_loopback_http {
            return self.direct_client.clone().ok_or(TriphaseError::Connection);
        }

        let host = url.host_str().ok_or(TriphaseError::InvalidUrl)?;
        if self.proxy.as_ref().is_some_and(|p| !p.bypasses_host(host)) {
            return self.proxied_client.clone().ok_or(TriphaseError::Connection);
        }
        self.direct_client.clone().ok_or(TriphaseError::Connection)
    }
}

/// Update `singlesigns[i]` with server-reported pre-sign errors matching `BatchSigner.java:667-671`.
fn inject_presign_errors_json(
    raw_batch: &[u8],
    errors: &[BatchDataResult],
) -> Result<String, TriphaseError> {
    let mut val: serde_json::Value =
        serde_json::from_slice(raw_batch).map_err(|_| TriphaseError::MalformedPayload)?;
    if let Some(signs) = val.get_mut("singlesigns").and_then(|v| v.as_array_mut()) {
        for item in signs.iter_mut() {
            let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            if let Some(err) = errors.iter().find(|e| e.id == id) {
                if let Some(obj) = item.as_object_mut() {
                    obj.insert(
                        "result".to_owned(),
                        serde_json::Value::String(err.result.clone()),
                    );
                    if let Some(ref desc) = err.description {
                        obj.insert(
                            "description".to_owned(),
                            serde_json::Value::String(desc.clone()),
                        );
                    }
                }
            }
        }
    }
    let updated = serde_json::to_vec(&val).map_err(|_| TriphaseError::MalformedPayload)?;
    Ok(B64URL.encode(updated))
}

/// Bounded parser entry points exposed only under the `fuzzing` Cargo feature.
#[cfg(feature = "fuzzing")]
pub mod fuzzing {
    use super::{parse_presign_batch_json, parse_triphase_xml};

    /// Fuzz both JSON `PresignBatch` and XML `TriphaseData` response parsers.
    pub fn parse_triphase_responses(input: &[u8]) -> bool {
        parse_presign_batch_json(input).is_ok() || parse_triphase_xml(input).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_signing::{CertificateIdentity, Signature, SigningCapability, SigningError};
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        pkey::{PKey, Private},
        rsa::Rsa,
        sign::{Signer, Verifier},
        x509::{X509Builder, X509NameBuilder, X509},
    };
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    struct TestRsaKey {
        pkey: PKey<Private>,
        identity: CertificateIdentity,
        caps: Vec<SigningCapability>,
    }

    impl TestRsaKey {
        fn generate() -> Self {
            let rsa = Rsa::generate(2048).unwrap();
            let pkey = PKey::from_rsa(rsa).unwrap();
            let mut b = X509Builder::new().unwrap();
            b.set_version(2).unwrap();
            let sn = BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap();
            b.set_serial_number(&sn).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", "Triphase Batch Test")
                .unwrap();
            let subj = name.build();
            b.set_subject_name(&subj).unwrap();
            b.set_issuer_name(&subj).unwrap();
            b.set_pubkey(&pkey).unwrap();
            b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
                .unwrap();
            b.sign(&pkey, MessageDigest::sha256()).unwrap();
            let cert_der = b.build().to_der().unwrap();
            Self {
                pkey,
                identity: CertificateIdentity {
                    certificate_der: cert_der,
                    additional_certificates: Vec::new(),
                },
                caps: SigningCapability::for_key_algorithms(&[
                    SignatureAlgorithm::RsaPkcs1v15Sha256,
                ]),
            }
        }
    }

    impl SigningKey for TestRsaKey {
        fn identity(&self) -> &CertificateIdentity {
            &self.identity
        }
        fn capabilities(&self) -> &[SigningCapability] {
            &self.caps
        }
        fn sign(
            &mut self,
            algorithm: SignatureAlgorithm,
            input: SigningInput<'_>,
        ) -> Result<Signature, SigningError> {
            let SigningInput::Message(msg) = input else {
                return Err(SigningError::UnsupportedOperation);
            };
            let mut signer = Signer::new(MessageDigest::sha256(), &self.pkey).unwrap();
            signer.update(msg).unwrap();
            Ok(Signature {
                algorithm,
                value: signer.sign_to_vec().unwrap(),
            })
        }
    }

    #[test]
    fn rejects_non_https_and_non_public_triphase_urls() {
        assert_eq!(
            validate_triphase_url("http://firma.example.gob.es/pre"),
            Err(TriphaseError::InvalidUrl)
        );
        assert_eq!(
            validate_triphase_url("https://127.0.0.1/pre"),
            Err(TriphaseError::NonPublicAddress)
        );
        assert_eq!(
            validate_triphase_url("https://10.0.0.1/pre"),
            Err(TriphaseError::NonPublicAddress)
        );
        assert_eq!(
            validate_triphase_url("https://localhost/pre"),
            Err(TriphaseError::InvalidUrl)
        );
        assert!(
            validate_triphase_url("https://firma.example.gob.es/afirma/BatchPresigner").is_ok()
        );
    }

    #[test]
    fn json_and_xml_remote_triphase_batch_execute_end_to_end_and_verify_pkcs1() {
        let mut key = TestRsaKey::generate();
        let cert_der_verify = key.identity().certificate_der.clone();

        let pre_doc_1 = b"triphase pre-sign bytes for doc-1";
        let pre_doc_2 = b"triphase pre-sign bytes for doc-2";

        // 1. Live mock HTTP triphase server handling both JSON and XML endpoints
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let verify_pk1 = |msg: &[u8], sig: &[u8]| {
                let x509 = X509::from_der(&cert_der_verify).unwrap();
                let pk = x509.public_key().unwrap();
                let mut v = Verifier::new(MessageDigest::sha256(), &pk).unwrap();
                v.update(msg).unwrap();
                assert!(v.verify(sig).unwrap(), "mock postsigner PK1 must verify");
            };
            for _ in 0..4 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; 65536];
                let n = stream.read(&mut buf).unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("");
                let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                let mut form = BTreeMap::new();
                for pair in body.split('&') {
                    if let Some((k, v)) = pair.split_once('=') {
                        form.insert(k.to_owned(), v.to_owned());
                    }
                }
                let resp_body = if first_line.starts_with("POST /json/pre ") {
                    assert!(form.contains_key("json") && form.contains_key("certs"));
                    serde_json::json!({
                        "td": {
                            "format": "CAdES",
                            "signs": [{
                                "signinfo": [
                                    {
                                        "id": "doc-1",
                                        "params": {
                                            "PRE": B64.encode(pre_doc_1),
                                            "NEED_PRE": "true"
                                        }
                                    },
                                    {
                                        "id": "doc-2",
                                        "params": {
                                            "PRE": B64.encode(pre_doc_2)
                                        }
                                    }
                                ]
                            }]
                        }
                    })
                    .to_string()
                } else if first_line.starts_with("POST /json/post ") {
                    let td_raw = B64URL.decode(form.get("tridata").unwrap()).unwrap();
                    let td_val: serde_json::Value = serde_json::from_slice(&td_raw).unwrap();
                    let td = parse_triphase_json_value(&td_val).unwrap();
                    assert_eq!(td.signs.len(), 2);
                    // doc-1 requested NEED_PRE=true so PRE must remain; doc-2 must drop PRE
                    assert!(td.signs[0].params.contains_key("PRE"));
                    assert!(!td.signs[1].params.contains_key("PRE"));
                    let pk1_1 = B64.decode(td.signs[0].params.get("PK1").unwrap()).unwrap();
                    let pk1_2 = B64.decode(td.signs[1].params.get("PK1").unwrap()).unwrap();
                    verify_pk1(pre_doc_1, &pk1_1);
                    verify_pk1(pre_doc_2, &pk1_2);
                    r#"{"signs":[{"id":"doc-1","result":"DONE_AND_SAVED"},{"id":"doc-2","result":"DONE_AND_SAVED"}]}"#.to_owned()
                } else if first_line.starts_with("POST /xml/pre ") {
                    assert!(form.contains_key("xml") && form.contains_key("certs"));
                    format!(
                        "<xml><firmas format=\"XAdES\"><firma Id=\"xml-1\"><param n=\"PRE\">{}</param></firma></firmas></xml>",
                        B64.encode(pre_doc_1)
                    )
                } else if first_line.starts_with("POST /xml/post ") {
                    let td_raw = B64URL.decode(form.get("tridata").unwrap()).unwrap();
                    let td = parse_triphase_xml(&td_raw).unwrap();
                    assert_eq!(td.signs.len(), 1);
                    assert!(!td.signs[0].params.contains_key("PRE"));
                    let pk1 = B64.decode(td.signs[0].params.get("PK1").unwrap()).unwrap();
                    verify_pk1(pre_doc_1, &pk1);
                    "<signs><sign id=\"xml-1\"><result>OK</result></sign></signs>".to_owned()
                } else {
                    panic!("unexpected request line: {first_line}");
                };
                let http = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    resp_body.len(),
                    resp_body
                );
                stream.write_all(http.as_bytes()).unwrap();
            }
        });

        let client = TriphaseBatchClient::new_loopback_for_tests();
        let json_batch =
            br#"{"algorithm":"SHA256withRSA","singlesigns":[{"id":"doc-1"},{"id":"doc-2"}]}"#;
        let json_res = client
            .execute_remote_batch_blocking(
                TriphaseBatchFormat::Json,
                json_batch,
                &format!("http://127.0.0.1:{port}/json/pre"),
                &format!("http://127.0.0.1:{port}/json/post"),
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                &mut key,
                &|| false,
            )
            .unwrap();
        assert!(std::str::from_utf8(&json_res)
            .unwrap()
            .contains("DONE_AND_SAVED"));

        let xml_batch = br#"<signbatch algorithm="SHA256"><singlesign id="xml-1"><format>XAdES</format></singlesign></signbatch>"#;
        let xml_res = client
            .execute_remote_batch_blocking(
                TriphaseBatchFormat::Xml,
                xml_batch,
                &format!("http://127.0.0.1:{port}/xml/pre"),
                &format!("http://127.0.0.1:{port}/xml/post"),
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                &mut key,
                &|| false,
            )
            .unwrap();
        assert!(std::str::from_utf8(&xml_res)
            .unwrap()
            .contains("<result>OK</result>"));

        handle.join().unwrap();
    }
}
