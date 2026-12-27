use super::{
    decode, filters, parse_algorithm, parse_sticky,
    properties::{consume_select_cert_advisory, decode_format, properties},
    validate_common_params, CertificateFilters, CertificateStore, RequestError, MAX_LOAD_FILES,
};
use crate::{Operation, ProtocolRequest};
use firmica_signing::{
    format::{Format, SignOperation},
    limits::MAX_CONTENT_BYTES,
    SignatureAlgorithm,
};
use serde::Deserialize;
use std::collections::BTreeSet;
use url::Url;

/// Maximum length of a `batchpresignerurl` or `batchpostsignerurl` endpoint URL.
pub const MAX_BATCH_URL_LEN: usize = 2048;
/// Maximum number of `<singlesign>` / `singlesigns` entries allowed in one remote triphase batch.
pub const MAX_REMOTE_BATCH_ITEMS: usize = 50;

/// Wire format of a remote server-assisted triphase `afirma://batch` request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteBatchFormat {
    /// Modern JSON batch (`jsonbatch=true`).
    Json,
    /// Classic XML batch (`<signbatch>`).
    Xml,
}

/// Summary of one item declared inside a remote triphase batch (shown during consent review).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteBatchItemSummary {
    /// Caller-supplied item identifier (`id`).
    pub id: String,
    /// Declared signature format name (e.g. `CAdES`, `PAdES`, `XAdES`, `FacturaE`).
    pub format_name: String,
    /// Declared signature sub-operation (`sign`, `cosign`, or `countersign`).
    pub operation: SignOperation,
}

/// Validated remote server-assisted triphase batch metadata and raw definition bytes.
/// No `Debug` implementation: batch definitions may include inline document data.
pub struct RemoteTriphaseBatch {
    format: RemoteBatchFormat,
    raw_batch: Vec<u8>,
    presigner_url: String,
    postsigner_url: String,
    items: Vec<RemoteBatchItemSummary>,
}

impl RemoteTriphaseBatch {
    /// Wire format (`Json` or `Xml`) of this remote batch.
    pub fn format(&self) -> RemoteBatchFormat {
        self.format
    }

    /// Raw UTF-8 batch definition bytes forwarded to `batchpresignerurl` / `batchpostsignerurl`.
    pub fn raw_batch(&self) -> &[u8] {
        &self.raw_batch
    }

    /// Validated `https://` pre-signer endpoint URL (`batchpresignerurl`).
    pub fn presigner_url(&self) -> &str {
        &self.presigner_url
    }

    /// Validated `https://` post-signer endpoint URL (`batchpostsignerurl`).
    pub fn postsigner_url(&self) -> &str {
        &self.postsigner_url
    }

    /// Parsed per-item summaries shown in the user consent screen.
    pub fn items(&self) -> &[RemoteBatchItemSummary] {
        &self.items
    }
}

/// Execution mode of a decoded `afirma://batch` request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchMode {
    /// Local JSON batch (`jsonbatch=true&localBatchProcess=true`): documents signed entirely locally.
    LocalJson,
    /// Remote server-assisted JSON triphase batch (`batchpresignerurl` + `batchpostsignerurl`).
    RemoteTriphaseJson,
    /// Remote server-assisted XML triphase batch (`batchpresignerurl` + `batchpostsignerurl`).
    RemoteTriphaseXml,
}

/// One decoded document inside a local JSON `afirma://batch` request.
/// No `Debug` implementation: document bytes must not enter diagnostics.
pub struct BatchItem {
    id: String,
    document: Vec<u8>,
    format: Format,
    operation: SignOperation,
}

impl BatchItem {
    /// Unique caller-supplied identifier for this item (`singlesigns[i].id`).
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Exact decoded inline document bytes for this item.
    pub fn document(&self) -> &[u8] {
        &self.document
    }

    /// Fixed signature format, placement, and policy for this item.
    pub fn format(&self) -> &Format {
        &self.format
    }

    /// Signature operation kind (`sign`, `cosign`, or `countersign`).
    pub fn operation(&self) -> SignOperation {
        self.operation
    }
}

/// A decoded protocol 4.x `afirma://batch` request (local JSON or remote JSON/XML triphase).
/// No `Debug` implementation: document bytes must not enter diagnostics.
pub struct BatchRequest {
    mode: BatchMode,
    algorithm: SignatureAlgorithm,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
    stop_on_error: bool,
    need_cert: bool,
    items: Vec<BatchItem>,
    remote: Option<RemoteTriphaseBatch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocalBatch {
    algorithm: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    suboperation: Option<String>,
    #[serde(default)]
    extraparams: Option<String>,
    #[serde(default)]
    stoponerror: Option<BoolOrString>,
    singlesigns: Vec<RawLocalSingleSign>,
}

#[derive(Deserialize)]
struct RawRemoteBatch {
    algorithm: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    suboperation: Option<String>,
    #[serde(default)]
    stoponerror: Option<BoolOrString>,
    singlesigns: Vec<RawRemoteSingleSign>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BoolOrString {
    Bool(bool),
    Str(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocalSingleSign {
    id: String,
    datareference: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    suboperation: Option<String>,
    #[serde(default)]
    extraparams: Option<String>,
}

#[derive(Deserialize)]
struct RawRemoteSingleSign {
    id: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    suboperation: Option<String>,
}

impl BatchRequest {
    /// Decodes protocol 4.x `afirma://batch` requests:
    /// - Local JSON batch (`jsonbatch=true&localBatchProcess=true`, 1..=20 inline Base64 documents).
    /// - Remote JSON triphase batch (`jsonbatch=true`, `batchpresignerurl` + `batchpostsignerurl`).
    /// - Remote XML triphase batch (`<signbatch>`, `batchpresignerurl` + `batchpostsignerurl`).
    ///
    /// Mixing `localBatchProcess=true` with remote URLs, non-HTTPS remote URLs, XML local batch,
    /// duplicate item IDs, or unsupported fields fail closed.
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
        if request.operation != Operation::Batch || request.version.major != 4 {
            return Err(RequestError::Unsupported);
        }
        for key in request.parameters.keys() {
            if !matches!(
                key.as_str(),
                "op" | "idsession"
                    | "ver"
                    | "dat"
                    | "jsonbatch"
                    | "localBatchProcess"
                    | "batchpresignerurl"
                    | "batchpostsignerurl"
                    | "needcert"
                    | "properties"
                    | "ksb64"
                    | "keystore"
                    | "sticky"
                    | "resetsticky"
                    | "appname"
                    | "mcv"
                    | "servicetimeout"
                    | "dlgload"
            ) {
                return Err(RequestError::Unsupported);
            }
        }
        if request
            .parameter("op")
            .is_some_and(|value| value != "batch")
        {
            return Err(RequestError::Invalid);
        }
        validate_common_params(request)?;

        let json_batch = match request.parameter("jsonbatch") {
            Some("true") => true,
            None | Some("false") => false,
            Some(_) => return Err(RequestError::Invalid),
        };
        let local_batch = match request.parameter("localBatchProcess") {
            Some("true") => true,
            None | Some("false") => false,
            Some(_) => return Err(RequestError::Invalid),
        };
        let pre_url = request
            .parameter("batchpresignerurl")
            .map(str::trim)
            .filter(|v| !v.is_empty());
        let post_url = request
            .parameter("batchpostsignerurl")
            .map(str::trim)
            .filter(|v| !v.is_empty());

        let need_cert = match request.parameter("needcert") {
            None | Some("true") => true,
            Some("false") => false,
            Some(_) => return Err(RequestError::Invalid),
        };
        let sticky = parse_sticky(request.parameter("sticky"))?;
        let reset_sticky = parse_sticky(request.parameter("resetsticky"))?;
        let store = CertificateStore::decode_pair(
            request.parameter("ksb64"),
            request.parameter("keystore"),
        )?;
        let mut cert_props = properties(request.parameter("properties"))?;
        let cert_filters = filters::take_filters(&mut cert_props)?;
        consume_select_cert_advisory(&mut cert_props)?;
        if !cert_props.is_empty() {
            return Err(RequestError::Unsupported);
        }

        let raw_dat = decode(request.parameter("dat").ok_or(RequestError::Invalid)?)?;
        if raw_dat.is_empty() || raw_dat.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }

        if local_batch {
            if !json_batch || pre_url.is_some() || post_url.is_some() {
                return Err(RequestError::Unsupported);
            }
            return decode_local_json_batch(
                raw_dat,
                store,
                cert_filters,
                sticky,
                reset_sticky,
                need_cert,
            );
        }

        // Remote server-assisted triphase batch requires both validated HTTPS URLs.
        let (Some(pre_raw), Some(post_raw)) = (pre_url, post_url) else {
            return Err(RequestError::Unsupported);
        };
        let presigner_url = validate_remote_batch_url(pre_raw)?;
        let postsigner_url = validate_remote_batch_url(post_raw)?;

        if json_batch {
            decode_remote_json_batch(
                raw_dat,
                presigner_url,
                postsigner_url,
                store,
                cert_filters,
                sticky,
                reset_sticky,
                need_cert,
            )
        } else {
            decode_remote_xml_batch(
                raw_dat,
                presigner_url,
                postsigner_url,
                store,
                cert_filters,
                sticky,
                reset_sticky,
                need_cert,
            )
        }
    }

    /// Execution mode of this batch (`LocalJson`, `RemoteTriphaseJson`, or `RemoteTriphaseXml`).
    pub fn mode(&self) -> BatchMode {
        self.mode
    }

    /// Signing algorithm fixed by the batch request.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Browser-requested certificate store family.
    pub fn store(&self) -> CertificateStore {
        self.store
    }

    /// Optional AutoFirma certificate selection filters.
    pub fn filters(&self) -> &CertificateFilters {
        &self.filters
    }

    /// Non-authorizing sticky hint.
    pub fn sticky(&self) -> bool {
        self.sticky
    }

    /// Whether the browser asked to clear any remembered certificate choice (`resetsticky=true`).
    pub fn reset_sticky(&self) -> bool {
        self.reset_sticky
    }

    /// Whether signing stops on the first failing item and marks remaining items `SKIPPED`.
    pub fn stop_on_error(&self) -> bool {
        self.stop_on_error
    }

    /// Whether to append `|<base64url(cert)>` to the batch response.
    pub fn need_cert(&self) -> bool {
        self.need_cert
    }

    /// Decoded documents and per-item format settings in batch order (local JSON batches).
    pub fn items(&self) -> &[BatchItem] {
        &self.items
    }

    /// Remote triphase batch endpoints and summary (remote JSON/XML triphase batches).
    pub fn remote(&self) -> Option<&RemoteTriphaseBatch> {
        self.remote.as_ref()
    }
}

fn validate_remote_batch_url(raw: &str) -> Result<String, RequestError> {
    if raw.is_empty()
        || raw.len() > MAX_BATCH_URL_LEN
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(RequestError::Invalid);
    }
    let url = Url::parse(raw).map_err(|_| RequestError::Invalid)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.host().is_none()
    {
        return Err(RequestError::Unsupported);
    }
    Ok(url.into())
}

fn decode_local_json_batch(
    raw_json: Vec<u8>,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
    need_cert: bool,
) -> Result<BatchRequest, RequestError> {
    let parsed: RawLocalBatch = serde_json::from_slice(&raw_json).map_err(|_| {
        if serde_json::from_slice::<serde_json::Value>(&raw_json).is_ok() {
            RequestError::Unsupported
        } else {
            RequestError::Invalid
        }
    })?;
    let algorithm = parse_algorithm(Some(parsed.algorithm.as_str()))?;
    let stop_on_error = parse_bool_or_string(parsed.stoponerror)?;
    let default_op = parse_suboperation(parsed.suboperation.as_deref())?;
    let default_props = properties(parsed.extraparams.as_deref())?;
    if parsed.singlesigns.is_empty() || parsed.singlesigns.len() > MAX_LOAD_FILES {
        return Err(RequestError::Invalid);
    }

    let mut seen_ids = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut items = Vec::with_capacity(parsed.singlesigns.len());
    for raw_item in parsed.singlesigns {
        let id = validate_item_id(&raw_item.id, &mut seen_ids)?;
        let data_ref = raw_item.datareference.trim();
        if data_ref.is_empty()
            || data_ref.contains("://")
            || data_ref.starts_with('/')
            || data_ref.starts_with('\\')
        {
            return Err(RequestError::Unsupported);
        }
        let document = decode(data_ref)?;
        if document.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }
        total_bytes = total_bytes
            .checked_add(document.len())
            .ok_or(RequestError::Invalid)?;
        if total_bytes > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }
        let format_name = raw_item
            .format
            .as_deref()
            .or(parsed.format.as_deref())
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(RequestError::Invalid)?;
        let operation = match raw_item.suboperation.as_deref() {
            Some(raw) if !raw.trim().is_empty() => parse_suboperation(Some(raw))?,
            _ => default_op,
        };
        let mut merged_props = default_props.clone();
        if let Some(item_extra) = raw_item.extraparams.as_deref() {
            let item_props = properties(Some(item_extra))?;
            for (k, v) in item_props {
                merged_props.insert(k, v);
            }
        }
        let format = decode_format(format_name, merged_props, &document, operation)?;
        items.push(BatchItem {
            id,
            document,
            format,
            operation,
        });
    }

    Ok(BatchRequest {
        mode: BatchMode::LocalJson,
        algorithm,
        store,
        filters,
        sticky,
        reset_sticky,
        stop_on_error,
        need_cert,
        items,
        remote: None,
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_remote_json_batch(
    raw_json: Vec<u8>,
    presigner_url: String,
    postsigner_url: String,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
    need_cert: bool,
) -> Result<BatchRequest, RequestError> {
    let parsed: RawRemoteBatch = serde_json::from_slice(&raw_json).map_err(|_| {
        if serde_json::from_slice::<serde_json::Value>(&raw_json).is_ok() {
            RequestError::Unsupported
        } else {
            RequestError::Invalid
        }
    })?;
    let algorithm = parse_batch_algorithm(parsed.algorithm.as_str())?;
    let stop_on_error = parse_bool_or_string(parsed.stoponerror)?;
    let default_op = parse_suboperation(parsed.suboperation.as_deref())?;
    if parsed.singlesigns.is_empty() || parsed.singlesigns.len() > MAX_REMOTE_BATCH_ITEMS {
        return Err(RequestError::Invalid);
    }

    let mut seen_ids = BTreeSet::new();
    let mut summaries = Vec::with_capacity(parsed.singlesigns.len());
    for raw_item in parsed.singlesigns {
        let id = validate_item_id(&raw_item.id, &mut seen_ids)?;
        let format_name = raw_item
            .format
            .as_deref()
            .or(parsed.format.as_deref())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("Remote")
            .to_owned();
        if format_name.len() > 64 || format_name.chars().any(char::is_control) {
            return Err(RequestError::Invalid);
        }
        let operation = match raw_item.suboperation.as_deref() {
            Some(raw) if !raw.trim().is_empty() => parse_suboperation(Some(raw))?,
            _ => default_op,
        };
        summaries.push(RemoteBatchItemSummary {
            id,
            format_name,
            operation,
        });
    }

    Ok(BatchRequest {
        mode: BatchMode::RemoteTriphaseJson,
        algorithm,
        store,
        filters,
        sticky,
        reset_sticky,
        stop_on_error,
        need_cert,
        items: Vec::new(),
        remote: Some(RemoteTriphaseBatch {
            format: RemoteBatchFormat::Json,
            raw_batch: raw_json,
            presigner_url,
            postsigner_url,
            items: summaries,
        }),
    })
}

#[allow(clippy::too_many_arguments)]
fn decode_remote_xml_batch(
    raw_xml: Vec<u8>,
    presigner_url: String,
    postsigner_url: String,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
    need_cert: bool,
) -> Result<BatchRequest, RequestError> {
    let text = std::str::from_utf8(&raw_xml).map_err(|_| RequestError::Invalid)?;
    let opts = roxmltree::ParsingOptions {
        allow_dtd: false,
        nodes_limit: 4096,
        ..Default::default()
    };
    let doc =
        roxmltree::Document::parse_with_options(text, opts).map_err(|_| RequestError::Invalid)?;
    let root = doc.root_element();
    if !root.tag_name().name().eq_ignore_ascii_case("signbatch") {
        return Err(RequestError::Invalid);
    }
    let raw_alg = root
        .attribute("algorithm")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .ok_or(RequestError::Invalid)?;
    let algorithm = parse_batch_algorithm(raw_alg)?;
    let stop_on_error = match root.attribute("stoponerror").map(str::trim) {
        None | Some("") => false,
        Some(v) if v.eq_ignore_ascii_case("true") => true,
        Some(v) if v.eq_ignore_ascii_case("false") => false,
        Some(_) => return Err(RequestError::Invalid),
    };

    let mut seen_ids = BTreeSet::new();
    let mut summaries = Vec::new();
    for node in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name().eq_ignore_ascii_case("singlesign"))
    {
        if summaries.len() >= MAX_REMOTE_BATCH_ITEMS {
            return Err(RequestError::Invalid);
        }
        let raw_id = node
            .attribute("id")
            .or_else(|| node.attribute("Id"))
            .ok_or(RequestError::Invalid)?;
        let id = validate_item_id(raw_id, &mut seen_ids)?;
        let format_name = node
            .children()
            .find(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("format"))
            .and_then(|c| c.text())
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .unwrap_or("Remote")
            .to_owned();
        if format_name.len() > 64 || format_name.chars().any(char::is_control) {
            return Err(RequestError::Invalid);
        }
        let subop_raw = node
            .children()
            .find(|c| c.is_element() && c.tag_name().name().eq_ignore_ascii_case("suboperation"))
            .and_then(|c| c.text());
        let operation = parse_suboperation(subop_raw)?;
        summaries.push(RemoteBatchItemSummary {
            id,
            format_name,
            operation,
        });
    }
    if summaries.is_empty() {
        return Err(RequestError::Invalid);
    }

    Ok(BatchRequest {
        mode: BatchMode::RemoteTriphaseXml,
        algorithm,
        store,
        filters,
        sticky,
        reset_sticky,
        stop_on_error,
        need_cert,
        items: Vec::new(),
        remote: Some(RemoteTriphaseBatch {
            format: RemoteBatchFormat::Xml,
            raw_batch: raw_xml,
            presigner_url,
            postsigner_url,
            items: summaries,
        }),
    })
}

/// AutoFirma XML/JSON batches may declare either full names (`SHA256withRSA`, `SHA256withECDSA`)
/// or digest-only shorthands (`SHA256`, `SHA384`, `SHA512`) which default to RSA PKCS#1 v1.5
/// (and are matched against the selected certificate key type during signing).
fn parse_batch_algorithm(raw: &str) -> Result<SignatureAlgorithm, RequestError> {
    let trimmed = raw.trim();
    match trimmed.to_ascii_uppercase().as_str() {
        "SHA256" | "SHA-256" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha256),
        "SHA384" | "SHA-384" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha384),
        "SHA512" | "SHA-512" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha512),
        _ => parse_algorithm(Some(trimmed)),
    }
}

fn parse_bool_or_string(val: Option<BoolOrString>) -> Result<bool, RequestError> {
    match val {
        None => Ok(false),
        Some(BoolOrString::Bool(value)) => Ok(value),
        Some(BoolOrString::Str(value)) if value.eq_ignore_ascii_case("true") => Ok(true),
        Some(BoolOrString::Str(value)) if value.eq_ignore_ascii_case("false") => Ok(false),
        Some(BoolOrString::Str(_)) => Err(RequestError::Invalid),
    }
}

fn validate_item_id(raw: &str, seen: &mut BTreeSet<String>) -> Result<String, RequestError> {
    let id = raw.trim().to_owned();
    if id.is_empty()
        || id.len() > 256
        || id.chars().any(char::is_control)
        || !seen.insert(id.clone())
    {
        return Err(RequestError::Invalid);
    }
    Ok(id)
}

fn parse_suboperation(raw: Option<&str>) -> Result<SignOperation, RequestError> {
    match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(SignOperation::Sign),
        Some(value) if value.eq_ignore_ascii_case("sign") => Ok(SignOperation::Sign),
        Some(value) if value.eq_ignore_ascii_case("cosign") => Ok(SignOperation::Cosign),
        Some(value) if value.eq_ignore_ascii_case("countersign") => Ok(SignOperation::Countersign),
        Some(_) => Err(RequestError::Unsupported),
    }
}
