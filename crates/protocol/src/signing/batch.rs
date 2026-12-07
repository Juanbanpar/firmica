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

/// A decoded local JSON `afirma://batch` (`jsonbatch=true&localBatchProcess=true`) request.
/// No `Debug` implementation: document bytes must not enter diagnostics.
pub struct BatchRequest {
    algorithm: SignatureAlgorithm,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
    stop_on_error: bool,
    need_cert: bool,
    items: Vec<BatchItem>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBatch {
    algorithm: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    suboperation: Option<String>,
    #[serde(default)]
    extraparams: Option<String>,
    #[serde(default)]
    stoponerror: Option<BoolOrString>,
    singlesigns: Vec<RawSingleSign>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum BoolOrString {
    Bool(bool),
    Str(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSingleSign {
    id: String,
    datareference: String,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    suboperation: Option<String>,
    #[serde(default)]
    extraparams: Option<String>,
}

impl BatchRequest {
    /// Accepts protocol 4.x local JSON batch (`jsonbatch=true`, `localBatchProcess=true`)
    /// carrying 1..=20 inline Base64 documents. Server-side triphase batch URLs
    /// (`batchpresignerurl`, `batchpostsignerurl`), XML batch, remote `datareference`
    /// URLs, duplicate item IDs, and unknown fields fail closed.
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
        // Only local JSON batch is supported; server-side triphase and XML batch fail closed.
        if request.parameter("jsonbatch") != Some("true")
            || request.parameter("localBatchProcess") != Some("true")
        {
            return Err(RequestError::Unsupported);
        }
        if request
            .parameter("batchpresignerurl")
            .is_some_and(|v| !v.trim().is_empty())
            || request
                .parameter("batchpostsignerurl")
                .is_some_and(|v| !v.trim().is_empty())
        {
            return Err(RequestError::Unsupported);
        }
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

        let raw_json = decode(request.parameter("dat").ok_or(RequestError::Invalid)?)?;
        if raw_json.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }
        let parsed: RawBatch = serde_json::from_slice(&raw_json).map_err(|_| {
            // Distinguish valid JSON with unknown/unsupported options from malformed JSON.
            if serde_json::from_slice::<serde_json::Value>(&raw_json).is_ok() {
                RequestError::Unsupported
            } else {
                RequestError::Invalid
            }
        })?;
        let algorithm = parse_algorithm(Some(parsed.algorithm.as_str()))?;
        let stop_on_error = match parsed.stoponerror {
            None => false,
            Some(BoolOrString::Bool(value)) => value,
            Some(BoolOrString::Str(value)) if value.eq_ignore_ascii_case("true") => true,
            Some(BoolOrString::Str(value)) if value.eq_ignore_ascii_case("false") => false,
            Some(BoolOrString::Str(_)) => return Err(RequestError::Invalid),
        };
        let default_op = parse_suboperation(parsed.suboperation.as_deref())?;
        let default_props = properties(parsed.extraparams.as_deref())?;
        if parsed.singlesigns.is_empty() || parsed.singlesigns.len() > MAX_LOAD_FILES {
            return Err(RequestError::Invalid);
        }

        let mut seen_ids = BTreeSet::new();
        let mut total_bytes = 0usize;
        let mut items = Vec::with_capacity(parsed.singlesigns.len());
        for raw_item in parsed.singlesigns {
            let id = raw_item.id.trim().to_owned();
            if id.is_empty()
                || id.len() > 256
                || id.chars().any(char::is_control)
                || !seen_ids.insert(id.clone())
            {
                return Err(RequestError::Invalid);
            }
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

        Ok(Self {
            algorithm,
            store,
            filters: cert_filters,
            sticky,
            reset_sticky,
            stop_on_error,
            need_cert,
            items,
        })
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

    /// Decoded documents and per-item format settings in batch order.
    pub fn items(&self) -> &[BatchItem] {
        &self.items
    }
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
