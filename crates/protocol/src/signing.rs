//! Restricted inline signing requests and the unencrypted local WebSocket result.
//!
//! The wire format follows AutoScript 1.10.1 at clienteafirma revision
//! `0d7f3cf01fb65d2be5b245622d2c8f490f36e718`. Decoding is not consent.

mod batch;
mod filters;
mod load;
mod properties;
mod response;
mod rubric;

use crate::{Operation, ProtocolRequest};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE},
    Engine,
};
use firmica_signing::{
    format::{Format, SignOperation},
    limits::MAX_CONTENT_BYTES,
    SignatureAlgorithm,
};
use properties::{
    consume_select_cert_advisory, decode_format, properties, validate_deferred_format,
};
use std::collections::BTreeMap;
use thiserror::Error;

pub use batch::{
    BatchItem, BatchMode, BatchRequest, RemoteBatchFormat, RemoteBatchItemSummary,
    RemoteTriphaseBatch, MAX_BATCH_URL_LEN, MAX_REMOTE_BATCH_ITEMS,
};
pub use filters::{CertificateFilter, CertificateFilters, KeyUsageBit, Rfc2254Expr};
pub use load::LoadRequest;
pub use response::{
    BatchItemResult, BatchItemStatus, BatchResponse, LoadResponse, SelectCertResponse,
    SignResponse, MAX_BATCH_JSON_BYTES, MAX_LOAD_FILES, MAX_SIGNATURE_BYTES,
    MAX_SIGN_RESPONSE_BYTES, MAX_WEBSOCKET_RESPONSE_BYTES,
};

/// A certificate store family requested by AutoScript. The application selects
/// any concrete local source and must obtain separate signing consent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CertificateStore {
    /// AutoScript omitted the keystore parameter.
    #[default]
    Default,
    /// A locally selected PKCS#12 file.
    Pkcs12,
    /// A Windows personal certificate store.
    Windows,
    /// The macOS Keychain.
    Apple,
    /// A shared Linux NSS database.
    SharedNss,
    /// The unified Mozilla store. Desktop browser requests use the same local
    /// sources as [`Self::MozillaWithOs`].
    Mozilla,
    /// The selected Firefox profile and authorized PKCS#11 modules. Desktop
    /// adds Current User personal on Windows and Keychain on macOS.
    MozillaWithOs,
    /// A user-authorized PKCS#11 module.
    Pkcs11,
    /// Spanish DNIe smart card hint (`DNIEJAVA`), routed to PKCS#11 on desktop.
    Dnie,
    /// A locally selected Java KeyStore.
    Java,
    /// A locally selected Java KeyStore with case-sensitive aliases.
    JavaCaseExact,
    /// A locally selected SunJCE KeyStore.
    Jceks,
}

impl CertificateStore {
    fn decode_pair(ksb64: Option<&str>, keystore: Option<&str>) -> Result<Self, RequestError> {
        let from_b64 = match ksb64 {
            Some(value) => Some(Self::decode_base64(value)?),
            None => None,
        };
        let from_plain = match keystore {
            Some(value) => Some(Self::decode_name(value)?),
            None => None,
        };
        match (from_b64, from_plain) {
            (Some(a), Some(b)) if a != b => Err(RequestError::Invalid),
            (Some(store), _) | (None, Some(store)) => Ok(store),
            (None, None) => Ok(Self::Default),
        }
    }

    fn decode_base64(value: &str) -> Result<Self, RequestError> {
        if value.len() > 64 {
            return Err(RequestError::Invalid);
        }
        let decoded = decode(value)?;
        let store = std::str::from_utf8(&decoded).map_err(|_| RequestError::Invalid)?;
        Self::decode_name(store)
    }

    fn decode_name(store: &str) -> Result<Self, RequestError> {
        if store.is_empty() || store.len() > 64 || store.chars().any(char::is_control) {
            return Err(RequestError::Invalid);
        }
        match store {
            "PKCS12" => Ok(Self::Pkcs12),
            "WINDOWS" => Ok(Self::Windows),
            "APPLE" => Ok(Self::Apple),
            "SHARED_NSS" => Ok(Self::SharedNss),
            "MOZ_UNI" => Ok(Self::Mozilla),
            "MOZ_UNI_WITH_OS" => Ok(Self::MozillaWithOs),
            "PKCS11" => Ok(Self::Pkcs11),
            "DNIEJAVA" => Ok(Self::Dnie),
            "JAVA" => Ok(Self::Java),
            "JAVACE" => Ok(Self::JavaCaseExact),
            "JCEKS" => Ok(Self::Jceks),
            // In particular, no path, module name, profile or credential suffix is accepted.
            _ => Err(RequestError::Unsupported),
        }
    }
}

/// Owned components returned by [`SignRequest::into_parts`].
/// No `Debug` implementation so document contents never leak into logs.
pub struct SignRequestParts {
    /// Requested signing operation (`sign`, `cosign`, or `countersign`).
    pub operation: SignOperation,
    /// Exact inline document bytes.
    pub document: Vec<u8>,
    /// Signing algorithm fixed by the browser request.
    pub algorithm: SignatureAlgorithm,
    /// Format, placement and appearance fixed by the request.
    pub format: Format,
    /// Browser-requested store family.
    pub store: CertificateStore,
    /// Optional AutoFirma certificate selection filters.
    pub filters: CertificateFilters,
    /// Whether the browser asked to remember the certificate choice (`sticky=true`).
    pub sticky: bool,
    /// Whether the browser asked to clear any remembered certificate choice (`resetsticky=true`).
    pub reset_sticky: bool,
}

/// A decoded document and fixed signing choices. No paths, URLs or credentials.
/// No Debug implementation: document contents must not enter diagnostics.
pub struct SignRequest {
    operation: SignOperation,
    document: Vec<u8>,
    algorithm: SignatureAlgorithm,
    format: Format,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
}

/// A validated browser signing request whose `dat` parameter was omitted, requiring
/// the user to pick a local document before format resolution and consent review.
pub struct DeferredSignRequest {
    operation: SignOperation,
    algorithm: SignatureAlgorithm,
    format_name: String,
    properties: BTreeMap<String, String>,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
}

impl DeferredSignRequest {
    /// Requested signing operation (`sign`, `cosign`, or `countersign`).
    pub fn operation(&self) -> SignOperation {
        self.operation
    }

    /// Signing algorithm fixed by the browser request.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Raw browser format string (e.g. `AUTO`, `PAdES`, `CAdES`, `XAdES`).
    pub fn format_name(&self) -> &str {
        &self.format_name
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

    /// Bind user-selected local file bytes to this request and resolve its final [`Format`].
    pub fn with_document(self, document: Vec<u8>) -> Result<SignRequest, RequestError> {
        if document.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }
        let format = decode_format(
            &self.format_name,
            self.properties,
            &document,
            self.operation,
        )?;
        Ok(SignRequest {
            operation: self.operation,
            document,
            algorithm: self.algorithm,
            format,
            store: self.store,
            filters: self.filters,
            sticky: self.sticky,
            reset_sticky: self.reset_sticky,
        })
    }
}

/// Outcome of decoding a browser `sign`/`cosign`/`countersign` request that may omit `dat`.
// Held transiently at decode boundaries; keeping SignRequest unboxed avoids indirection.
#[allow(clippy::large_enum_variant)]
pub enum SignInput {
    /// Inline `dat` bytes were provided and format resolution is complete.
    Inline(SignRequest),
    /// `dat` was omitted; prompt the user to select a local file first.
    NeedsDocument(DeferredSignRequest),
}

impl SignRequest {
    /// Accepts protocol 4.x `sign`, `cosign`, or `countersign` with inline Base64 `dat`,
    /// RSA/ECDSA SHA-256/384/512, and documented CAdES/PAdES/XAdES/`AUTO` format choices.
    ///
    /// Rejects missing `dat` (use [`Self::decode_or_defer`] when local file selection
    /// is supported by the host UI). Session authentication remains the transport's
    /// responsibility.
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
        match Self::decode_or_defer(request)? {
            SignInput::Inline(sign) => Ok(sign),
            SignInput::NeedsDocument(_) => Err(RequestError::Invalid),
        }
    }

    /// Decodes protocol 4.x `sign`, `cosign`, or `countersign`, returning
    /// [`SignInput::NeedsDocument`] when the browser intentionally omitted `dat`
    /// so the user can choose a local file before review and consent.
    pub fn decode_or_defer(request: &ProtocolRequest) -> Result<SignInput, RequestError> {
        let (expected_op, operation) = match request.operation {
            Operation::Sign => ("sign", SignOperation::Sign),
            Operation::Cosign => ("cosign", SignOperation::Cosign),
            Operation::Countersign => ("countersign", SignOperation::Countersign),
            _ => return Err(RequestError::Unsupported),
        };
        if request.version.major != 4 {
            return Err(RequestError::Unsupported);
        }
        for key in request.parameters.keys() {
            if !matches!(
                key.as_str(),
                "op" | "idsession"
                    | "ver"
                    | "format"
                    | "algorithm"
                    | "dat"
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
            .is_some_and(|value| value != expected_op)
        {
            return Err(RequestError::Invalid);
        }
        Self::decode_shared_or_defer(request, operation)
    }

    fn decode_shared_or_defer(
        request: &ProtocolRequest,
        operation: SignOperation,
    ) -> Result<SignInput, RequestError> {
        validate_common_params(request)?;
        let sticky = parse_sticky(request.parameter("sticky"))?;
        let reset_sticky = parse_sticky(request.parameter("resetsticky"))?;
        let store = CertificateStore::decode_pair(
            request.parameter("ksb64"),
            request.parameter("keystore"),
        )?;
        let algorithm = parse_algorithm(request.parameter("algorithm"))?;
        let format_name = request
            .parameter("format")
            .filter(|value| !value.is_empty())
            .ok_or(RequestError::Invalid)?
            .to_owned();
        let mut props = properties(request.parameter("properties"))?;
        let filters = filters::take_filters(&mut props)?;

        match request.parameter("dat") {
            Some(raw_dat) => {
                let document = decode(raw_dat)?;
                if document.len() > MAX_CONTENT_BYTES {
                    return Err(RequestError::Invalid);
                }
                let format = decode_format(&format_name, props, &document, operation)?;
                Ok(SignInput::Inline(Self {
                    operation,
                    document,
                    algorithm,
                    format,
                    store,
                    filters,
                    sticky,
                    reset_sticky,
                }))
            }
            None => {
                validate_deferred_format(&format_name, &props, operation)?;
                Ok(SignInput::NeedsDocument(DeferredSignRequest {
                    operation,
                    algorithm,
                    format_name,
                    properties: props,
                    store,
                    filters,
                    sticky,
                    reset_sticky,
                }))
            }
        }
    }

    /// Signature operation kind (`sign`, `cosign`, or `countersign`).
    pub fn operation(&self) -> SignOperation {
        self.operation
    }

    /// Signing algorithm fixed by the browser request.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
    /// Format, placement and appearance fixed by the request; decoding is not consent.
    pub fn format(&self) -> &Format {
        &self.format
    }
    /// Browser-requested store family. No local selector or credentials are carried.
    pub fn store(&self) -> CertificateStore {
        self.store
    }
    /// Optional AutoFirma certificate selection filters (`filters` / `filters.1..N`).
    pub fn filters(&self) -> &CertificateFilters {
        &self.filters
    }
    /// Whether the browser asked to remember the certificate choice (`sticky=true`).
    /// Never authorizes signing without fresh user review and consent.
    pub fn sticky(&self) -> bool {
        self.sticky
    }
    /// Whether the browser asked to clear any remembered certificate choice (`resetsticky=true`).
    pub fn reset_sticky(&self) -> bool {
        self.reset_sticky
    }
    /// Exact inline document, retained for a retry after an incorrect password.
    pub fn document(&self) -> &[u8] {
        &self.document
    }
    /// Consumes the request, moving its document into the frozen approval workflow.
    pub fn into_document(self) -> Vec<u8> {
        self.document
    }

    /// Consumes the request and moves out all fields (avoiding cloning `document` or `format`).
    pub fn into_parts(self) -> SignRequestParts {
        SignRequestParts {
            operation: self.operation,
            document: self.document,
            algorithm: self.algorithm,
            format: self.format,
            store: self.store,
            filters: self.filters,
            sticky: self.sticky,
            reset_sticky: self.reset_sticky,
        }
    }

    #[cfg(feature = "mobile")]
    pub(crate) fn clone_inner(&self) -> Self {
        Self {
            operation: self.operation,
            document: self.document.clone(),
            algorithm: self.algorithm,
            format: self.format.clone(),
            store: self.store,
            filters: self.filters.clone(),
            sticky: self.sticky,
            reset_sticky: self.reset_sticky,
        }
    }
}

/// A decoded certificate-selection request. Carries only the requested store
/// family, sticky hint, and optional certificate filters; no paths, URLs,
/// document bytes, or credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectCertRequest {
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
    reset_sticky: bool,
}

impl SelectCertRequest {
    /// Accepts protocol 4.x `selectcert` with an optional store family (`ksb64` /
    /// `keystore`), AutoFirma `filters` / `filters.1..N`, and benign advisory
    /// properties. Unknown fields, unsupported filter types, keystore arguments,
    /// and other operations are rejected, never ignored.
    /// Session authentication remains the transport's responsibility.
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
        if request.operation != Operation::SelectCert || request.version.major != 4 {
            return Err(RequestError::Unsupported);
        }
        for key in request.parameters.keys() {
            if !matches!(
                key.as_str(),
                "op" | "idsession"
                    | "ver"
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
            .is_some_and(|value| value != "selectcert")
        {
            return Err(RequestError::Invalid);
        }
        validate_common_params(request)?;
        let sticky = parse_sticky(request.parameter("sticky"))?;
        let reset_sticky = parse_sticky(request.parameter("resetsticky"))?;
        let store = CertificateStore::decode_pair(
            request.parameter("ksb64"),
            request.parameter("keystore"),
        )?;
        let mut props = properties(request.parameter("properties"))?;
        let filters = filters::take_filters(&mut props)?;
        consume_select_cert_advisory(&mut props)?;
        if !props.is_empty() {
            return Err(RequestError::Unsupported);
        }
        Ok(Self {
            store,
            filters,
            sticky,
            reset_sticky,
        })
    }

    /// Browser-requested store family. No local selector or credentials are carried.
    pub fn store(&self) -> CertificateStore {
        self.store
    }

    /// Optional AutoFirma certificate selection filters (`filters` / `filters.1..N`).
    pub fn filters(&self) -> &CertificateFilters {
        &self.filters
    }

    /// Whether the browser asked to remember the certificate choice (`sticky=true`).
    pub fn sticky(&self) -> bool {
        self.sticky
    }

    /// Whether the browser asked to clear any remembered certificate choice (`resetsticky=true`).
    pub fn reset_sticky(&self) -> bool {
        self.reset_sticky
    }
}

/// A decoded browser `afirma://signandsave` request (`cop=sign|cosign|countersign`).
/// No `Debug` implementation: document contents must not enter diagnostics.
pub struct SignAndSaveRequest {
    sign: SignRequest,
    filename: Option<String>,
}

/// A validated browser `afirma://signandsave` request whose `dat` parameter was omitted.
pub struct DeferredSignAndSaveRequest {
    sign: DeferredSignRequest,
    filename: Option<String>,
}

impl DeferredSignAndSaveRequest {
    /// Underlying deferred signing parameters.
    pub fn sign(&self) -> &DeferredSignRequest {
        &self.sign
    }

    /// Optional sanitized leaf filename suggested by the browser for the Save dialog.
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// Bind user-selected local file bytes and resolve the final [`SignAndSaveRequest`].
    pub fn with_document(self, document: Vec<u8>) -> Result<SignAndSaveRequest, RequestError> {
        let sign = self.sign.with_document(document)?;
        Ok(SignAndSaveRequest {
            sign,
            filename: self.filename,
        })
    }
}

/// Outcome of decoding a browser `afirma://signandsave` request that may omit `dat`.
// Held transiently at decode boundaries; keeping SignAndSaveRequest unboxed avoids indirection.
#[allow(clippy::large_enum_variant)]
pub enum SignAndSaveInput {
    /// Inline `dat` bytes were provided and format resolution is complete.
    Inline(SignAndSaveRequest),
    /// `dat` was omitted; prompt the user to select a local file first.
    NeedsDocument(DeferredSignAndSaveRequest),
}

impl SignAndSaveRequest {
    /// Accepts protocol 4.x `signandsave` with `cop=sign|cosign|countersign`, inline
    /// Base64 document, an optional safe leaf `filename`, and the same algorithms,
    /// formats, and properties supported by [`SignRequest::decode`].
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
        match Self::decode_or_defer(request)? {
            SignAndSaveInput::Inline(req) => Ok(req),
            SignAndSaveInput::NeedsDocument(_) => Err(RequestError::Invalid),
        }
    }

    /// Decodes protocol 4.x `signandsave`, returning [`SignAndSaveInput::NeedsDocument`]
    /// when `dat` is omitted so the user can choose a local file before review and save.
    pub fn decode_or_defer(request: &ProtocolRequest) -> Result<SignAndSaveInput, RequestError> {
        if request.operation != Operation::SignAndSave || request.version.major != 4 {
            return Err(RequestError::Unsupported);
        }
        for key in request.parameters.keys() {
            if !matches!(
                key.as_str(),
                "op" | "cop"
                    | "idsession"
                    | "ver"
                    | "format"
                    | "algorithm"
                    | "dat"
                    | "properties"
                    | "filename"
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
            .is_some_and(|value| value != "signandsave")
        {
            return Err(RequestError::Invalid);
        }
        let operation = match request.parameter("cop") {
            Some("sign") => SignOperation::Sign,
            Some("cosign") => SignOperation::Cosign,
            Some("countersign") => SignOperation::Countersign,
            None | Some("") => return Err(RequestError::Invalid),
            Some(_) => return Err(RequestError::Unsupported),
        };
        let filename = parse_leaf_filename(request.parameter("filename"))?;
        match SignRequest::decode_shared_or_defer(request, operation)? {
            SignInput::Inline(sign) => Ok(SignAndSaveInput::Inline(Self { sign, filename })),
            SignInput::NeedsDocument(sign) => Ok(SignAndSaveInput::NeedsDocument(
                DeferredSignAndSaveRequest { sign, filename },
            )),
        }
    }

    /// Underlying signing parameters and document bytes.
    pub fn sign(&self) -> &SignRequest {
        &self.sign
    }

    /// Optional sanitized leaf filename suggested by the browser for the Save dialog.
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }
}

/// A decoded browser `afirma://save` request carrying inline bytes to save locally.
/// No `Debug` implementation: file contents must not enter diagnostics.
pub struct SaveRequest {
    data: Vec<u8>,
    title: Option<String>,
    filename: Option<String>,
    extensions: Vec<String>,
    description: Option<String>,
}

impl SaveRequest {
    /// Accepts protocol 4.x `save` with inline Base64 `dat` (up to 16 MiB) and
    /// optional safe display metadata (`title`, leaf `filename`, `exts`, `desc`).
    /// Path separators in `filename`, unsafe extensions, control characters, and
    /// unknown parameters fail closed. Decoding is not consent to write to disk.
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
        if request.operation != Operation::Save || request.version.major != 4 {
            return Err(RequestError::Unsupported);
        }
        for key in request.parameters.keys() {
            if !matches!(
                key.as_str(),
                "op" | "idsession"
                    | "ver"
                    | "dat"
                    | "title"
                    | "filename"
                    | "exts"
                    | "desc"
                    | "mcv"
                    | "dlgload"
            ) {
                return Err(RequestError::Unsupported);
            }
        }
        if request.parameter("op").is_some_and(|value| value != "save") {
            return Err(RequestError::Invalid);
        }
        validate_mcv(request.parameter("mcv"))?;
        validate_optional_bool(request.parameter("dlgload"))?;
        let title = parse_display_text(request.parameter("title"))?;
        let filename = parse_leaf_filename(request.parameter("filename"))?;
        let extensions = parse_extensions(request.parameter("exts"))?;
        let description = parse_display_text(request.parameter("desc"))?;
        let data = decode(request.parameter("dat").ok_or(RequestError::Invalid)?)?;
        if data.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }
        Ok(Self {
            data,
            title,
            filename,
            extensions,
            description,
        })
    }

    /// Exact inline bytes to review and save after explicit user approval.
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Optional untrusted dialog title supplied by the browser.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Optional sanitized leaf filename suggested by the browser.
    pub fn filename(&self) -> Option<&str> {
        self.filename.as_deref()
    }

    /// Optional ASCII alphanumeric file extensions (without leading dots).
    pub fn extensions(&self) -> &[String] {
        &self.extensions
    }

    /// Optional untrusted file-filter description supplied by the browser.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }
}

fn parse_display_text(raw: Option<&str>) -> Result<Option<String>, RequestError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 256 || trimmed.chars().any(char::is_control) {
        return Err(RequestError::Invalid);
    }
    Ok(Some(trimmed.to_owned()))
}

fn parse_leaf_filename(raw: Option<&str>) -> Result<Option<String>, RequestError> {
    let Some(value) = raw else {
        return Ok(None);
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > 255
        || trimmed == "."
        || trimmed == ".."
        || trimmed.chars().any(|ch| {
            ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
        })
    {
        return Err(RequestError::Invalid);
    }
    Ok(Some(trimmed.to_owned()))
}

fn parse_extensions(raw: Option<&str>) -> Result<Vec<String>, RequestError> {
    let Some(value) = raw else {
        return Ok(Vec::new());
    };
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut extensions = Vec::new();
    for token in trimmed.split(',') {
        let token = token.trim();
        let ext = token
            .strip_prefix("*.")
            .unwrap_or(token)
            .trim_start_matches('.');
        if ext.is_empty()
            || ext.len() > 16
            || !ext.bytes().all(|b| b.is_ascii_alphanumeric())
            || extensions.len() >= 8
        {
            return Err(RequestError::Invalid);
        }
        extensions.push(ext.to_ascii_lowercase());
    }
    Ok(extensions)
}

fn validate_common_params(request: &ProtocolRequest) -> Result<(), RequestError> {
    validate_optional_bool(request.parameter("resetsticky"))?;
    validate_optional_bool(request.parameter("dlgload"))?;
    validate_mcv(request.parameter("mcv"))?;
    validate_service_timeout(request.parameter("servicetimeout"))?;
    Ok(())
}

fn validate_optional_bool(value: Option<&str>) -> Result<(), RequestError> {
    if value.is_some_and(|raw| !matches!(raw, "true" | "false")) {
        return Err(RequestError::Invalid);
    }
    Ok(())
}

fn parse_sticky(value: Option<&str>) -> Result<bool, RequestError> {
    match value {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(RequestError::Invalid),
    }
}

fn validate_mcv(value: Option<&str>) -> Result<(), RequestError> {
    let Some(raw) = value else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 32 {
        return Err(RequestError::Invalid);
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return Err(RequestError::Invalid);
    }
    let mut parsed = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RequestError::Invalid);
        }
        let number = part.parse::<u16>().map_err(|_| RequestError::Invalid)?;
        parsed.push(number);
    }
    // Advertise compatibility with AutoFirma 1.x requests.
    let major = parsed[0];
    if major > 1 {
        return Err(RequestError::Unsupported);
    }
    Ok(())
}

fn validate_service_timeout(value: Option<&str>) -> Result<(), RequestError> {
    let Some(raw) = value else {
        return Ok(());
    };
    let parsed = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| RequestError::Invalid)?;
    if parsed > 3600 {
        return Err(RequestError::Unsupported);
    }
    Ok(())
}

fn parse_algorithm(raw: Option<&str>) -> Result<SignatureAlgorithm, RequestError> {
    let value = raw.map(str::trim).filter(|v| !v.is_empty());
    let Some(value) = value else {
        return Err(RequestError::Invalid);
    };
    match value.to_ascii_lowercase().as_str() {
        "sha256withrsa" | "sha-256withrsa" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha256),
        "sha384withrsa" | "sha-384withrsa" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha384),
        "sha512withrsa" | "sha-512withrsa" => Ok(SignatureAlgorithm::RsaPkcs1v15Sha512),
        "sha256withrsaandmgf1" | "sha-256withrsaandmgf1" => Ok(SignatureAlgorithm::RsaPssSha256),
        "sha384withrsaandmgf1" | "sha-384withrsaandmgf1" => Ok(SignatureAlgorithm::RsaPssSha384),
        "sha512withrsaandmgf1" | "sha-512withrsaandmgf1" => Ok(SignatureAlgorithm::RsaPssSha512),
        "sha256withecdsa" | "sha-256withecdsa" => Ok(SignatureAlgorithm::EcdsaP256Sha256),
        "sha384withecdsa" | "sha-384withecdsa" => Ok(SignatureAlgorithm::EcdsaP384Sha384),
        "sha512withecdsa" | "sha-512withecdsa" => Ok(SignatureAlgorithm::EcdsaP521Sha512),
        "ed25519" | "sha512withed25519" | "pureed25519" => Ok(SignatureAlgorithm::Ed25519),
        _ => Err(RequestError::Unsupported),
    }
}

fn decode(value: &str) -> Result<Vec<u8>, RequestError> {
    URL_SAFE
        .decode(value)
        .or_else(|_| STANDARD.decode(value))
        .map_err(|_| RequestError::Invalid)
}

/// Static failures contain no document, parameter or origin strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum RequestError {
    /// The request asks for behavior outside the implemented signing contract.
    #[error("unsupported signing request")]
    Unsupported,
    /// The signing fields conflict, are incomplete, or use malformed encoding.
    #[error("invalid signing request")]
    Invalid,
}
