//! Restricted inline signing requests and the unencrypted local WebSocket result.
//!
//! The wire format follows AutoScript 1.10.1 at clienteafirma revision
//! `0d7f3cf01fb65d2be5b245622d2c8f490f36e718`. Decoding is not consent.

mod filters;
mod properties;
mod response;
mod rubric;

use crate::{Operation, ProtocolRequest};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE},
    Engine,
};
use firmica_signing::{format::Format, limits::MAX_CONTENT_BYTES, SignatureAlgorithm};
use properties::{consume_select_cert_advisory, decode_format, properties};
use thiserror::Error;

pub use filters::{CertificateFilter, CertificateFilters, KeyUsageBit, Rfc2254Expr};
pub use response::{
    SelectCertResponse, SignResponse, MAX_SIGNATURE_BYTES, MAX_SIGN_RESPONSE_BYTES,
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

/// A decoded document and fixed signing choices. No paths, URLs or credentials.
/// No Debug implementation: document contents must not enter diagnostics.
pub struct SignRequest {
    document: Vec<u8>,
    algorithm: SignatureAlgorithm,
    format: Format,
    store: CertificateStore,
    filters: CertificateFilters,
    sticky: bool,
}

impl SignRequest {
    /// Accepts protocol 4.x `sign`, inline Base64, RSA/ECDSA SHA-256/384/512
    /// and the documented CAdES/PAdES/XAdES/`AUTO` format choices. CAdES
    /// defaults to detached; XAdES defaults to enveloping; `AUTO` resolves
    /// deterministically from document bytes (`%PDF-` -> PAdES, UTF-8 XML ->
    /// XAdES Enveloped, otherwise CAdES).
    ///
    /// UTF-8 properties accept comments, standard Java property separators,
    /// line continuations, bounded Java escapes, certificate filters, and an
    /// explicit allowlist of benign advisory hints. Security-altering
    /// unimplemented options (policies, prehashes, external detached, timestamp
    /// profiles), duplicate keys, malformed escapes, keystore arguments, remote
    /// data, and unknown parameters are rejected, never ignored.
    ///
    /// `sticky=true` is exposed via [`Self::sticky`] only as a non-authorizing
    /// hint; explicit per-document user consent remains mandatory.
    /// Session authentication remains the transport's responsibility.
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
        if request.operation != Operation::Sign || request.version.major != 4 {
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
        if request.parameter("op").is_some_and(|value| value != "sign") {
            return Err(RequestError::Invalid);
        }
        Self::decode_shared(request)
    }

    fn decode_shared(request: &ProtocolRequest) -> Result<Self, RequestError> {
        validate_common_params(request)?;
        let sticky = parse_sticky(request.parameter("sticky"))?;
        let store = CertificateStore::decode_pair(
            request.parameter("ksb64"),
            request.parameter("keystore"),
        )?;
        let algorithm = parse_algorithm(request.parameter("algorithm"))?;
        let document = decode(request.parameter("dat").ok_or(RequestError::Invalid)?)?;
        if document.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }
        let mut props = properties(request.parameter("properties"))?;
        let filters = filters::take_filters(&mut props)?;
        let format = decode_format(
            request
                .parameter("format")
                .filter(|value| !value.is_empty())
                .ok_or(RequestError::Invalid)?,
            props,
            &document,
        )?;
        Ok(Self {
            document,
            algorithm,
            format,
            store,
            filters,
            sticky,
        })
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
    /// Exact inline document, retained for a retry after an incorrect password.
    pub fn document(&self) -> &[u8] {
        &self.document
    }
    /// Consumes the request, moving its document into the frozen approval workflow.
    pub fn into_document(self) -> Vec<u8> {
        self.document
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
}

/// A decoded browser `afirma://signandsave` request (`cop=sign`).
/// No `Debug` implementation: document contents must not enter diagnostics.
pub struct SignAndSaveRequest {
    sign: SignRequest,
    filename: Option<String>,
}

impl SignAndSaveRequest {
    /// Accepts protocol 4.x `signandsave` with `cop=sign`, inline Base64 document,
    /// an optional safe leaf `filename`, and the same algorithms, formats, and
    /// properties supported by [`SignRequest::decode`]. `cosign`, `countersign`,
    /// path separators in `filename`, and unknown parameters fail closed.
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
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
        match request.parameter("cop") {
            Some("sign") => {}
            None | Some("") => return Err(RequestError::Invalid),
            Some(_) => return Err(RequestError::Unsupported),
        }
        let filename = parse_leaf_filename(request.parameter("filename"))?;
        let sign = SignRequest::decode_shared(request)?;
        Ok(Self { sign, filename })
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
    // Advertise compatibility with AutoFirma 1.x requests up to 1.9.x.
    let major = parsed[0];
    let minor = parsed.get(1).copied().unwrap_or(0);
    if major > 1 || (major == 1 && minor > 9) {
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
        "sha256withecdsa" | "sha-256withecdsa" => Ok(SignatureAlgorithm::EcdsaP256Sha256),
        "sha384withecdsa" | "sha-384withecdsa" => Ok(SignatureAlgorithm::EcdsaP384Sha384),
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
