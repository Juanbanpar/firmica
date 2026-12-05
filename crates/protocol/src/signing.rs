//! Restricted inline signing requests and the unencrypted local WebSocket result.
//!
//! The wire format follows AutoScript 1.10.1 at clienteafirma revision
//! `0d7f3cf01fb65d2be5b245622d2c8f490f36e718`. Decoding is not consent.

mod filters;
mod properties;
mod response;

use crate::{Operation, ProtocolRequest};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE},
    Engine,
};
use firmica_signing::{format::Format, limits::MAX_CONTENT_BYTES, SignatureAlgorithm};
use properties::{decode_format, properties};
use thiserror::Error;

pub use filters::{CertificateFilter, CertificateFilters, KeyUsageBit};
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
    /// A locally selected Java KeyStore.
    Java,
    /// A locally selected Java KeyStore with case-sensitive aliases.
    JavaCaseExact,
    /// A locally selected SunJCE KeyStore.
    Jceks,
}

impl CertificateStore {
    fn decode(value: Option<&str>) -> Result<Self, RequestError> {
        let Some(value) = value else {
            return Ok(Self::Default);
        };
        if value.len() > 64 {
            return Err(RequestError::Invalid);
        }
        let decoded = decode(value)?;
        let store = std::str::from_utf8(&decoded).map_err(|_| RequestError::Invalid)?;
        if store.is_empty() || store.chars().any(char::is_control) {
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
}

impl SignRequest {
    /// Accepts protocol 4.x `sign`, inline Base64, SHA-256 RSA/P-256 and the
    /// documented CAdES/PAdES/XAdES format choices. CAdES defaults to detached;
    /// XAdES defaults to enveloping, matching the pinned upstream signer.
    /// UTF-8 properties accept comments, standard Java property separators,
    /// line continuations, and bounded Java escapes (`\n`, `\r`, `\t`, `\f`,
    /// `\\`, `\=`, `\:`, `\ `, `\#`, `\!`, `\uXXXX`). Duplicate keys, malformed
    /// escapes, unknown fields/properties, sticky certificates, keystore
    /// arguments, prehashes, policies, remote data and other operations are
    /// rejected, never ignored.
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
                    | "sticky"
                    | "resetsticky"
                    | "appname"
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
        if request
            .parameter("resetsticky")
            .is_some_and(|value| !matches!(value, "true" | "false"))
        {
            return Err(RequestError::Invalid);
        }
        match request.parameter("sticky") {
            None | Some("false") => {}
            Some("true") => return Err(RequestError::Unsupported),
            Some(_) => return Err(RequestError::Invalid),
        }
        let store = CertificateStore::decode(request.parameter("ksb64"))?;
        let algorithm = match request.parameter("algorithm") {
            Some("SHA256withRSA") => SignatureAlgorithm::RsaPkcs1v15Sha256,
            Some("SHA384withRSA") => SignatureAlgorithm::RsaPkcs1v15Sha384,
            Some("SHA512withRSA") => SignatureAlgorithm::RsaPkcs1v15Sha512,
            Some("SHA256withECDSA") => SignatureAlgorithm::EcdsaP256Sha256,
            Some("SHA384withECDSA") => SignatureAlgorithm::EcdsaP384Sha384,
            None | Some("") => return Err(RequestError::Invalid),
            Some(_) => return Err(RequestError::Unsupported),
        };
        let mut props = properties(request.parameter("properties"))?;
        let filters = filters::take_filters(&mut props)?;
        let format = decode_format(
            request
                .parameter("format")
                .filter(|value| !value.is_empty())
                .ok_or(RequestError::Invalid)?,
            props,
        )?;
        let document = decode(request.parameter("dat").ok_or(RequestError::Invalid)?)?;
        if document.len() > MAX_CONTENT_BYTES {
            return Err(RequestError::Invalid);
        }
        Ok(Self {
            document,
            algorithm,
            format,
            store,
            filters,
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
/// family and optional certificate filters; no paths, URLs, document bytes, or credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SelectCertRequest {
    store: CertificateStore,
    filters: CertificateFilters,
}

impl SelectCertRequest {
    /// Accepts protocol 4.x `selectcert` with an optional store family (`ksb64`)
    /// and optional AutoFirma `filters` / `filters.1..N` properties. Unknown fields,
    /// unsupported filter types, sticky certificates, keystore arguments, and other
    /// operations are rejected, never ignored. Session authentication remains the
    /// transport's responsibility.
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
                    | "sticky"
                    | "resetsticky"
                    | "appname"
            ) {
                return Err(RequestError::Unsupported);
            }
        }
        if request
            .parameter("op")
            .is_some_and(|value| value != "selectcert")
            || request
                .parameter("resetsticky")
                .is_some_and(|value| !matches!(value, "true" | "false"))
        {
            return Err(RequestError::Invalid);
        }
        match request.parameter("sticky") {
            None | Some("false") => {}
            Some("true") => return Err(RequestError::Unsupported),
            Some(_) => return Err(RequestError::Invalid),
        }
        let store = CertificateStore::decode(request.parameter("ksb64"))?;
        let mut props = properties(request.parameter("properties"))?;
        let filters = filters::take_filters(&mut props)?;
        if !props.is_empty() {
            return Err(RequestError::Unsupported);
        }
        Ok(Self { store, filters })
    }

    /// Browser-requested store family. No local selector or credentials are carried.
    pub fn store(&self) -> CertificateStore {
        self.store
    }

    /// Optional AutoFirma certificate selection filters (`filters` / `filters.1..N`).
    pub fn filters(&self) -> &CertificateFilters {
        &self.filters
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
                    | "sticky"
                    | "resetsticky"
                    | "appname"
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
                "op" | "idsession" | "ver" | "dat" | "title" | "filename" | "exts" | "desc"
            ) {
                return Err(RequestError::Unsupported);
            }
        }
        if request.parameter("op").is_some_and(|value| value != "save") {
            return Err(RequestError::Invalid);
        }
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
        let ext = token.trim().trim_start_matches('.');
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
