use super::{
    parse_display_text, parse_extensions, validate_mcv, validate_optional_bool,
    validate_service_timeout, RequestError,
};
use crate::{Operation, ProtocolRequest};

/// A decoded browser `afirma://load` (`multiload=false|true`) request.
///
/// Carries only sanitized display metadata and the single/multi selection flag.
/// Any browser-supplied `filePath` is validated for syntax and deliberately
/// ignored: the user must explicitly choose local file(s) via the OS dialog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoadRequest {
    title: Option<String>,
    extensions: Vec<String>,
    description: Option<String>,
    multiload: bool,
}

impl LoadRequest {
    /// Accepts protocol 4.x `load` with optional sanitized display metadata
    /// (`title`, `exts`, `desc`) and `multiload=false|true`. Advisory `filePath`
    /// is bounded and ignored; unknown parameters fail closed.
    pub fn decode(request: &ProtocolRequest) -> Result<Self, RequestError> {
        if request.operation != Operation::Load || request.version.major != 4 {
            return Err(RequestError::Unsupported);
        }
        for key in request.parameters.keys() {
            if !matches!(
                key.as_str(),
                "op" | "idsession"
                    | "ver"
                    | "title"
                    | "exts"
                    | "desc"
                    | "filePath"
                    | "multiload"
                    | "appname"
                    | "mcv"
                    | "servicetimeout"
                    | "dlgload"
            ) {
                return Err(RequestError::Unsupported);
            }
        }
        if request.parameter("op").is_some_and(|value| value != "load") {
            return Err(RequestError::Invalid);
        }
        validate_mcv(request.parameter("mcv"))?;
        validate_service_timeout(request.parameter("servicetimeout"))?;
        validate_optional_bool(request.parameter("dlgload"))?;
        if let Some(raw_path) = request.parameter("filePath") {
            if raw_path.len() > 1024 || raw_path.chars().any(char::is_control) {
                return Err(RequestError::Invalid);
            }
        }
        let multiload = match request.parameter("multiload") {
            None | Some("false") => false,
            Some("true") => true,
            Some(_) => return Err(RequestError::Invalid),
        };
        let title = parse_display_text(request.parameter("title"))?;
        let extensions = parse_extensions(request.parameter("exts"))?;
        let description = parse_display_text(request.parameter("desc"))?;
        Ok(Self {
            title,
            extensions,
            description,
            multiload,
        })
    }

    /// Optional untrusted dialog title supplied by the browser.
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Optional ASCII alphanumeric file extensions (without leading dots).
    pub fn extensions(&self) -> &[String] {
        &self.extensions
    }

    /// Optional untrusted file-filter description supplied by the browser.
    pub fn description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// Whether the browser asked to select multiple files (`multiload=true`).
    pub fn multiload(&self) -> bool {
        self.multiload
    }
}
