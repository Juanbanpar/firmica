use super::RequestError;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE},
    Engine,
};
use firmica_signing::limits::{MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES};
use serde::Serialize;

/// Maximum response signature, including base64 XML content and certificates (26 MiB).
pub const MAX_SIGNATURE_BYTES: usize = 26 * 1024 * 1024;
/// Maximum encoded certificate-plus-signature WebSocket response size.
pub const MAX_SIGN_RESPONSE_BYTES: usize =
    MAX_CERTIFICATE_BYTES.div_ceil(3) * 4 + 1 + MAX_SIGNATURE_BYTES.div_ceil(3) * 4;
/// Maximum raw JSON payload for a local batch response (36 MiB).
pub const MAX_BATCH_JSON_BYTES: usize = 36 * 1024 * 1024;
/// Maximum encoded WebSocket response size across sign, load, and local batch operations.
pub const MAX_WEBSOCKET_RESPONSE_BYTES: usize =
    MAX_BATCH_JSON_BYTES.div_ceil(3) * 4 + 1 + MAX_CERTIFICATE_BYTES.div_ceil(3) * 4;
/// Maximum number of files returned by one `afirma://load` (`multiload=true`) response.
pub const MAX_LOAD_FILES: usize = 20;

/// A bounded response: URL-safe Base64 certificate, `|`, Base64 signature.
/// Construct only after explicit consent, output verification and key cleanup.
/// Debug deliberately omits the response contents.
#[derive(Eq, PartialEq)]
pub struct SignResponse(String);

impl SignResponse {
    /// Rejects empty or oversized output. The signature limit includes embedded document
    /// content and certificates. This encodes the result without validating its format
    /// or authenticating the certificate.
    pub fn new(certificate: &[u8], signature: &[u8]) -> Result<Self, RequestError> {
        if certificate.is_empty()
            || certificate.len() > MAX_CERTIFICATE_BYTES
            || signature.is_empty()
            || signature.len() > MAX_SIGNATURE_BYTES
        {
            return Err(RequestError::Invalid);
        }
        Ok(Self(format!(
            "{}|{}",
            URL_SAFE.encode(certificate),
            URL_SAFE.encode(signature)
        )))
    }
    /// Consumes the result for delivery over its authenticated local session.
    pub fn into_wire(self) -> String {
        self.0
    }

    #[cfg(feature = "mobile")]
    pub(crate) fn as_wire(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for SignResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignResponse").finish_non_exhaustive()
    }
}

/// A bounded certificate-selection response: URL-safe Base64 X.509 leaf DER.
/// Construct only after explicit user consent to share the public certificate
/// with the requesting browser origin; no private-key operation is performed.
/// Debug deliberately omits the certificate contents.
#[derive(Eq, PartialEq)]
pub struct SelectCertResponse(String);

impl SelectCertResponse {
    /// Rejects empty or oversized certificate bytes. Does not authenticate or
    /// validate the certificate; callers must pass a reviewed X.509 leaf DER.
    pub fn new(certificate: &[u8]) -> Result<Self, RequestError> {
        if certificate.is_empty() || certificate.len() > MAX_CERTIFICATE_BYTES {
            return Err(RequestError::Invalid);
        }
        Ok(Self(URL_SAFE.encode(certificate)))
    }

    /// Consumes the result for delivery over its authenticated local session.
    pub fn into_wire(self) -> String {
        self.0
    }
}

impl std::fmt::Debug for SelectCertResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SelectCertResponse").finish_non_exhaustive()
    }
}

/// A bounded `afirma://load` response: `<filename>:<b64url>` entries separated by `|`.
/// Construct only after explicit user file selection and approval.
/// Debug deliberately omits file names and contents.
#[derive(Eq, PartialEq)]
pub struct LoadResponse(String);

impl LoadResponse {
    /// Encodes one (`multiload == false`) or up to [`MAX_LOAD_FILES`] (`multiload == true`)
    /// user-selected files into AutoScript's `name:b64url|...` response format.
    ///
    /// Leaf filenames are sanitized so `:`, `|`, path separators, and control characters
    /// cannot corrupt the wire delimiter or leak local directory paths.
    pub fn new(files: &[(&str, &[u8])], multiload: bool) -> Result<Self, RequestError> {
        if files.is_empty() || (!multiload && files.len() != 1) || files.len() > MAX_LOAD_FILES {
            return Err(RequestError::Invalid);
        }
        let mut total_bytes = 0usize;
        let mut wire = String::new();
        for (index, (raw_name, bytes)) in files.iter().enumerate() {
            if bytes.len() > MAX_CONTENT_BYTES {
                return Err(RequestError::Invalid);
            }
            total_bytes = total_bytes
                .checked_add(bytes.len())
                .ok_or(RequestError::Invalid)?;
            if total_bytes > MAX_CONTENT_BYTES {
                return Err(RequestError::Invalid);
            }
            if index > 0 {
                wire.push('|');
            }
            wire.push_str(&sanitize_load_filename(raw_name));
            wire.push(':');
            wire.push_str(&URL_SAFE.encode(bytes));
        }
        if wire.len() > MAX_WEBSOCKET_RESPONSE_BYTES {
            return Err(RequestError::Invalid);
        }
        Ok(Self(wire))
    }

    /// Consumes the result for delivery over its authenticated local session.
    pub fn into_wire(self) -> String {
        self.0
    }
}

impl std::fmt::Debug for LoadResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadResponse").finish_non_exhaustive()
    }
}

fn sanitize_load_filename(raw: &str) -> String {
    let leaf = raw.rsplit(['/', '\\']).next().unwrap_or(raw).trim();
    let cleaned: String = leaf
        .chars()
        .filter(|ch| !ch.is_control() && !matches!(ch, ':' | '|' | '/' | '\\'))
        .take(255)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "document.bin".to_owned()
    } else {
        cleaned
    }
}

/// AutoFirma JSON batch per-item result status.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BatchItemStatus {
    /// Signature generated and included in the JSON result (`DONE_AND_SAVED`).
    DoneAndSaved,
    /// Item failed before or during signature generation (`ERROR_POST`).
    ErrorPost,
    /// Item was skipped after an earlier failure when `stoponerror=true` (`SKIPPED`).
    Skipped,
}

impl BatchItemStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::DoneAndSaved => "DONE_AND_SAVED",
            Self::ErrorPost => "ERROR_POST",
            Self::Skipped => "SKIPPED",
        }
    }
}

/// Result for one item in a local JSON `afirma://batch` operation.
/// No `Debug` implementation: may contain signed document bytes.
pub struct BatchItemResult {
    /// Caller-provided batch item identifier (`singlesigns[i].id`).
    pub id: String,
    /// Outcome status for this item.
    pub status: BatchItemStatus,
    /// Generated signature bytes when `status == BatchItemStatus::DoneAndSaved`.
    pub signature: Option<Vec<u8>>,
    /// Optional static diagnostic description for failed or skipped items.
    pub description: Option<String>,
}

#[derive(Serialize)]
struct WireBatchResult<'a> {
    signs: Vec<WireBatchItem<'a>>,
}

#[derive(Serialize)]
struct WireBatchItem<'a> {
    id: &'a str,
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    description: Option<&'a str>,
}

/// A bounded local JSON `afirma://batch` response: `<b64url(json)>|<b64url(cert)>`
/// (or `<b64url(json)>` when `needcert=false`).
/// Construct only after explicit user consent and confirmed provider cleanup.
/// Debug deliberately omits response contents.
#[derive(Eq, PartialEq)]
pub struct BatchResponse(String);

impl BatchResponse {
    /// Serializes per-item batch outcomes into AutoFirma's JSON batch response format
    /// and encodes `<base64url(json)>|<base64url(cert)>` (result first, certificate second).
    pub fn new(
        items: &[BatchItemResult],
        certificate: Option<&[u8]>,
    ) -> Result<Self, RequestError> {
        if items.is_empty() || items.len() > MAX_LOAD_FILES {
            return Err(RequestError::Invalid);
        }
        if let Some(cert) = certificate {
            if cert.is_empty() || cert.len() > MAX_CERTIFICATE_BYTES {
                return Err(RequestError::Invalid);
            }
        }
        let mut signs = Vec::with_capacity(items.len());
        for item in items {
            if item.id.is_empty() || item.id.len() > 256 || item.id.chars().any(char::is_control) {
                return Err(RequestError::Invalid);
            }
            let signature = match (&item.status, &item.signature) {
                (BatchItemStatus::DoneAndSaved, Some(bytes)) if !bytes.is_empty() => {
                    Some(STANDARD.encode(bytes))
                }
                (BatchItemStatus::DoneAndSaved, _) => return Err(RequestError::Invalid),
                (_, None) => None,
                (_, Some(_)) => return Err(RequestError::Invalid),
            };
            signs.push(WireBatchItem {
                id: &item.id,
                result: item.status.as_str(),
                signature,
                description: item.description.as_deref(),
            });
        }
        let json =
            serde_json::to_vec(&WireBatchResult { signs }).map_err(|_| RequestError::Invalid)?;
        if json.len() > MAX_BATCH_JSON_BYTES {
            return Err(RequestError::Invalid);
        }
        let encoded_json = URL_SAFE.encode(json);
        let wire = match certificate {
            Some(cert) => format!("{encoded_json}|{}", URL_SAFE.encode(cert)),
            None => encoded_json,
        };
        if wire.len() > MAX_WEBSOCKET_RESPONSE_BYTES {
            return Err(RequestError::Invalid);
        }
        Ok(Self(wire))
    }

    /// Wraps a raw UTF-8 remote triphase post-sign response (JSON or XML) returned by
    /// `batchpostsignerurl` into `<base64url(payload)>|<base64url(cert)>` (or
    /// `<base64url(payload)>` when `certificate` is `None`).
    pub fn from_raw_triphase(
        payload: &[u8],
        certificate: Option<&[u8]>,
    ) -> Result<Self, RequestError> {
        if payload.is_empty() || payload.len() > MAX_BATCH_JSON_BYTES {
            return Err(RequestError::Invalid);
        }
        if std::str::from_utf8(payload).is_err() {
            return Err(RequestError::Invalid);
        }
        if let Some(cert) = certificate {
            if cert.is_empty() || cert.len() > MAX_CERTIFICATE_BYTES {
                return Err(RequestError::Invalid);
            }
        }
        let encoded = URL_SAFE.encode(payload);
        let wire = match certificate {
            Some(cert) => format!("{encoded}|{}", URL_SAFE.encode(cert)),
            None => encoded,
        };
        if wire.len() > MAX_WEBSOCKET_RESPONSE_BYTES {
            return Err(RequestError::Invalid);
        }
        Ok(Self(wire))
    }

    /// Consumes the result for delivery over its authenticated local session.
    pub fn into_wire(self) -> String {
        self.0
    }
}

impl std::fmt::Debug for BatchResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BatchResponse").finish_non_exhaustive()
    }
}
