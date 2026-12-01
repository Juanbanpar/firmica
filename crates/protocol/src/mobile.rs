//! Intermediate-server signing messages for the mobile AutoScript 1.10.1 service.
//!
//! The version 4 wire format follows the pinned clienteafirma revision
//! `0d7f3cf01fb65d2be5b245622d2c8f490f36e718`. The AES configuration uses a
//! 256-bit key and 128-bit IV. The parser accepts inline signing parameters
//! or an indirect request with an HTTPS retrieval servlet. AES-CBC provides
//! wire compatibility without sender authentication. Endpoint authorization,
//! deadlines and signing consent belong to the transport and application.
//!
//! The pinned script enables AES for indirect requests after processing an AES
//! response. Its first indirect request can contain DES ciphertext even when
//! the invocation advertises AES parameters.

mod cipher;

use self::cipher::{Cipher, MAX_XML_BYTES};
use crate::{
    signing::{RequestError, SignRequest, MAX_SIGNATURE_BYTES},
    Operation, ParseError, ProtocolRequest, ProtocolVersion, MAX_INLINE_BASE64_BYTES,
    MAX_URI_BYTES,
};
use firmica_signing::limits::MAX_CERTIFICATE_BYTES;
use std::collections::BTreeMap;
use thiserror::Error;
use url::{Host, Url};

/// Maximum encoded AES-CBC retrieval response, including its padded last block.
pub const MAX_RETRIEVAL_BYTES: usize = (MAX_XML_BYTES + 16).div_ceil(3) * 4;

type Fields = BTreeMap<String, String>;

/// A bounded alphanumeric identifier used as an intermediate-server file name.
#[derive(Clone, Eq, Hash, PartialEq)]
pub struct SessionId(String);

impl SessionId {
    fn parse(value: String) -> Result<Self, MobileError> {
        if value.is_empty()
            || value.len() > 20
            || !value.bytes().all(|byte| byte.is_ascii_alphanumeric())
        {
            return Err(MobileError::Invalid);
        }
        Ok(Self(value))
    }

    /// Exact validated identifier expected by the server.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A normalized HTTPS servlet address. A local policy must authorize the exact URL
/// and check the addresses returned by DNS before connecting.
#[derive(Clone, Eq, PartialEq)]
pub struct Servlet(Url);

impl Servlet {
    /// Rejects IP literals, local host names, credentials, queries and fragments.
    pub fn parse(value: &str) -> Result<Self, MobileError> {
        let authority = value
            .strip_prefix("https://")
            .and_then(|value| value.split('/').next())
            .ok_or(MobileError::Endpoint)?;
        if value.len() > 2048
            || authority.is_empty()
            || authority.contains('@')
            || value.contains('\\')
            || value.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(MobileError::Endpoint);
        }
        let url = Url::parse(value).map_err(|_| MobileError::Endpoint)?;
        let Some(Host::Domain(host)) = url.host() else {
            return Err(MobileError::Endpoint);
        };
        if !host.contains('.')
            || host.ends_with('.')
            || host.ends_with(".localhost")
            || host.ends_with(".local")
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(MobileError::Endpoint);
        }
        Ok(Self(url))
    }

    /// Normalized destination used for authorization, display and transport.
    pub fn url(&self) -> &Url {
        &self.0
    }
}

/// An indirect payload's authorized retrieval destination and file identifier.
pub struct Retrieval {
    servlet: Servlet,
    file: SessionId,
}

impl Retrieval {
    /// Servlet from which the encrypted request can be retrieved after authorization.
    pub fn servlet(&self) -> &Servlet {
        &self.servlet
    }

    /// File whose encrypted contents carry the signing parameters.
    pub fn file(&self) -> &SessionId {
        &self.file
    }
}

/// A complete inline request or instructions for authorized retrieval.
pub enum SigningPayload {
    /// These signing parameters came in the invocation.
    Inline(SignRequest),
    /// The signing parameters must be fetched before review.
    Indirect(Retrieval),
}

/// A parsed mobile signing invocation. No fields establish the website's identity.
/// This type deliberately omits `Debug` because it owns session secrets.
pub struct MobileInvocation {
    session: SessionId,
    storage: Servlet,
    cipher: Cipher,
    payload: SigningPayload,
}

impl MobileInvocation {
    /// Accepts the pinned AutoScript v4 AES signing flow. Unknown fields, DES-only
    /// requests, desktop session fields and mixed inline/indirect parameters fail.
    pub fn parse(uri: &str) -> Result<Self, MobileError> {
        Self::decode(ProtocolRequest::parse(uri)?)
    }

    /// Consume a parsed native envelope so its AES settings are not copied
    /// into a second parameter map.
    pub fn decode(request: ProtocolRequest) -> Result<Self, MobileError> {
        let mut fields = request.parameters;
        let cipher = Cipher::take(&mut fields)?;
        if request.operation != Operation::Sign || take(&mut fields, "jvc")? != "4" {
            return Err(MobileError::Unsupported);
        }
        let storage = Servlet::parse(&take(&mut fields, "stservlet")?)?;
        let (session, payload) = if let Some(file) = fields.remove("fileid") {
            let file = SessionId::parse(file)?;
            let session = SessionId::parse(take(&mut fields, "rid")?)?;
            let servlet = Servlet::parse(&take(&mut fields, "rtservlet")?)?;
            if !fields.is_empty() || file.as_str().eq_ignore_ascii_case(session.as_str()) {
                return Err(MobileError::Invalid);
            }
            (
                session,
                SigningPayload::Indirect(Retrieval { servlet, file }),
            )
        } else {
            let session = SessionId::parse(take(&mut fields, "id")?)?;
            (session, SigningPayload::Inline(signing(fields)?))
        };
        Ok(Self {
            session,
            storage,
            cipher,
            payload,
        })
    }

    /// Identifier used when the original browser polls for its result.
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// Destination that the local user must authorize for result delivery.
    pub fn storage(&self) -> &Servlet {
        &self.storage
    }

    /// Inline signing parameters or the source of the encrypted request.
    pub fn payload(&self) -> &SigningPayload {
        &self.payload
    }

    /// Decodes AES-CBC ciphertext from the authorized retrieval servlet. The
    /// document, session, cipher and storage destination must pass validation
    /// before presenting a signing review.
    pub fn decode_retrieved(&self, body: &[u8]) -> Result<SignRequest, MobileError> {
        if !matches!(self.payload, SigningPayload::Indirect(_)) {
            return Err(MobileError::Invalid);
        }
        let plaintext = self.cipher.decrypt(body)?;
        let mut fields = xml_fields(&plaintext)?;
        // buildXML serializes the unset value of AutoScript's dlgload hint.
        if fields
            .remove("dlgload")
            .is_some_and(|value| value != "undefined")
        {
            return Err(MobileError::Unsupported);
        }
        let cipher = Cipher::take(&mut fields)?;
        if cipher != self.cipher
            || SessionId::parse(take(&mut fields, "id")?)? != self.session
            || Servlet::parse(&take(&mut fields, "stservlet")?)? != self.storage
        {
            return Err(MobileError::Binding);
        }
        signing(fields)
    }

    /// Encrypts the certificate and signature independently for the original
    /// session. The caller must verify the result and complete key cleanup first.
    pub fn encode_signature(
        &self,
        certificate: &[u8],
        signature: &[u8],
    ) -> Result<Delivery, MobileError> {
        if certificate.is_empty()
            || certificate.len() > MAX_CERTIFICATE_BYTES
            || signature.is_empty()
            || signature.len() > MAX_SIGNATURE_BYTES
        {
            return Err(MobileError::Invalid);
        }
        let certificate = self.cipher.encrypt(certificate);
        let signature = self.cipher.encrypt(signature);
        Ok(self.delivery(format!("{certificate}|{signature}")))
    }

    /// Encodes the browser's cancellation outcome for this session.
    pub fn encode_cancellation(&self) -> Delivery {
        self.delivery("CANCEL".to_owned())
    }

    /// Encodes an unsupported request without including untrusted or sensitive data.
    pub fn encode_unsupported(&self) -> Delivery {
        self.delivery("err-00:=AF600002 - Operation not supported".to_owned())
    }

    fn delivery(&self, message: String) -> Delivery {
        Delivery {
            session: self.session.clone(),
            servlet: self.storage.clone(),
            message,
        }
    }
}

/// One immutable wire result and the session and endpoint it was created for.
/// The transport may retry these bytes within the original authorization.
pub struct Delivery {
    session: SessionId,
    servlet: Servlet,
    message: String,
}

impl Delivery {
    /// Result file identifier polled by the browser.
    pub fn session(&self) -> &SessionId {
        &self.session
    }

    /// Result storage servlet for the original invocation.
    pub fn servlet(&self) -> &Servlet {
        &self.servlet
    }

    /// Ciphertext fields or a static completion message, before form encoding.
    pub fn message(&self) -> &str {
        &self.message
    }
}

fn take(fields: &mut Fields, key: &str) -> Result<String, MobileError> {
    fields.remove(key).ok_or(MobileError::Invalid)
}

fn signing(mut fields: Fields) -> Result<SignRequest, MobileError> {
    if fields.remove("ver").as_deref() != Some("4")
        || fields.remove("op").as_deref() != Some("sign")
    {
        return Err(MobileError::Unsupported);
    }
    if fields.contains_key("idsession")
        || fields
            .get("dat")
            .is_some_and(|data| data.len() > MAX_INLINE_BASE64_BYTES)
    {
        return Err(MobileError::Invalid);
    }
    Ok(SignRequest::decode(&ProtocolRequest {
        operation: Operation::Sign,
        version: ProtocolVersion { major: 4, minor: 0 },
        parameters: fields,
    })?)
}

fn xml_fields(bytes: &[u8]) -> Result<Fields, MobileError> {
    let text = std::str::from_utf8(bytes).map_err(|_| MobileError::Invalid)?;
    let xml = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 130,
        },
    )
    .map_err(|_| MobileError::Invalid)?;
    let root = xml.root_element();
    if root.tag_name().name() != "sign"
        || root.tag_name().namespace().is_some()
        || root.attributes().len() != 0
        || xml.root().children().count() != 1
    {
        return Err(MobileError::Invalid);
    }
    let mut fields = Fields::new();
    let mut metadata = 0;
    for element in root.children() {
        if !element.has_tag_name("e")
            || element.attributes().len() != 2
            || element.has_children()
            || fields.len() == 64
        {
            return Err(MobileError::Invalid);
        }
        let key = element.attribute("k").ok_or(MobileError::Invalid)?;
        let value = element.attribute("v").ok_or(MobileError::Invalid)?;
        if key != "dat" {
            metadata += key.len() + value.len();
            if metadata > MAX_URI_BYTES {
                return Err(MobileError::Invalid);
            }
        }
        if fields.insert(key.to_owned(), value.to_owned()).is_some() {
            return Err(MobileError::Invalid);
        }
    }
    Ok(fields)
}

/// A static parse error that never includes document bytes, keys or URL values.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum MobileError {
    /// The native URI envelope was invalid.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// The browser requested an unimplemented signing operation or protocol option.
    #[error("unsupported mobile signing request")]
    Unsupported,
    /// Required parameters were missing, invalid or contradictory.
    #[error("invalid mobile signing request")]
    Invalid,
    /// A syntactically invalid or disallowed destination was supplied.
    #[error("invalid intermediate-server destination")]
    Endpoint,
    /// The AES configuration or ciphertext was invalid, or only DES was offered.
    #[error("invalid or unsupported mobile cipher")]
    Cipher,
    /// The retrieved request disagreed with its invocation envelope.
    #[error("retrieved request does not match the original mobile session")]
    Binding,
    /// The document or signing options failed the shared signing validation.
    #[error(transparent)]
    Signing(#[from] RequestError),
}

#[cfg(test)]
mod tests;
