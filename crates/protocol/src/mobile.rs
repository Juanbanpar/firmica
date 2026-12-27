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
//! response. Its first indirect request in a page session may arrive encrypted
//! with the companion `legDes` DES-ECB key while still carrying the mandatory
//! AES-256 `cipher` configuration. Responses are always encrypted with AES-256-CBC,
//! which upgrades AutoScript to AES-256-CBC for all subsequent indirect requests.

mod cipher;
mod des_legacy;

use self::cipher::{Cipher, MAX_XML_BYTES};
use crate::{
    signing::{RequestError, SignRequest, SignResponse, MAX_SIGNATURE_BYTES},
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
// Held once per invocation; keeping SignRequest unboxed avoids indirection at call sites.
#[allow(clippy::large_enum_variant)]
pub enum SigningPayload {
    /// These signing parameters came in the invocation.
    Inline(SignRequest),
    /// The signing parameters must be fetched before review.
    Indirect(Retrieval),
}

/// A parsed mobile or desktop `forceWSMode` intermediate-server signing invocation.
/// No fields establish the website's identity.
/// This type deliberately omits `Debug` because it owns session secrets.
pub struct MobileInvocation {
    operation: Operation,
    session: SessionId,
    storage: Servlet,
    cipher: Cipher,
    payload: SigningPayload,
}

impl MobileInvocation {
    /// Accepts the pinned AutoScript v4 AES signing flow (`sign`, `cosign`,
    /// `countersign`, including desktop `forceWSMode` `aw=true`). Unknown fields,
    /// DES-only requests lacking AES-256 `cipher`, desktop session fields, and
    /// mixed inline/indirect parameters fail closed.
    pub fn parse(uri: &str) -> Result<Self, MobileError> {
        Self::decode(ProtocolRequest::parse(uri)?)
    }

    /// Consume a parsed native envelope so its AES settings are not copied
    /// into a second parameter map.
    pub fn decode(request: ProtocolRequest) -> Result<Self, MobileError> {
        let operation = request.operation;
        if !matches!(
            operation,
            Operation::Sign | Operation::Cosign | Operation::Countersign
        ) {
            return Err(MobileError::Unsupported);
        }
        let mut fields = request.parameters;
        let cipher = Cipher::take(&mut fields)?;
        if take(&mut fields, "jvc")? != "4" {
            return Err(MobileError::Unsupported);
        }
        consume_active_wait(&mut fields)?;
        let storage = Servlet::parse(&take(&mut fields, "stservlet")?)?;
        let (session, payload) = if let Some(file) = fields.remove("fileid") {
            let file = SessionId::parse(file)?;
            let session = SessionId::parse(take(&mut fields, "rid")?)?;
            let servlet = Servlet::parse(&take(&mut fields, "rtservlet")?)?;
            // Optional AutoScript minimumClientVersion on indirect URIs.
            if let Some(mcv) = fields.remove("mcv") {
                if mcv.trim().is_empty() || mcv.len() > 32 || mcv.chars().any(char::is_control) {
                    return Err(MobileError::Invalid);
                }
            }
            if !fields.is_empty() || file.as_str().eq_ignore_ascii_case(session.as_str()) {
                return Err(MobileError::Invalid);
            }
            (
                session,
                SigningPayload::Indirect(Retrieval { servlet, file }),
            )
        } else {
            let session = SessionId::parse(take(&mut fields, "id")?)?;
            (session, SigningPayload::Inline(signing(operation, fields)?))
        };
        Ok(Self {
            operation,
            session,
            storage,
            cipher,
            payload,
        })
    }

    /// Requested signing operation (`sign`, `cosign`, or `countersign`).
    pub fn operation(&self) -> Operation {
        self.operation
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

    /// Decodes AES-256-CBC ciphertext (or first-request AutoScript 1.10.1 DES-ECB
    /// ciphertext when the invocation carried a matching `legDes` alongside its
    /// mandatory AES-256 `cipher`) from the authorized retrieval servlet. The
    /// document, operation, session, cipher and storage destination must pass
    /// validation before presenting a signing review.
    pub fn decode_retrieved(&self, body: &[u8]) -> Result<SignRequest, MobileError> {
        if !matches!(self.payload, SigningPayload::Indirect(_)) {
            return Err(MobileError::Invalid);
        }
        let plaintext = self.cipher.decrypt(body)?;
        let mut fields = xml_fields(&plaintext, self.operation)?;
        // buildXML serializes the unset value of AutoScript's dlgload hint.
        if fields
            .remove("dlgload")
            .is_some_and(|value| !matches!(value.as_str(), "undefined" | "true" | "false"))
        {
            return Err(MobileError::Unsupported);
        }
        consume_active_wait(&mut fields)?;
        let cipher = Cipher::take(&mut fields)?;
        if cipher != self.cipher
            || SessionId::parse(take(&mut fields, "id")?)? != self.session
            || Servlet::parse(&take(&mut fields, "stservlet")?)? != self.storage
        {
            return Err(MobileError::Binding);
        }
        signing(self.operation, fields)
    }

    /// Returns an owned copy of the inline [`SignRequest`] when this invocation
    /// carries an inline payload, without exposing `Clone` on [`SignRequest`] globally.
    pub fn clone_inline_request(&self) -> Option<SignRequest> {
        match &self.payload {
            SigningPayload::Inline(request) => Some(request.clone_inner()),
            SigningPayload::Indirect(_) => None,
        }
    }

    /// Encrypts the certificate and signature from a verified [`SignResponse`]
    /// independently with AES-256-CBC for delivery to the storage servlet.
    pub fn encode_sign_response(&self, response: &SignResponse) -> Result<Delivery, MobileError> {
        use base64::{engine::general_purpose::URL_SAFE, Engine};
        let (cert_b64, sig_b64) = response
            .as_wire()
            .split_once('|')
            .ok_or(MobileError::Invalid)?;
        let cert = URL_SAFE
            .decode(cert_b64)
            .map_err(|_| MobileError::Invalid)?;
        let sig = URL_SAFE.decode(sig_b64).map_err(|_| MobileError::Invalid)?;
        self.encode_signature(&cert, &sig)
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

fn consume_active_wait(fields: &mut Fields) -> Result<(), MobileError> {
    if let Some(aw) = fields.remove("aw") {
        if !matches!(aw.as_str(), "true" | "false") {
            return Err(MobileError::Invalid);
        }
    }
    Ok(())
}

fn operation_name(operation: Operation) -> Result<&'static str, MobileError> {
    match operation {
        Operation::Sign => Ok("sign"),
        Operation::Cosign => Ok("cosign"),
        Operation::Countersign => Ok("countersign"),
        _ => Err(MobileError::Unsupported),
    }
}

fn signing(operation: Operation, mut fields: Fields) -> Result<SignRequest, MobileError> {
    let expected_op = operation_name(operation)?;
    let ver = fields.remove("ver").ok_or(MobileError::Unsupported)?;
    let version = ver
        .parse::<ProtocolVersion>()
        .map_err(|_| MobileError::Unsupported)?;
    if version.major != 4 || fields.remove("op").as_deref() != Some(expected_op) {
        return Err(MobileError::Unsupported);
    }
    if fields.contains_key("idsession")
        || fields
            .get("dat")
            .is_some_and(|data| data.len() > MAX_INLINE_BASE64_BYTES)
        || fields
            .get("properties")
            .is_some_and(|props| props.len() > crate::envelope::MAX_PROPERTIES_BASE64_BYTES)
    {
        return Err(MobileError::Invalid);
    }
    Ok(SignRequest::decode(&ProtocolRequest {
        operation,
        version,
        parameters: fields,
    })?)
}

fn xml_fields(bytes: &[u8], operation: Operation) -> Result<Fields, MobileError> {
    let expected_root = operation_name(operation)?;
    let text = std::str::from_utf8(bytes).map_err(|_| MobileError::Invalid)?;
    let xml = roxmltree::Document::parse_with_options(
        text,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 130,
            ..Default::default()
        },
    )
    .map_err(|_| MobileError::Invalid)?;
    let root = xml.root_element();
    if root.tag_name().name() != expected_root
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
        if key == "properties" {
            if value.len() > crate::envelope::MAX_PROPERTIES_BASE64_BYTES {
                return Err(MobileError::Invalid);
            }
        } else if key != "dat" {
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
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};

    const STORE: &str = "https://sign.example.test/storage";
    const RETRIEVE: &str = "https://sign.example.test/retrieve";
    const RESULT: &str = "abc123";
    const FILE: &str = "xyz987";

    fn config(key: [u8; 32]) -> String {
        STANDARD.encode(
            serde_json::json!({
                "algo": "AES",
                "key": STANDARD.encode(key),
                "iv": STANDARD.encode([1u8; 16]),
                "legDes": "01234567"
            })
            .to_string(),
        )
    }

    fn uri(config: &str, fields: &[(&str, &str)]) -> String {
        let mut uri = format!(
            "afirma://sign?jvc=4&stservlet={}&key=01234567&cipher={}",
            utf8_percent_encode(STORE, NON_ALPHANUMERIC),
            utf8_percent_encode(config, NON_ALPHANUMERIC)
        );
        for (key, value) in fields {
            uri.push_str(&format!(
                "&{key}={}",
                utf8_percent_encode(value, NON_ALPHANUMERIC)
            ));
        }
        uri
    }

    fn inline(config: &str) -> String {
        uri(
            config,
            &[
                ("id", RESULT),
                ("op", "sign"),
                ("ver", "4"),
                ("dat", "dGVzdA=="),
                ("format", "CAdES"),
                ("algorithm", "SHA256withRSA"),
            ],
        )
    }

    fn indirect(config: &str) -> MobileInvocation {
        MobileInvocation::parse(&uri(
            config,
            &[("rid", RESULT), ("fileid", FILE), ("rtservlet", RETRIEVE)],
        ))
        .unwrap()
    }

    fn xml(config: &str) -> String {
        let fields = [
            ("id", RESULT),
            ("op", "sign"),
            ("ver", "4"),
            ("key", "01234567"),
            ("cipher", config),
            ("stservlet", STORE),
            ("dat", "dGVzdA=="),
            ("format", "CAdES"),
            ("algorithm", "SHA256withRSA"),
        ];
        let mut xml = String::from("<sign>");
        for (name, value) in fields {
            xml.push_str(&format!(r#"<e k="{name}" v="{value}"/>"#));
        }
        xml.push_str("</sign>");
        xml
    }

    #[test]
    fn inline_signing_and_result_round_trip_keep_session_and_endpoint() {
        let uri = inline(&config([2; 32]));
        let invocation = MobileInvocation::parse(&uri).unwrap();
        let SigningPayload::Inline(request) = invocation.payload() else {
            panic!("expected inline signing parameters");
        };
        assert_eq!(request.document(), b"test");
        assert_eq!(invocation.session().as_str(), RESULT);
        let delivery = invocation
            .encode_signature(b"test cert", b"test signature")
            .unwrap();
        assert_eq!(delivery.session().as_str(), RESULT);
        assert_eq!(delivery.servlet().url().as_str(), STORE);
        let (cert, signature) = delivery.message().split_once('|').unwrap();
        assert_eq!(
            &*invocation.cipher.decrypt(cert.as_bytes()).unwrap(),
            b"test cert"
        );
        assert_eq!(
            &*invocation.cipher.decrypt(signature.as_bytes()).unwrap(),
            b"test signature"
        );
        assert_eq!(invocation.encode_cancellation().message(), "CANCEL");
        assert!(invocation
            .encode_unsupported()
            .message()
            .starts_with("err-00:="));
        assert!(invocation.encode_signature(b"", b"test signature").is_err());
        assert!(matches!(
            SignRequest::decode(&ProtocolRequest::parse(&uri).unwrap()),
            Err(RequestError::Unsupported)
        ));
    }

    #[test]
    fn retrieved_document_must_match_the_invocation() {
        let current = config([2; 32]);
        let invocation = indirect(&current);
        let SigningPayload::Indirect(retrieval) = invocation.payload() else {
            panic!("expected retrieval instruction");
        };
        assert_eq!(retrieval.file().as_str(), FILE);
        assert_eq!(retrieval.servlet().url().as_str(), RETRIEVE);

        let xml = xml(&current);
        let encode = |value: &str| invocation.cipher.encrypt(value.as_bytes());
        let body = format!("{}\r\n", encode(&xml));
        assert_eq!(
            invocation
                .decode_retrieved(body.as_bytes())
                .unwrap()
                .document(),
            b"test"
        );
        for different in [
            xml.replace(RESULT, "otherSession"),
            xml.replace(STORE, "https://other.example.test/store"),
            xml.replace(&current, &config([3; 32])),
        ] {
            assert!(matches!(
                invocation.decode_retrieved(encode(&different).as_bytes()),
                Err(MobileError::Binding)
            ));
        }
        for invalid in [
            xml.replace("</sign>", r#"<e k="id" v="duplicate"/></sign>"#),
            xml.replace("</sign>", "<unexpected/></sign>"),
            format!("<!DOCTYPE sign [<!ENTITY dat 'test'>]>{xml}"),
        ] {
            assert!(invocation
                .decode_retrieved(encode(&invalid).as_bytes())
                .is_err());
        }
        assert!(matches!(
            invocation.decode_retrieved(b"AA=="),
            Err(MobileError::Cipher)
        ));
        assert!(matches!(
            invocation.decode_retrieved(&vec![b'A'; MAX_RETRIEVAL_BYTES + 1]),
            Err(MobileError::Invalid)
        ));
    }

    #[test]
    fn rejects_unsupported_ciphers_mixed_payloads_and_bad_destinations() {
        let current = config([2; 32]);
        assert!(matches!(
            MobileInvocation::parse("afirma://sign?key=01234567"),
            Err(MobileError::Cipher)
        ));
        let des = STANDARD.encode(r#"{"algo":"DES","key":"01234567","iv":""}"#);
        assert!(matches!(
            MobileInvocation::parse(&inline(&des)),
            Err(MobileError::Cipher)
        ));
        assert!(
            MobileInvocation::parse(&inline(&current).replace("key=01234567", "key=87654321"))
                .is_err()
        );
        for suffix in [
            "&id=duplicate",
            "&fileid=abc123",
            "&idsession=abc123",
            "&rtservlet=https%3A%2F%2Fexample.test",
        ] {
            assert!(MobileInvocation::parse(&(inline(&current) + suffix)).is_err());
        }
        for bad in [
            "http://sign.example.test",
            "https://localhost",
            "https://127.0.0.1",
            "https://169.254.169.254",
            "https://[::1]",
            "https://printer.local/",
            "https://@sign.example.test",
            "https://user:pass@sign.example.test",
            "https://sign.example.test/storage?arg=1",
            "https://sign.example.test/storage#fragment",
        ] {
            assert!(
                matches!(Servlet::parse(bad), Err(MobileError::Endpoint)),
                "{bad}"
            );
        }
    }

    #[test]
    fn first_indirect_des_fallback_decrypts_and_accepts_desktop_force_ws_mode() {
        use base64::engine::general_purpose::URL_SAFE;

        let current = config([7; 32]);
        let invocation = indirect(&current);
        let xml_body = xml(&current).replace(
            "</sign>",
            r#"<e k="aw" v="true"/><e k="appname" v="PortalAGE"/></sign>"#,
        );
        let raw = xml_body.as_bytes();
        let pad = (8 - (raw.len() % 8)) % 8;
        let ct = des_legacy::encrypt_ecb_for_test(raw, b"01234567");
        let wire = format!("{pad}.{}\n", URL_SAFE.encode(ct));

        let decoded = invocation.decode_retrieved(wire.as_bytes()).unwrap();
        assert_eq!(decoded.document(), b"test");

        // Tampered pad digit fails closed.
        let bad_pad = format!(
            "{}.{}",
            (pad + 1) % 8,
            URL_SAFE.encode(des_legacy::encrypt_ecb_for_test(raw, b"01234567"))
        );
        assert!(invocation.decode_retrieved(bad_pad.as_bytes()).is_err());

        // Desktop forceWSMode inline invocation with aw=true and appname is accepted.
        let desktop_uri = format!("{}&aw=true&appname=PortalAGE", inline(&current));
        let desktop_inv = MobileInvocation::parse(&desktop_uri).unwrap();
        assert_eq!(desktop_inv.operation(), Operation::Sign);
        let SigningPayload::Inline(req) = desktop_inv.payload() else {
            panic!("expected inline payload");
        };
        assert_eq!(req.document(), b"test");
    }
}
