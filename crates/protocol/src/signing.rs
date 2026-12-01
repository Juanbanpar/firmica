//! Restricted inline signing requests and the unencrypted local WebSocket result.
//!
//! The wire format follows AutoScript 1.10.1 at clienteafirma revision
//! `0d7f3cf01fb65d2be5b245622d2c8f490f36e718`. Decoding is not consent.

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

pub use response::{SignResponse, MAX_SIGNATURE_BYTES, MAX_SIGN_RESPONSE_BYTES};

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
}

impl SignRequest {
    /// Accepts protocol 4.x `sign`, inline Base64, SHA-256 RSA/P-256 and the
    /// documented CAdES/PAdES/XAdES format choices. CAdES defaults to detached;
    /// XAdES defaults to enveloping, matching the pinned upstream signer.
    /// UTF-8 properties accept comments and standard Java property separators.
    /// Escapes, continuations and duplicate keys are rejected.
    /// Unknown fields/properties, sticky certificates, keystore arguments, prehashes,
    /// policies, remote data and other operations are rejected, never ignored.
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
        if request.parameter("op").is_some_and(|value| value != "sign")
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
        let algorithm = match request.parameter("algorithm") {
            Some("SHA256withRSA") => SignatureAlgorithm::RsaPkcs1v15Sha256,
            Some("SHA256withECDSA") => SignatureAlgorithm::EcdsaP256Sha256,
            None | Some("") => return Err(RequestError::Invalid),
            Some(_) => return Err(RequestError::Unsupported),
        };
        let format = decode_format(
            request
                .parameter("format")
                .filter(|value| !value.is_empty())
                .ok_or(RequestError::Invalid)?,
            properties(request.parameter("properties"))?,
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
    /// Exact inline document, retained for a retry after an incorrect password.
    pub fn document(&self) -> &[u8] {
        &self.document
    }
    /// Consumes the request, moving its document into the frozen approval workflow.
    pub fn into_document(self) -> Vec<u8> {
        self.document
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

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_signing::format::{Appearance, ContentMode, PdfOptions, XmlMode};

    #[test]
    fn decodes_format_specific_placement_and_pdf_appearance_without_ignoring_options() {
        for (name, property, expected) in [
            ("PAdES", "", Format::Pades(PdfOptions::default())),
            ("XAdES", "", Format::Xades(XmlMode::Enveloping)),
            (
                "XAdES",
                "format=XAdES Enveloped",
                Format::Xades(XmlMode::Enveloped),
            ),
            (
                "XAdES Detached",
                "mode=implicit",
                Format::Xades(XmlMode::Detached),
            ),
        ] {
            let mut request = request("");
            request.parameters.insert("format".into(), name.into());
            request
                .parameters
                .insert("properties".into(), URL_SAFE.encode(property));
            assert_eq!(SignRequest::decode(&request).unwrap().format(), &expected);
        }
        let properties = concat!(
            "! Visible signature\r\nsignaturePage : 1\r\n",
            "signaturePositionOnPageLowerLeftX=40\r",
            "signaturePositionOnPageLowerLeftY\t30\n",
            "signaturePositionOnPageUpperRightX=400\n",
            "signaturePositionOnPageUpperRightY=70\n",
            "layer2Text= Reviewed label  "
        );
        let mut req = request("");
        req.parameters.insert("format".into(), "PAdES".into());
        req.parameters
            .insert("properties".into(), URL_SAFE.encode(properties));
        assert_eq!(
            SignRequest::decode(&req).unwrap().format(),
            &Format::Pades(PdfOptions {
                appearance: Some(Appearance {
                    page: 1,
                    rectangle: [40., 30., 400., 70.],
                    text: "Reviewed label  ".into()
                })
            })
        );
        for (name, properties) in [
            ("PAdES", "signaturePage=1"),
            ("PAdES", "signaturePage=-1"),
            ("PAdES", "mode=explicit"),
            ("PAdES", "policyIdentifier=urn:test"),
            ("XAdES", "format=XAdES Externally Detached"),
            ("XAdES", "mode=explicit"),
            ("XAdES Enveloped", "format=XAdES Detached"),
            ("XAdES", "xmlTransforms=any"),
            ("XAdES", "format=XAdES Enveloping\nformat=XAdES Enveloped"),
        ] {
            req.parameters.insert("format".into(), name.into());
            req.parameters
                .insert("properties".into(), URL_SAFE.encode(properties));
            assert!(SignRequest::decode(&req).is_err(), "{name}: {properties}");
        }
    }
    fn request(extra: &str) -> ProtocolRequest {
        ProtocolRequest::parse(&format!(
            "afirma://sign?ver=4&format=CAdES&algorithm=SHA256withRSA&dat=AP8%3D{extra}"
        ))
        .unwrap()
    }
    #[test]
    fn decodes_binary_data_and_fixed_choices() {
        for (properties, expected) in [
            ("", ContentMode::Detached),
            ("mode=explicit", ContentMode::Detached),
            (
                " # integration defaults\r\n  mode : explicit",
                ContentMode::Detached,
            ),
            ("mode=implicit", ContentMode::Attached),
        ] {
            let parsed = SignRequest::decode(&request(&format!(
                "&op=sign&sticky=false&ksb64=UEtDUzEy&properties={}",
                URL_SAFE.encode(properties)
            )))
            .unwrap();
            assert_eq!(parsed.store(), CertificateStore::Pkcs12);
            assert_eq!(parsed.algorithm(), SignatureAlgorithm::RsaPkcs1v15Sha256);
            assert_eq!(parsed.format(), &Format::Cades(expected));
            assert_eq!(parsed.into_document(), [0, 255]);
        }
        let mut ec = request("");
        ec.parameters
            .insert("algorithm".into(), "SHA256withECDSA".into());
        assert_eq!(
            SignRequest::decode(&ec).unwrap().algorithm(),
            SignatureAlgorithm::EcdsaP256Sha256
        );
    }
    #[test]
    fn refuses_unimplemented_semantics_and_malformed_data() {
        for extra in [
            "&sticky=true",
            "&fileid=123",
            "&key=secret",
            "&op=cosign",
            "&unknown=x",
            "&servicetimeout=1",
        ] {
            assert!(SignRequest::decode(&request(extra)).is_err());
        }
        for value in [
            "mode=implicit\nmode=explicit",
            "mode=explicit\npolicyIdentifier=1.2.3",
            "precalculatedHashAlgorithm=SHA-256",
            "mode=other",
            "mode=explicit\nmode : implicit",
            "=explicit",
            "mode=explicit\\",
            "mode=explicit\0",
        ] {
            assert!(SignRequest::decode(&request(&format!(
                "&properties={}",
                URL_SAFE.encode(value)
            )))
            .is_err());
        }
        for (field, value) in [
            ("dat", "https://example.invalid/document"),
            ("dat", "AP9="),
            ("dat", "AP8"),
            ("format", "PAdEStri"),
            ("algorithm", "SHA1withRSA"),
            ("properties", "_w=="),
        ] {
            let mut parsed = request("");
            parsed.parameters.insert(field.into(), value.into());
            assert!(SignRequest::decode(&parsed).is_err());
        }
        let mut parsed = request("");
        parsed.parameters.remove("dat");
        assert!(SignRequest::decode(&parsed).is_err());
        parsed = request("");
        parsed.version.major = 3;
        assert!(SignRequest::decode(&parsed).is_err());
    }

    #[test]
    fn distinguishes_malformed_sign_requests_from_unsupported_options() {
        for extra in [
            "&op=cosign",
            "&sticky=maybe",
            "&resetsticky=",
            "&properties=%25",
        ] {
            assert_eq!(
                SignRequest::decode(&request(extra)).err(),
                Some(RequestError::Invalid)
            );
        }
        for field in ["format", "algorithm", "dat"] {
            let mut request = request("");
            request.parameters.remove(field);
            assert_eq!(
                SignRequest::decode(&request).err(),
                Some(RequestError::Invalid)
            );
        }
        assert_eq!(
            SignRequest::decode(&request("&sticky=true")).err(),
            Some(RequestError::Unsupported)
        );
    }
}
