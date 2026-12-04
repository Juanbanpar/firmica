use base64::{engine::general_purpose::URL_SAFE, Engine};
use firmica_protocol::{
    signing::{
        CertificateStore, RequestError, SignRequest, SignResponse, MAX_SIGNATURE_BYTES,
        MAX_SIGN_RESPONSE_BYTES,
    },
    ProtocolRequest, MAX_INLINE_BASE64_BYTES,
};
use firmica_signing::{
    format::{Appearance, ContentMode, Format, PdfOptions, XmlMode},
    limits::MAX_CONTENT_BYTES,
    SignatureAlgorithm,
};
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use std::collections::BTreeMap;

fn request(extra: &str) -> ProtocolRequest {
    ProtocolRequest::parse(&format!(
        "afirma://sign?ver=4&format=CAdES&algorithm=SHA256withRSA&dat=AP8%3D{extra}"
    ))
    .unwrap()
}

fn request_with(overrides: &[(&str, Option<&str>)]) -> ProtocolRequest {
    let mut parameters = BTreeMap::from([
        ("ver", Some("4")),
        ("format", Some("CAdES")),
        ("algorithm", Some("SHA256withRSA")),
        ("dat", Some("AP8=")),
    ]);
    parameters.extend(overrides.iter().copied());
    let query = parameters
        .into_iter()
        .filter_map(|(name, value)| {
            Some(format!(
                "{name}={}",
                utf8_percent_encode(value?, NON_ALPHANUMERIC)
            ))
        })
        .collect::<Vec<_>>()
        .join("&");
    ProtocolRequest::parse(&format!("afirma://sign?{query}")).unwrap()
}

#[test]
fn response_is_url_safe_and_redacted() {
    let response = SignResponse::new(&[255], &[0, 255]).unwrap();
    assert_eq!(format!("{response:?}"), "SignResponse { .. }");
    assert_eq!(response.into_wire(), "_w==|AP8=");
    assert!(SignResponse::new(&[], &[1]).is_err());
    assert!(SignResponse::new(&[1], &vec![0; MAX_SIGNATURE_BYTES + 1]).is_err());
}

#[test]
fn decoded_document_limit_handles_base64_rounding() {
    // One byte over the document limit has the same encoded length as the limit.
    let encoded = URL_SAFE.encode(vec![0; MAX_CONTENT_BYTES + 1]);
    assert_eq!(encoded.len(), MAX_INLINE_BASE64_BYTES);
    let uri = format!("afirma://sign?ver=4&format=CAdES&algorithm=SHA256withRSA&dat={encoded}");
    let request = ProtocolRequest::parse_websocket(&uri).unwrap();
    assert!(matches!(
        SignRequest::decode(&request),
        Err(RequestError::Invalid)
    ));
}

#[test]
fn response_bound_includes_both_base64_fields_and_separator() {
    let response = SignResponse::new(&vec![0; 64 * 1024], &vec![0; MAX_SIGNATURE_BYTES]).unwrap();
    assert_eq!(response.into_wire().len(), MAX_SIGN_RESPONSE_BYTES);
}

#[test]
fn decodes_only_safe_autoscript_store_families() {
    use CertificateStore::*;
    assert_eq!(SignRequest::decode(&request("")).unwrap().store(), Default);
    for (value, store) in [
        ("PKCS12", Pkcs12),
        ("PKCS11", Pkcs11),
        ("WINDOWS", Windows),
        ("APPLE", Apple),
        ("SHARED_NSS", SharedNss),
        ("MOZ_UNI", Mozilla),
        ("MOZ_UNI_WITH_OS", MozillaWithOs),
        ("JAVA", Java),
        ("JAVACE", JavaCaseExact),
        ("JCEKS", Jceks),
    ] {
        let request = request(&format!("&ksb64={}", URL_SAFE.encode(value)));
        assert_eq!(SignRequest::decode(&request).unwrap().store(), store);
    }
    for value in [
        "DNIEJAVA",
        "WINCA",
        "UNKNOWN",
        "pkcs11",
        "PKCS11:/tmp/vendor.so",
        "JCEKS:/tmp/store.jceks",
        "PKCS12:C:\\private.p12",
        "MOZ_UNI:profile",
        "PKCS11:pin=synthetic",
        "WINDOWS:CURRENT_USER",
        "Mozilla",
    ] {
        let request = request(&format!("&ksb64={}", URL_SAFE.encode(value)));
        assert_eq!(
            SignRequest::decode(&request).err(),
            Some(RequestError::Unsupported)
        );
    }
    for value in ["", "__8=", "UEtD!EU=", "UEtDUzExAA=="] {
        assert_eq!(
            SignRequest::decode(&request(&format!("&ksb64={value}"))).err(),
            Some(RequestError::Invalid)
        );
    }
    assert!(SignRequest::decode(&request("&ks=WINDOWS")).is_err());
}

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
        let encoded = URL_SAFE.encode(property);
        let request = request_with(&[("format", Some(name)), ("properties", Some(&encoded))]);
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
    let encoded = URL_SAFE.encode(properties);
    let req = request_with(&[("format", Some("PAdES")), ("properties", Some(&encoded))]);
    assert_eq!(
        SignRequest::decode(&req).unwrap().format(),
        &Format::Pades(PdfOptions {
            appearance: Some(Appearance {
                page: 1,
                rectangle: [40., 30., 400., 70.],
                text: "Reviewed label  ".into(),
                caption: None,
                drawing: Vec::new(),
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
        let encoded = URL_SAFE.encode(properties);
        let req = request_with(&[("format", Some(name)), ("properties", Some(&encoded))]);
        assert!(SignRequest::decode(&req).is_err(), "{name}: {properties}");
    }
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
    let ec = request_with(&[("algorithm", Some("SHA256withECDSA"))]);
    assert_eq!(
        SignRequest::decode(&ec).unwrap().algorithm(),
        SignatureAlgorithm::EcdsaP256Sha256
    );
}
#[test]
fn refuses_unimplemented_semantics_and_malformed_data() {
    for extra in [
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
        assert!(
            SignRequest::decode(&request(&format!("&properties={}", URL_SAFE.encode(value))))
                .is_err()
        );
    }
    for (field, value) in [
        ("dat", "https://example.invalid/document"),
        ("dat", "AP9="),
        ("dat", "AP8"),
        ("format", "PAdEStri"),
        ("algorithm", "SHA1withRSA"),
        ("properties", "_w=="),
    ] {
        let parsed = request_with(&[(field, Some(value))]);
        assert!(SignRequest::decode(&parsed).is_err());
    }
    assert!(SignRequest::decode(&request_with(&[("ver", Some("3"))])).is_err());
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
        let request = request_with(&[(field, None)]);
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
