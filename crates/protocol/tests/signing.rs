use base64::{engine::general_purpose::URL_SAFE, Engine};
use firmica_protocol::{
    signing::{
        CertificateStore, RequestError, SaveRequest, SelectCertRequest, SelectCertResponse,
        SignAndSaveRequest, SignRequest, SignResponse, MAX_SIGNATURE_BYTES,
        MAX_SIGN_RESPONSE_BYTES,
    },
    ProtocolRequest, MAX_INLINE_BASE64_BYTES,
};
use firmica_signing::{
    format::{Appearance, ContentMode, Format, PdfOptions, XmlMode},
    limits::{MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES},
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
        ("DNIEJAVA", Dnie),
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
        ("XAdES", "", Format::xades(XmlMode::Enveloping)),
        (
            "XAdES",
            "format=XAdES Enveloped",
            Format::xades(XmlMode::Enveloped),
        ),
        (
            "XAdES Detached",
            "mode=implicit",
            Format::xades(XmlMode::Detached),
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
            appearance: Some(Appearance::single(
                1,
                [40., 30., 400., 70.],
                "Reviewed label  ".into(),
            )),
            ..Default::default()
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
        assert_eq!(parsed.format(), &Format::cades(expected));
        assert_eq!(parsed.into_document(), [0, 255]);
    }
    for (wire, expected) in [
        ("SHA256withRSA", SignatureAlgorithm::RsaPkcs1v15Sha256),
        ("SHA384withRSA", SignatureAlgorithm::RsaPkcs1v15Sha384),
        ("SHA512withRSA", SignatureAlgorithm::RsaPkcs1v15Sha512),
        ("SHA256withRSAandMGF1", SignatureAlgorithm::RsaPssSha256),
        ("SHA-256withRSAandMGF1", SignatureAlgorithm::RsaPssSha256),
        ("SHA384withRSAandMGF1", SignatureAlgorithm::RsaPssSha384),
        ("SHA512withRSAandMGF1", SignatureAlgorithm::RsaPssSha512),
        ("SHA256withECDSA", SignatureAlgorithm::EcdsaP256Sha256),
        ("SHA384withECDSA", SignatureAlgorithm::EcdsaP384Sha384),
        ("SHA512withECDSA", SignatureAlgorithm::EcdsaP521Sha512),
        ("SHA-512withECDSA", SignatureAlgorithm::EcdsaP521Sha512),
    ] {
        let req = request_with(&[("algorithm", Some(wire))]);
        assert_eq!(SignRequest::decode(&req).unwrap().algorithm(), expected);
    }
}
#[test]
fn refuses_unimplemented_semantics_and_malformed_data() {
    for extra in [
        "&fileid=123",
        "&key=secret",
        "&op=cosign",
        "&unknown=x",
        "&servicetimeout=99999",
        "&mcv=2.0",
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
        ("algorithm", "MD5withRSA"),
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
        "&dlgload=maybe",
        "&mcv=1.abc",
        "&servicetimeout=-1",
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
    // sticky=true and resetsticky=true are accepted as non-authorizing hints, while unsupported mcv fails closed.
    let sticky_req = SignRequest::decode(&request("&sticky=true&resetsticky=true")).unwrap();
    assert!(sticky_req.sticky());
    assert!(sticky_req.reset_sticky());
    let plain_req = SignRequest::decode(&request("")).unwrap();
    assert!(!plain_req.sticky());
    assert!(!plain_req.reset_sticky());
    assert_eq!(
        SignRequest::decode(&request("&mcv=2.0")).err(),
        Some(RequestError::Unsupported)
    );
}

#[test]
fn decodes_java_escapes_spanish_layer2_templates_last_page_and_pades_metadata() {
    use firmica_signing::format::{
        AppearanceFont, AppearanceFontStyle, AppearanceStyle, PageTarget, SignaturePlacement,
        SignatureTemplate,
    };

    let props = concat!(
        "signaturePage=-1\n",
        "signaturePositionOnPageLowerLeftX=40\n",
        "signaturePositionOnPageLowerLeftY=30\n",
        "signaturePositionOnPageUpperRightX=400\n",
        "signaturePositionOnPageUpperRightY=110\n",
        "signatureReason=Aprobaci\\u00f3n de resoluci\\u00f3n\n",
        "signatureProductionCity=A Coru\\u00f1a\n",
        "contactInfo=soporte\\@ejemplo.es\n",
    );
    // Java Properties.load() treats unknown backslash escapes like `\@` as the literal char.
    let encoded_lit = URL_SAFE.encode(props);
    let lit_decoded = SignRequest::decode(&request_with(&[
        ("format", Some("PAdES")),
        ("properties", Some(&encoded_lit)),
    ]))
    .unwrap();
    let Format::Pades(lit_opts) = lit_decoded.format() else {
        panic!("expected PAdES");
    };
    assert_eq!(lit_opts.contact_info.as_deref(), Some("soporte@ejemplo.es"));

    // Malformed `\u` unicode escape must still fail closed.
    let bad = URL_SAFE.encode("signatureReason=bad\\uZZZZ\n");
    assert_eq!(
        SignRequest::decode(&request_with(&[
            ("format", Some("PAdES")),
            ("properties", Some(&bad)),
        ]))
        .err(),
        Some(RequestError::Invalid)
    );

    let props = concat!(
        "signaturePage=-1\n",
        "signaturePositionOnPageLowerLeftX=40\n",
        "signaturePositionOnPageLowerLeftY=30\n",
        "signaturePositionOnPageUpperRightX=400\n",
        "signaturePositionOnPageUpperRightY=110\n",
        "signatureReason=Aprobaci\\u00f3n de \\\n",
        "  resoluci\\u00f3n\n",
        "signatureProductionCity=A Coru\\u00f1a\n",
        "contactInfo=soporte@ejemplo.es\n",
        "layer2Text=Firmado por $$SUBJECTCN$$\\nMotivo\\: $$REASON$$\\nFecha\\=$$SIGNDATE=dd/MM/yyyy$$\n",
    );
    let encoded = URL_SAFE.encode(props);
    let decoded = SignRequest::decode(&request_with(&[
        ("format", Some("PAdES")),
        ("properties", Some(&encoded)),
    ]))
    .unwrap();
    assert_eq!(
        decoded.format(),
        &Format::Pades(PdfOptions {
            appearance: Some(Appearance {
                placements: vec![SignaturePlacement {
                    page: 1,
                    rectangle: [40., 30., 400., 110.],
                }],
                text: String::new(),
                template: Some(SignatureTemplate {
                    body: "Firmado por $$SUBJECTCN$$\nMotivo: $$REASON$$\nFecha=$$SIGNDATE=dd/MM/yyyy$$"
                        .into(),
                    spanish: true,
                }),
                drawing: Vec::new(),
                rubric_image: None,
                embedded_font: None,
                style: AppearanceStyle::default(),
            }),
            deferred_pages: vec![PageTarget::FromEnd(1)],
            reason: Some("Aprobación de resolución".into()),
            location: Some("A Coruña".into()),
            contact_info: Some("soporte@ejemplo.es".into()),
            ..PdfOptions::default()
        })
    );

    // Multi-page signaturePages + AutoFirma font family/style/size.
    let multi_props = concat!(
        "signaturePages=1,3-5,-1\n",
        "signaturePositionOnPageLowerLeftX=40\n",
        "signaturePositionOnPageLowerLeftY=30\n",
        "signaturePositionOnPageUpperRightX=400\n",
        "signaturePositionOnPageUpperRightY=110\n",
        "layer2FontFamily=2\n",
        "layer2FontStyle=3\n",
        "layer2FontSize=10\n",
        "layer2Text=Firmado en varias páginas\n",
    );
    let encoded_multi = URL_SAFE.encode(multi_props);
    let decoded_multi = SignRequest::decode(&request_with(&[
        ("format", Some("PAdES")),
        ("properties", Some(&encoded_multi)),
    ]))
    .unwrap();
    assert_eq!(
        decoded_multi.format(),
        &Format::Pades(PdfOptions {
            appearance: Some(Appearance {
                placements: vec![SignaturePlacement {
                    page: 1,
                    rectangle: [40., 30., 400., 110.],
                }],
                text: "Firmado en varias páginas".into(),
                template: None,
                drawing: Vec::new(),
                rubric_image: None,
                embedded_font: None,
                style: AppearanceStyle {
                    font_family: AppearanceFont::Times,
                    font_style: AppearanceFontStyle::BoldItalic,
                    font_size: Some(10),
                    ..AppearanceStyle::default()
                },
            }),
            deferred_pages: vec![
                PageTarget::Page(1),
                PageTarget::Range(3, 5),
                PageTarget::FromEnd(1),
            ],
            reason: None,
            location: None,
            contact_info: None,
            ..PdfOptions::default()
        })
    );

    // signaturePages=all and legacy signaturePage=-666.
    for (page_line, expected_target) in [
        ("signaturePages=all", PageTarget::All),
        ("signaturePage=-666", PageTarget::FromEnd(1)),
    ] {
        let p = format!(
            "{page_line}\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2FontFamily=courier\nlayer2Text=Firmado"
        );
        let encoded = URL_SAFE.encode(&p);
        let decoded = SignRequest::decode(&request_with(&[
            ("format", Some("PAdES")),
            ("properties", Some(&encoded)),
        ]))
        .unwrap();
        let Format::Pades(options) = decoded.format() else {
            panic!("expected PAdES");
        };
        assert_eq!(options.deferred_pages, vec![expected_target]);
        assert_eq!(
            options.appearance.as_ref().unwrap().style.font_family,
            AppearanceFont::Courier
        );
    }

    // Invisible PAdES with metadata only (no visible appearance).
    let invisible = URL_SAFE.encode("signatureReason=Trámite electrónico\n");
    let decoded = SignRequest::decode(&request_with(&[
        ("format", Some("PAdES")),
        ("properties", Some(&invisible)),
    ]))
    .unwrap();
    assert_eq!(
        decoded.format(),
        &Format::Pades(PdfOptions {
            appearance: None,
            deferred_pages: Vec::new(),
            reason: Some("Trámite electrónico".into()),
            location: None,
            contact_info: None,
            ..PdfOptions::default()
        })
    );

    // Malformed escapes, conflicting page keys, unsupported styles/sizes, and non-WinAnsi fail closed.
    for bad_props in [
        "signatureReason=\\u00",
        "signatureReason=\\uZZZZ",
        "signatureReason=\\uD800",
        "signatureReason=\\u0000",
        "signatureReason=line1\\nline2",
        "layer2FontSize=10",
        "signaturePage=1\nsignaturePages=all\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2Text=Firmado",
        "signaturePages=5-2\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2Text=Firmado",
        "signaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2FontFamily=9\nlayer2Text=Firmado",
        "signaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2FontStyle=4\nlayer2Text=Firmado",
        "signaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2FontSize=2\nlayer2Text=Firmado",
        "signaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2Text=Firmado ✓",
        "signaturePage=0\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=200\nsignaturePositionOnPageUpperRightY=80\nlayer2Text=Firmado",
    ] {
        let encoded = URL_SAFE.encode(bad_props);
        assert!(
            SignRequest::decode(&request_with(&[
                ("format", Some("PAdES")),
                ("properties", Some(&encoded)),
            ]))
            .is_err(),
            "{bad_props}"
        );
    }
}

#[test]
fn select_cert_response_is_url_safe_and_redacted() {
    let response = SelectCertResponse::new(&[251, 255]).unwrap();
    assert_eq!(format!("{response:?}"), "SelectCertResponse { .. }");
    assert_eq!(response.into_wire(), "-_8=");
    assert_eq!(SelectCertResponse::new(&[]), Err(RequestError::Invalid));
    assert_eq!(
        SelectCertResponse::new(&vec![0; MAX_CERTIFICATE_BYTES + 1]),
        Err(RequestError::Invalid)
    );
}

#[test]
fn decodes_select_cert_requests_and_rejects_unsupported_options() {
    let base = ProtocolRequest::parse("afirma://selectcert?ver=4&op=selectcert").unwrap();
    assert_eq!(
        SelectCertRequest::decode(&base).unwrap().store(),
        CertificateStore::Default
    );

    let with_store_and_comments = ProtocolRequest::parse(&format!(
        "afirma://selectcert?ver=4&op=selectcert&sticky=false&resetsticky=true&ksb64={}&properties={}",
        URL_SAFE.encode("PKCS11"),
        URL_SAFE.encode("# comment only\r\n! ignored comment\n")
    ))
    .unwrap();
    assert_eq!(
        SelectCertRequest::decode(&with_store_and_comments)
            .unwrap()
            .store(),
        CertificateStore::Pkcs11
    );

    for (uri, expected) in [
        ("afirma://selectcert?ver=3", RequestError::Unsupported),
        ("afirma://sign?ver=4", RequestError::Unsupported),
        (
            "afirma://selectcert?ver=4&unknown=1",
            RequestError::Unsupported,
        ),
        (
            "afirma://selectcert?ver=4&dat=AA==",
            RequestError::Unsupported,
        ),
        (
            &format!(
                "afirma://selectcert?ver=4&properties={}",
                URL_SAFE.encode("filters=unknownfilter:")
            ),
            RequestError::Unsupported,
        ),
        (
            &format!(
                "afirma://selectcert?ver=4&properties={}",
                URL_SAFE.encode("unknownProp=true")
            ),
            RequestError::Unsupported,
        ),
        (
            &format!(
                "afirma://selectcert?ver=4&ksb64={}",
                URL_SAFE.encode("PKCS11:/tmp/vendor.so")
            ),
            RequestError::Unsupported,
        ),
        ("afirma://selectcert?ver=4&op=sign", RequestError::Invalid),
        (
            "afirma://selectcert?ver=4&sticky=maybe",
            RequestError::Invalid,
        ),
        (
            "afirma://selectcert?ver=4&resetsticky=",
            RequestError::Invalid,
        ),
        (
            "afirma://selectcert?ver=4&properties=_w==",
            RequestError::Invalid,
        ),
    ] {
        let parsed = ProtocolRequest::parse(uri).unwrap();
        assert_eq!(
            SelectCertRequest::decode(&parsed).err(),
            Some(expected),
            "{uri}"
        );
    }
}

#[test]
fn decodes_certificate_filters_for_sign_and_select_cert_and_rejects_unknown() {
    use firmica_protocol::signing::{CertificateFilter, KeyUsageBit};

    let thumbprint_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let props = format!(
        "mode=explicit\nfilters=nonexpired:;signingcert:;subject.contains:Mar\\u00eda;issuer.contains:FNMT;policyid:2.16.724.1.2.2.2.3,1.2.3.4;keyusage.nonrepudiation:true;keyusage.keyencipherment:null;thumbprint:sha-256:{thumbprint_hex}\n"
    );
    let encoded = URL_SAFE.encode(&props);
    let sign_req = SignRequest::decode(&request_with(&[("properties", Some(&encoded))])).unwrap();
    assert_eq!(sign_req.filters().clause_count(), 1);
    assert!(!format!("{:?}", sign_req.filters()).contains("María"));
    assert_eq!(
        sign_req.filters().clauses(),
        &[vec![
            CertificateFilter::NonExpired,
            CertificateFilter::SigningCert,
            CertificateFilter::SubjectContains("María".into()),
            CertificateFilter::IssuerContains("FNMT".into()),
            CertificateFilter::PolicyIds(vec!["2.16.724.1.2.2.2.3".into(), "1.2.3.4".into()]),
            CertificateFilter::KeyUsage {
                bit: KeyUsageBit::NonRepudiation,
                required: true,
            },
            CertificateFilter::Sha256Thumbprint([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
                0x89, 0xab, 0xcd, 0xef,
            ]),
        ]]
    );

    let multi = URL_SAFE
        .encode("filters.1=nonexpired:;subject.contains:Alice\nfilters.2=issuer.contains:Bob\n");
    let select_uri = ProtocolRequest::parse(&format!(
        "afirma://selectcert?ver=4&op=selectcert&properties={multi}"
    ))
    .unwrap();
    let select_req = SelectCertRequest::decode(&select_uri).unwrap();
    assert_eq!(select_req.filters().clause_count(), 2);
    assert_eq!(
        select_req.filters().clauses(),
        &[
            vec![
                CertificateFilter::NonExpired,
                CertificateFilter::SubjectContains("Alice".into()),
            ],
            vec![CertificateFilter::IssuerContains("Bob".into())],
        ]
    );

    for (bad_props, expected) in [
        (
            "filters=nonexpired:\nfilters.1=signingcert:",
            RequestError::Invalid,
        ),
        ("filters.2=nonexpired:", RequestError::Invalid),
        ("filters.0=nonexpired:", RequestError::Invalid),
        ("filters.abc=nonexpired:", RequestError::Invalid),
        ("filters=nonexpired:true", RequestError::Invalid),
        ("filters=policyid:01.2", RequestError::Invalid),
        (
            "filters=keyusage.nonrepudiation:maybe",
            RequestError::Invalid,
        ),
        ("filters=thumbprint:sha-256:abcd", RequestError::Invalid),
        ("filters=unknownfilter:", RequestError::Unsupported),
        (
            "filters=thumbprint:md5:0123456789abcdef0123456789abcdef",
            RequestError::Unsupported,
        ),
    ] {
        let encoded = URL_SAFE.encode(bad_props);
        let parsed =
            ProtocolRequest::parse(&format!("afirma://selectcert?ver=4&properties={encoded}"))
                .unwrap();
        assert_eq!(
            SelectCertRequest::decode(&parsed).err(),
            Some(expected),
            "{bad_props}"
        );
    }
}

#[test]
fn decodes_save_and_sign_and_save_requests_and_rejects_unsafe_inputs() {
    use firmica_protocol::signing::CertificateFilter;

    let save_uri = format!(
        "afirma://save?ver=4&op=save&title=Save%20receipt&filename=receipt.pdf&exts=.PDF,csig&desc=Signed%20receipt&dat={}",
        URL_SAFE.encode(b"synthetic receipt")
    );
    let save_parsed = ProtocolRequest::parse(&save_uri).unwrap();
    let save = SaveRequest::decode(&save_parsed).unwrap();
    assert_eq!(save.data(), b"synthetic receipt");
    assert_eq!(save.title(), Some("Save receipt"));
    assert_eq!(save.filename(), Some("receipt.pdf"));
    assert_eq!(save.extensions(), ["pdf", "csig"]);
    assert_eq!(save.description(), Some("Signed receipt"));

    // Blank optional metadata normalizes cleanly to None/empty.
    let minimal_save =
        ProtocolRequest::parse("afirma://save?ver=4&dat=AP8%3D&filename=%20&exts=").unwrap();
    let minimal = SaveRequest::decode(&minimal_save).unwrap();
    assert_eq!(minimal.data(), [0, 255]);
    assert_eq!(minimal.title(), None);
    assert_eq!(minimal.filename(), None);
    assert!(minimal.extensions().is_empty());
    assert_eq!(minimal.description(), None);

    for (uri, expected) in [
        ("afirma://save?ver=3&dat=AA==", RequestError::Unsupported),
        ("afirma://sign?ver=4&dat=AA==", RequestError::Unsupported),
        (
            "afirma://save?ver=4&dat=AA==&unknown=1",
            RequestError::Unsupported,
        ),
        (
            "afirma://save?ver=4&op=load&dat=AA==",
            RequestError::Invalid,
        ),
        ("afirma://save?ver=4", RequestError::Invalid),
        (
            "afirma://save?ver=4&dat=AA==&filename=../secret.pdf",
            RequestError::Invalid,
        ),
        (
            "afirma://save?ver=4&dat=AA==&filename=dir%2Ffile.pdf",
            RequestError::Invalid,
        ),
        (
            "afirma://save?ver=4&dat=AA==&filename=dir%5Cfile.pdf",
            RequestError::Invalid,
        ),
        (
            "afirma://save?ver=4&dat=AA==&filename=C%3Afile.pdf",
            RequestError::Invalid,
        ),
        (
            "afirma://save?ver=4&dat=AA==&filename=..",
            RequestError::Invalid,
        ),
        (
            "afirma://save?ver=4&dat=AA==&exts=pdf%2Cbad*ext",
            RequestError::Invalid,
        ),
        ("afirma://save?ver=4&dat=AA==&exts=*", RequestError::Invalid),
        (
            "afirma://save?ver=4&dat=AA==&exts=a,b,c,d,e,f,g,h,i",
            RequestError::Invalid,
        ),
        (
            "afirma://save?ver=4&dat=AA==&title=line1%0Aline2",
            RequestError::Invalid,
        ),
    ] {
        let parsed = ProtocolRequest::parse(uri).unwrap();
        assert_eq!(SaveRequest::decode(&parsed).err(), Some(expected), "{uri}");
    }

    // Oversized save payload (MAX_CONTENT_BYTES + 1) must fail closed.
    let oversized_dat = URL_SAFE.encode(vec![0; MAX_CONTENT_BYTES + 1]);
    let oversized_save =
        ProtocolRequest::parse_websocket(&format!("afirma://save?ver=4&dat={oversized_dat}"))
            .unwrap();
    assert_eq!(
        SaveRequest::decode(&oversized_save).err(),
        Some(RequestError::Invalid)
    );

    // Valid signandsave with cop=sign, safe leaf filename, and certificate filters.
    let sign_and_save_uri = format!(
        "afirma://signandsave?ver=4&op=signandsave&cop=sign&format=PAdES&algorithm=SHA256withRSA&filename=signed.pdf&sticky=false&ksb64={}&properties={}&dat={}",
        URL_SAFE.encode("PKCS11"),
        URL_SAFE.encode("filters=nonexpired:;signingcert:"),
        URL_SAFE.encode(b"%PDF-1.4\n")
    );
    let parsed = ProtocolRequest::parse(&sign_and_save_uri).unwrap();
    let decoded = SignAndSaveRequest::decode(&parsed).unwrap();
    assert_eq!(decoded.filename(), Some("signed.pdf"));
    assert_eq!(decoded.sign().store(), CertificateStore::Pkcs11);
    assert_eq!(
        decoded.sign().filters().clauses(),
        &[vec![
            CertificateFilter::NonExpired,
            CertificateFilter::SigningCert,
        ]]
    );
    assert_eq!(
        decoded.sign().algorithm(),
        SignatureAlgorithm::RsaPkcs1v15Sha256
    );
    assert_eq!(
        decoded.sign().format(),
        &Format::Pades(PdfOptions::default())
    );
    assert_eq!(decoded.sign().document(), b"%PDF-1.4\n");

    for (uri, expected) in [
        (
            "afirma://signandsave?ver=3&cop=sign&format=CAdES&algorithm=SHA256withRSA&dat=AA==",
            RequestError::Unsupported,
        ),
        (
            "afirma://sign?ver=4&cop=sign&format=CAdES&algorithm=SHA256withRSA&dat=AA==",
            RequestError::Unsupported,
        ),
        (
            "afirma://signandsave?ver=4&cop=unknown&format=CAdES&algorithm=SHA256withRSA&dat=AA==",
            RequestError::Unsupported,
        ),
        (
            "afirma://signandsave?ver=4&cop=countersign&format=PAdES&algorithm=SHA256withRSA&dat=AA==",
            RequestError::Unsupported,
        ),
        (
            "afirma://signandsave?ver=4&cop=sign&format=CAdES&algorithm=SHA256withRSA&dat=AA==&mcv=2.0",
            RequestError::Unsupported,
        ),
        (
            "afirma://signandsave?ver=4&cop=sign&format=CAdES&algorithm=SHA256withRSA&dat=AA==&unknown=1",
            RequestError::Unsupported,
        ),
        (
            "afirma://signandsave?ver=4&format=CAdES&algorithm=SHA256withRSA&dat=AA==",
            RequestError::Invalid,
        ),
        (
            "afirma://signandsave?ver=4&op=sign&cop=sign&format=CAdES&algorithm=SHA256withRSA&dat=AA==",
            RequestError::Invalid,
        ),
        (
            "afirma://signandsave?ver=4&cop=sign&format=CAdES&algorithm=SHA256withRSA&dat=AA==&filename=../escape.csig",
            RequestError::Invalid,
        ),
        (
            "afirma://signandsave?ver=4&cop=sign&format=CAdES&algorithm=SHA256withRSA&dat=AA==&filename=a/b.csig",
            RequestError::Invalid,
        ),
    ] {
        let parsed = ProtocolRequest::parse(uri).unwrap();
        assert_eq!(
            SignAndSaveRequest::decode(&parsed).err(),
            Some(expected),
            "{uri}"
        );
    }
}

#[test]
fn decodes_auto_format_portal_aliases_benign_extraparams_and_standard_uri_params() {
    // 1. format=AUTO resolves deterministically by magic bytes.
    let pdf_auto = request_with(&[
        ("format", Some("AUTO")),
        ("dat", Some(&URL_SAFE.encode(b"%PDF-1.7\n"))),
    ]);
    assert_eq!(
        SignRequest::decode(&pdf_auto).unwrap().format(),
        &Format::Pades(PdfOptions::default())
    );
    let xml_auto = request_with(&[
        ("format", Some("auto")),
        (
            "dat",
            Some(&URL_SAFE.encode(b"  <?xml version=\"1.0\"?><doc/>")),
        ),
    ]);
    assert_eq!(
        SignRequest::decode(&xml_auto).unwrap().format(),
        &Format::xades(XmlMode::Enveloped)
    );
    let bin_auto = request_with(&[
        ("format", Some("AUTO")),
        ("dat", Some(&URL_SAFE.encode(b"plain document bytes"))),
    ]);
    assert_eq!(
        SignRequest::decode(&bin_auto).unwrap().format(),
        &Format::cades(ContentMode::Detached)
    );

    // 2. Case-insensitive formats, algorithms, and standard AutoFirma aliases.
    for (format, algorithm, expected_format, expected_alg) in [
        (
            "CADES",
            "sha256withrsa",
            Format::cades(ContentMode::Detached),
            SignatureAlgorithm::RsaPkcs1v15Sha256,
        ),
        (
            "CAdES Attached",
            "SHA-384withRSA",
            Format::cades(ContentMode::Attached),
            SignatureAlgorithm::RsaPkcs1v15Sha384,
        ),
        (
            "Adobe PDF",
            "SHA-256withECDSA",
            Format::Pades(PdfOptions::default()),
            SignatureAlgorithm::EcdsaP256Sha256,
        ),
        (
            "XAdES Internally Detached",
            "sha-384withecdsa",
            Format::xades(XmlMode::Detached),
            SignatureAlgorithm::EcdsaP384Sha384,
        ),
    ] {
        let req = request_with(&[("format", Some(format)), ("algorithm", Some(algorithm))]);
        let decoded = SignRequest::decode(&req).unwrap();
        assert_eq!(decoded.format(), &expected_format);
        assert_eq!(decoded.algorithm(), expected_alg);
    }

    // 3. Standard AutoScript URI params (mcv, servicetimeout, dlgload, keystore, sticky)
    //    and benign extraParams + LDAP DN comma/semicolon escapes.
    let props = URL_SAFE.encode(concat!(
        "headless=true\n",
        "expPolicy=FirmaAGE\n",
        "profile=B-EPES\n",
        "signingCertificateV2=true\n",
        "checkSignatures=false\n",
        "includeOnlySignningCertificate=true\n",
        "showExpiredCertificates=false\n",
        "disableOpeningExternalStores=true\n",
        "signatureSubFilter=ETSI.CAdES.detached\n",
        "signatureReason=Resoluci\\u00f3n\\, secci\\u00f3n A\\; ref\n",
    ));
    let portal_req = request_with(&[
        ("format", Some("PAdES")),
        ("mcv", Some("1.8.2")),
        ("servicetimeout", Some("120")),
        ("dlgload", Some("false")),
        ("keystore", Some("PKCS11")),
        ("sticky", Some("true")),
        ("properties", Some(&props)),
    ]);
    let decoded = SignRequest::decode(&portal_req).unwrap();
    assert_eq!(decoded.store(), CertificateStore::Pkcs11);
    assert!(decoded.sticky());
    assert_eq!(
        decoded.format(),
        &Format::Pades(PdfOptions {
            reason: Some("Resolución, sección A; ref".into()),
            policy: Some(firmica_signing::format::SignaturePolicy::age_19()),
            ..Default::default()
        })
    );

    // 4. Security-altering values in allowlisted keys MUST still fail closed.
    for (format, bad_prop, expected) in [
        ("CAdES", "profile=B-T", RequestError::Unsupported),
        ("CAdES", "profile=B-LTA", RequestError::Unsupported),
        (
            "CAdES",
            "signingCertificateV2=false",
            RequestError::Unsupported,
        ),
        (
            "PAdES",
            "signatureSubFilter=adbe.pkcs7.detached",
            RequestError::Unsupported,
        ),
        ("CAdES", "headless=maybe", RequestError::Invalid),
        ("CAdES", "expPolicy=", RequestError::Invalid),
    ] {
        let encoded = URL_SAFE.encode(bad_prop);
        let req = request_with(&[("format", Some(format)), ("properties", Some(&encoded))]);
        assert_eq!(
            SignRequest::decode(&req).err(),
            Some(expected),
            "{bad_prop}"
        );
    }

    // Conflicting ksb64 and keystore fail closed.
    let conflict = request_with(&[
        ("ksb64", Some(&URL_SAFE.encode("PKCS11"))),
        ("keystore", Some("PKCS12")),
    ]);
    assert_eq!(
        SignRequest::decode(&conflict).err(),
        Some(RequestError::Invalid)
    );

    // selectcert accepts sticky=true, mcv, headless=true, and keystore.
    let select_uri = ProtocolRequest::parse(&format!(
        "afirma://selectcert?ver=4&op=selectcert&sticky=true&mcv=1.8&dlgload=false&keystore=WINDOWS&properties={}",
        URL_SAFE.encode("headless=true\nexpPolicy=SignPolicy\n")
    ))
    .unwrap();
    let select = SelectCertRequest::decode(&select_uri).unwrap();
    assert_eq!(select.store(), CertificateStore::Windows);
    assert!(select.sticky());

    // save accepts leading *. in exts and mcv/dlgload.
    let save_uri = ProtocolRequest::parse(
        "afirma://save?ver=4&op=save&mcv=1.8&dlgload=false&exts=*.PDF,csig&dat=AP8%3D",
    )
    .unwrap();
    let save = SaveRequest::decode(&save_uri).unwrap();
    assert_eq!(save.extensions(), ["pdf", "csig"]);
}

#[test]
fn wave_3a_policies_claimed_roles_and_facturae() {
    use base64::engine::general_purpose::STANDARD;
    use firmica_signing::format::{
        CadesOptions, PolicyDigestAlgorithm, SignaturePolicy, XadesOptions,
    };

    // 1. expPolicy=FirmaAGE / FirmaAGE19 / FirmaAGE18 expand offline.
    for (exp, expected) in [
        ("FirmaAGE", SignaturePolicy::age_19()),
        ("FirmaAGE19", SignaturePolicy::age_19()),
        ("FirmaAGE18", SignaturePolicy::age_18()),
    ] {
        let props = URL_SAFE.encode(format!(
            "expPolicy={exp}\nsignerClaimedRoles=Apoderado|Representante\n"
        ));
        let req = request_with(&[("format", Some("CAdES")), ("properties", Some(&props))]);
        let decoded = SignRequest::decode(&req).unwrap();
        assert_eq!(
            decoded.format(),
            &Format::Cades(CadesOptions {
                mode: ContentMode::Detached,
                operation: firmica_signing::format::SignOperation::Sign,
                countersign_target: firmica_signing::format::CountersignTarget::Leafs,
                policy: Some(expected),
                claimed_roles: vec!["Apoderado".into(), "Representante".into()],
                production_place: None,
            })
        );
    }

    // 2. Explicit SHA-256 policy properties (no network fetch).
    let hash_bytes = [0xABu8; 32];
    let explicit_props = URL_SAFE.encode(format!(
        "policyIdentifier=urn:oid:2.16.724.1.3.1.1.2.1.9\n\
         policyIdentifierHash={}\n\
         policyIdentifierHashAlgorithm=http://www.w3.org/2001/04/xmlenc#sha256\n\
         policyQualifier=https://sede.administracion.gob.es/politica.pdf\n\
         policyDescription=Política personalizada\n\
         profile=B-EPES\n",
        STANDARD.encode(hash_bytes)
    ));
    let req = request_with(&[
        ("format", Some("XAdES Enveloped")),
        ("properties", Some(&explicit_props)),
    ]);
    let decoded = SignRequest::decode(&req).unwrap();
    assert_eq!(
        decoded.format(),
        &Format::Xades(XadesOptions {
            mode: XmlMode::Enveloped,
            policy: Some(SignaturePolicy {
                identifier: "urn:oid:2.16.724.1.3.1.1.2.1.9".into(),
                hash: hash_bytes.to_vec(),
                hash_algorithm: PolicyDigestAlgorithm::Sha256,
                qualifier: Some("https://sede.administracion.gob.es/politica.pdf".into()),
                description: Some("Política personalizada".into()),
            }),
            ..XadesOptions::new(XmlMode::Enveloped)
        })
    );

    // 3. format=FacturaE defaults to FacturaE 3.1 + emisor role, and honors custom role.
    let fe_req = request_with(&[("format", Some("FacturaE"))]);
    assert_eq!(
        SignRequest::decode(&fe_req).unwrap().format(),
        &Format::Xades(XadesOptions::facturae())
    );
    let fe_custom_role = request_with(&[
        ("format", Some("FacturaE32")),
        (
            "properties",
            Some(&URL_SAFE.encode(
                "signerClaimedRoles=receptor\nsignatureProductionCity=Vigo\nsignatureProductionProvince=Pontevedra\nsignatureProductionPostalCode=36201\nsignatureProductionCountry=ES",
            )),
        ),
    ]);
    assert_eq!(
        SignRequest::decode(&fe_custom_role).unwrap().format(),
        &Format::Xades(XadesOptions {
            claimed_roles: vec!["receptor".into()],
            production_place: Some(firmica_signing::format::SignatureProductionPlace {
                city: Some("Vigo".into()),
                state_or_province: Some("Pontevedra".into()),
                postal_code: Some("36201".into()),
                country_name: Some("ES".into()),
            }),
            ..XadesOptions::facturae()
        })
    );

    // 4. Fail-closed checks: unknown expPolicy, missing hash, wrong hash length, non-OID CAdES policy,
    //    javascript: qualifier, conflicting expPolicy + policyIdentifier, empty role.
    for (format, bad, expected) in [
        ("CAdES", "expPolicy=UnknownPolicy", RequestError::Unsupported),
        (
            "CAdES",
            "policyIdentifier=2.16.724.1.3.1.1.2.1.9",
            RequestError::Unsupported,
        ),
        (
            "CAdES",
            &format!(
                "policyIdentifier=2.16.724.1.3.1.1.2.1.9\npolicyIdentifierHash={}\npolicyIdentifierHashAlgorithm=SHA-256",
                STANDARD.encode([0u8; 20])
            ),
            RequestError::Invalid,
        ),
        (
            "CAdES",
            "expPolicy=FacturaE",
            RequestError::Unsupported,
        ),
        (
            "XAdES",
            &format!(
                "policyIdentifier=2.16.724.1.3.1.1.2.1.9\npolicyIdentifierHash={}\npolicyIdentifierHashAlgorithm=SHA-256\npolicyQualifier=javascript:alert(1)",
                STANDARD.encode([0u8; 32])
            ),
            RequestError::Invalid,
        ),
        (
            "CAdES",
            "expPolicy=FirmaAGE\npolicyIdentifier=2.16.724.1.3.1.1.2.1.9",
            RequestError::Invalid,
        ),
        ("CAdES", "signerClaimedRoles=|", RequestError::Invalid),
    ] {
        let encoded = URL_SAFE.encode(bad);
        let req = request_with(&[("format", Some(format)), ("properties", Some(&encoded))]);
        assert_eq!(SignRequest::decode(&req).err(), Some(expected), "{bad}");
    }
}

#[test]
fn wave_3b_pades_defaults_append_rubric_image_and_signature_field() {
    use base64::engine::general_purpose::STANDARD;
    use firmica_signing::format::{PageTarget, RubricImageData, SignatureTemplate};

    // 1. Coordinates without layer2Text default to AutoFirma's Spanish template (and page 1 if signaturePage omitted).
    let no_text_props = URL_SAFE.encode(
        "signaturePositionOnPageLowerLeftX=40\n\
         signaturePositionOnPageLowerLeftY=30\n\
         signaturePositionOnPageUpperRightX=240\n\
         signaturePositionOnPageUpperRightY=90\n",
    );
    let req = request_with(&[
        ("format", Some("PAdES")),
        ("properties", Some(&no_text_props)),
    ]);
    let Format::Pades(opts) = SignRequest::decode(&req).unwrap().format().clone() else {
        panic!("expected PAdES");
    };
    let app = opts.appearance.unwrap();
    assert_eq!(app.placements[0].page, 1);
    assert_eq!(
        app.template,
        Some(SignatureTemplate {
            body: SignatureTemplate::default_body(true).to_owned(),
            spanish: true,
        })
    );

    // 2. signaturePage=append, signaturePages=append, and signaturePage=-2.
    for (line, expected) in [
        ("signaturePage=append", PageTarget::Append),
        ("signaturePages=append", PageTarget::Append),
        ("signaturePage=-2", PageTarget::FromEnd(2)),
    ] {
        let props = URL_SAFE.encode(format!(
            "{line}\n\
             signaturePositionOnPageLowerLeftX=20\n\
             signaturePositionOnPageLowerLeftY=20\n\
             signaturePositionOnPageUpperRightX=200\n\
             signaturePositionOnPageUpperRightY=80\n"
        ));
        let req = request_with(&[("format", Some("PAdES")), ("properties", Some(&props))]);
        let Format::Pades(opts) = SignRequest::decode(&req).unwrap().format().clone() else {
            panic!("expected PAdES");
        };
        assert_eq!(opts.deferred_pages, vec![expected], "{line}");
    }

    // 3. Valid JPEG and PNG signatureRubricImage (image-only without layer2Text).
    // Minimal 1x1 baseline grayscale JPEG (SOI + SOF0(8-bit, 1x1, 1 comp) + EOI).
    let minimal_jpeg: &[u8] = &[
        0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
        0xFF, 0xD9,
    ];
    let jpeg_props = URL_SAFE.encode(format!(
        "signaturePage=1\n\
         signaturePositionOnPageLowerLeftX=20\n\
         signaturePositionOnPageLowerLeftY=20\n\
         signaturePositionOnPageUpperRightX=120\n\
         signaturePositionOnPageUpperRightY=60\n\
         signatureRubricImage={}\n",
        STANDARD.encode(minimal_jpeg)
    ));
    let req = request_with(&[("format", Some("PAdES")), ("properties", Some(&jpeg_props))]);
    let Format::Pades(opts) = SignRequest::decode(&req).unwrap().format().clone() else {
        panic!("expected PAdES");
    };
    let app = opts.appearance.unwrap();
    assert!(app.text.is_empty() && app.template.is_none());
    let rubric = app.rubric_image.unwrap();
    assert_eq!((rubric.width, rubric.height), (1, 1));
    assert!(matches!(
        rubric.data,
        RubricImageData::Jpeg { components: 1, .. }
    ));

    // Minimal 1x1 red opaque PNG.
    let minimal_png = base64::engine::general_purpose::STANDARD
        .decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC")
        .unwrap();
    let png_props = URL_SAFE.encode(format!(
        "signatureField=Firma1\n\
         signatureRubricImage={}\n\
         allowSigningCertifiedPdfs=true\n",
        STANDARD.encode(&minimal_png)
    ));
    let req = request_with(&[("format", Some("PAdES")), ("properties", Some(&png_props))]);
    let Format::Pades(opts) = SignRequest::decode(&req).unwrap().format().clone() else {
        panic!("expected PAdES");
    };
    assert_eq!(opts.signature_field.as_deref(), Some("Firma1"));
    assert_eq!(opts.allow_certified, Some(true));
    let app = opts.appearance.unwrap();
    assert_eq!(app.placements[0].rectangle, [0.0, 0.0, 0.0, 0.0]);
    let rubric = app.rubric_image.unwrap();
    assert_eq!((rubric.width, rubric.height), (1, 1));
    assert!(matches!(
        rubric.data,
        RubricImageData::Rgb { alpha: None, .. }
    ));

    // 4. Reject SVG rubric image and signatureField + signaturePage conflict.
    for bad in [
        format!(
            "signaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=100\nsignaturePositionOnPageUpperRightY=50\nsignatureRubricImage={}",
            STANDARD.encode(b"<svg xmlns='http://www.w3.org/2000/svg'/>")
        ),
        "signatureField=Firma1\nsignaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=100\nsignaturePositionOnPageUpperRightY=50".into(),
        "allowSigningCertifiedPdfs=maybe".into(),
    ] {
        let encoded = URL_SAFE.encode(&bad);
        let req = request_with(&[("format", Some("PAdES")), ("properties", Some(&encoded))]);
        assert!(SignRequest::decode(&req).is_err(), "{bad}");
    }
}

#[test]
fn wave_3c_extended_certificate_filters_and_dniejava() {
    use base64::engine::general_purpose::STANDARD;
    use firmica_protocol::signing::{CertificateFilter, Rfc2254Expr};

    let sha1_hex = "0123456789abcdef0123456789abcdef01234567";
    let synthetic_der = [0x30u8, 0x03, 0x02, 0x01, 0x01];
    let expected_encoded_hash = firmica_signing::certificate_fingerprint(&synthetic_der);

    // 1. Singular `filter=` alias + authcert, qualified, nonqualified, sscd, sha-1 thumbprint,
    //    encodedcert, subject.rfc2254, issuer.rfc2254.
    let props = URL_SAFE.encode(format!(
        "filter=authcert:;qualified:FNMT;nonqualified:;sscd:;thumbprint:sha-1:{sha1_hex};encodedcert:{};subject.rfc2254:(&(CN=*PEREZ*)(!(O=Test)));issuer.rfc2254:O=*FNMT*\n",
        STANDARD.encode(synthetic_der)
    ));
    let req = request_with(&[("keystore", Some("DNIEJAVA")), ("properties", Some(&props))]);
    let decoded = SignRequest::decode(&req).unwrap();
    assert_eq!(decoded.store(), CertificateStore::Dnie);
    assert_eq!(decoded.filters().clause_count(), 1);
    let clause = &decoded.filters().clauses()[0];
    assert_eq!(
        clause,
        &[
            CertificateFilter::AuthCert,
            CertificateFilter::Qualified(Some("FNMT".into())),
            CertificateFilter::NonQualified,
            CertificateFilter::Sscd,
            CertificateFilter::Sha1Thumbprint([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
                0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
            ]),
            CertificateFilter::EncodedCertSha256(expected_encoded_hash),
            CertificateFilter::SubjectRfc2254(Rfc2254Expr::And(vec![
                Rfc2254Expr::Match {
                    attribute: "CN".into(),
                    segments: vec!["PEREZ".into()],
                    leading_wildcard: true,
                    trailing_wildcard: true,
                },
                Rfc2254Expr::Not(Box::new(Rfc2254Expr::Match {
                    attribute: "O".into(),
                    segments: vec!["Test".into()],
                    leading_wildcard: false,
                    trailing_wildcard: false,
                })),
            ])),
            CertificateFilter::IssuerRfc2254(Rfc2254Expr::Match {
                attribute: "O".into(),
                segments: vec!["FNMT".into()],
                leading_wildcard: true,
                trailing_wildcard: true,
            }),
        ]
    );

    // 2. Fail-closed checks: mixing filter + filters, bad sha-1 length, non-DER encodedcert,
    //    excessive RFC 2254 nesting, malformed RFC 2254 syntax.
    for bad in [
        "filter=nonexpired:\nfilters=signingcert:",
        "filter=thumbprint:sha-1:0123",
        "filter=encodedcert:AAAA",
        "filter=subject.rfc2254:((((((((((CN=a))))))))))",
        "filter=subject.rfc2254:(CN>=5)",
        "filter=subject.rfc2254:(CN=unclosed",
    ] {
        let encoded = URL_SAFE.encode(bad);
        let req = request_with(&[("properties", Some(&encoded))]);
        assert!(SignRequest::decode(&req).is_err(), "{bad}");
    }
}

#[test]
fn decodes_cosign_countersign_and_optional_dat_deferred_requests() {
    use firmica_protocol::signing::{SignAndSaveInput, SignInput};
    use firmica_signing::format::{CadesOptions, SignOperation};

    // 1. CAdES & PAdES cosign + CAdES countersign.
    let cades_cosign = ProtocolRequest::parse(
        "afirma://cosign?ver=4&op=cosign&format=CAdES&algorithm=SHA256withRSA&dat=AA==",
    )
    .unwrap();
    let decoded = SignRequest::decode(&cades_cosign).unwrap();
    assert_eq!(decoded.operation(), SignOperation::Cosign);
    assert_eq!(
        decoded.format(),
        &Format::Cades(CadesOptions {
            mode: ContentMode::Attached,
            operation: SignOperation::Cosign,
            countersign_target: firmica_signing::format::CountersignTarget::Leafs,
            policy: None,
            claimed_roles: Vec::new(),
            production_place: None,
        })
    );

    let pades_cosign = ProtocolRequest::parse(&format!(
        "afirma://cosign?ver=4&op=cosign&format=AUTO&algorithm=SHA256withRSA&dat={}",
        URL_SAFE.encode(b"%PDF-1.4\n")
    ))
    .unwrap();
    let decoded_pades = SignRequest::decode(&pades_cosign).unwrap();
    assert_eq!(decoded_pades.operation(), SignOperation::Cosign);
    assert!(matches!(decoded_pades.format(), Format::Pades(_)));

    let cades_countersign = ProtocolRequest::parse(&format!(
        "afirma://countersign?ver=4&op=countersign&format=CAdES&algorithm=SHA256withECDSA&dat=AA==&properties={}",
        URL_SAFE.encode("target=leafs\n")
    ))
    .unwrap();
    let decoded_cs = SignRequest::decode(&cades_countersign).unwrap();
    assert_eq!(decoded_cs.operation(), SignOperation::Countersign);
    assert!(matches!(
        decoded_cs.format(),
        Format::Cades(opts) if opts.operation == SignOperation::Countersign
    ));

    // SignAndSave with cop=cosign and cop=countersign.
    let sas_cosign = ProtocolRequest::parse(
        "afirma://signandsave?ver=4&cop=cosign&format=CAdES&algorithm=SHA256withRSA&dat=AA==&filename=out.csig",
    )
    .unwrap();
    let decoded_sas = SignAndSaveRequest::decode(&sas_cosign).unwrap();
    assert_eq!(decoded_sas.sign().operation(), SignOperation::Cosign);
    assert_eq!(decoded_sas.filename(), Some("out.csig"));

    // XAdES enveloped & FacturaE cosign are supported; bare XAdES cosign defaults to Enveloped.
    let xades_cosign = ProtocolRequest::parse(&format!(
        "afirma://cosign?ver=4&op=cosign&format=AUTO&algorithm=SHA256withRSA&dat={}",
        URL_SAFE.encode(b"<doc><item>ok</item></doc>")
    ))
    .unwrap();
    let decoded_xades = SignRequest::decode(&xades_cosign).unwrap();
    assert_eq!(decoded_xades.operation(), SignOperation::Cosign);
    assert!(matches!(
        decoded_xades.format(),
        Format::Xades(opts) if opts.mode == XmlMode::Enveloped && opts.operation == SignOperation::Cosign
    ));

    // XAdES countersign supports target=leafs and target=tree.
    let xades_countersign = ProtocolRequest::parse(&format!(
        "afirma://countersign?ver=4&op=countersign&format=XAdES&algorithm=SHA256withRSA&dat=AA==&properties={}",
        URL_SAFE.encode("target=tree\n")
    ))
    .unwrap();
    let decoded_xcs = SignRequest::decode(&xades_countersign).unwrap();
    assert_eq!(decoded_xcs.operation(), SignOperation::Countersign);
    assert!(matches!(
        decoded_xcs.format(),
        Format::Xades(opts)
            if opts.operation == SignOperation::Countersign
                && opts.countersign_target == firmica_signing::format::CountersignTarget::Tree
    ));

    // format=AUTO detects Spanish FacturaE 3.0-3.2.2 invoices automatically on sign.
    let fe_invoice = br#"<?xml version="1.0" encoding="UTF-8"?><fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"><FileHeader/></fe:Facturae>"#;
    let fe_auto = ProtocolRequest::parse(&format!(
        "afirma://sign?ver=4&op=sign&format=AUTO&algorithm=SHA256withRSA&dat={}",
        URL_SAFE.encode(fe_invoice)
    ))
    .unwrap();
    let decoded_fe_auto = SignRequest::decode(&fe_auto).unwrap();
    assert!(matches!(
        decoded_fe_auto.format(),
        Format::Xades(opts) if opts.facturae && opts.policy == Some(firmica_signing::format::SignaturePolicy::facturae_31())
    ));

    // FacturaE 3.0 format alias and expPolicy=FacturaE30 select policy 3.0.
    let fe30 = ProtocolRequest::parse(&format!(
        "afirma://sign?ver=4&op=sign&format=FacturaE30&algorithm=SHA256withRSA&dat={}",
        URL_SAFE.encode(fe_invoice)
    ))
    .unwrap();
    assert!(matches!(
        SignRequest::decode(&fe30).unwrap().format(),
        Format::Xades(opts) if opts.facturae && opts.policy == Some(firmica_signing::format::SignaturePolicy::facturae_30())
    ));

    // Fail-closed unsupported combinations.
    for uri in [
        "afirma://cosign?ver=4&format=XAdES%20enveloping&algorithm=SHA256withRSA&dat=AA==",
        "afirma://cosign?ver=4&format=XAdES%20detached&algorithm=SHA256withRSA&dat=AA==",
        "afirma://cosign?ver=4&format=CAdES%20detached&algorithm=SHA256withRSA&dat=AA==",
        "afirma://cosign?ver=4&format=FacturaE&algorithm=SHA256withRSA&dat=AA==",
        "afirma://countersign?ver=4&format=PAdES&algorithm=SHA256withRSA&dat=AA==",
        "afirma://countersign?ver=4&format=FacturaE&algorithm=SHA256withRSA&dat=AA==",
        "afirma://countersign?ver=4&format=CAdES&algorithm=SHA256withRSA&dat=AA==&properties=dGFyZ2V0PXNpZ25lcnM=",
    ] {
        let req = ProtocolRequest::parse(uri).unwrap();
        assert_eq!(
            SignRequest::decode(&req).err(),
            Some(RequestError::Unsupported),
            "{uri}"
        );
    }

    // 2. Optional `dat` deferred signing resolves AUTO on local file bytes.
    let no_dat =
        ProtocolRequest::parse("afirma://sign?ver=4&op=sign&format=AUTO&algorithm=SHA256withRSA")
            .unwrap();
    assert_eq!(
        SignRequest::decode(&no_dat).err(),
        Some(RequestError::Invalid)
    );
    let SignInput::NeedsDocument(deferred) = SignRequest::decode_or_defer(&no_dat).unwrap() else {
        panic!("expected deferred sign request");
    };
    assert_eq!(deferred.format_name(), "AUTO");
    let resolved = deferred.with_document(b"%PDF-1.7\n".to_vec()).unwrap();
    assert!(matches!(resolved.format(), Format::Pades(_)));

    let sas_no_dat = ProtocolRequest::parse(
        "afirma://signandsave?ver=4&cop=sign&format=AUTO&algorithm=SHA256withRSA&filename=signed.xml",
    )
    .unwrap();
    let SignAndSaveInput::NeedsDocument(deferred_sas) =
        SignAndSaveRequest::decode_or_defer(&sas_no_dat).unwrap()
    else {
        panic!("expected deferred signandsave");
    };
    let resolved_sas = deferred_sas.with_document(b"<doc/>".to_vec()).unwrap();
    assert!(matches!(resolved_sas.sign().format(), Format::Xades(_)));
    assert_eq!(resolved_sas.filename(), Some("signed.xml"));
}

#[test]
fn decodes_load_requests_and_encodes_sanitized_load_responses() {
    use firmica_protocol::signing::{LoadRequest, LoadResponse};

    let req = ProtocolRequest::parse(
        "afirma://load?ver=4&op=load&title=Elegir%20PDF&exts=pdf,xml&desc=Documentos&filePath=/etc/passwd&multiload=true",
    )
    .unwrap();
    let load = LoadRequest::decode(&req).unwrap();
    assert_eq!(load.title(), Some("Elegir PDF"));
    assert_eq!(load.extensions(), &["pdf", "xml"]);
    assert_eq!(load.description(), Some("Documentos"));
    assert!(load.multiload());

    // Single response sanitizes directory paths and wire delimiters.
    let single = LoadResponse::new(&[("/tmp/a:b|c.pdf", b"hello")], false).unwrap();
    assert_eq!(
        single.into_wire(),
        format!("abc.pdf:{}", URL_SAFE.encode(b"hello"))
    );

    // Multi response joins entries with `|`.
    let multi = LoadResponse::new(&[("one.pdf", b"1"), ("two.xml", b"2")], true).unwrap();
    assert_eq!(
        multi.into_wire(),
        format!(
            "one.pdf:{}|two.xml:{}",
            URL_SAFE.encode(b"1"),
            URL_SAFE.encode(b"2")
        )
    );

    // Multiple files rejected when multiload=false; empty rejected always.
    assert!(LoadResponse::new(&[("a", b"1"), ("b", b"2")], false).is_err());
    assert!(LoadResponse::new(&[], true).is_err());
}

#[test]
fn decodes_local_json_batch_and_encodes_wire_response() {
    use base64::engine::general_purpose::STANDARD;
    use firmica_protocol::signing::{
        BatchItemResult, BatchItemStatus, BatchRequest, BatchResponse,
    };
    use firmica_signing::format::SignOperation;

    let batch_json = serde_json::json!({
        "algorithm": "SHA256withRSA",
        "format": "AUTO",
        "suboperation": "sign",
        "extraparams": STANDARD.encode("mode=implicit\n"),
        "stoponerror": true,
        "singlesigns": [
            {
                "id": "doc-1",
                "datareference": STANDARD.encode(b"%PDF-1.4\n"),
                "format": "PAdES",
                "extraparams": STANDARD.encode("signatureReason=Batch test\n")
            },
            {
                "id": "doc-2",
                "datareference": STANDARD.encode(b"plain binary"),
                "format": "CAdES",
                "suboperation": "cosign"
            }
        ]
    });
    let dat = URL_SAFE.encode(serde_json::to_vec(&batch_json).unwrap());
    let props = URL_SAFE.encode("filters=nonexpired:\n");
    let uri = format!(
        "afirma://batch?ver=4&op=batch&idsession=abc&jsonbatch=true&localBatchProcess=true&needcert=true&properties={props}&dat={dat}"
    );
    let parsed = ProtocolRequest::parse_websocket(&uri).unwrap();
    let batch = BatchRequest::decode(&parsed).unwrap();
    assert_eq!(batch.algorithm(), SignatureAlgorithm::RsaPkcs1v15Sha256);
    assert!(batch.stop_on_error());
    assert!(batch.need_cert());
    assert_eq!(batch.filters().clause_count(), 1);
    assert_eq!(batch.items().len(), 2);
    assert_eq!(batch.items()[0].id(), "doc-1");
    assert!(matches!(
        batch.items()[0].format(),
        Format::Pades(opts) if opts.reason.as_deref() == Some("Batch test")
    ));
    assert_eq!(batch.items()[1].id(), "doc-2");
    assert_eq!(batch.items()[1].operation(), SignOperation::Cosign);

    // Remote batch URLs and non-local batch fail closed.
    for bad_extra in [
        "&batchpresignerurl=https://example.invalid/pre",
        "&batchpostsignerurl=https://example.invalid/post",
    ] {
        let bad_uri = format!("{uri}{bad_extra}");
        let req = ProtocolRequest::parse_websocket(&bad_uri).unwrap();
        assert_eq!(
            BatchRequest::decode(&req).err(),
            Some(RequestError::Unsupported)
        );
    }
    let xml_batch =
        ProtocolRequest::parse("afirma://batch?ver=4&op=batch&dat=AA==&localBatchProcess=true")
            .unwrap();
    assert_eq!(
        BatchRequest::decode(&xml_batch).err(),
        Some(RequestError::Unsupported)
    );

    // Remote JSON triphase batch (`localBatchProcess` omitted/false + HTTPS pre/post URLs)
    let remote_json_dat = URL_SAFE.encode(
        serde_json::to_vec(&serde_json::json!({
            "algorithm": "SHA256withRSA",
            "format": "CAdES",
            "stoponerror": true,
            "singlesigns": [
                { "id": "remote-1", "datareference": "doc-ref-1" },
                { "id": "remote-2", "datareference": "doc-ref-2", "format": "PAdES", "suboperation": "cosign" }
            ]
        }))
        .unwrap(),
    );
    let remote_json_uri = format!(
        "afirma://batch?ver=4&op=batch&idsession=abc&jsonbatch=true&batchpresignerurl=https%3A%2F%2Ffirma.example.gob.es%2Fpre&batchpostsignerurl=https%3A%2F%2Ffirma.example.gob.es%2Fpost&needcert=true&dat={remote_json_dat}"
    );
    let remote_json_req = ProtocolRequest::parse_websocket(&remote_json_uri).unwrap();
    let remote_json_batch = BatchRequest::decode(&remote_json_req).unwrap();
    assert_eq!(
        remote_json_batch.mode(),
        firmica_protocol::signing::BatchMode::RemoteTriphaseJson
    );
    let rj = remote_json_batch.remote().unwrap();
    assert_eq!(rj.presigner_url(), "https://firma.example.gob.es/pre");
    assert_eq!(rj.postsigner_url(), "https://firma.example.gob.es/post");
    assert_eq!(rj.items().len(), 2);
    assert_eq!(rj.items()[0].id, "remote-1");
    assert_eq!(rj.items()[1].format_name, "PAdES");

    // Remote XML triphase batch (`<signbatch>`)
    let remote_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<signbatch stoponerror="true" algorithm="SHA256">
  <singlesign id="xml-1"><datasource>ref-1</datasource><format>XAdES</format><suboperation>sign</suboperation></singlesign>
</signbatch>"#;
    let remote_xml_uri = format!(
        "afirma://batch?ver=4&op=batch&idsession=abc&batchpresignerurl=https%3A%2F%2Ffirma.example.gob.es%2Fpre&batchpostsignerurl=https%3A%2F%2Ffirma.example.gob.es%2Fpost&dat={}",
        URL_SAFE.encode(remote_xml)
    );
    let remote_xml_req = ProtocolRequest::parse_websocket(&remote_xml_uri).unwrap();
    let remote_xml_batch = BatchRequest::decode(&remote_xml_req).unwrap();
    assert_eq!(
        remote_xml_batch.mode(),
        firmica_protocol::signing::BatchMode::RemoteTriphaseXml
    );
    assert_eq!(remote_xml_batch.remote().unwrap().items().len(), 1);
    assert_eq!(remote_xml_batch.remote().unwrap().items()[0].id, "xml-1");

    // Non-HTTPS remote URLs must fail closed.
    let http_bad_uri = remote_json_uri.replace("https%3A", "http%3A");
    let http_bad_req = ProtocolRequest::parse_websocket(&http_bad_uri).unwrap();
    assert_eq!(
        BatchRequest::decode(&http_bad_req).err(),
        Some(RequestError::Unsupported)
    );

    // BatchResponse wire order is <b64url(json)>|<b64url(cert)> (result FIRST, cert SECOND).
    let response = BatchResponse::new(
        &[
            BatchItemResult {
                id: "doc-1".into(),
                status: BatchItemStatus::DoneAndSaved,
                signature: Some(b"sig1".to_vec()),
                description: None,
            },
            BatchItemResult {
                id: "doc-2".into(),
                status: BatchItemStatus::Skipped,
                signature: None,
                description: Some("Stopped on earlier error".into()),
            },
        ],
        Some(b"CERT"),
    )
    .unwrap();
    let wire = response.into_wire();
    let (json_b64, cert_b64) = wire.split_once('|').unwrap();
    assert_eq!(URL_SAFE.decode(cert_b64).unwrap(), b"CERT");
    let decoded_json: serde_json::Value =
        serde_json::from_slice(&URL_SAFE.decode(json_b64).unwrap()).unwrap();
    assert_eq!(decoded_json["signs"][0]["id"], "doc-1");
    assert_eq!(decoded_json["signs"][0]["result"], "DONE_AND_SAVED");
    assert_eq!(
        STANDARD
            .decode(decoded_json["signs"][0]["signature"].as_str().unwrap())
            .unwrap(),
        b"sig1"
    );
    assert_eq!(decoded_json["signs"][1]["result"], "SKIPPED");
    assert!(decoded_json["signs"][1].get("signature").is_none());
}

#[test]
fn wave_4d_portal_polish_font_color_certification_level_and_facturae_role() {
    let pades_props = URL_SAFE.encode(
        "certificationLevel=0\n\
         signatureRotation=0\n\
         signaturePage=1\n\
         signaturePositionOnPageLowerLeftX=10\n\
         signaturePositionOnPageLowerLeftY=10\n\
         signaturePositionOnPageUpperRightX=160\n\
         signaturePositionOnPageUpperRightY=60\n\
         layer2FontColor=blue\n\
         layer2Text=Firmado\n",
    );
    let req = request_with(&[
        ("format", Some("PAdES")),
        ("properties", Some(&pades_props)),
    ]);
    let decoded = SignRequest::decode(&req).unwrap();
    let Format::Pades(opts) = decoded.format() else {
        panic!("expected PAdES");
    };
    assert_eq!(
        opts.appearance.as_ref().unwrap().style.font_color,
        Some([0, 0, 255])
    );

    let hex_props = URL_SAFE.encode(
        "signaturePage=1\n\
         signaturePositionOnPageLowerLeftX=10\n\
         signaturePositionOnPageLowerLeftY=10\n\
         signaturePositionOnPageUpperRightX=160\n\
         signaturePositionOnPageUpperRightY=60\n\
         layer2FontColor=#1A2B3C\n",
    );
    let hex_req = request_with(&[("format", Some("PAdES")), ("properties", Some(&hex_props))]);
    let Format::Pades(hex_opts) = SignRequest::decode(&hex_req).unwrap().format().clone() else {
        panic!("expected PAdES");
    };
    assert_eq!(
        hex_opts.appearance.as_ref().unwrap().style.font_color,
        Some([0x1A, 0x2B, 0x3C])
    );

    // FacturaE 3.2.1 / 3.2.2 aliases, role=receptor, and encoding=UTF-8.
    let fe_props = URL_SAFE.encode("role=receptor\nencoding=UTF-8\n");
    for fmt in ["FacturaE321", "FacturaE 3.2.1", "FacturaE 3.2.2"] {
        let fe_req = request_with(&[("format", Some(fmt)), ("properties", Some(&fe_props))]);
        let fe_decoded = SignRequest::decode(&fe_req).unwrap();
        let Format::Xades(opts) = fe_decoded.format() else {
            panic!("expected XAdES for {fmt}");
        };
        assert!(opts.facturae);
        assert_eq!(opts.claimed_roles, vec!["receptor".to_owned()]);
    }

    // signatureRotation=90/180/270 decodes onto AppearanceStyle.rotation.
    for angle in [90_u16, 180, 270] {
        let rot_props = URL_SAFE.encode(format!(
            "signaturePage=1\n\
             signaturePositionOnPageLowerLeftX=10\n\
             signaturePositionOnPageLowerLeftY=10\n\
             signaturePositionOnPageUpperRightX=60\n\
             signaturePositionOnPageUpperRightY=210\n\
             signatureRotation={angle}\n"
        ));
        let rot_req = request_with(&[("format", Some("PAdES")), ("properties", Some(&rot_props))]);
        let Format::Pades(rot_opts) = SignRequest::decode(&rot_req).unwrap().format().clone()
        else {
            panic!("expected PAdES");
        };
        assert_eq!(rot_opts.appearance.as_ref().unwrap().style.rotation, angle);
    }

    // Fail-closed checks: certificationLevel=1, non-zero signatureRotation without placement,
    // invalid rotation angle, non-UTF-8 encoding, invalid hex color.
    for (fmt, prop) in [
        ("PAdES", "certificationLevel=1\n"),
        ("PAdES", "signatureRotation=90\n"),
        ("PAdES", "signaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=100\nsignaturePositionOnPageUpperRightY=50\nsignatureRotation=45\n"),
        ("PAdES", "signaturePage=1\nsignaturePositionOnPageLowerLeftX=10\nsignaturePositionOnPageLowerLeftY=10\nsignaturePositionOnPageUpperRightX=100\nsignaturePositionOnPageUpperRightY=50\nlayer2FontColor=#ZZZ\n"),
        ("FacturaE", "encoding=ISO-8859-1\n"),
        ("FacturaE", "role=unknown\n"),
    ] {
        let encoded = URL_SAFE.encode(prop);
        let bad = request_with(&[("format", Some(fmt)), ("properties", Some(&encoded))]);
        assert!(SignRequest::decode(&bad).is_err(), "{fmt}: {prop}");
    }
}

#[test]
fn decodes_pseudonym_filters_java_backslash_escapes_mcv_1_10_and_deferred_auto_facturae() {
    use firmica_protocol::signing::{CertificateFilter, SignInput};
    let props = URL_SAFE.encode(
        "filters=pseudonym:only;nonexpired:\n\
         signatureReason=Art\\. 12\\, Párrafo 1\n",
    );
    let uri = format!(
        "afirma://sign?ver=4&op=sign&format=PAdES&algorithm=SHA256withRSA&mcv=1.10&properties={props}&dat={}",
        URL_SAFE.encode(b"%PDF-1.7\n")
    );
    let parsed = ProtocolRequest::parse(&uri).unwrap();
    let decoded = SignRequest::decode(&parsed).unwrap();
    assert_eq!(
        decoded.filters().clauses(),
        &[vec![
            CertificateFilter::Pseudonym { only: true },
            CertificateFilter::NonExpired,
        ]]
    );
    let Format::Pades(opts) = decoded.format() else {
        panic!("expected PAdES");
    };
    assert_eq!(opts.reason.as_deref(), Some("Art. 12, Párrafo 1"));

    // pseudonym:andothers also parses cleanly.
    let props_both = URL_SAFE.encode("filters=pseudonym:andothers");
    let req_both = request_with(&[("properties", Some(&props_both))]);
    assert_eq!(
        SignRequest::decode(&req_both).unwrap().filters().clauses(),
        &[vec![CertificateFilter::Pseudonym { only: false }]]
    );

    // Deferred format=AUTO resolves FacturaE XML to Format::Xades { facturae: true }.
    let deferred_uri = "afirma://sign?ver=4&op=sign&format=AUTO&algorithm=SHA256withRSA&mcv=1.10";
    let parsed_def = ProtocolRequest::parse(deferred_uri).unwrap();
    let SignInput::NeedsDocument(deferred) = SignRequest::decode_or_defer(&parsed_def).unwrap()
    else {
        panic!("expected NeedsDocument");
    };
    let invoice = br#"<?xml version="1.0" encoding="UTF-8"?><fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"><FileHeader/></fe:Facturae>"#;
    let resolved = deferred.with_document(invoice.to_vec()).unwrap();
    let Format::Xades(xopts) = resolved.format() else {
        panic!("expected FacturaE XAdES");
    };
    assert!(xopts.facturae);

    // Ed25519 algorithm names decode cleanly.
    for alg_name in ["Ed25519", "SHA512withEd25519", "PureEd25519"] {
        let req = request_with(&[("algorithm", Some(alg_name))]);
        assert_eq!(
            SignRequest::decode(&req).unwrap().algorithm(),
            SignatureAlgorithm::Ed25519
        );
    }
}
