use base64::{engine::general_purpose::URL_SAFE, Engine};
use firmica_protocol::{
    signing::{
        CertificateStore, RequestError, SignRequest, SignResponse, MAX_SIGNATURE_BYTES,
        MAX_SIGN_RESPONSE_BYTES,
    },
    ProtocolRequest, MAX_INLINE_BASE64_BYTES,
};
use firmica_signing::limits::MAX_CONTENT_BYTES;

fn request(extra: &str) -> ProtocolRequest {
    ProtocolRequest::parse(&format!(
        "afirma://sign?ver=4&format=CAdES&algorithm=SHA256withRSA&dat=AP8%3D{extra}"
    ))
    .unwrap()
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
