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
        MobileInvocation::parse(&inline(&current).replace("key=01234567", "key=87654321")).is_err()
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
