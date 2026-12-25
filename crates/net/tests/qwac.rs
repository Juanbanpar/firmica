//! Tests for SSRF-hardened QWAC URL validation and RFC 8288 HTTP `Link` header parsing.

use firmica_net::{parse_tls_binding_link_header, validate_qwac_url, QwacFetchError};
use url::Url;

#[test]
fn qwac_url_validation_and_link_header_parsing() {
    assert!(validate_qwac_url("https://bank.example.eu/").is_ok());
    assert_eq!(
        validate_qwac_url("http://bank.example.eu/"),
        Err(QwacFetchError::InvalidUrl)
    );
    assert_eq!(
        validate_qwac_url("https://127.0.0.1/binding.jws"),
        Err(QwacFetchError::InvalidUrl)
    );

    let base = Url::parse("https://bank.example.eu/login").unwrap();
    let header = r#"<https://cdn.example.eu/style.css>; rel="stylesheet", </.well-known/qwac-binding.jws>; rel="tls-certificate-binding""#;
    let resolved = parse_tls_binding_link_header(header, &base).unwrap();
    assert_eq!(
        resolved.as_str(),
        "https://bank.example.eu/.well-known/qwac-binding.jws"
    );

    // SSRF attempt in Link header pointing to localhost or plain http:// must be rejected.
    let ssrf_header = r#"<https://127.0.0.1/steal>; rel="tls-certificate-binding""#;
    assert!(parse_tls_binding_link_header(ssrf_header, &base).is_none());
    let http_header = r#"<http://bank.example.eu/binding.jws>; rel="tls-certificate-binding""#;
    assert!(parse_tls_binding_link_header(http_header, &base).is_none());
}
