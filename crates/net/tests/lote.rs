//! Tests for SSRF-hardened LoTE URL validation and `LoTEDiskCache` verification.

use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use firmica_net::{validate_lote_url, LoTEDiskCache, LoTEFetchError};
use firmica_validation::{LoTEVerificationPolicy, TrustAnchor, LOTE_TYPE_EU_PID_PROVIDERS};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    sign::Signer,
    x509::{X509Name, X509},
};
use std::time::SystemTime;

#[test]
fn lote_url_validation_blocks_http_loopback_private_and_credentials() {
    assert!(validate_lote_url("https://ec.europa.eu/lote/pid-providers.json").is_ok());
    assert_eq!(
        validate_lote_url("http://ec.europa.eu/lote/pid-providers.json"),
        Err(LoTEFetchError::InvalidUrl)
    );
    assert_eq!(
        validate_lote_url("https://127.0.0.1/lote.json"),
        Err(LoTEFetchError::InvalidUrl)
    );
    assert_eq!(
        validate_lote_url("https://localhost/lote.json"),
        Err(LoTEFetchError::InvalidUrl)
    );
    assert_eq!(
        validate_lote_url("https://10.0.0.1/lote.json"),
        Err(LoTEFetchError::InvalidUrl)
    );
    assert_eq!(
        validate_lote_url("https://user:pass@ec.europa.eu/lote.json"),
        Err(LoTEFetchError::InvalidUrl)
    );
    assert_eq!(
        validate_lote_url("https://service.internal/lote.json"),
        Err(LoTEFetchError::InvalidUrl)
    );
}

#[test]
fn lote_disk_cache_verifies_on_store_and_rejects_tampered_cache_file() {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "LoTE Cache Signer")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let cert_der = cert.build().to_der().unwrap();
    let anchor = TrustAnchor::from_der(cert_der.clone()).unwrap();

    let payload = format!(
        r#"{{"ListAndSchemeInformation":{{"LoTEVersionIdentifier":"1","LoTESequenceNumber":5,"LoTEType":"{LOTE_TYPE_EU_PID_PROVIDERS}","SchemeTerritory":"EU","ListIssueDateTime":"2026-01-01T00:00:00Z","NextUpdate":"2027-01-01T00:00:00Z"}}}}"#
    );
    let header = format!(
        r#"{{"alg":"RS256","x5c":["{}"]}}"#,
        B64_STD.encode(&cert_der)
    );
    let signing_input = format!(
        "{}.{}",
        B64_URL.encode(header.as_bytes()),
        B64_URL.encode(payload.as_bytes())
    );
    let mut signer = Signer::new(MessageDigest::sha256(), &key).unwrap();
    signer.update(signing_input.as_bytes()).unwrap();
    let jws = format!(
        "{signing_input}.{}",
        B64_URL.encode(signer.sign_to_vec().unwrap())
    );

    let dir = tempfile::tempdir().unwrap();
    let cache = LoTEDiskCache::new(dir.path());
    let url = "https://ec.europa.eu/lote/pid.json";
    let policy = LoTEVerificationPolicy::default();
    let now = SystemTime::now();

    assert!(cache
        .load_verified(url, std::slice::from_ref(&anchor), now, &policy)
        .unwrap()
        .is_none());

    let stored = cache
        .store_verified(
            url,
            jws.as_bytes(),
            std::slice::from_ref(&anchor),
            now,
            &policy,
        )
        .unwrap();
    assert!(stored.signature_verified);
    assert_eq!(stored.sequence_number, Some(5));

    let loaded = cache
        .load_verified(url, std::slice::from_ref(&anchor), now, &policy)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.sequence_number, Some(5));

    // Tamper with the cached file on disk: load_verified must refuse it and return None.
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("lote") {
            let mut bytes = std::fs::read(&p).unwrap();
            let last = bytes.len() - 2;
            bytes[last] = if bytes[last] == b'A' { b'B' } else { b'A' };
            std::fs::write(&p, bytes).unwrap();
        }
    }
    assert!(cache
        .load_verified(url, &[anchor], now, &policy)
        .unwrap()
        .is_none());
}
