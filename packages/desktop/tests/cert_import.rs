//! Integration tests for native PKCS#12 certificate import.

#![cfg(target_os = "linux")]

use desktop::cert_import::{self, ImportError};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkcs12::Pkcs12,
    pkey::PKey,
    rsa::Rsa,
    x509::{
        extension::{BasicConstraints, KeyUsage},
        X509Builder, X509NameBuilder,
    },
};
use secrecy::SecretString;
use std::process::Command;

fn synthetic_pkcs12(cn: &str, password: &str, include_key: bool) -> Vec<u8> {
    let rsa = Rsa::generate(2048).unwrap();
    let key = PKey::from_rsa(rsa).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();

    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    let cert = builder.build();

    let mut p12_builder = Pkcs12::builder();
    p12_builder.name(cn).cert(&cert);
    if include_key {
        p12_builder.pkey(&key);
    }
    p12_builder.build2(password).unwrap().to_der().unwrap()
}

#[test]
fn linux_nss_import_initializes_db_imports_key_and_rejects_bad_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let db_dir = tmp.path().join("nssdb with spaces");
    let p12 = synthetic_pkcs12("Firmica Import Test", "s3cr3t-p12!", true);

    // Wrong password fails closed without leaving a certificate behind.
    let err = cert_import::linux::import_bytes_into_nss_dir(
        &db_dir,
        &p12,
        &SecretString::from("wrong-password"),
    )
    .unwrap_err();
    assert_eq!(err, ImportError::OperationFailed);

    // Certificate-only PKCS#12 without private key fails closed immediately.
    let cert_only = synthetic_pkcs12("Cert Only", "pw", false);
    let err = cert_import::linux::import_bytes_into_nss_dir(
        &db_dir,
        &cert_only,
        &SecretString::from("pw"),
    )
    .unwrap_err();
    assert_eq!(err, ImportError::MissingPrivateKey);

    // Valid import succeeds and creates SQL NSS database + imports cert and key.
    let imported = cert_import::linux::import_bytes_into_nss_dir(
        &db_dir,
        &p12,
        &SecretString::from("s3cr3t-p12!"),
    )
    .unwrap();
    assert_eq!(imported.holder.as_deref(), Some("Firmica Import Test"));
    assert_eq!(imported.issuer.as_deref(), Some("Firmica Import Test"));
    assert!(db_dir.join("cert9.db").is_file());
    assert!(db_dir.join("key4.db").is_file());

    // Verify certutil sees the imported certificate and private key in the DB.
    let certs_out = Command::new("/usr/bin/certutil")
        .current_dir(&db_dir)
        .args(["-L", "-d", "sql:."])
        .output()
        .unwrap();
    assert!(certs_out.status.success());
    let certs_stdout = String::from_utf8_lossy(&certs_out.stdout);
    assert!(
        certs_stdout.contains("Firmica Import Test"),
        "expected imported certificate in certutil -L output:\n{certs_stdout}"
    );

    let keys_out = Command::new("/usr/bin/certutil")
        .current_dir(&db_dir)
        .args(["-K", "-d", "sql:."])
        .output()
        .unwrap();
    assert!(keys_out.status.success());
    let keys_stdout = String::from_utf8_lossy(&keys_out.stdout);
    assert!(
        keys_stdout.contains("rsa") || keys_stdout.contains("Firmica Import Test"),
        "expected imported private key in certutil -K output:\n{keys_stdout}"
    );

    // Symlink input path must be rejected by import_pkcs12_file.
    let real_file = tmp.path().join("real.p12");
    std::fs::write(&real_file, &p12).unwrap();
    let link_file = tmp.path().join("link.p12");
    std::os::unix::fs::symlink(&real_file, &link_file).unwrap();
    let err = cert_import::import_pkcs12_file(&link_file, &SecretString::from("s3cr3t-p12!"))
        .unwrap_err();
    assert_eq!(err, ImportError::ReadInput);
}
