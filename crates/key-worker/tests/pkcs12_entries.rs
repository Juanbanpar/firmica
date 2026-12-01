#![cfg(any(target_os = "linux", target_os = "macos", windows))]

#[path = "../../../tests/support/pkcs12_entries.rs"]
mod fixtures;

use firmica_certificates::CertificateError;
use firmica_key_worker::{KeyStore, KeyStoreFormat, WorkerError};
use firmica_signing::{SignatureAlgorithm, SigningInput, SigningKey};
use fixtures::{Fixtures, ENTRY_PASSWORD, PASSWORD};
use openssl::{hash::MessageDigest, sign::Verifier};
use secrecy::{SecretBox, SecretString};
use std::{fs, path::Path};

fn load(bytes: &[u8], password: &str) -> Result<KeyStore, WorkerError> {
    KeyStore::load(
        KeyStoreFormat::Pkcs12,
        Path::new(env!("CARGO_BIN_EXE_firmica-key-worker")),
        SecretBox::new(Box::new(bytes.to_vec())),
        SecretString::from(password),
        &|| false,
    )
}

#[test]
#[ignore = "requires OpenJDK source-file execution"]
fn java_pkcs12_keeps_distinct_keys_chains_and_optional_entry_password() {
    let fixtures = Fixtures::new();
    let bytes = fs::read(fixtures.store).unwrap();
    let store = load(&bytes, PASSWORD).unwrap();
    assert_eq!(store.format(), KeyStoreFormat::Pkcs12);
    assert_eq!(
        store
            .certificates()
            .iter()
            .filter(|cert| cert.algorithm.is_some())
            .count(),
        2
    );
    assert_eq!(
        store
            .certificates()
            .iter()
            .filter(|cert| cert.algorithm.is_none())
            .count(),
        2
    );
    let public = store
        .certificates()
        .iter()
        .find(|cert| cert.algorithm.is_none())
        .unwrap()
        .index;
    assert!(matches!(
        store.unlock(public, "".into(), &|| false),
        Err(WorkerError::Import(CertificateError::MissingIdentity))
    ));
    assert!(matches!(
        load(&bytes, "wrong"),
        Err(WorkerError::Import(CertificateError::UnlockFailed))
    ));
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(matches!(
        load(&trailing, PASSWORD),
        Err(WorkerError::Import(CertificateError::InvalidContainer))
    ));
    load(&bytes, PASSWORD).unwrap().close().unwrap();

    for (alias, cert, root, needs_password, password, algorithm) in [
        (
            "rsa",
            &fixtures.rsa,
            &fixtures.rsa_root,
            false,
            "",
            SignatureAlgorithm::RsaPkcs1v15Sha256,
        ),
        (
            "ec",
            &fixtures.ec,
            &fixtures.ec_root,
            true,
            ENTRY_PASSWORD,
            SignatureAlgorithm::EcdsaP256Sha256,
        ),
    ] {
        let store = load(&bytes, PASSWORD).unwrap();
        let entry = store
            .certificates()
            .iter()
            .find(|entry| entry.alias == alias)
            .unwrap();
        assert_eq!(entry.algorithm, Some(algorithm));
        assert_eq!(entry.needs_password, needs_password);
        let index = entry.index;
        let leaf = cert.to_der().unwrap();
        assert_eq!(entry.identity.certificate_der, leaf);
        let expected_chain = vec![root.to_der().unwrap()];
        assert_eq!(entry.identity.additional_certificates, expected_chain);
        let mut signer = store.unlock(index, password.into(), &|| false).unwrap();
        assert_eq!(signer.identity().certificate_der, leaf);
        assert_eq!(signer.identity().additional_certificates, expected_chain);
        let data = b"synthetic reviewed PKCS#12 document";
        let signature = signer.sign(algorithm, SigningInput::Message(data)).unwrap();
        signer.close().unwrap();
        let public_key = cert.public_key().unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &public_key).unwrap();
        assert!(verifier.verify_oneshot(&signature.value, data).unwrap());
        let store = load(&bytes, PASSWORD).unwrap();
        assert!(matches!(
            store.unlock(index, password.into(), &|| true),
            Err(WorkerError::Cancelled)
        ));
        if needs_password {
            let store = load(&bytes, PASSWORD).unwrap();
            assert!(matches!(
                store.unlock(index, "wrong".into(), &|| false),
                Err(WorkerError::Import(CertificateError::UnlockFailed))
            ));
        }
    }
}
