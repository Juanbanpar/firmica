#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use firmica_certificates::CertificateError;
use firmica_key_worker::{JavaFormat, KeyStore, KeyStoreFormat, WorkerError};
use firmica_signing::{SignatureAlgorithm, SigningInput, SigningKey};
use openssl::{hash::MessageDigest, sign::Verifier, x509::X509};
use secrecy::{SecretBox, SecretString};
use std::{fs, path::Path, process::Command};

const STORE_PASSWORD: &str = "synthetic-store";
const RSA_PASSWORD: &str = "synthetic-rsa";
const EC_PASSWORD: &str = "synthetic-ec";

fn load(bytes: Vec<u8>, password: &str) -> Result<KeyStore, WorkerError> {
    KeyStore::load(
        KeyStoreFormat::Java(JavaFormat::Jks),
        Path::new(env!("CARGO_BIN_EXE_firmica-key-worker")),
        SecretBox::new(Box::new(bytes)),
        SecretString::from(password),
        &|| false,
    )
}

fn keytool(store: &Path, format: &str, options: &[&str]) {
    let output = Command::new("keytool")
        .args(options)
        .args([
            "-storetype",
            format,
            "-storepass",
            STORE_PASSWORD,
            "-keystore",
        ])
        .arg(store)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
#[ignore = "requires a JDK keytool supporting JKS, CaseExactJKS and JCEKS"]
fn jdk_stores_discover_and_unlock_only_the_selected_signing_key() {
    let temp = tempfile::tempdir().unwrap();
    for (store_type, rsa_alias, expected_format) in [
        ("JKS", "rsa", JavaFormat::Jks),
        ("CaseExactJKS", "alpha", JavaFormat::Jks),
        ("JCEKS", "rsa", JavaFormat::Jceks),
    ] {
        let store = temp.path().join(format!("{store_type}.store"));
        let ec_alias = if store_type == "CaseExactJKS" {
            "Alpha"
        } else {
            "ec"
        };
        keytool(
            &store,
            store_type,
            &[
                "-genkeypair",
                "-alias",
                rsa_alias,
                "-keyalg",
                "RSA",
                "-keysize",
                "2048",
                "-dname",
                "CN=Synthetic RSA",
                "-keypass",
                RSA_PASSWORD,
                "-ext",
                "KU=digitalSignature",
            ],
        );
        keytool(
            &store,
            store_type,
            &[
                "-genkeypair",
                "-alias",
                ec_alias,
                "-keyalg",
                "EC",
                "-groupname",
                "secp256r1",
                "-dname",
                "CN=Synthetic EC",
                "-keypass",
                EC_PASSWORD,
                "-ext",
                "KU=digitalSignature",
            ],
        );
        let pem = temp.path().join("public.cert");
        fs::write(
            &pem,
            include_bytes!("../../../tests/fixtures/certificates/document-signer.der"),
        )
        .unwrap();
        keytool(
            &store,
            store_type,
            &[
                "-importcert",
                "-noprompt",
                "-alias",
                "public",
                "-file",
                pem.to_str().unwrap(),
            ],
        );
        let bytes = fs::read(&store).unwrap();
        let opened = load(bytes.clone(), STORE_PASSWORD).unwrap();
        assert_eq!(opened.format(), KeyStoreFormat::Java(expected_format));
        assert_eq!(opened.certificates().len(), 3);
        let public = opened
            .certificates()
            .iter()
            .find(|cert| cert.alias == "public")
            .unwrap();
        assert_eq!(public.algorithm, None);
        let index = public.index;
        assert!(matches!(
            opened.unlock(index, STORE_PASSWORD.into(), &|| false),
            Err(WorkerError::Import(CertificateError::MissingIdentity))
        ));
        let reopened = load(bytes.clone(), STORE_PASSWORD).unwrap();
        reopened.close().unwrap();
        assert!(matches!(
            load(bytes.clone(), "wrong"),
            Err(WorkerError::Import(CertificateError::UnlockFailed))
        ));
        let mut changed = bytes.clone();
        changed[13] ^= 1;
        assert!(load(changed, STORE_PASSWORD).is_err());
        let mut huge = bytes.clone();
        huge[8..12].fill(0xff);
        assert!(load(huge, STORE_PASSWORD).is_err());
        for (alias, password, algorithm) in [
            (
                rsa_alias,
                RSA_PASSWORD,
                SignatureAlgorithm::RsaPkcs1v15Sha256,
            ),
            (ec_alias, EC_PASSWORD, SignatureAlgorithm::EcdsaP256Sha256),
        ] {
            let opened = load(bytes.clone(), STORE_PASSWORD).unwrap();
            let candidate = opened
                .certificates()
                .iter()
                .find(|cert| cert.alias == alias)
                .unwrap();
            let index = candidate.index;
            let der = candidate.identity.certificate_der.clone();
            assert_eq!(candidate.algorithm, Some(algorithm));
            let mut key = opened.unlock(index, password.into(), &|| false).unwrap();
            assert_eq!(key.identity().certificate_der, der);
            let message = b"synthetic reviewed bytes";
            let signed = key.sign(algorithm, SigningInput::Message(message)).unwrap();
            key.close().unwrap();
            let public = X509::from_der(&der).unwrap().public_key().unwrap();
            let mut verify = Verifier::new(MessageDigest::sha256(), &public).unwrap();
            assert!(verify.verify_oneshot(&signed.value, message).unwrap());

            let opened = load(bytes.clone(), STORE_PASSWORD).unwrap();
            assert!(opened
                .unlock(index, STORE_PASSWORD.into(), &|| false)
                .is_err());
            let opened = load(bytes.clone(), STORE_PASSWORD).unwrap();
            assert!(matches!(
                opened.unlock(index, password.into(), &|| true),
                Err(WorkerError::Cancelled)
            ));
        }
        if expected_format == JavaFormat::Jceks {
            keytool(
                &store,
                store_type,
                &[
                    "-genseckey",
                    "-alias",
                    "secret",
                    "-keyalg",
                    "AES",
                    "-keysize",
                    "128",
                    "-keypass",
                    EC_PASSWORD,
                ],
            );
            assert!(matches!(
                load(fs::read(&store).unwrap(), STORE_PASSWORD),
                Err(WorkerError::Import(CertificateError::InvalidContainer))
            ));
        }
    }
}
