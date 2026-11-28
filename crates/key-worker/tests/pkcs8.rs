#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use firmica_certificates::CertificateError;
use firmica_key_worker::{Pkcs8Certificates, WorkerError, WorkerKey};
use firmica_signing::{SignatureAlgorithm, SigningInput, SigningKey};
use openssl::{
    asn1::Asn1Time,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Verifier,
    symm::Cipher,
    x509::{X509Name, X509},
};
use secrecy::{SecretBox, SecretString};
use std::path::Path;

const PASSWORD: &str = "synthetic fixture password";

fn certificate(key: &PKey<Private>, name: &str) -> X509 {
    let mut subject = X509Name::builder().unwrap();
    subject.append_entry_by_text("CN", name).unwrap();
    let subject = subject.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&subject).unwrap();
    certificate.set_issuer_name(&subject).unwrap();
    certificate.set_pubkey(key).unwrap();
    certificate
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    certificate
        .set_not_after(&Asn1Time::days_from_now(2).unwrap())
        .unwrap();
    certificate.sign(key, MessageDigest::sha256()).unwrap();
    certificate.build()
}

fn import(
    key: &[u8],
    leaf: &[u8],
    chain: &[u8],
    password: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<WorkerKey, WorkerError> {
    WorkerKey::import_pkcs8(
        Path::new(env!("CARGO_BIN_EXE_firmica-key-worker")),
        SecretBox::new(Box::new(key.to_vec())),
        Pkcs8Certificates {
            leaf: leaf.to_vec(),
            additional: chain.to_vec(),
        },
        SecretString::from(password),
        cancelled,
    )
}

#[test]
fn encrypted_der_and_pem_pair_with_explicit_certificates_and_sign() {
    let rsa = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let ec_group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = PKey::from_ec_key(EcKey::generate(&ec_group).unwrap()).unwrap();
    let ca = certificate(&rsa, "Additional A");
    let ca2 = certificate(&ec, "Additional B");
    let chain = [ca.to_pem().unwrap(), ca2.to_pem().unwrap()].concat();
    let expected_chain = [ca.to_der().unwrap(), ca2.to_der().unwrap()];
    let cipher = Cipher::aes_256_cbc();
    for (key, algorithm, pem) in [
        (&rsa, SignatureAlgorithm::RsaPkcs1v15Sha256, false),
        (&ec, SignatureAlgorithm::EcdsaP256Sha256, true),
    ] {
        let leaf = certificate(key, "Document signer");
        let (encrypted, public) = if pem {
            (
                key.private_key_to_pem_pkcs8_passphrase(cipher, PASSWORD.as_bytes())
                    .unwrap(),
                leaf.to_pem().unwrap(),
            )
        } else {
            (
                key.private_key_to_pkcs8_passphrase(cipher, PASSWORD.as_bytes())
                    .unwrap(),
                leaf.to_der().unwrap(),
            )
        };
        let mut signer = import(&encrypted, &public, &chain, PASSWORD, &|| false).unwrap();
        assert_eq!(signer.identity().certificate_der, leaf.to_der().unwrap());
        assert_eq!(signer.identity().additional_certificates, expected_chain);
        let document = b"synthetic reviewed document";
        let result = signer
            .sign(algorithm, SigningInput::Message(document))
            .unwrap();
        signer.close().unwrap();
        let public_key = leaf.public_key().unwrap();
        let mut verify = Verifier::new(MessageDigest::sha256(), &public_key).unwrap();
        assert!(verify.verify_oneshot(&result.value, document).unwrap());
        assert!(matches!(
            import(&encrypted, &public, &[], "wrong", &|| false),
            Err(WorkerError::Import(CertificateError::UnlockFailed))
        ));
        assert!(matches!(
            import(&encrypted, &public, &[], "embedded\0nul", &|| false),
            Err(WorkerError::InvalidInput)
        ));
        assert!(matches!(
            import(&encrypted, &public, &[], PASSWORD, &|| true),
            Err(WorkerError::Cancelled)
        ));
        let wrong_cert = if pem { &ca } else { &ca2 };
        assert!(matches!(
            import(
                &encrypted,
                &wrong_cert.to_der().unwrap(),
                &[],
                PASSWORD,
                &|| false
            ),
            Err(WorkerError::Import(CertificateError::KeyMismatch))
        ));
        let bad_chain = [chain.as_slice(), b"unexpected content"].concat();
        assert!(matches!(
            import(&encrypted, &public, &bad_chain, PASSWORD, &|| false),
            Err(WorkerError::Import(CertificateError::InvalidContainer))
        ));
        assert!(matches!(
            import(
                &key.private_key_to_pkcs8().unwrap(),
                &public,
                &[],
                PASSWORD,
                &|| false
            ),
            Err(WorkerError::Import(CertificateError::InvalidContainer))
        ));
    }
}
