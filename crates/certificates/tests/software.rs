#[path = "support/software.rs"]
mod common;

use common::{certificate, key, verify_with_cli, MESSAGE};
use firmica_certificates::{CertificateError, SoftwareKey};
use firmica_signing::{
    CertificateIdentity, SignatureAlgorithm, SigningError, SigningInput, SigningKey,
};
use openssl::{
    ec::{EcGroup, EcKey},
    ecdsa::EcdsaSig,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
};

#[test]
fn rsa_and_ecdsa_messages_and_digests_verify_without_double_hashing() {
    for &algorithm in SignatureAlgorithm::ALL {
        let private = key(algorithm);
        let issuer = key(SignatureAlgorithm::RsaPkcs1v15Sha256);
        let certificate = certificate(&private, &issuer);
        let chain = vec![common::certificate(&issuer, &issuer).to_der().unwrap()];
        let identity = CertificateIdentity {
            certificate_der: certificate.to_der().unwrap(),
            additional_certificates: chain,
        };
        let mut provider = SoftwareKey::with_certificate(private, identity.clone()).unwrap();
        assert!(provider.identity() == &identity);
        let digest = algorithm.digest().digest(MESSAGE);
        let signing_key: &mut dyn SigningKey = &mut provider;
        let expected_capabilities = if algorithm.is_rsa() {
            12
        } else if algorithm.is_ed25519() {
            1
        } else {
            2
        };
        assert_eq!(signing_key.capabilities().len(), expected_capabilities);
        let inputs: Vec<SigningInput<'_>> = if algorithm.is_ed25519() {
            vec![SigningInput::Message(MESSAGE)]
        } else {
            assert!(signing_key
                .capabilities()
                .iter()
                .any(|c| c.algorithm == algorithm && c.input == algorithm.digest_input_kind()));
            vec![
                SigningInput::Message(MESSAGE),
                SigningInput::from_digest(algorithm, &digest).unwrap(),
            ]
        };
        for input in inputs {
            let signature = signing_key.sign(algorithm, input).unwrap();
            assert_eq!(signature.algorithm, algorithm);
            assert!(verify_with_cli(&certificate, &signature, MESSAGE));
            assert!(!verify_with_cli(
                &certificate,
                &signature,
                b"different document"
            ));
            if algorithm.is_rsa() {
                assert_eq!(signature.value.len(), 256);
            } else if algorithm.is_ed25519() {
                assert_eq!(signature.value.len(), 64);
            } else {
                let parsed = EcdsaSig::from_der(&signature.value).unwrap();
                assert_eq!(parsed.to_der().unwrap(), signature.value);
            }
        }
        let other = match algorithm {
            SignatureAlgorithm::RsaPkcs1v15Sha256
            | SignatureAlgorithm::RsaPkcs1v15Sha384
            | SignatureAlgorithm::RsaPkcs1v15Sha512
            | SignatureAlgorithm::RsaPssSha256
            | SignatureAlgorithm::RsaPssSha384
            | SignatureAlgorithm::RsaPssSha512 => SignatureAlgorithm::EcdsaP256Sha256,
            SignatureAlgorithm::EcdsaP256Sha256 => SignatureAlgorithm::EcdsaP384Sha384,
            SignatureAlgorithm::EcdsaP384Sha384 => SignatureAlgorithm::EcdsaP256Sha256,
            SignatureAlgorithm::EcdsaP521Sha512 => SignatureAlgorithm::EcdsaP256Sha256,
            SignatureAlgorithm::Ed25519 => SignatureAlgorithm::EcdsaP256Sha256,
        };
        assert_eq!(
            signing_key
                .sign(other, SigningInput::Message(MESSAGE))
                .err(),
            Some(SigningError::UnsupportedOperation)
        );
        // Empty message has defined hashing semantics and must not be confused with no input.
        let signature = signing_key
            .sign(algorithm, SigningInput::Message(b""))
            .unwrap();
        assert!(verify_with_cli(&certificate, &signature, b""));
    }
}

#[test]
fn rejects_mismatched_and_unsupported_private_keys() {
    let issuer = key(SignatureAlgorithm::RsaPkcs1v15Sha256);
    let identity = |cert: openssl::x509::X509| CertificateIdentity {
        certificate_der: cert.to_der().unwrap(),
        additional_certificates: Vec::new(),
    };
    let other = key(SignatureAlgorithm::EcdsaP256Sha256);
    assert_eq!(
        SoftwareKey::with_certificate(other, identity(certificate(&issuer, &issuer))).err(),
        Some(CertificateError::KeyMismatch)
    );
    for unsupported in [
        PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap(),
        PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP224R1).unwrap()).unwrap(),
        )
        .unwrap(),
    ] {
        let cert = certificate(&unsupported, &issuer);
        assert_eq!(
            SoftwareKey::with_certificate(unsupported, identity(cert)).err(),
            Some(CertificateError::UnsupportedKey)
        );
    }
}
