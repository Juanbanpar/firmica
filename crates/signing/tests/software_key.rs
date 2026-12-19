#![cfg(all(feature = "verification", feature = "software-key"))]

use der::Decode;
use firmica_signing::{
    software_key::{SoftwareKey, SoftwareKeyError},
    verification::{check_signature, Integrity},
    CertificateIdentity, InputKind, SignatureAlgorithm, SigningInput, SigningKey,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{X509Builder, X509NameBuilder},
};
use x509_cert::Certificate;

fn make_self_signed(pkey: &PKey<Private>, ed25519: bool) -> (Vec<u8>, String) {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Pure-Rust SoftwareKey Test")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    if ed25519 {
        builder.sign(pkey, MessageDigest::null()).unwrap();
    } else {
        builder.sign(pkey, MessageDigest::sha256()).unwrap();
    }
    let cert = builder.build();
    (
        cert.to_der().unwrap(),
        String::from_utf8(cert.to_pem().unwrap()).unwrap(),
    )
}

#[test]
fn software_key_signs_and_verifies_all_algorithms_via_der_and_pem() {
    let message = b"firmica pure-rust software-key round-trip";

    let rsa_pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let p256_pkey = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let p384_pkey = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
    )
    .unwrap();
    let p521_pkey = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
    )
    .unwrap();
    let ed_pkey = PKey::generate_ed25519().unwrap();

    let groups: &[(&PKey<Private>, bool, &[SignatureAlgorithm])] = &[
        (
            &rsa_pkey,
            false,
            &[
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                SignatureAlgorithm::RsaPkcs1v15Sha384,
                SignatureAlgorithm::RsaPkcs1v15Sha512,
                SignatureAlgorithm::RsaPssSha256,
                SignatureAlgorithm::RsaPssSha384,
                SignatureAlgorithm::RsaPssSha512,
            ],
        ),
        (&p256_pkey, false, &[SignatureAlgorithm::EcdsaP256Sha256]),
        (&p384_pkey, false, &[SignatureAlgorithm::EcdsaP384Sha384]),
        (&p521_pkey, false, &[SignatureAlgorithm::EcdsaP521Sha512]),
        (&ed_pkey, true, &[SignatureAlgorithm::Ed25519]),
    ];

    for &(pkey, is_ed, algorithms) in groups {
        let (cert_der, cert_pem) = make_self_signed(pkey, is_ed);
        let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();
        let pkcs8_pem = String::from_utf8(pkey.private_key_to_pem_pkcs8().unwrap()).unwrap();
        let parsed_cert = Certificate::from_der(&cert_der).unwrap();

        let mut from_der = SoftwareKey::from_pkcs8_der(
            &pkcs8_der,
            CertificateIdentity {
                certificate_der: cert_der.clone(),
                additional_certificates: Vec::new(),
            },
        )
        .unwrap();
        let mut from_pem = SoftwareKey::from_pkcs8_pem(&pkcs8_pem, &cert_pem).unwrap();

        for &alg in algorithms {
            assert!(from_der
                .capabilities()
                .iter()
                .any(|c| c.algorithm == alg && c.input == InputKind::Message));
            for key in [&mut from_der, &mut from_pem] {
                let sig = key.sign(alg, SigningInput::Message(message)).unwrap();
                assert_eq!(sig.algorithm, alg);
                assert_eq!(
                    check_signature(&parsed_cert, alg, message, &sig.value, false).status,
                    Integrity::Valid,
                    "failed to verify {alg:?}"
                );
            }
        }
    }
}

#[test]
fn software_key_rejects_mismatched_cert_undersized_rsa_and_malformed_inputs() {
    let key_a = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let key_b = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
    )
    .unwrap();
    let (cert_b, _) = make_self_signed(&key_b, false);

    assert_eq!(
        SoftwareKey::from_pkcs8_der(
            &key_a.private_key_to_pkcs8().unwrap(),
            CertificateIdentity {
                certificate_der: cert_b,
                additional_certificates: Vec::new(),
            },
        )
        .err(),
        Some(SoftwareKeyError::KeyMismatch)
    );

    let small_rsa = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
    let (small_cert, _) = make_self_signed(&small_rsa, false);
    assert_eq!(
        SoftwareKey::from_pkcs8_der(
            &small_rsa.private_key_to_pkcs8().unwrap(),
            CertificateIdentity {
                certificate_der: small_cert,
                additional_certificates: Vec::new(),
            },
        )
        .err(),
        Some(SoftwareKeyError::UnsupportedKey)
    );

    assert_eq!(
        SoftwareKey::from_pkcs8_pem("not pem", "also not pem").err(),
        Some(SoftwareKeyError::InvalidEncoding)
    );
}
