#![cfg(all(feature = "verification", feature = "software-key"))]

use der::Decode;
use firmica_signing::{
    software_key::{SoftwareKey, SoftwareKeyError},
    verification::{
        check_dsa_with_digest, check_ecdsa_with_digest, check_rsa_pkcs1_with_digest,
        check_rsa_pss_with_params, check_signature, Integrity,
    },
    CertificateIdentity, DigestAlgorithm, SignatureAlgorithm, SigningInput, SigningKey,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    dsa::Dsa,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Signer, Verifier},
    x509::{X509Builder, X509NameBuilder},
};
use x509_cert::Certificate;

fn make_cert(pkey: &PKey<Private>, md: MessageDigest) -> (Vec<u8>, Certificate) {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Firmica Wave 1 Crypto Suite")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(101).unwrap().to_asn1_integer().unwrap();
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
    builder.sign(pkey, md).unwrap();
    let der = builder.build().to_der().unwrap();
    let cert = Certificate::from_der(&der).unwrap();
    (der, cert)
}

fn openssl_md(d: DigestAlgorithm) -> MessageDigest {
    match d {
        DigestAlgorithm::Sha1 => MessageDigest::sha1(),
        DigestAlgorithm::Sha224 => MessageDigest::sha224(),
        DigestAlgorithm::Sha256 => MessageDigest::sha256(),
        DigestAlgorithm::Sha384 => MessageDigest::sha384(),
        DigestAlgorithm::Sha512 => MessageDigest::sha512(),
        DigestAlgorithm::Sha3_224 => MessageDigest::sha3_224(),
        DigestAlgorithm::Sha3_256 => MessageDigest::sha3_256(),
        DigestAlgorithm::Sha3_384 => MessageDigest::sha3_384(),
        DigestAlgorithm::Sha3_512 => MessageDigest::sha3_512(),
        DigestAlgorithm::Shake256 => MessageDigest::shake_256(),
        DigestAlgorithm::Ripemd160 => MessageDigest::ripemd160(),
    }
}

fn der_ecdsa_to_fixed(der_sig: &[u8], coord_len: usize) -> Vec<u8> {
    #[derive(der::Sequence)]
    struct EcSig<'a> {
        r: der::asn1::UintRef<'a>,
        s: der::asn1::UintRef<'a>,
    }
    let sig = EcSig::from_der(der_sig).unwrap();
    let mut out = vec![0u8; coord_len * 2];
    let r = sig.r.as_bytes();
    let s = sig.s.as_bytes();
    out[coord_len - r.len()..coord_len].copy_from_slice(r);
    out[coord_len * 2 - s.len()..].copy_from_slice(s);
    out
}

#[test]
fn brainpool_p256_p384_p512_cross_verified_against_openssl() {
    let message = b"firmica RFC 5639 Brainpool cross-check message";
    let tampered = b"firmica RFC 5639 Brainpool cross-check TAMPERED";

    let curves: &[(Nid, SignatureAlgorithm, usize, bool)] = &[
        (
            Nid::BRAINPOOL_P256R1,
            SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256,
            32,
            true,
        ),
        (
            Nid::BRAINPOOL_P384R1,
            SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384,
            48,
            true,
        ),
        (
            Nid::BRAINPOOL_P512R1,
            SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512,
            64,
            false, // brainpoolP512r1 verification is pure-Rust via brainpool512.rs
        ),
    ];

    for &(nid, alg, coord_len, supports_software_sign) in curves {
        let group = EcGroup::from_curve_name(nid).unwrap();
        let ec = EcKey::generate(&group).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let (cert_der, cert) = make_cert(&pkey, openssl_md(alg.digest()));

        // OpenSSL signs -> Firmica verifies (both DER and IEEE P1363 fixed r||s).
        for digest in [
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha512,
            DigestAlgorithm::Sha3_256,
            DigestAlgorithm::Sha3_512,
        ] {
            let mut signer = Signer::new(openssl_md(digest), &pkey).unwrap();
            let der_sig = signer.sign_oneshot_to_vec(message).unwrap();
            let fixed_sig = der_ecdsa_to_fixed(&der_sig, coord_len);

            assert_eq!(
                check_ecdsa_with_digest(&cert, digest, message, &der_sig, false).status,
                Integrity::Valid,
                "OpenSSL -> Firmica DER failed for {alg:?} + {digest:?}"
            );
            assert_eq!(
                check_ecdsa_with_digest(&cert, digest, message, &fixed_sig, true).status,
                Integrity::Valid,
                "OpenSSL -> Firmica fixed r||s failed for {alg:?} + {digest:?}"
            );
            assert_eq!(
                check_ecdsa_with_digest(&cert, digest, tampered, &der_sig, false).status,
                Integrity::Invalid,
                "Tampered DER must fail for {alg:?} + {digest:?}"
            );
            assert_eq!(
                check_ecdsa_with_digest(&cert, digest, tampered, &fixed_sig, true).status,
                Integrity::Invalid,
                "Tampered fixed r||s must fail for {alg:?} + {digest:?}"
            );
        }

        // Also test standard check_signature entry point with OpenSSL signature.
        let mut signer = Signer::new(openssl_md(alg.digest()), &pkey).unwrap();
        let der_sig = signer.sign_oneshot_to_vec(message).unwrap();
        assert_eq!(
            check_signature(&cert, alg, message, &der_sig, false).status,
            Integrity::Valid
        );

        // SoftwareKey signing for P-256r1 and P-384r1 -> OpenSSL verifies!
        if supports_software_sign {
            let mut sw = SoftwareKey::from_pkcs8_der(
                &pkey.private_key_to_pkcs8().unwrap(),
                CertificateIdentity {
                    certificate_der: cert_der,
                    additional_certificates: Vec::new(),
                },
            )
            .unwrap();
            let sig = sw.sign(alg, SigningInput::Message(message)).unwrap();
            assert_eq!(
                check_signature(&cert, alg, message, &sig.value, false).status,
                Integrity::Valid
            );
            let mut verifier = Verifier::new(openssl_md(alg.digest()), &pkey).unwrap();
            assert!(verifier.verify_oneshot(&sig.value, message).unwrap());
        }
    }
}

#[test]
fn ed448_software_key_and_openssl_bidirectional_verification() {
    let message = b"firmica RFC 8032 Ed448 pure-rust test";
    let pkey = PKey::generate_ed448().unwrap();
    let (cert_der, cert) = make_cert(&pkey, MessageDigest::null());

    // OpenSSL signs -> Firmica verifies
    let mut ossl_signer = Signer::new_without_digest(&pkey).unwrap();
    let ossl_sig = ossl_signer.sign_oneshot_to_vec(message).unwrap();
    assert_eq!(ossl_sig.len(), 114);
    assert_eq!(
        check_signature(&cert, SignatureAlgorithm::Ed448, message, &ossl_sig, false).status,
        Integrity::Valid
    );
    assert_eq!(
        check_signature(
            &cert,
            SignatureAlgorithm::Ed448,
            b"tampered",
            &ossl_sig,
            false
        )
        .status,
        Integrity::Invalid
    );

    // Firmica SoftwareKey signs -> Firmica & OpenSSL verify
    let mut sw = SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    let sw_sig = sw
        .sign(SignatureAlgorithm::Ed448, SigningInput::Message(message))
        .unwrap();
    assert_eq!(sw_sig.value.len(), 114);
    assert_eq!(
        check_signature(
            &cert,
            SignatureAlgorithm::Ed448,
            message,
            &sw_sig.value,
            false
        )
        .status,
        Integrity::Valid
    );
    let mut ossl_verifier = Verifier::new_without_digest(&pkey).unwrap();
    assert!(ossl_verifier
        .verify_oneshot(&sw_sig.value, message)
        .unwrap());
}

#[test]
fn sha3_rsa_rsapss_and_ecdsa_round_trip_with_openssl() {
    let message = b"firmica FIPS 202 SHA-3 test payload";

    // RSA PKCS#1 v1.5 and RSA-PSS with SHA3-256 / SHA3-384 / SHA3-512
    let rsa_pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (rsa_cert_der, rsa_cert) = make_cert(&rsa_pkey, MessageDigest::sha256());
    let mut rsa_sw = SoftwareKey::from_pkcs8_der(
        &rsa_pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: rsa_cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();

    for alg in [
        SignatureAlgorithm::RsaPkcs1v15Sha3_256,
        SignatureAlgorithm::RsaPkcs1v15Sha3_384,
        SignatureAlgorithm::RsaPkcs1v15Sha3_512,
        SignatureAlgorithm::RsaPssSha3_256,
        SignatureAlgorithm::RsaPssSha3_384,
        SignatureAlgorithm::RsaPssSha3_512,
    ] {
        let sig = rsa_sw.sign(alg, SigningInput::Message(message)).unwrap();
        assert_eq!(
            check_signature(&rsa_cert, alg, message, &sig.value, false).status,
            Integrity::Valid,
            "Firmica verify failed for {alg:?}"
        );
        let md = openssl_md(alg.digest());
        let mut ossl_verifier = Verifier::new(md, &rsa_pkey).unwrap();
        if alg.is_rsa_pss() {
            ossl_verifier.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
            ossl_verifier.set_rsa_mgf1_md(md).unwrap();
            ossl_verifier
                .set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)
                .unwrap();
        }
        assert!(
            ossl_verifier.verify_oneshot(&sig.value, message).unwrap(),
            "OpenSSL verify failed for {alg:?}"
        );
    }

    // ECDSA P-256/P-384/P-521 with SHA3-256/384/512
    for (nid, alg) in [
        (Nid::X9_62_PRIME256V1, SignatureAlgorithm::EcdsaP256Sha3_256),
        (Nid::SECP384R1, SignatureAlgorithm::EcdsaP384Sha3_384),
        (Nid::SECP521R1, SignatureAlgorithm::EcdsaP521Sha3_512),
    ] {
        let ec = EcKey::generate(&EcGroup::from_curve_name(nid).unwrap()).unwrap();
        let pkey = PKey::from_ec_key(ec).unwrap();
        let (cert_der, cert) = make_cert(&pkey, MessageDigest::sha256());
        let mut sw = SoftwareKey::from_pkcs8_der(
            &pkey.private_key_to_pkcs8().unwrap(),
            CertificateIdentity {
                certificate_der: cert_der,
                additional_certificates: Vec::new(),
            },
        )
        .unwrap();
        let sig = sw.sign(alg, SigningInput::Message(message)).unwrap();
        assert_eq!(
            check_signature(&cert, alg, message, &sig.value, false).status,
            Integrity::Valid
        );
        let mut ossl_verifier = Verifier::new(openssl_md(alg.digest()), &pkey).unwrap();
        assert!(ossl_verifier.verify_oneshot(&sig.value, message).unwrap());
    }
}

#[test]
fn arbitrary_rsa_pss_params_distinct_mgf1_and_nondefault_salt() {
    let message = b"firmica arbitrary RSA-PSS parameters test";
    let rsa_pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (_, cert) = make_cert(&rsa_pkey, MessageDigest::sha256());

    // 1. SHA-256 with non-default saltLen = 20
    let mut s1 = Signer::new(MessageDigest::sha256(), &rsa_pkey).unwrap();
    s1.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    s1.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    s1.set_rsa_pss_saltlen(RsaPssSaltlen::custom(20)).unwrap();
    let sig1 = s1.sign_oneshot_to_vec(message).unwrap();
    assert_eq!(
        check_rsa_pss_with_params(
            &cert,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha256,
            20,
            message,
            &sig1
        )
        .status,
        Integrity::Valid
    );
    // Wrong salt_len must reject
    assert_eq!(
        check_rsa_pss_with_params(
            &cert,
            DigestAlgorithm::Sha256,
            DigestAlgorithm::Sha256,
            32,
            message,
            &sig1
        )
        .status,
        Integrity::Invalid
    );

    // 2. Distinct MGF1 hash: hash = SHA-384, mgf1 = SHA-256, saltLen = 48
    let mut s2 = Signer::new(MessageDigest::sha384(), &rsa_pkey).unwrap();
    s2.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
    s2.set_rsa_mgf1_md(MessageDigest::sha256()).unwrap();
    s2.set_rsa_pss_saltlen(RsaPssSaltlen::custom(48)).unwrap();
    let sig2 = s2.sign_oneshot_to_vec(message).unwrap();
    assert_eq!(
        check_rsa_pss_with_params(
            &cert,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha256,
            48,
            message,
            &sig2
        )
        .status,
        Integrity::Valid
    );
    // Wrong MGF1 digest must reject
    assert_eq!(
        check_rsa_pss_with_params(
            &cert,
            DigestAlgorithm::Sha384,
            DigestAlgorithm::Sha384,
            48,
            message,
            &sig2
        )
        .status,
        Integrity::Invalid
    );
}

#[test]
fn legacy_rsa_1024_sha1_ripemd160_and_dsa_opt_in_only() {
    let message = b"firmica opt-in legacy crypto test";

    // 1. 1024-bit RSA: rejected by default SoftwareKey, allowed with opt-in legacy
    let rsa1024 = PKey::from_rsa(Rsa::generate(1024).unwrap()).unwrap();
    let (cert_der, cert) = make_cert(&rsa1024, MessageDigest::sha256());

    assert_eq!(
        SoftwareKey::from_pkcs8_der(
            &rsa1024.private_key_to_pkcs8().unwrap(),
            CertificateIdentity {
                certificate_der: cert_der.clone(),
                additional_certificates: Vec::new(),
            },
        )
        .err(),
        Some(SoftwareKeyError::UnsupportedKey)
    );

    let mut legacy_rsa = SoftwareKey::from_pkcs8_der_with_legacy(
        &rsa1024.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    let sha1_sig = legacy_rsa
        .sign(
            SignatureAlgorithm::RsaPkcs1v15Sha1,
            SigningInput::Message(message),
        )
        .unwrap();
    assert_eq!(
        check_signature(
            &cert,
            SignatureAlgorithm::RsaPkcs1v15Sha1,
            message,
            &sha1_sig.value,
            false
        )
        .status,
        Integrity::Valid
    );

    // OpenSSL SHA-224 (and RIPEMD-160 when OpenSSL legacy provider is enabled) verification
    let mut ossl224 = Signer::new(MessageDigest::sha224(), &rsa1024).unwrap();
    let sig224 = ossl224.sign_oneshot_to_vec(message).unwrap();
    assert_eq!(
        check_rsa_pkcs1_with_digest(&cert, DigestAlgorithm::Sha224, message, &sig224).status,
        Integrity::Valid
    );
    if let Ok(mut ossl_rmd) = Signer::new(MessageDigest::ripemd160(), &rsa1024) {
        if let Ok(sig_rmd) = ossl_rmd.sign_oneshot_to_vec(message) {
            assert_eq!(
                check_rsa_pkcs1_with_digest(&cert, DigestAlgorithm::Ripemd160, message, &sig_rmd)
                    .status,
                Integrity::Valid
            );
        }
    }

    // 2. DSA (2048-bit): rejected by default SoftwareKey, allowed with opt-in legacy
    let dsa = Dsa::generate(2048).unwrap();
    let dsa_pkey = PKey::from_dsa(dsa).unwrap();
    let (dsa_cert_der, dsa_cert) = make_cert(&dsa_pkey, MessageDigest::sha256());

    assert_eq!(
        SoftwareKey::from_pkcs8_der(
            &dsa_pkey.private_key_to_pkcs8().unwrap(),
            CertificateIdentity {
                certificate_der: dsa_cert_der.clone(),
                additional_certificates: Vec::new(),
            },
        )
        .err(),
        Some(SoftwareKeyError::UnsupportedKey)
    );

    let mut legacy_dsa = SoftwareKey::from_pkcs8_der_with_legacy(
        &dsa_pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: dsa_cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    for alg in [SignatureAlgorithm::DsaSha1, SignatureAlgorithm::DsaSha256] {
        let sig = legacy_dsa
            .sign(alg, SigningInput::Message(message))
            .unwrap();
        assert_eq!(
            check_signature(&dsa_cert, alg, message, &sig.value, false).status,
            Integrity::Valid,
            "Firmica DSA verify failed for {alg:?}"
        );
        assert_eq!(
            check_dsa_with_digest(&dsa_cert, alg.digest(), message, &sig.value).status,
            Integrity::Valid
        );
        if let Ok(mut ossl_verifier) = Verifier::new(openssl_md(alg.digest()), &dsa_pkey) {
            if let Ok(ok) = ossl_verifier.verify_oneshot(&sig.value, message) {
                assert!(ok, "OpenSSL DSA verify failed for {alg:?}");
            }
        }
    }
}
