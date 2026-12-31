#![cfg(feature = "validation")]

#[allow(unused_imports)]
use firmica_engine::{
    detect_format,
    ltv::{embed_validation_data, load_trust_anchors, ValidationMaterial},
    signing::{sign, ApprovalError},
    verification::{
        verify, verify_with_trust, SignatureFormat, TrustVerificationOptions, Verification,
    },
    CertificateIdentity, ChainStatus, Integrity, SignatureAlgorithm,
};
use firmica_signing::software_key::SoftwareKey;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509NameBuilder,
    },
};

#[cfg(feature = "pades")]
const PDF: &[u8] = include_bytes!("fixtures/document.pdf");

fn synthetic_p256_key() -> (SoftwareKey, Vec<u8>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ca_pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut ca_name = X509NameBuilder::new().unwrap();
    ca_name
        .append_entry_by_nid(Nid::COMMONNAME, "Engine Test CA")
        .unwrap();
    let ca_name = ca_name.build();

    let mut ca = X509Builder::new().unwrap();
    ca.set_version(2).unwrap();
    ca.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    ca.set_subject_name(&ca_name).unwrap();
    ca.set_issuer_name(&ca_name).unwrap();
    ca.set_pubkey(&ca_pkey).unwrap();
    ca.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    ca.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    ca.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    ca.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .unwrap(),
    )
    .unwrap();
    let ski = SubjectKeyIdentifier::new()
        .build(&ca.x509v3_context(None, None))
        .unwrap();
    ca.append_extension(ski).unwrap();
    ca.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
    let ca = ca.build();
    let ca_der = ca.to_der().unwrap();

    let leaf_pkey = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut leaf_name = X509NameBuilder::new().unwrap();
    leaf_name
        .append_entry_by_nid(Nid::COMMONNAME, "Engine Test Signer")
        .unwrap();
    let leaf_name = leaf_name.build();

    let mut leaf = X509Builder::new().unwrap();
    leaf.set_version(2).unwrap();
    leaf.set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    leaf.set_subject_name(&leaf_name).unwrap();
    leaf.set_issuer_name(ca.subject_name()).unwrap();
    leaf.set_pubkey(&leaf_pkey).unwrap();
    leaf.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    leaf.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    leaf.append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    leaf.append_extension(
        KeyUsage::new()
            .critical()
            .digital_signature()
            .non_repudiation()
            .build()
            .unwrap(),
    )
    .unwrap();
    leaf.append_extension(
        ExtendedKeyUsage::new()
            .other("1.3.6.1.5.5.7.3.36")
            .build()
            .unwrap(),
    )
    .unwrap();
    leaf.sign(&ca_pkey, MessageDigest::sha256()).unwrap();
    let leaf_der = leaf.build().to_der().unwrap();

    let key = SoftwareKey::from_pkcs8_der(
        &leaf_pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: leaf_der,
            additional_certificates: vec![ca_der.clone()],
        },
    )
    .unwrap();
    (key, ca_der)
}

#[test]
fn programmatic_sign_verify_trust_and_offline_ltv_round_trip() {
    let (mut key, ca_der) = synthetic_p256_key();
    let anchors = load_trust_anchors(&ca_der).unwrap();
    let trust_opts = TrustVerificationOptions {
        trust_anchors: anchors,
        ..TrustVerificationOptions::default()
    };

    #[cfg(feature = "pades")]
    {
        let fmt = detect_format(PDF).unwrap();
        let signed = sign(
            "document.pdf",
            PDF.to_vec(),
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            fmt,
        )
        .unwrap();
        let Verification::Signatures(sigs) = verify_with_trust(&signed, None, &trust_opts) else {
            panic!("expected verified PAdES signature");
        };
        assert_eq!(sigs[0].format, SignatureFormat::Pades);
        assert_eq!(sigs[0].check.status, Integrity::Valid);
        assert!(matches!(
            sigs[0].trust.chain,
            Some(ChainStatus::Trusted { .. })
        ));

        let ltv = embed_validation_data(
            &signed,
            None,
            &ValidationMaterial {
                certificates: vec![ca_der.clone()],
                ..ValidationMaterial::default()
            },
        )
        .unwrap();
        assert!(ltv.windows(4).any(|w| w == b"/DSS"));
        assert!(matches!(
            verify(&ltv, None),
            Verification::Signatures(ref s) if s[0].check.status == Integrity::Valid
        ));
    }

    #[cfg(feature = "cades")]
    {
        let fmt =
            firmica_engine::format::Format::cades(firmica_engine::format::ContentMode::Attached);
        let signed = sign(
            "payload.bin",
            b"engine cades test".to_vec(),
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            fmt,
        )
        .unwrap();
        let Verification::Signatures(sigs) = verify_with_trust(&signed, None, &trust_opts) else {
            panic!("expected verified CAdES signature");
        };
        assert_eq!(sigs[0].format, SignatureFormat::Cades);
        assert_eq!(sigs[0].check.status, Integrity::Valid);
        assert!(matches!(
            sigs[0].trust.chain,
            Some(ChainStatus::Trusted { .. })
        ));
    }

    #[cfg(feature = "xades")]
    {
        let xml = b"<document><item>ok</item></document>";
        let fmt = detect_format(xml).unwrap();
        let signed = sign(
            "doc.xml",
            xml.to_vec(),
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            fmt,
        )
        .unwrap();
        let Verification::Signatures(sigs) = verify_with_trust(&signed, None, &trust_opts) else {
            panic!("expected verified XAdES signature");
        };
        assert_eq!(sigs[0].format, SignatureFormat::Xades);
        assert_eq!(sigs[0].check.status, Integrity::Valid);
    }

    #[cfg(feature = "asic")]
    {
        use firmica_engine::format::{AsicContainerKind, AsicSignatureFormat, Format};
        let signed = sign(
            "note.txt",
            b"engine asic test".to_vec(),
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades),
        )
        .unwrap();
        assert!(matches!(
            verify(&signed, None),
            Verification::Signatures(ref s)
                if s[0].format == SignatureFormat::AsicS && s[0].check.status == Integrity::Valid
        ));
    }

    #[cfg(feature = "jades")]
    {
        use firmica_engine::format::{Format, JadesSerialization};
        let signed = sign(
            "payload.json",
            br#"{"ok":true}"#.to_vec(),
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::jades(JadesSerialization::FlattenedJson),
        )
        .unwrap();
        assert!(matches!(
            verify(&signed, None),
            Verification::Signatures(ref s)
                if s[0].format == SignatureFormat::Jades && s[0].check.status == Integrity::Valid
        ));
    }

    #[cfg(feature = "cbades")]
    {
        use firmica_engine::format::Format;
        let signed = sign(
            "payload.bin",
            b"engine cbades test".to_vec(),
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::cbades(false),
        )
        .unwrap();
        assert!(matches!(
            verify(&signed, None),
            Verification::Signatures(ref s)
                if s[0].format == SignatureFormat::Cbades && s[0].check.status == Integrity::Valid
        ));
    }

    // Disabled format features fail closed with UnsupportedFormat.
    #[cfg(not(feature = "jades"))]
    {
        use firmica_engine::format::{Format, JadesSerialization};
        let err = sign(
            "payload.json",
            b"{}".to_vec(),
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            Format::jades(JadesSerialization::Compact),
        )
        .unwrap_err();
        assert_eq!(err, ApprovalError::UnsupportedFormat);
    }
    let _ = ApprovalError::UnsupportedFormat;
}
