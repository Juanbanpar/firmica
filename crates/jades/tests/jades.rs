use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use firmica_jades::{
    add_signature_timestamp, sign_compact, sign_json, sign_json_with_timestamp, verify, JadesError,
    JadesOptions, VerificationError,
};
use firmica_signing::software_key::SoftwareKey;
use firmica_signing::{
    format::{PolicyDigestAlgorithm, SignaturePolicy, SignatureProductionPlace},
    verification::Integrity,
    CertificateIdentity, DigestAlgorithm, SignatureAlgorithm,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509Name, X509},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn make_key(algorithm: SignatureAlgorithm, cn: &str) -> SoftwareKey {
    let private = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256
        | SignatureAlgorithm::RsaPkcs1v15Sha384
        | SignatureAlgorithm::RsaPkcs1v15Sha512
        | SignatureAlgorithm::RsaPssSha256
        | SignatureAlgorithm::RsaPssSha384
        | SignatureAlgorithm::RsaPssSha512 => PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
        SignatureAlgorithm::EcdsaP256Sha256 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaP384Sha384 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaP521Sha512 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P384R1).unwrap()).unwrap(),
        )
        .unwrap(),
        SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
        SignatureAlgorithm::Ed448 => PKey::generate_ed448().unwrap(),
        other => panic!("unexpected algorithm in default JAdES fixture: {other:?}"),
    };
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = Asn1Integer::from_bn(&BigNum::from_u32(42).unwrap()).unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&private).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    let cert_md = if algorithm.is_eddsa() {
        MessageDigest::null()
    } else {
        MessageDigest::sha256()
    };
    cert.sign(&private, cert_md).unwrap();
    let der = cert.build().to_der().unwrap();
    SoftwareKey::from_pkcs8_der(
        &private.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap()
}

fn fixed_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_750_000_000)
}

#[test]
fn jades_compact_and_json_round_trip_all_algorithms() {
    let payload = br#"{"invoice":"2026-001","total":123.45}"#;
    let opts = JadesOptions {
        content_type: Some("application/json".into()),
        policy: Some(SignaturePolicy {
            identifier: "urn:oid:2.16.724.1.3.1.1.2.1.9".into(),
            hash: DigestAlgorithm::Sha256.digest(b"policy-doc"),
            hash_algorithm: PolicyDigestAlgorithm::Sha256,
            qualifier: Some("https://example.org/policy.pdf".into()),
            description: None,
        }),
        production_place: Some(SignatureProductionPlace {
            city: Some("Vigo".into()),
            state_or_province: Some("Pontevedra".into()),
            postal_code: Some("36201".into()),
            country_name: Some("ES".into()),
        }),
    };

    for &alg in SignatureAlgorithm::ALL {
        // JWA (RFC 7518 / RFC 8037) defines no SHA-3 `alg` identifiers; Brainpool P-512r1 is
        // verify-only in pure-Rust SoftwareKey; PQC ML-DSA / SLH-DSA are tested in `firmica-engine`.
        if alg.is_pqc()
            || matches!(
                alg,
                SignatureAlgorithm::RsaPkcs1v15Sha3_256
                    | SignatureAlgorithm::RsaPkcs1v15Sha3_384
                    | SignatureAlgorithm::RsaPkcs1v15Sha3_512
                    | SignatureAlgorithm::RsaPssSha3_256
                    | SignatureAlgorithm::RsaPssSha3_384
                    | SignatureAlgorithm::RsaPssSha3_512
                    | SignatureAlgorithm::EcdsaP256Sha3_256
                    | SignatureAlgorithm::EcdsaP384Sha3_384
                    | SignatureAlgorithm::EcdsaP521Sha3_512
                    | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
            )
        {
            continue;
        }
        let mut signer = make_key(alg, "JAdES All-Alg Signer");

        let compact = sign_compact(&mut signer, payload, alg, &opts, fixed_time()).unwrap();
        let compact_checks = verify(compact.as_bytes()).unwrap();
        assert_eq!(compact_checks.len(), 1);
        assert_eq!(
            compact_checks[0].status,
            Integrity::Valid,
            "compact {alg:?}"
        );
        assert_eq!(compact_checks[0].algorithm, Some(alg));
        assert_eq!(
            compact_checks[0].policy.as_deref(),
            Some("urn:oid:2.16.724.1.3.1.1.2.1.9")
        );
        assert_eq!(
            compact_checks[0].production_place.as_ref(),
            opts.production_place.as_ref()
        );
        assert!(compact_checks[0].claimed_signing_time.is_some());

        let json = sign_json(&mut signer, payload, alg, &opts, fixed_time()).unwrap();
        let json_checks = verify(json.as_bytes()).unwrap();
        assert_eq!(json_checks.len(), 1);
        assert_eq!(json_checks[0].status, Integrity::Valid, "json {alg:?}");
        assert_eq!(json_checks[0].algorithm, Some(alg));
    }
}

#[test]
fn jades_b_t_embeds_and_verifies_rfc3161_timestamp_token() {
    use cms::{
        cert::CertificateChoices,
        content_info::{CmsVersion, ContentInfo},
        signed_data::{
            CertificateSet, EncapsulatedContentInfo, SignedAttributes, SignedData,
            SignerIdentifier, SignerInfo, SignerInfos,
        },
    };
    use der::{
        asn1::{GeneralizedTime, ObjectIdentifier, OctetString, SetOfVec},
        Any, Decode, Encode, Sequence,
    };
    use x509_cert::{attr::Attribute, spki::AlgorithmIdentifierOwned, Certificate};

    #[derive(Sequence)]
    struct MsgImprint {
        hash_algorithm: AlgorithmIdentifierOwned,
        hashed_message: OctetString,
    }
    #[derive(Sequence)]
    struct TstInfo {
        version: u8,
        policy: ObjectIdentifier,
        message_imprint: MsgImprint,
        serial_number: u64,
        gen_time: GeneralizedTime,
    }

    let make_tsa_token = |target: &[u8]| -> Vec<u8> {
        let tsa_rsa = Rsa::generate(2048).unwrap();
        let tsa_key = PKey::from_rsa(tsa_rsa).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Synthetic JAdES TSA")
            .unwrap();
        let name = name.build();
        let mut cert_b = X509::builder().unwrap();
        cert_b.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(100).unwrap()).unwrap();
        cert_b.set_serial_number(&serial).unwrap();
        cert_b.set_subject_name(&name).unwrap();
        cert_b.set_issuer_name(&name).unwrap();
        cert_b.set_pubkey(&tsa_key).unwrap();
        cert_b
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert_b
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        cert_b
            .append_extension(
                openssl::x509::extension::ExtendedKeyUsage::new()
                    .critical()
                    .time_stamping()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        cert_b.sign(&tsa_key, MessageDigest::sha256()).unwrap();
        let tsa_cert_der = cert_b.build().to_der().unwrap();
        let tsa_cert = Certificate::from_der(&tsa_cert_der).unwrap();

        let sha256_alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            parameters: Some(Any::null()),
        };
        let tst_info = TstInfo {
            version: 1,
            policy: ObjectIdentifier::new_unwrap("1.2.3.4.5.6"),
            message_imprint: MsgImprint {
                hash_algorithm: sha256_alg.clone(),
                hashed_message: OctetString::new(DigestAlgorithm::Sha256.digest(target)).unwrap(),
            },
            serial_number: 777,
            gen_time: GeneralizedTime::from_system_time(fixed_time()).unwrap(),
        };
        let tst_info_der = tst_info.to_der().unwrap();
        let tst_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
        let ct_attr = Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3"),
            values: SetOfVec::try_from(vec![Any::encode_from(&tst_oid).unwrap()]).unwrap(),
        };
        let md_attr = Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"),
            values: SetOfVec::try_from(vec![Any::encode_from(
                &OctetString::new(DigestAlgorithm::Sha256.digest(&tst_info_der)).unwrap(),
            )
            .unwrap()])
            .unwrap(),
        };
        #[derive(Sequence)]
        struct EssCertIdV2 {
            cert_hash: OctetString,
        }
        #[derive(Sequence)]
        struct SigningCertificateV2 {
            certs: Vec<EssCertIdV2>,
        }
        let sc_v2 = SigningCertificateV2 {
            certs: vec![EssCertIdV2 {
                cert_hash: OctetString::new(DigestAlgorithm::Sha256.digest(&tsa_cert_der)).unwrap(),
            }],
        };
        let sc_attr = Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47"),
            values: SetOfVec::try_from(vec![Any::encode_from(&sc_v2).unwrap()]).unwrap(),
        };
        let signed_attrs = SignedAttributes::try_from(vec![ct_attr, md_attr, sc_attr]).unwrap();
        let mut ossl = openssl::sign::Signer::new(MessageDigest::sha256(), &tsa_key).unwrap();
        ossl.update(&signed_attrs.to_der().unwrap()).unwrap();
        let sig_bytes = ossl.sign_to_vec().unwrap();

        let si = SignerInfo {
            version: CmsVersion::V1,
            sid: SignerIdentifier::IssuerAndSerialNumber(cms::cert::IssuerAndSerialNumber {
                issuer: tsa_cert.tbs_certificate.issuer.clone(),
                serial_number: tsa_cert.tbs_certificate.serial_number.clone(),
            }),
            digest_alg: sha256_alg.clone(),
            signed_attrs: Some(signed_attrs),
            signature_algorithm: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
                parameters: Some(Any::null()),
            },
            signature: OctetString::new(sig_bytes).unwrap(),
            unsigned_attrs: None,
        };
        let sd = SignedData {
            version: CmsVersion::V3,
            digest_algorithms: SetOfVec::try_from(vec![sha256_alg]).unwrap(),
            encap_content_info: EncapsulatedContentInfo {
                econtent_type: tst_oid,
                econtent: Some(Any::encode_from(&OctetString::new(tst_info_der).unwrap()).unwrap()),
            },
            certificates: Some(CertificateSet(
                SetOfVec::try_from(vec![CertificateChoices::Certificate(tsa_cert)]).unwrap(),
            )),
            crls: None,
            signer_infos: SignerInfos::try_from(vec![si]).unwrap(),
        };
        ContentInfo {
            content_type: ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
            content: Any::encode_from(&sd).unwrap(),
        }
        .to_der()
        .unwrap()
    };

    let mut signer = make_key(SignatureAlgorithm::Ed25519, "JAdES-B-T Signer");
    let jades_t = sign_json_with_timestamp(
        &mut signer,
        b"timestamped payload",
        SignatureAlgorithm::Ed25519,
        &JadesOptions::default(),
        fixed_time(),
        |sig_b64| Ok::<_, ()>(make_tsa_token(sig_b64)),
    )
    .unwrap();

    let checks = verify(jades_t.as_bytes()).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    let ts = checks[0].timestamp.as_ref().expect("expected sigTst");
    assert_eq!(ts.status, Integrity::Valid);
    assert_eq!(ts.policy_oid.as_deref(), Some("1.2.3.4.5.6"));
    assert_eq!(ts.hash_algorithm, Some(DigestAlgorithm::Sha256));

    // Upgrading an existing JAdES-B-B JSON rejects a token over wrong bytes.
    let jades_b = sign_json(
        &mut signer,
        b"upgrade me",
        SignatureAlgorithm::Ed25519,
        &JadesOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let wrong_token = make_tsa_token(b"wrong-signature-bytes");
    assert!(matches!(
        add_signature_timestamp(&jades_b, &wrong_token),
        Err(JadesError::InvalidTimestamp)
    ));

    // Upgrade JAdES-B-T -> JAdES-B-LT (xVals + rVals) -> JAdES-B-LTA (arcTst) -> chained arcTst.
    use firmica_signing::SigningKey;
    let extra_cert = signer.identity().certificate_der.clone();
    let synthetic_crl = vec![0x30, 0x03, 0x02, 0x01, 0x01];
    let synthetic_ocsp = vec![0x30, 0x03, 0x0A, 0x01, 0x00];
    let jades_lt = firmica_jades::add_validation_data(
        jades_t.as_bytes(),
        &firmica_jades::JadesValidationData {
            certificates: vec![extra_cert],
            crls: vec![synthetic_crl],
            ocsps: vec![synthetic_ocsp],
        },
    )
    .unwrap();
    assert_eq!(verify(&jades_lt).unwrap()[0].status, Integrity::Valid);

    let arc_imprint1 = firmica_jades::archive_timestamp_input(&jades_lt).unwrap();
    let arc_tok1 = make_tsa_token(&arc_imprint1);
    let jades_lta1 = firmica_jades::add_archive_timestamp(&jades_lt, &arc_tok1).unwrap();
    assert_eq!(verify(&jades_lta1).unwrap()[0].status, Integrity::Valid);

    let summary1 = firmica_jades::inspect_ltv(&jades_lta1).unwrap();
    assert_eq!(summary1.certificate_value_count, 1);
    assert_eq!(summary1.crl_value_count, 1);
    assert_eq!(summary1.ocsp_value_count, 1);
    assert_eq!(summary1.archive_timestamps.len(), 1);
    assert_eq!(summary1.archive_timestamps[0].status, Integrity::Valid);

    // Chained second arcTst covers the first arcTst too.
    let arc_imprint2 = firmica_jades::archive_timestamp_input(&jades_lta1).unwrap();
    assert!(arc_imprint2.len() > arc_imprint1.len());
    let arc_tok2 = make_tsa_token(&arc_imprint2);
    let jades_lta2 = firmica_jades::add_archive_timestamp(&jades_lta1, &arc_tok2).unwrap();
    let summary2 = firmica_jades::inspect_ltv(&jades_lta2).unwrap();
    assert_eq!(summary2.archive_timestamps.len(), 2);
    assert!(summary2
        .archive_timestamps
        .iter()
        .all(|ts| ts.status == Integrity::Valid));

    // Reject an archive timestamp over wrong imprint bytes.
    assert!(matches!(
        firmica_jades::add_archive_timestamp(&jades_lt, &wrong_token),
        Err(JadesError::InvalidTimestamp)
    ));

    // Tampering with an earlier etsiU entry invalidates the arcTst check.
    let mut tampered: serde_json::Value = serde_json::from_slice(&jades_lta1).unwrap();
    tampered["header"]["etsiU"][1] = serde_json::Value::String(B64_URL.encode(br#"{"xVals":[]}"#));
    let tampered_bytes = serde_json::to_vec(&tampered).unwrap();
    let tampered_summary = firmica_jades::inspect_ltv(&tampered_bytes).unwrap();
    assert_eq!(
        tampered_summary.archive_timestamps[0].status,
        Integrity::Invalid
    );
}

#[test]
fn jades_general_json_and_security_rejections() {
    let mut s1 = make_key(SignatureAlgorithm::RsaPssSha256, "Signer One");
    let mut s2 = make_key(SignatureAlgorithm::EcdsaP256Sha256, "Signer Two");
    let payload = b"shared-payload";

    let j1: serde_json::Value = serde_json::from_str(
        &sign_json(
            &mut s1,
            payload,
            SignatureAlgorithm::RsaPssSha256,
            &JadesOptions::default(),
            fixed_time(),
        )
        .unwrap(),
    )
    .unwrap();
    let j2: serde_json::Value = serde_json::from_str(
        &sign_json(
            &mut s2,
            payload,
            SignatureAlgorithm::EcdsaP256Sha256,
            &JadesOptions::default(),
            fixed_time(),
        )
        .unwrap(),
    )
    .unwrap();

    // General JSON Serialization with two co-signatures.
    let general = serde_json::json!({
        "payload": j1["payload"],
        "signatures": [
            { "protected": j1["protected"], "signature": j1["signature"] },
            { "protected": j2["protected"], "signature": j2["signature"] }
        ]
    })
    .to_string();
    let checks = verify(general.as_bytes()).unwrap();
    assert_eq!(checks.len(), 2);
    assert!(checks.iter().all(|c| c.status == Integrity::Valid));

    // Tampered payload -> Invalid.
    let tampered = serde_json::json!({
        "payload": B64_URL.encode(b"tampered-payload"),
        "protected": j1["protected"],
        "signature": j1["signature"]
    })
    .to_string();
    assert_eq!(
        verify(tampered.as_bytes()).unwrap()[0].status,
        Integrity::Invalid
    );

    // alg: none -> Unsupported.
    let none_hdr = B64_URL.encode(br#"{"alg":"none","x5c":["AA=="],"x5t#S256":"AA"}"#);
    let none_jws = format!("{none_hdr}.{}.sig", B64_URL.encode(b"hi"));
    assert_eq!(
        verify(none_jws.as_bytes()).unwrap()[0].status,
        Integrity::Unsupported
    );

    // Unknown critical extension -> Unsupported.
    let mut hdr_obj: serde_json::Value =
        serde_json::from_slice(&B64_URL.decode(j1["protected"].as_str().unwrap()).unwrap())
            .unwrap();
    hdr_obj["x-custom"] = serde_json::json!(true);
    hdr_obj["crit"] = serde_json::json!(["iat", "x-custom"]);
    let bad_crit_jws = serde_json::json!({
        "payload": j1["payload"],
        "protected": B64_URL.encode(serde_json::to_vec(&hdr_obj).unwrap()),
        "signature": j1["signature"]
    })
    .to_string();
    assert_eq!(
        verify(bad_crit_jws.as_bytes()).unwrap()[0].status,
        Integrity::Unsupported
    );

    // Standard RFC 7515 header listed in `crit` -> Invalid.
    let mut std_crit_obj: serde_json::Value =
        serde_json::from_slice(&B64_URL.decode(j1["protected"].as_str().unwrap()).unwrap())
            .unwrap();
    std_crit_obj["crit"] = serde_json::json!(["alg", "iat"]);
    let std_crit_jws = serde_json::json!({
        "payload": j1["payload"],
        "protected": B64_URL.encode(serde_json::to_vec(&std_crit_obj).unwrap()),
        "signature": j1["signature"]
    })
    .to_string();
    assert_eq!(
        verify(std_crit_jws.as_bytes()).unwrap()[0].status,
        Integrity::Invalid
    );

    // Plain JSON is not a JAdES document -> Err(Unsupported).
    assert_eq!(
        verify(br#"{"hello":"world"}"#).unwrap_err(),
        VerificationError::Unsupported
    );
}
