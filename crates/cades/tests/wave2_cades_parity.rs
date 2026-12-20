use cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{
        CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};
use der::{
    asn1::{GeneralizedTime, ObjectIdentifier, OctetString, SetOfVec, UintRef},
    Any, Decode, Encode, Sequence,
};
use firmica_cades::{
    add_archive_timestamp_v3_for_signer, add_signature_policy_store, add_timestamp_token,
    add_timestamp_token_for_signature, build_archive_timestamp_v3_input_for_signer,
    build_content_timestamp_request, build_timestamp_request, cosign_detached, countersign_signer,
    countersign_with_signature_values,
    ers::{
        add_embedded_evidence_record, add_external_evidence_record, create_evidence_record,
        renew_embedded_evidence_record_hash_tree, renew_embedded_evidence_record_timestamp,
        verify_embedded_evidence_records,
    },
    extract_all_timestamps, extract_signature_details, extract_validation_data_per_signer,
    extract_verified_timestamp_token,
    legacy::{
        add_legacy_archive_timestamp_v2, add_legacy_cades_c_refs, add_legacy_cades_x_timestamp,
        add_legacy_cades_xl_values, build_legacy_archive_timestamp_v2_input,
        build_legacy_cades_x_timestamp_input,
    },
    sign, sign_detached_digest, sign_with_extended_options, verify, CadesContentHints,
    CadesExtendedOptions, CadesPolicyStoreInput, CadesValidationData, CommitmentType, ContentMode,
    CountersignTarget, SignaturePolicy, SignatureProductionPlace, SignerIdentifierMode,
    SigningOptions, SpDocSpecification, SpUserNotice, Verification,
};
use firmica_signing::{
    format::PolicyDigestAlgorithm, software_key::SoftwareKey, verification::Integrity,
    CertificateIdentity, DigestAlgorithm, SignatureAlgorithm, SigningInput, SigningKey,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509NameBuilder, X509,
    },
};
use std::time::{Duration, SystemTime};
use x509_cert::{
    crl::{CertificateList, TbsCertList},
    spki::AlgorithmIdentifierOwned,
    time::Time,
    Certificate, Version,
};

fn make_signer(
    cn: &str,
    serial: u32,
    with_ski: bool,
) -> (SoftwareKey, PKey<Private>, X509, Vec<u8>) {
    let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    if with_ski {
        let ctx = b.x509v3_context(None, None);
        let ski = SubjectKeyIdentifier::new().build(&ctx).unwrap();
        b.append_extension(ski).unwrap();
    }
    b.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert = b.build();
    let der = cert.to_der().unwrap();
    let sw = SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: der.clone(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    (sw, pkey, cert, der)
}

fn make_tsa() -> (PKey<Private>, Vec<u8>) {
    let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Wave2 Synthetic TSA")
        .unwrap();
    let name = name.build();
    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(999).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    b.append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    b.append_extension(
        ExtendedKeyUsage::new()
            .critical()
            .time_stamping()
            .build()
            .unwrap(),
    )
    .unwrap();
    b.sign(&pkey, MessageDigest::sha256()).unwrap();
    let der = b.build().to_der().unwrap();
    (pkey, der)
}

fn issue_tsr(
    tsq_der: &[u8],
    tsa_key: &PKey<Private>,
    tsa_cert_der: &[u8],
    gen_time: SystemTime,
) -> Vec<u8> {
    #[derive(Sequence)]
    struct MsgImprint {
        hash_alg: AlgorithmIdentifierOwned,
        hashed_msg: OctetString,
    }
    #[derive(Sequence)]
    struct TsReq {
        _version: u8,
        imprint: MsgImprint,
        nonce: u64,
        _cert_req: bool,
    }
    #[derive(Sequence)]
    struct TstInfo {
        version: u8,
        policy: ObjectIdentifier,
        imprint: MsgImprint,
        serial: u64,
        gen_time: GeneralizedTime,
        nonce: u64,
    }
    #[derive(Sequence)]
    struct EssCertIdV2 {
        cert_hash: OctetString,
    }
    #[derive(Sequence)]
    struct SigningCertV2 {
        certs: Vec<EssCertIdV2>,
    }

    let req = TsReq::from_der(tsq_der).unwrap();
    let tst_info = TstInfo {
        version: 1,
        policy: ObjectIdentifier::new_unwrap("1.2.3.4.5.6.7"),
        imprint: req.imprint,
        serial: 12345,
        gen_time: GeneralizedTime::from_system_time(gen_time).unwrap(),
        nonce: req.nonce,
    };
    let tst_bytes = tst_info.to_der().unwrap();
    let tst_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
    let sha256_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let rsa_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

    let cert = Certificate::from_der(tsa_cert_der).unwrap();
    let ess = SigningCertV2 {
        certs: vec![EssCertIdV2 {
            cert_hash: OctetString::new(DigestAlgorithm::Sha256.digest(tsa_cert_der)).unwrap(),
        }],
    };
    let signed_attrs = SetOfVec::try_from(vec![
        x509_cert::attr::Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3"),
            values: SetOfVec::try_from(vec![Any::encode_from(&tst_oid).unwrap()]).unwrap(),
        },
        x509_cert::attr::Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"),
            values: SetOfVec::try_from(vec![Any::encode_from(
                &OctetString::new(DigestAlgorithm::Sha256.digest(&tst_bytes)).unwrap(),
            )
            .unwrap()])
            .unwrap(),
        },
        x509_cert::attr::Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47"),
            values: SetOfVec::try_from(vec![Any::encode_from(&ess).unwrap()]).unwrap(),
        },
    ])
    .unwrap();
    let mut ossl = Signer::new(MessageDigest::sha256(), tsa_key).unwrap();
    let sig_val = ossl
        .sign_oneshot_to_vec(&signed_attrs.to_der().unwrap())
        .unwrap();

    let digest_alg = AlgorithmIdentifierOwned {
        oid: sha256_oid,
        parameters: None,
    };
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
        digest_alg: digest_alg.clone(),
        signed_attrs: Some(signed_attrs),
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: rsa_oid,
            parameters: Some(Any::null()),
        },
        signature: OctetString::new(sig_val).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: SetOfVec::try_from(vec![digest_alg]).unwrap(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: tst_oid,
            econtent: Some(Any::encode_from(&OctetString::new(tst_bytes).unwrap()).unwrap()),
        },
        certificates: Some(
            CertificateSet::try_from(vec![CertificateChoices::Certificate(cert)]).unwrap(),
        ),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![si]).unwrap(),
    };
    let token = ContentInfo {
        content_type: ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
        content: Any::encode_from(&sd).unwrap(),
    };
    #[derive(Sequence)]
    struct PkiStatusInfo {
        status: u8,
    }
    #[derive(Sequence)]
    struct TsResp {
        status: PkiStatusInfo,
        token: ContentInfo,
    }
    TsResp {
        status: PkiStatusInfo { status: 0 },
        token,
    }
    .to_der()
    .unwrap()
}

fn make_crl(ca_der: &[u8], ca_key: &PKey<Private>) -> Vec<u8> {
    let ca_cert = Certificate::from_der(ca_der).unwrap();
    let sig_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        parameters: Some(Any::null()),
    };
    let now = SystemTime::now();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: sig_alg.clone(),
        issuer: ca_cert.tbs_certificate.subject,
        this_update: Time::try_from(now - Duration::from_secs(60)).unwrap(),
        next_update: Some(Time::try_from(now + Duration::from_secs(3600)).unwrap()),
        revoked_certificates: None,
        crl_extensions: None,
    };
    let mut s = Signer::new(MessageDigest::sha256(), ca_key).unwrap();
    let sig = s.sign_oneshot_to_vec(&tbs.to_der().unwrap()).unwrap();
    CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: sig_alg,
        signature: der::asn1::BitString::from_bytes(&sig).unwrap(),
    }
    .to_der()
    .unwrap()
}

#[test]
fn cades_extended_signed_properties_ski_and_policy_store() {
    let payload = b"Wave 2 full ETSI EN 319 122-1 signed properties test";
    let policy_doc = b"OFFICIAL-POLICY-DOCUMENT-BYTES-v2";
    let (mut signer, _, _, _) = make_signer("Wave2 Extended Signer", 10, true);
    let (tsa_key, tsa_cert_der) = make_tsa();

    // 1. Pre-signing ContentTimestamp
    let cts_req = build_content_timestamp_request(DigestAlgorithm::Sha256, payload, 42).unwrap();
    let cts_resp = issue_tsr(&cts_req, &tsa_key, &tsa_cert_der, SystemTime::now());
    let cts_token = extract_verified_timestamp_token(&cts_resp, payload, 42).unwrap();

    let policy = SignaturePolicy {
        identifier: "urn:oid:1.2.3.4.5.6.7.8".into(),
        hash: DigestAlgorithm::Sha256.digest(policy_doc),
        hash_algorithm: PolicyDigestAlgorithm::Sha256,
        qualifier: Some("https://example.org/policy.pdf".into()),
        description: None,
    };

    let ext = CadesExtendedOptions {
        production_place: Some(SignatureProductionPlace {
            city: Some("Vigo".into()),
            state_or_province: Some("Galicia".into()),
            postal_code: Some("36201".into()),
            country_name: Some("ES".into()),
        }),
        commitments: vec![
            CommitmentType::proof_of_origin(),
            CommitmentType::proof_of_approval(),
        ],
        content_timestamps: vec![cts_token],
        content_hints: Some(CadesContentHints {
            content_description: Some("Invoice PDF".into()),
            content_type_oid: "1.2.840.113549.1.7.1".into(),
        }),
        content_identifier: Some(b"doc-id-2026-001".to_vec()),
        mime_type: Some("application/pdf".into()),
        certified_attributes_der: vec![vec![0x30, 0x00]], // minimal DER SEQUENCE placeholder
        signed_assertions_der: vec![vec![0x30, 0x00]],
        policy_user_notice: Some(SpUserNotice {
            organization: Some("Firmica Org".into()),
            notice_numbers: vec![1, 2],
            explicit_text: Some("Policy notice text".into()),
        }),
        policy_doc_spec: Some(SpDocSpecification {
            identifier: "1.2.3.4.99".into(),
            description: None,
        }),
        policy_zero_hash: false,
        signing_certificate_digest: Some(DigestAlgorithm::Sha512),
        include_issuer_serial_in_ess_cert_id: true,
        signer_identifier: SignerIdentifierMode::SubjectKeyIdentifier,
    };

    let cms = sign_with_extended_options(
        &mut signer,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha512,
            mode: ContentMode::Attached,
            signing_time: SystemTime::now(),
            policy: Some(policy),
            claimed_roles: vec!["CFO".into()],
        },
        &ext,
    )
    .unwrap();

    // Embed matching SignaturePolicyStore
    let cms_with_store = add_signature_policy_store(
        &cms,
        "1.2.3.4.99",
        &CadesPolicyStoreInput::PolicyDocument(policy_doc.to_vec()),
        None,
    )
    .unwrap();

    // Verify core signature + details
    let Verification::Signatures(checks) = verify(&cms_with_store, None).unwrap() else {
        panic!("expected signatures");
    };
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(checks[0].claimed_roles, vec!["CFO"]);
    assert_eq!(checks[0].production_place, ext.production_place);

    let details = extract_signature_details(&cms_with_store, None).unwrap();
    assert_eq!(details.len(), 1);
    assert_eq!(
        details[0].commitment_type_oids,
        vec![
            "1.2.840.113549.1.9.16.6.1".to_string(),
            "1.2.840.113549.1.9.16.6.5".to_string()
        ]
    );
    assert_eq!(
        details[0].content_hints,
        Some((Some("Invoice PDF".into()), "1.2.840.113549.1.7.1".into()))
    );
    assert_eq!(
        details[0].content_identifier.as_deref(),
        Some(b"doc-id-2026-001".as_slice())
    );
    assert_eq!(details[0].mime_type.as_deref(), Some("application/pdf"));
    assert_eq!(details[0].certified_attributes_count, 1);
    assert_eq!(details[0].signed_assertions_count, 1);
    assert_eq!(
        details[0].policy_user_notice_text.as_deref(),
        Some("Policy notice text")
    );
    assert_eq!(details[0].policy_doc_spec.as_deref(), Some("1.2.3.4.99"));
    assert_eq!(details[0].policy_store_hash_valid, Some(true));
    assert_eq!(details[0].content_timestamps.len(), 1);
    assert_eq!(details[0].content_timestamps[0].status, Integrity::Valid);

    // Tampered policy store document must yield policy_store_hash_valid == Some(false)
    let cms_bad_store = add_signature_policy_store(
        &cms,
        "1.2.3.4.99",
        &CadesPolicyStoreInput::PolicyDocument(b"WRONG-POLICY-DOC".to_vec()),
        None,
    )
    .unwrap();
    let bad_details = extract_signature_details(&cms_bad_store, None).unwrap();
    assert_eq!(bad_details[0].policy_store_hash_valid, Some(false));
}

#[test]
fn cades_detached_cosign_digest_sign_targeted_countersign_multi_sigtst_and_per_signer_ats() {
    let payload = b"Wave 2 detached multi-sig test payload";
    let (mut s1, _, _, _) = make_signer("Signer One", 1, false);
    let (mut s2, _, _, _) = make_signer("Signer Two", 2, false);
    let (mut cs, _, _, _) = make_signer("Countersigner", 3, false);
    let (tsa_key, tsa_cert_der) = make_tsa();

    // 1. Pre-hashed detached signing (DigestDocument workflow)
    let digest = DigestAlgorithm::Sha256.digest(payload);
    let detached1 = sign_detached_digest(
        &mut s1,
        &digest,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Detached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
        &CadesExtendedOptions::default(),
    )
    .unwrap();

    // 2. Detached cosign
    let detached2 = cosign_detached(
        &mut s2,
        &detached1,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha384,
            mode: ContentMode::Detached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
        &CadesExtendedOptions::default(),
    )
    .unwrap();

    // 3. Targeted countersign on signer 0 + timestamp the countersignature!
    let (with_cs, cs_sig_bytes) = countersign_signer(
        &mut cs,
        &detached2,
        0,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Detached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
        &CadesExtendedOptions::default(),
    )
    .unwrap();

    let cs_tsq = build_timestamp_request(DigestAlgorithm::Sha256, &cs_sig_bytes, 100).unwrap();
    let cs_tsr = issue_tsr(&cs_tsq, &tsa_key, &tsa_cert_der, SystemTime::now());
    let cs_tok = extract_verified_timestamp_token(&cs_tsr, &cs_sig_bytes, 100).unwrap();
    let with_cs_ts = add_timestamp_token_for_signature(&with_cs, &cs_sig_bytes, &cs_tok).unwrap();

    // Also add TWO signature timestamps to the last top-level signer
    let last_sig = firmica_cades::latest_signature_value(&with_cs_ts).unwrap();
    let t1_req = build_timestamp_request(DigestAlgorithm::Sha256, &last_sig, 201).unwrap();
    let t1_tok = extract_verified_timestamp_token(
        &issue_tsr(&t1_req, &tsa_key, &tsa_cert_der, SystemTime::now()),
        &last_sig,
        201,
    )
    .unwrap();
    let with_t1 = add_timestamp_token(&with_cs_ts, &t1_tok).unwrap();
    let t2_req = build_timestamp_request(DigestAlgorithm::Sha384, &last_sig, 202).unwrap();
    let t2_tok = extract_verified_timestamp_token(
        &issue_tsr(&t2_req, &tsa_key, &tsa_cert_der, SystemTime::now()),
        &last_sig,
        202,
    )
    .unwrap();
    let with_t2 = add_timestamp_token(&with_t1, &t2_tok).unwrap();

    // Add per-signer archiveTimestampV3 specifically to signer 0
    let ats_in = build_archive_timestamp_v3_input_for_signer(
        &with_t2,
        Some(payload),
        0,
        DigestAlgorithm::Sha256,
    )
    .unwrap();
    let ats_req = build_timestamp_request(DigestAlgorithm::Sha256, &ats_in, 301).unwrap();
    let ats_tok = extract_verified_timestamp_token(
        &issue_tsr(&ats_req, &tsa_key, &tsa_cert_der, SystemTime::now()),
        &ats_in,
        301,
    )
    .unwrap();
    let final_cms = add_archive_timestamp_v3_for_signer(&with_t2, 0, &ats_tok).unwrap();

    let Verification::Signatures(checks) = verify(&final_cms, Some(payload)).unwrap() else {
        panic!("expected signatures");
    };
    assert_eq!(checks.len(), 3); // 2 top-level + 1 countersignature on signer 0
    assert!(checks.iter().all(|c| c.status == Integrity::Valid));
    let cs_check = checks.iter().find(|c| c.is_countersignature).unwrap();
    assert_eq!(
        cs_check.timestamp.as_ref().unwrap().status,
        Integrity::Valid
    );

    let all_ts = extract_all_timestamps(&final_cms, Some(payload)).unwrap();
    assert_eq!(all_ts.len(), 2);
    assert_eq!(all_ts[0].archive_timestamps.len(), 1);
    assert_eq!(all_ts[0].archive_timestamps[0].status, Integrity::Valid);
    assert_eq!(all_ts[1].signature_timestamps.len(), 2);
    assert!(all_ts[1]
        .signature_timestamps
        .iter()
        .all(|t| t.status == Integrity::Valid));

    // Also test countersign_with_signature_values
    let (_, added_sigs) = countersign_with_signature_values(
        &mut cs,
        &detached1,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Detached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
        CountersignTarget::Leafs,
    )
    .unwrap();
    assert_eq!(added_sigs.len(), 1);
}

#[test]
fn cades_legacy_c_x_xl_a_v2_and_external_er_in_place_renewal() {
    let payload = b"Wave 2 legacy CAdES-C/X/XL/A-v2 and embedded ERS renewal";
    let (mut signer, ca_key, _, cert_der) = make_signer("Legacy Signer", 50, false);
    let (tsa_key, tsa_cert_der) = make_tsa();
    let crl_der = make_crl(&cert_der, &ca_key);

    let cms_b = sign(
        &mut signer,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Attached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .unwrap();
    let sig_val = firmica_cades::latest_signature_value(&cms_b).unwrap();
    let t_req = build_timestamp_request(DigestAlgorithm::Sha256, &sig_val, 501).unwrap();
    let t_tok = extract_verified_timestamp_token(
        &issue_tsr(&t_req, &tsa_key, &tsa_cert_der, SystemTime::now()),
        &sig_val,
        501,
    )
    .unwrap();
    let cms_t = add_timestamp_token(&cms_b, &t_tok).unwrap();

    // Opt-in Legacy CAdES-C -> CAdES-X (Type 1) -> CAdES-XL -> CAdES-A v2
    let val_data = CadesValidationData {
        certificates: vec![tsa_cert_der.clone()],
        crls: vec![crl_der.clone()],
        ocsps: Vec::new(),
    };
    let cms_c = add_legacy_cades_c_refs(&cms_t, &val_data, DigestAlgorithm::Sha256).unwrap();
    let x_in = build_legacy_cades_x_timestamp_input(&cms_c, true).unwrap();
    let x_req = build_timestamp_request(DigestAlgorithm::Sha256, &x_in, 502).unwrap();
    let x_tok = extract_verified_timestamp_token(
        &issue_tsr(&x_req, &tsa_key, &tsa_cert_der, SystemTime::now()),
        &x_in,
        502,
    )
    .unwrap();
    let cms_x = add_legacy_cades_x_timestamp(&cms_c, &x_tok, true).unwrap();
    let cms_xl = add_legacy_cades_xl_values(&cms_x, &val_data).unwrap();
    let a2_in = build_legacy_archive_timestamp_v2_input(&cms_xl, None).unwrap();
    let a2_req = build_timestamp_request(DigestAlgorithm::Sha256, &a2_in, 503).unwrap();
    let a2_tok = extract_verified_timestamp_token(
        &issue_tsr(&a2_req, &tsa_key, &tsa_cert_der, SystemTime::now()),
        &a2_in,
        503,
    )
    .unwrap();
    let cms_a2 = add_legacy_archive_timestamp_v2(&cms_xl, None, &a2_tok).unwrap();

    // Verify legacy attributes extracted cleanly into CadesValidationData & CadesSignatureDetails
    let (extracted_data, per_signer_ats) =
        extract_validation_data_per_signer(&cms_a2, None).unwrap();
    assert!(extracted_data.certificates.contains(&tsa_cert_der));
    assert!(extracted_data.crls.contains(&crl_der));
    assert_eq!(per_signer_ats[0].len(), 1);
    assert_eq!(per_signer_ats[0][0].status, Integrity::Valid);

    let details = extract_signature_details(&cms_a2, None).unwrap();
    assert_eq!(details[0].legacy.certificate_refs_count, 1);
    assert_eq!(details[0].legacy.revocation_refs_count, 1);
    assert_eq!(details[0].legacy.cades_x_timestamps.len(), 1);
    assert_eq!(
        details[0].legacy.cades_x_timestamps[0].status,
        Integrity::Valid
    );
    assert_eq!(details[0].legacy.archive_v2_timestamps.len(), 1);
    assert_eq!(
        details[0].legacy.archive_v2_timestamps[0].status,
        Integrity::Valid
    );

    // Embedded ERS: id-aa-er-internal + in-place simple & hash-tree renewal + id-aa-er-external
    let with_er = add_embedded_evidence_record(&cms_t, None, DigestAlgorithm::Sha256, 601, |tsq| {
        Ok::<_, ()>(issue_tsr(tsq, &tsa_key, &tsa_cert_der, SystemTime::now()))
    })
    .unwrap();
    let renewed_ts = renew_embedded_evidence_record_timestamp(&with_er, 602, |tsq| {
        Ok::<_, ()>(issue_tsr(tsq, &tsa_key, &tsa_cert_der, SystemTime::now()))
    })
    .unwrap();
    let renewed_ht = renew_embedded_evidence_record_hash_tree(
        &renewed_ts,
        None,
        DigestAlgorithm::Sha512,
        603,
        |tsq| Ok::<_, ()>(issue_tsr(tsq, &tsa_key, &tsa_cert_der, SystemTime::now())),
    )
    .unwrap();
    let er_checks = verify_embedded_evidence_records(&renewed_ht, None).unwrap();
    assert_eq!(er_checks.len(), 1);
    assert_eq!(er_checks[0].status, Integrity::Valid);
    assert_eq!(er_checks[0].chain_count, 2);
    assert_eq!(er_checks[0].timestamps.len(), 3);

    // id-aa-er-external
    let ext_er = create_evidence_record(&[&cms_t], DigestAlgorithm::Sha256, 604, |tsq| {
        Ok::<_, ()>(issue_tsr(tsq, &tsa_key, &tsa_cert_der, SystemTime::now()))
    })
    .unwrap();
    let with_ext_er = add_external_evidence_record(&cms_t, &ext_er, None).unwrap();
    let ext_checks = verify_embedded_evidence_records(&with_ext_er, None).unwrap();
    assert_eq!(ext_checks.len(), 1);
    assert_eq!(ext_checks[0].status, Integrity::Valid);
}

#[test]
fn cades_interop_ber_indefinite_non_id_data_and_attributeless_signer_info() {
    let payload = b"Wave 2 CMS interop hardening payload";
    let (mut signer, _, _, cert_der) = make_signer("Interop Signer", 77, false);

    // 1. Wrap a valid DER SignedData in BER indefinite-length outer SEQUENCE
    let der_cms = sign(
        &mut signer,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Attached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .unwrap();
    let outer = Any::from_der(&der_cms).unwrap();
    let mut ber_cms = Vec::new();
    ber_cms.push(0x30);
    ber_cms.push(0x80); // indefinite length!
    ber_cms.extend_from_slice(outer.value());
    ber_cms.extend_from_slice(&[0x00, 0x00]); // EOC
    let Verification::Signatures(ber_checks) = verify(&ber_cms, None).unwrap() else {
        panic!("expected BER signatures");
    };
    assert_eq!(ber_checks[0].status, Integrity::Valid);

    // 2. Legacy RFC 5652 §5.4 SignerInfo WITHOUT signedAttrs & non-id-data eContentType!
    let custom_ct = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.99");
    let cert = Certificate::from_der(&cert_der).unwrap();
    let raw_sig = signer
        .sign(
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SigningInput::Message(payload),
        )
        .unwrap();
    let digest_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
        parameters: None,
    };
    let si = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: cert.tbs_certificate.issuer.clone(),
            serial_number: cert.tbs_certificate.serial_number.clone(),
        }),
        digest_alg: digest_alg.clone(),
        signed_attrs: None,
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
            parameters: Some(Any::null()),
        },
        signature: OctetString::new(raw_sig.value).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: SetOfVec::try_from(vec![digest_alg]).unwrap(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: custom_ct,
            econtent: Some(Any::encode_from(&OctetString::new(payload).unwrap()).unwrap()),
        },
        certificates: Some(
            CertificateSet::try_from(vec![CertificateChoices::Certificate(cert)]).unwrap(),
        ),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![si]).unwrap(),
    };
    let custom_cms = ContentInfo {
        content_type: ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2"),
        content: Any::encode_from(&sd).unwrap(),
    }
    .to_der()
    .unwrap();
    let Verification::Signatures(legacy_checks) = verify(&custom_cms, None).unwrap() else {
        panic!("expected attribute-less CMS signatures");
    };
    assert_eq!(legacy_checks.len(), 1);
    assert_eq!(legacy_checks[0].status, Integrity::Valid);

    // Silence unused imports if any
    let _ = (BasicConstraints::new(), UintRef::new(&[1]).unwrap());
}
