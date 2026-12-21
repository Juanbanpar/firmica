use base64::Engine;
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    signed_data::{
        CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};
use der::{
    asn1::{GeneralizedTime, ObjectIdentifier, OctetString, SetOfVec, Uint},
    Any, Decode, Encode, Sequence,
};
use firmica_cades::ers as cades_ers;
use firmica_jades::{
    add_any_validation_data, add_archive_timestamp, add_archive_timestamp_detached,
    add_archive_timestamp_for_signature, add_signature_policy_store, add_signature_timestamp,
    add_signature_timestamp_for_signature, add_validation_data, add_validation_data_for_signature,
    all_data_objects_timestamp_input, archive_timestamp_input, archive_timestamp_input_detached,
    archive_timestamp_input_for_signature, cosign_detached_general_json, cosign_general_json,
    countersign_json, countersign_signature_at, ers, extract_signature_details,
    extract_validation_data_detached, inspect_ltv, inspect_ltv_detached, jcs, legacy,
    sign_attached_unencoded_json, sign_detached_rfc7515, sign_detached_uri,
    sign_detached_uri_hash_with_options, sign_json, sign_with_extended_options, verify,
    verify_detached_payload, verify_detached_uri, verify_detached_uri_hash,
    verify_with_certificates, JadesDetachedDocument, JadesDetachedInput, JadesExtendedOptions,
    JadesOptions, JadesPolicyStoreInput, JadesSerializationKind, JadesSignerAttributes,
    JadesValidationData,
};
use firmica_signing::{
    format::{
        CommitmentType, PolicyDigestAlgorithm, SignaturePolicy, SignatureProductionPlace,
        SpDocSpecification, SpUserNotice,
    },
    software_key::SoftwareKey,
    verification::Integrity,
    CertificateIdentity, DigestAlgorithm, SignatureAlgorithm,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{X509Name, X509},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::{attr::Attribute, spki::AlgorithmIdentifierOwned, Certificate};

fn make_ec_key(cn: &str, serial: u32) -> (SoftwareKey, Vec<u8>) {
    let ec = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    cert.set_serial_number(&sn).unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&pkey).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    cert.sign(&pkey, MessageDigest::sha256()).unwrap();
    let der = cert.build().to_der().unwrap();
    let key = SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: der.clone(),
            additional_certificates: vec![],
        },
    )
    .unwrap();
    (key, der)
}

struct MockTsa {
    key: PKey<Private>,
    cert_der: Vec<u8>,
}

impl MockTsa {
    fn new() -> Self {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Wave4 Mock TSA")
            .unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        let sn = Asn1Integer::from_bn(&BigNum::from_u32(999).unwrap()).unwrap();
        cert.set_serial_number(&sn).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let eku_ext = openssl::x509::extension::ExtendedKeyUsage::new()
            .critical()
            .time_stamping()
            .build()
            .unwrap();
        cert.append_extension(eku_ext).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        Self {
            key,
            cert_der: cert.build().to_der().unwrap(),
        }
    }

    fn token_for_data(&self, data: &[u8]) -> Vec<u8> {
        self.token_for_digest(
            DigestAlgorithm::Sha256,
            &DigestAlgorithm::Sha256.digest(data),
            None,
        )
    }

    fn token_for_digest(
        &self,
        alg: DigestAlgorithm,
        digest_bytes: &[u8],
        nonce: Option<u64>,
    ) -> Vec<u8> {
        #[derive(Sequence)]
        struct MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned,
            hashed_message: OctetString,
        }
        #[derive(Sequence)]
        struct TstInfo {
            version: u8,
            policy: ObjectIdentifier,
            message_imprint: MessageImprint,
            serial_number: Uint,
            gen_time: GeneralizedTime,
            nonce: Option<Uint>,
        }
        let alg_oid = match alg {
            DigestAlgorithm::Sha256 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            DigestAlgorithm::Sha384 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2"),
            DigestAlgorithm::Sha512 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3"),
            _ => panic!("unsupported mock TSA digest"),
        };
        let hash_alg = AlgorithmIdentifierOwned {
            oid: alg_oid,
            parameters: Some(Any::null()),
        };
        let tst_info = TstInfo {
            version: 1,
            policy: ObjectIdentifier::new_unwrap("1.2.3.4.5.6"),
            message_imprint: MessageImprint {
                hash_algorithm: hash_alg,
                hashed_message: OctetString::new(digest_bytes.to_vec()).unwrap(),
            },
            serial_number: Uint::new(&[1, 2, 3]).unwrap(),
            gen_time: GeneralizedTime::from_system_time(fixed_time()).unwrap(),
            nonce: nonce.map(|n| Uint::new(&n.to_be_bytes()).unwrap()),
        };
        let tst_info_der = tst_info.to_der().unwrap();
        let tst_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
        let sha256_alg = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            parameters: Some(Any::null()),
        };
        let tsa_cert = Certificate::from_der(&self.cert_der).unwrap();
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
                cert_hash: OctetString::new(DigestAlgorithm::Sha256.digest(&self.cert_der))
                    .unwrap(),
            }],
        };
        let sc_attr = Attribute {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47"),
            values: SetOfVec::try_from(vec![Any::encode_from(&sc_v2).unwrap()]).unwrap(),
        };
        let signed_attrs =
            cms::signed_data::SignedAttributes::try_from(vec![ct_attr, md_attr, sc_attr]).unwrap();
        let mut ossl = openssl::sign::Signer::new(MessageDigest::sha256(), &self.key).unwrap();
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
    }

    fn exchange_tsq(&self, tsq_der: &[u8]) -> Result<Vec<u8>, ()> {
        #[derive(Sequence)]
        struct MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned,
            hashed_message: OctetString,
        }
        #[derive(Sequence)]
        struct TimeStampReq {
            version: u8,
            message_imprint: MessageImprint,
            req_policy: Option<ObjectIdentifier>,
            nonce: Option<Uint>,
            cert_req: Option<bool>,
        }
        #[derive(Sequence)]
        struct PkiStatusInfo {
            status: u8,
        }
        #[derive(Sequence)]
        struct TimeStampResp {
            status: PkiStatusInfo,
            time_stamp_token: Any,
        }
        let req = TimeStampReq::from_der(tsq_der).map_err(|_| ())?;
        let alg = match req.message_imprint.hash_algorithm.oid.to_string().as_str() {
            "2.16.840.1.101.3.4.2.1" => DigestAlgorithm::Sha256,
            "2.16.840.1.101.3.4.2.2" => DigestAlgorithm::Sha384,
            "2.16.840.1.101.3.4.2.3" => DigestAlgorithm::Sha512,
            _ => return Err(()),
        };
        let nonce_val = req.nonce.map(|n| {
            let mut buf = [0u8; 8];
            let bytes = n.as_bytes();
            buf[8 - bytes.len()..].copy_from_slice(bytes);
            u64::from_be_bytes(buf)
        });
        let tst_der = self.token_for_digest(
            alg,
            req.message_imprint.hashed_message.as_bytes(),
            nonce_val,
        );
        let resp = TimeStampResp {
            status: PkiStatusInfo { status: 0 },
            time_stamp_token: Any::from_der(&tst_der).unwrap(),
        };
        Ok(resp.to_der().unwrap())
    }
}

fn fixed_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_760_000_000)
}

#[test]
fn detached_modes_object_id_by_uri_uri_hash_b64_false_rfc7515_and_attached_unencoded() {
    let (mut key1, _) = make_ec_key("Wave4 Detached 1", 201);
    let (mut key2, _) = make_ec_key("Wave4 Detached 2", 202);
    let tsa = MockTsa::new();

    let docs = [
        JadesDetachedDocument {
            uri: "doc-a.bin",
            bytes: b"alpha-bytes-01",
            content_type: Some("application/octet-stream"),
        },
        JadesDetachedDocument {
            uri: "doc-b.txt",
            bytes: b"beta-text-02",
            content_type: Some("text/plain"),
        },
    ];
    let tampered = [
        JadesDetachedDocument {
            uri: "doc-a.bin",
            bytes: b"alpha-TAMPERED",
            content_type: Some("application/octet-stream"),
        },
        docs[1],
    ];

    // 1. ObjectIdByURI (b64=true and b64=false across Flattened & Compact)
    for b64 in [true, false] {
        for ser in [
            JadesSerializationKind::FlattenedJson,
            JadesSerializationKind::Compact,
        ] {
            let sig = sign_detached_uri(
                &mut key1,
                &docs,
                SignatureAlgorithm::EcdsaP256Sha256,
                &JadesOptions::default(),
                &JadesExtendedOptions::default(),
                fixed_time(),
                b64,
                ser,
            )
            .unwrap();
            assert_eq!(
                verify_detached_uri(sig.as_bytes(), &docs).unwrap()[0].status,
                Integrity::Valid
            );
            assert_eq!(
                verify_detached_uri(sig.as_bytes(), &tampered).unwrap()[0].status,
                Integrity::Invalid
            );
        }
    }

    // 2. ObjectIdByURIHash with b64=false (Compact + General JSON + detached cosign + detached arcTst)
    let uh_compact = sign_detached_uri_hash_with_options(
        &mut key1,
        &docs,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        &JadesExtendedOptions::default(),
        fixed_time(),
        false,
        JadesSerializationKind::Compact,
    )
    .unwrap();
    assert!(uh_compact.contains(".."));
    assert_eq!(
        verify_detached_uri_hash(uh_compact.as_bytes(), &docs).unwrap()[0].status,
        Integrity::Valid
    );

    let uh_general = sign_detached_uri_hash_with_options(
        &mut key1,
        &docs,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        &JadesExtendedOptions::default(),
        fixed_time(),
        false,
        JadesSerializationKind::GeneralJson,
    )
    .unwrap();
    let uh_cosigned = cosign_detached_general_json(
        &uh_general,
        JadesDetachedInput::ObjectIdByUriHash {
            documents: &docs,
            b64_encode: false,
        },
        &mut key2,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        &JadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let uh_checks = verify_detached_uri_hash(uh_cosigned.as_bytes(), &docs).unwrap();
    assert_eq!(uh_checks.len(), 2);
    assert!(uh_checks.iter().all(|c| c.status == Integrity::Valid));

    // Detached ObjectIdByURI arcTst LTA round-trip
    let uri_flat = sign_detached_uri(
        &mut key1,
        &docs,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        &JadesExtendedOptions::default(),
        fixed_time(),
        true,
        JadesSerializationKind::FlattenedJson,
    )
    .unwrap();
    let det_in = JadesDetachedInput::ObjectIdByUri {
        documents: &docs,
        b64_encode: true,
    };
    let arc_in = archive_timestamp_input_detached(uri_flat.as_bytes(), None, Some(det_in)).unwrap();
    let arc_tst = tsa.token_for_data(&arc_in);
    let uri_lta =
        add_archive_timestamp_detached(uri_flat.as_bytes(), None, Some(det_in), &arc_tst).unwrap();
    let summary = inspect_ltv_detached(&uri_lta, Some(det_in)).unwrap();
    assert_eq!(summary.archive_timestamps.len(), 1);
    assert_eq!(summary.archive_timestamps[0].status, Integrity::Valid);
    let (_, extracted_ats) = extract_validation_data_detached(&uri_lta, Some(det_in)).unwrap();
    assert_eq!(extracted_ats[0].status, Integrity::Valid);

    // 3. RFC 7515 Appendix F detached JWS (no sigD), b64=true & b64=false
    let raw_payload = b"detached-rfc7515-payload";
    for b64 in [true, false] {
        let det = sign_detached_rfc7515(
            &mut key1,
            raw_payload,
            SignatureAlgorithm::EcdsaP256Sha256,
            &JadesOptions::default(),
            &JadesExtendedOptions::default(),
            fixed_time(),
            b64,
            JadesSerializationKind::Compact,
        )
        .unwrap();
        assert_eq!(
            verify_detached_payload(det.as_bytes(), raw_payload).unwrap()[0].status,
            Integrity::Valid
        );
        assert_eq!(
            verify_detached_payload(det.as_bytes(), b"wrong").unwrap()[0].status,
            Integrity::Invalid
        );
    }

    // 4. Attached b64:false unencoded JSON
    let attached_raw = sign_attached_unencoded_json(
        &mut key1,
        r#"{"plain":"unencoded"}"#,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        &JadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    assert!(attached_raw.contains(r#""payload":"{\"plain\":\"unencoded\"}""#));
    assert_eq!(
        verify(attached_raw.as_bytes()).unwrap()[0].status,
        Integrity::Valid
    );
}

#[test]
fn extended_headers_external_cert_lookup_policy_store_multi_lta_and_countersign_jcs() {
    let (mut key1, cert1) = make_ec_key("Wave4 Ext 1", 203);
    let (mut key2, cert2) = make_ec_key("Wave4 Ext 2", 204);
    let tsa = MockTsa::new();

    let payload = b"extended jades document";
    let policy_doc = b"JAdES Signature Policy Document";
    let policy_hash = DigestAlgorithm::Sha256.digest(policy_doc);

    let ado_in = all_data_objects_timestamp_input(payload, true);
    let ado_tst = tsa.token_for_data(&ado_in);

    let opts = JadesOptions {
        content_type: Some("text/plain".into()),
        policy: Some(SignaturePolicy {
            identifier: "urn:oid:2.16.724.1.3.1.1.2.1.9".into(),
            hash_algorithm: PolicyDigestAlgorithm::Sha256,
            hash: policy_hash,
            qualifier: Some("https://example.invalid/jades-policy.pdf".into()),
            description: None,
        }),
        production_place: Some(SignatureProductionPlace {
            city: Some("A Coruna".into()),
            state_or_province: Some("Galicia".into()),
            postal_code: Some("15001".into()),
            country_name: Some("ES".into()),
        }),
    };
    let ext = JadesExtendedOptions {
        typ: Some("jose+json".into()),
        kid: Some("signer-key-1".into()),
        x5t_o_digest: Some(DigestAlgorithm::Sha384),
        sig_x5ts_digest: Some(DigestAlgorithm::Sha256),
        omit_x5c: true,
        street_address: Some("Rua Real 10".into()),
        post_office_box_number: Some("PO-42".into()),
        commitments: vec![CommitmentType::proof_of_approval()],
        signer_attributes: Some(JadesSignerAttributes {
            claimed: vec!["Approver".into()],
            certified_der: vec![vec![0x30, 0x03, 0x02, 0x01, 0x01]],
            signed_assertions: vec![b"assertion-token".to_vec()],
        }),
        all_data_objects_timestamps: vec![ado_tst],
        policy_doc_spec: Some(SpDocSpecification {
            identifier: "urn:oid:1.2.3.4.5".into(),
            description: Some("JAdES Spec".into()),
        }),
        policy_user_notice: Some(SpUserNotice {
            organization: Some("Firmica".into()),
            notice_numbers: vec![7],
            explicit_text: Some("Approved under policy".into()),
        }),
    };

    // Omitting x5c requires external cert lookup (verify without certs -> Unsupported; with certs -> Valid!)
    let jades = sign_with_extended_options(
        &mut key1,
        payload,
        SignatureAlgorithm::EcdsaP256Sha256,
        &opts,
        &ext,
        fixed_time(),
        JadesSerializationKind::FlattenedJson,
    )
    .unwrap();
    assert_eq!(
        verify(jades.as_bytes()).unwrap()[0].status,
        Integrity::Unsupported
    );
    let checks = verify_with_certificates(jades.as_bytes(), &[cert1.as_slice()]).unwrap();
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(checks[0].claimed_roles, vec!["Approver".to_owned()]);

    // Add SignaturePolicyStore (matching + tampered)
    let with_store = add_signature_policy_store(
        jades.as_bytes(),
        None,
        "urn:oid:1.2.3.4.5",
        &JadesPolicyStoreInput::PolicyDocument(policy_doc.to_vec()),
    )
    .unwrap();
    let with_bad_store = add_signature_policy_store(
        jades.as_bytes(),
        None,
        "urn:oid:1.2.3.4.5",
        &JadesPolicyStoreInput::PolicyDocument(b"TAMPERED".to_vec()),
    )
    .unwrap();

    // Add TWO sigTst tokens + LT + LTA1 + 2nd LT (auto tstVD!) + explicit anyValData + LTA2
    let root_val: serde_json::Value = serde_json::from_slice(&with_store).unwrap();
    let sig_b64 = root_val["signature"].as_str().unwrap();
    let tst1 = tsa.token_for_data(sig_b64.as_bytes());
    let tst2 = tsa.token_for_data(sig_b64.as_bytes());
    let with_t1 =
        add_signature_timestamp(std::str::from_utf8(&with_store).unwrap(), &tst1).unwrap();
    let with_t2 = add_signature_timestamp(&with_t1, &tst2).unwrap();

    let lt1 = add_validation_data(
        with_t2.as_bytes(),
        &JadesValidationData {
            certificates: vec![cert1.clone()],
            crls: vec![vec![0x30, 0x03, 0x02, 0x01, 0x01]],
            ocsps: vec![],
        },
    )
    .unwrap();
    let ats1_in = archive_timestamp_input(&lt1).unwrap();
    let lta1 = add_archive_timestamp(&lt1, &tsa.token_for_data(&ats1_in)).unwrap();

    // 2nd add_validation_data MUST auto-wrap in `tstVD`!
    let lt2 = add_validation_data(
        &lta1,
        &JadesValidationData {
            certificates: vec![cert2.clone()],
            crls: vec![],
            ocsps: vec![vec![0x30, 0x03, 0x02, 0x01, 0x02]],
        },
    )
    .unwrap();
    let lt2_val: serde_json::Value = serde_json::from_slice(&lt2).unwrap();
    let etsi_u = lt2_val["header"]["etsiU"].as_array().unwrap();
    let decoded_entries: Vec<String> = etsi_u
        .iter()
        .map(|v| {
            String::from_utf8(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(v.as_str().unwrap())
                    .unwrap(),
            )
            .unwrap()
        })
        .collect();
    assert!(decoded_entries.iter().any(|s| s.contains("\"tstVD\"")));

    let with_any = add_any_validation_data(
        &lt2,
        None,
        &JadesValidationData {
            certificates: vec![],
            crls: vec![vec![0x30, 0x03, 0x02, 0x01, 0x03]],
            ocsps: vec![],
        },
    )
    .unwrap();
    let ats2_in = archive_timestamp_input(&with_any).unwrap();
    let lta2 = add_archive_timestamp(&with_any, &tsa.token_for_data(&ats2_in)).unwrap();

    let summary = inspect_ltv(&lta2).unwrap();
    assert_eq!(summary.certificate_value_count, 2);
    assert_eq!(summary.crl_value_count, 2);
    assert_eq!(summary.ocsp_value_count, 1);
    assert_eq!(summary.archive_timestamps.len(), 2);
    assert!(summary
        .archive_timestamps
        .iter()
        .all(|t| t.status == Integrity::Valid));

    let details = extract_signature_details(&lta2).unwrap();
    let d0 = &details[0];
    assert_eq!(d0.typ.as_deref(), Some("jose+json"));
    assert_eq!(d0.kid.as_deref(), Some("signer-key-1"));
    assert_eq!(d0.street_address.as_deref(), Some("Rua Real 10"));
    assert_eq!(d0.post_office_box_number.as_deref(), Some("PO-42"));
    assert_eq!(d0.claimed_roles, vec!["Approver".to_owned()]);
    assert_eq!(d0.certified_attributes_count, 1);
    assert_eq!(d0.signed_assertions_count, 1);
    assert_eq!(d0.policy_doc_spec.as_deref(), Some("urn:oid:1.2.3.4.5"));
    assert_eq!(
        d0.policy_user_notice_text.as_deref(),
        Some("Approved under policy")
    );
    assert_eq!(d0.policy_store_hash_valid, Some(true));
    assert_eq!(d0.signature_timestamps.len(), 2);
    assert_eq!(d0.all_data_objects_timestamps.len(), 1);
    assert_eq!(d0.all_data_objects_timestamps[0].status, Integrity::Valid);

    assert_eq!(
        extract_signature_details(&with_bad_store).unwrap()[0].policy_store_hash_valid,
        Some(false)
    );

    // cSig counter-signature (clear JSON) + clear-JSON JCS `arcTst` verification!
    let base_sig = sign_json(
        &mut key1,
        b"countersign target",
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let cs_b64 = countersign_json(
        &base_sig,
        &mut key2,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let cs_checks = verify(cs_b64.as_bytes()).unwrap();
    assert_eq!(cs_checks.len(), 2);
    assert!(!cs_checks[0].is_countersignature);
    assert!(cs_checks[1].is_countersignature);
    assert!(cs_checks.iter().all(|c| c.status == Integrity::Valid));

    // Clear JSON cSig + clear-JSON JCS `arcTst`!
    let cs_clear = countersign_signature_at(
        &base_sig,
        None,
        &mut key2,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        &JadesExtendedOptions::default(),
        fixed_time(),
        true,
    )
    .unwrap();
    assert!(cs_clear.contains("\"cSig\""));
    let clear_arc_in = archive_timestamp_input(cs_clear.as_bytes()).unwrap();
    let clear_lta =
        add_archive_timestamp(cs_clear.as_bytes(), &tsa.token_for_data(&clear_arc_in)).unwrap();
    let clear_summary = inspect_ltv(&clear_lta).unwrap();
    assert_eq!(clear_summary.archive_timestamps.len(), 1);
    assert_eq!(clear_summary.archive_timestamps[0].status, Integrity::Valid);
    assert!(verify(&clear_lta)
        .unwrap()
        .iter()
        .all(|c| c.status == Integrity::Valid));
}

#[test]
fn general_json_per_signature_ltv_legacy_c_x_and_embedded_ers_renewal() {
    let (mut key1, cert1) = make_ec_key("Wave4 Multi 1", 205);
    let (mut key2, cert2) = make_ec_key("Wave4 Multi 2", 206);
    let tsa = MockTsa::new();

    // 1. General JSON with 2 signatures, targeting sig index 0 for B-T/B-LT/B-LTA!
    let s1 = sign_json(
        &mut key1,
        b"shared payload",
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let gen = cosign_general_json(
        &s1,
        &mut key2,
        SignatureAlgorithm::EcdsaP256Sha256,
        &JadesOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let gen_val: serde_json::Value = serde_json::from_str(&gen).unwrap();
    let sig0_b64 = gen_val["signatures"][0]["signature"].as_str().unwrap();
    let gen_t0 = add_signature_timestamp_for_signature(
        &gen,
        Some(0),
        &tsa.token_for_data(sig0_b64.as_bytes()),
    )
    .unwrap();
    let gen_lt0 = add_validation_data_for_signature(
        gen_t0.as_bytes(),
        Some(0),
        &JadesValidationData {
            certificates: vec![cert1.clone()],
            crls: vec![],
            ocsps: vec![],
        },
    )
    .unwrap();
    let ats0_in = archive_timestamp_input_for_signature(&gen_lt0, Some(0)).unwrap();
    let gen_lta0 =
        add_archive_timestamp_for_signature(&gen_lt0, Some(0), &tsa.token_for_data(&ats0_in))
            .unwrap();
    assert_eq!(inspect_ltv(&gen_lta0).unwrap().archive_timestamps.len(), 1);
    assert_eq!(verify(&gen_lta0).unwrap().len(), 2);

    // 2. Opt-in legacy JAdES-C (`xRefs`/`rRefs`) & JAdES-X (`sigRTst`/`rfsTst`)
    let legacy_c = legacy::add_legacy_jades_c_refs(
        s1.as_bytes(),
        None,
        &JadesValidationData {
            certificates: vec![cert1, cert2],
            crls: vec![b"CRL1".to_vec()],
            ocsps: vec![b"OCSP1".to_vec()],
        },
        DigestAlgorithm::Sha256,
    )
    .unwrap();
    let x1_in = legacy::legacy_jades_x_timestamp_input(&legacy_c, None, true).unwrap();
    let legacy_x1 =
        legacy::add_legacy_jades_x_timestamp(&legacy_c, None, &tsa.token_for_data(&x1_in), true)
            .unwrap();
    let x2_in = legacy::legacy_jades_x_timestamp_input(&legacy_x1, None, false).unwrap();
    let legacy_x2 =
        legacy::add_legacy_jades_x_timestamp(&legacy_x1, None, &tsa.token_for_data(&x2_in), false)
            .unwrap();
    let leg_details = extract_signature_details(&legacy_x2).unwrap();
    assert_eq!(leg_details[0].legacy.x_refs_count, 2);
    assert_eq!(leg_details[0].legacy.r_refs_count, 2);
    assert_eq!(leg_details[0].legacy.x_timestamps.len(), 2);
    assert!(leg_details[0]
        .legacy
        .x_timestamps
        .iter()
        .all(|t| t.status == Integrity::Valid));

    // 3. Embedded ASN.1 ERS + in-place timestamp renewal + in-place hash-tree renewal (SHA-384)
    let group_digest =
        ers::jades_sealing_evidence_record_digest(s1.as_bytes(), None, DigestAlgorithm::Sha256)
            .unwrap();
    let init_er = cades_ers::create_evidence_record_from_digests(
        &[group_digest],
        DigestAlgorithm::Sha256,
        1001,
        |tsq| tsa.exchange_tsq(tsq),
    )
    .unwrap();
    let with_er = ers::embed_asn1_evidence_record(s1.as_bytes(), None, &init_er).unwrap();
    let renewed_ts =
        ers::renew_embedded_asn1_evidence_record_timestamp(&with_er, None, 1002, |tsq| {
            tsa.exchange_tsq(tsq)
        })
        .unwrap();
    let renewed_ht = ers::renew_embedded_asn1_evidence_record_hash_tree(
        &renewed_ts,
        None,
        DigestAlgorithm::Sha384,
        1003,
        |tsq| tsa.exchange_tsq(tsq),
    )
    .unwrap();

    let extracted = ers::extract_embedded_evidence_records(&renewed_ht).unwrap();
    assert_eq!(extracted.len(), 1);
    match &extracted[0] {
        ers::EmbeddedJadesEvidenceRecord::Asn1 { check, .. } => {
            assert_eq!(check.status, Integrity::Valid);
            assert_eq!(check.chain_count, 2);
            assert_eq!(check.timestamps.len(), 3);
        }
        _ => panic!("expected ASN.1 embedded ERS"),
    }

    // 4. JCS RFC 8785 canonicalization check
    let val: serde_json::Value = serde_json::json!({ "b": 2, "a": { "d": true, "c": "hi\n" } });
    assert_eq!(
        jcs::jcs_canonicalize(&val).unwrap(),
        r#"{"a":{"c":"hi\n","d":true},"b":2}"#
    );
}
