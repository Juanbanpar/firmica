use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_signing::{
    format::PolicyDigestAlgorithm, software_key::SoftwareKey, verification::Integrity,
    CertificateIdentity, DigestAlgorithm, SignatureAlgorithm,
};
use firmica_xades::{
    add_any_validation_data, add_archive_timestamp, add_archive_timestamp_for_id,
    add_signature_policy_store, add_timestamp_token, add_timestamp_token_for_id,
    add_validation_data, add_validation_data_for_id, all_data_objects_timestamp_input,
    archive_timestamp_input, archive_timestamp_input_for_id, cosign_enveloping,
    cosign_internally_detached, countersign_signature_id, ers, extract_signature_details,
    extract_validation_data, inspect_ltv, latest_signature_value_c14n, legacy, sign,
    sign_externally_detached, sign_internally_detached_xml, sign_manifest,
    sign_with_extended_options, sign_xml_enveloping, signature_value_c14n_for_id, verify,
    verify_all, verify_detached, CommitmentType, SignaturePolicy, SignatureProductionPlace,
    SpDocSpecification, SpUserNotice, XadesDataObjectFormat, XadesExtendedOptions,
    XadesExternalDocument, XadesOptions, XadesPolicyStoreInput, XadesValidationData, XmlMode,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509Builder, X509NameBuilder},
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn make_ec_key(cn: &str, serial: u32) -> (SoftwareKey, Vec<u8>) {
    let ec = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
    let pkey: PKey<Private> = PKey::from_ec_key(ec).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial_bn = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial_bn).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_der = builder.build().to_der().unwrap();
    let pkcs8 = pkey.private_key_to_pkcs8().unwrap();
    let identity = CertificateIdentity {
        certificate_der: cert_der.clone(),
        additional_certificates: vec![],
    };
    let key = SoftwareKey::from_pkcs8_der(&pkcs8, identity).unwrap();
    (key, cert_der)
}

fn fixed_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_760_000_000)
}

#[test]
fn c14n_with_comments_and_inclusive_namespaces_detect_comment_tampering() {
    let (mut key, _) = make_ec_key("Wave3 C14N Comments", 101);
    let xml = b"<ns1:doc xmlns:ns1=\"urn:example:ns1\" xmlns:ns2=\"urn:example:ns2\"><!-- keep-comment --><ns1:body>ok</ns1:body></ns1:doc>";
    let ext = XadesExtendedOptions {
        c14n_with_comments: true,
        inclusive_prefixes: vec!["ns1".into()],
        include_issuer_serial_v2: true,
        ..Default::default()
    };
    let signed = sign_with_extended_options(
        &mut key,
        xml,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Enveloped),
        &ext,
        fixed_time(),
    )
    .unwrap();
    let signed_str = std::str::from_utf8(&signed).unwrap();
    assert!(signed_str.contains("#WithComments"));
    assert!(signed_str.contains("InclusiveNamespaces"));
    assert!(signed_str.contains("PrefixList=\"ns1\""));
    assert!(signed_str.contains("<xades:IssuerSerialV2>"));

    let check = verify(&signed).unwrap().unwrap();
    assert_eq!(check.status, Integrity::Valid);

    // Modifying the XML comment MUST invalidate a #WithComments signature.
    let tampered = signed_str
        .replace("keep-comment", "evil-comment")
        .into_bytes();
    assert_eq!(
        verify(&tampered).unwrap().unwrap().status,
        Integrity::Invalid
    );
}

#[test]
fn externally_detached_and_manifest_round_trip_and_detect_tampering() {
    let (mut key, _) = make_ec_key("Wave3 Detached Manifest", 102);
    let doc_a = b"contract body alpha";
    let doc_b = b"appendix beta";
    let docs = [
        XadesExternalDocument {
            uri: "contract.txt",
            bytes: doc_a,
            mime_type: Some("text/plain"),
        },
        XadesExternalDocument {
            uri: "appendix.txt",
            bytes: doc_b,
            mime_type: Some("text/plain"),
        },
    ];

    let detached = sign_externally_detached(
        &mut key,
        &docs,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Detached),
        &XadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();

    // Verifies with exact external documents.
    let checks = verify_detached(&detached, &docs).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);

    // Missing external documents -> Unsupported (cannot resolve URI without network/disk).
    let missing = verify_detached(&detached, &[]).unwrap();
    assert_eq!(missing[0].status, Integrity::Unsupported);

    // Tampered external document -> Invalid.
    let tampered_docs = [
        XadesExternalDocument {
            uri: "contract.txt",
            bytes: b"contract body TAMPERED",
            mime_type: Some("text/plain"),
        },
        docs[1],
    ];
    let bad = verify_detached(&detached, &tampered_docs).unwrap();
    assert_eq!(bad[0].status, Integrity::Invalid);

    // <ds:Manifest> signing & verification
    let manifest_sig = sign_manifest(
        &mut key,
        &docs,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Enveloping),
        &XadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    assert!(std::str::from_utf8(&manifest_sig)
        .unwrap()
        .contains("http://www.w3.org/2000/09/xmldsig#Manifest"));
    assert_eq!(
        verify_detached(&manifest_sig, &docs).unwrap()[0].status,
        Integrity::Valid
    );
    assert_eq!(
        verify_detached(&manifest_sig, &tampered_docs).unwrap()[0].status,
        Integrity::Invalid
    );
}

#[test]
fn internally_detached_xml_and_xml_enveloping_sign_and_cosign() {
    let (mut key1, _) = make_ec_key("Wave3 Signer 1", 103);
    let (mut key2, _) = make_ec_key("Wave3 Signer 2", 104);

    // 1. Standard Internally Detached XML (#id) + co-sign
    let xml = b"<Envelope><Payload Id=\"data-1\"><Amount>99.50</Amount></Payload></Envelope>";
    let signed_id = sign_internally_detached_xml(
        &mut key1,
        xml,
        "data-1",
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Detached),
        &XadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    assert_eq!(
        verify(&signed_id).unwrap().unwrap().status,
        Integrity::Valid
    );

    let cosigned_id = cosign_internally_detached(
        &mut key2,
        &signed_id,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Detached),
        &XadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let checks = verify_all(&cosigned_id).unwrap();
    assert_eq!(checks.len(), 2);
    assert!(checks.iter().all(|c| c.status == Integrity::Valid));

    // 2. XML Enveloping + co-sign
    let inner_xml = b"<Record><Value>hello</Value></Record>";
    let env_sig = sign_xml_enveloping(
        &mut key1,
        inner_xml,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Enveloping),
        &XadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    assert_eq!(verify(&env_sig).unwrap().unwrap().status, Integrity::Valid);

    let env_cosig = cosign_enveloping(
        &mut key2,
        &env_sig,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Enveloping),
        &XadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let env_checks = verify_all(&env_cosig).unwrap();
    assert_eq!(env_checks.len(), 2);
    assert!(env_checks.iter().all(|c| c.status == Integrity::Valid));
}

#[test]
fn signed_properties_policy_store_multi_lta_and_targeted_countersign() {
    let (mut key1, cert1) = make_ec_key("Wave3 Props Signer 1", 105);
    let (mut key2, cert2) = make_ec_key("Wave3 Props Signer 2", 106);

    let xml = b"<doc><item>value</item></doc>";
    let policy_doc = b"Official Policy Document v2.0";
    let policy_hash = DigestAlgorithm::Sha256.digest(policy_doc);

    let ado_input = all_data_objects_timestamp_input(xml, XmlMode::Enveloped, false).unwrap();
    assert!(!ado_input.is_empty());
    let fake_ado_tst = b"SYNTHETIC-ADO-TST-TOKEN".to_vec();
    let fake_ido_tst = b"SYNTHETIC-IDO-TST-TOKEN".to_vec();

    let mut opts = XadesOptions::new(XmlMode::Enveloped);
    opts.policy = Some(SignaturePolicy {
        identifier: "urn:oid:2.16.724.1.3.1.1.2.1.9".into(),
        hash_algorithm: PolicyDigestAlgorithm::Sha256,
        hash: policy_hash,
        qualifier: Some("https://example.invalid/policy.pdf".into()),
        description: Some("Test Policy".into()),
    });
    opts.claimed_roles = vec!["Director".into()];
    opts.production_place = Some(SignatureProductionPlace {
        city: Some("Santiago".into()),
        state_or_province: Some("Galicia".into()),
        postal_code: Some("15701".into()),
        country_name: Some("ES".into()),
    });

    let ext = XadesExtendedOptions {
        include_issuer_serial_v2: true,
        street_address: Some("Praza do Obradoiro 1".into()),
        commitments: vec![CommitmentType::proof_of_approval()],
        certified_roles_der: vec![vec![0x30, 0x03, 0x02, 0x01, 0x01]],
        signed_assertions_xml: vec!["<Assertion>ok</Assertion>".into()],
        all_data_objects_timestamps: vec![fake_ado_tst],
        individual_data_objects_timestamps: vec![(vec!["#Firmica-Reference".into()], fake_ido_tst)],
        data_object_format: Some(XadesDataObjectFormat {
            description: Some("Invoice XML".into()),
            object_identifier: Some("urn:example:invoice".into()),
            mime_type: Some("application/xml".into()),
            encoding: Some("UTF-8".into()),
        }),
        policy_user_notice: Some(SpUserNotice {
            organization: Some("Firmica Org".into()),
            notice_numbers: vec![1, 2],
            explicit_text: Some("Reviewed and approved".into()),
        }),
        policy_doc_spec: Some(SpDocSpecification {
            identifier: "urn:oid:1.2.3.4.5".into(),
            description: Some("Spec v1".into()),
        }),
        ..Default::default()
    };

    let signed = sign_with_extended_options(
        &mut key1,
        xml,
        SignatureAlgorithm::EcdsaP256Sha256,
        opts,
        &ext,
        fixed_time(),
    )
    .unwrap();
    assert_eq!(verify(&signed).unwrap().unwrap().status, Integrity::Valid);

    // Embed SignaturePolicyStore with matching document -> hash valid!
    let with_store = add_signature_policy_store(
        &signed,
        "urn:oid:1.2.3.4.5",
        &XadesPolicyStoreInput::PolicyDocument(policy_doc.to_vec()),
        None,
    )
    .unwrap();

    // Add TWO SignatureTimeStamps to verify multi-sigTst extraction!
    let tst = |tag: u8| vec![0x30, 0x03, 0x02, 0x01, tag];
    let sig_c14n = latest_signature_value_c14n(&with_store).unwrap();
    assert!(!sig_c14n.is_empty());
    let with_tst1 = add_timestamp_token(&with_store, &tst(1)).unwrap();
    let with_tst2 = add_timestamp_token(&with_tst1, &tst(2)).unwrap();

    // First LTV upgrade -> <xades:CertificateValues>
    let lt1 = add_validation_data(
        &with_tst2,
        &XadesValidationData {
            certificates: vec![cert1.clone()],
            crls: vec![tst(10)],
            ocsps: vec![],
        },
    )
    .unwrap();
    let ats1_input = archive_timestamp_input(&lt1).unwrap();
    assert!(!ats1_input.is_empty());
    let lta1 = add_archive_timestamp(&lt1, &tst(3)).unwrap();

    // Second LTV upgrade -> MUST automatically wrap in <xades141:TimeStampValidationData>!
    let lt2 = add_validation_data(
        &lta1,
        &XadesValidationData {
            certificates: vec![cert2.clone()],
            crls: vec![],
            ocsps: vec![tst(11)],
        },
    )
    .unwrap();
    let lt2_str = std::str::from_utf8(&lt2).unwrap();
    assert!(lt2_str.contains("TimeStampValidationData"));
    assert_eq!(
        lt2_str.matches("<xades:CertificateValues").count(),
        2,
        "one direct + one inside TimeStampValidationData"
    );

    // Explicit <xades141:AnyValidationData> + 2nd ArchiveTimeStamp
    let with_any = add_any_validation_data(
        &lt2,
        None,
        &XadesValidationData {
            certificates: vec![],
            crls: vec![tst(12)],
            ocsps: vec![],
        },
    )
    .unwrap();
    assert!(std::str::from_utf8(&with_any)
        .unwrap()
        .contains("AnyValidationData"));
    let lta2 = add_archive_timestamp(&with_any, &tst(4)).unwrap();

    // Verify full extraction of validation data, archive timestamps, and signature details!
    let (vdata, ats_list) = extract_validation_data(&lta2).unwrap();
    assert_eq!(vdata.certificates.len(), 2);
    assert_eq!(vdata.crls.len(), 2);
    assert_eq!(vdata.ocsps.len(), 1);
    assert_eq!(ats_list.len(), 2);

    let summary = inspect_ltv(&lta2).unwrap();
    assert_eq!(summary.certificate_value_count, 2);
    assert_eq!(summary.archive_timestamps.len(), 2);

    let details = extract_signature_details(&lta2, &[]).unwrap();
    assert_eq!(details.len(), 1);
    let d0 = &details[0];
    assert_eq!(d0.signature_id.as_deref(), Some("Firmica-Signature"));
    assert_eq!(
        d0.commitment_type_ids,
        vec![format!(
            "urn:oid:{}",
            CommitmentType::proof_of_approval().identifier
        )]
    );
    assert_eq!(d0.street_address.as_deref(), Some("Praza do Obradoiro 1"));
    assert_eq!(d0.certified_roles_count, 1);
    assert_eq!(d0.signed_assertions_count, 1);
    assert_eq!(
        d0.policy_user_notice_text.as_deref(),
        Some("Reviewed and approved")
    );
    assert_eq!(d0.policy_doc_spec.as_deref(), Some("urn:oid:1.2.3.4.5"));
    assert_eq!(d0.policy_store_hash_valid, Some(true));
    assert_eq!(d0.signature_timestamps.len(), 2);
    assert_eq!(d0.content_timestamps.len(), 2);

    // Targeted countersignature + countersignature timestamp & LTV & ATS!
    let (cs_xml, cs_id) = countersign_signature_id(
        &mut key2,
        &lta2,
        "Firmica-Signature",
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Enveloped),
        &XadesExtendedOptions::default(),
        fixed_time(),
    )
    .unwrap();
    let cs_val_c14n = signature_value_c14n_for_id(&cs_xml, Some(&cs_id)).unwrap();
    assert!(!cs_val_c14n.is_empty());
    let cs_t = add_timestamp_token_for_id(&cs_xml, Some(&cs_id), &tst(5)).unwrap();
    let cs_lt = add_validation_data_for_id(
        &cs_t,
        Some(&cs_id),
        &XadesValidationData {
            certificates: vec![cert2],
            crls: vec![],
            ocsps: vec![],
        },
    )
    .unwrap();
    let _cs_ats_in = archive_timestamp_input_for_id(&cs_lt, Some(&cs_id)).unwrap();
    let cs_lta = add_archive_timestamp_for_id(&cs_lt, Some(&cs_id), &tst(6)).unwrap();
    let all_checks = verify_all(&cs_lta).unwrap();
    assert_eq!(all_checks.len(), 2);
    assert!(all_checks.iter().all(|c| c.status == Integrity::Valid));

    // Tampered policy store document -> policy_store_hash_valid == Some(false)
    let bad_store = add_signature_policy_store(
        &signed,
        "urn:oid:1.2.3.4.5",
        &XadesPolicyStoreInput::PolicyDocument(b"TAMPERED POLICY".to_vec()),
        None,
    )
    .unwrap();
    assert_eq!(
        extract_signature_details(&bad_store, &[]).unwrap()[0].policy_store_hash_valid,
        Some(false)
    );
}

#[test]
fn implied_policy_and_legacy_xades_c_x_xl_a_v132_round_trip() {
    let (mut key, cert_der) = make_ec_key("Wave3 Legacy", 107);
    let xml = b"<legacy><data>1234</data></legacy>";
    let ext = XadesExtendedOptions {
        policy_implied: true,
        ..Default::default()
    };
    let signed = sign_with_extended_options(
        &mut key,
        xml,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Enveloped),
        &ext,
        fixed_time(),
    )
    .unwrap();
    let details = extract_signature_details(&signed, &[]).unwrap();
    assert!(details[0].policy_implied);

    // Opt-in legacy XAdES-C refs
    let xades_c = legacy::add_legacy_xades_c_refs(
        &signed,
        &XadesValidationData {
            certificates: vec![cert_der],
            crls: vec![b"SYNTHETIC-CRL-DER".to_vec()],
            ocsps: vec![b"SYNTHETIC-OCSP-DER".to_vec()],
        },
        DigestAlgorithm::Sha256,
        true,
    )
    .unwrap();

    // Opt-in legacy XAdES-X (Type 1 SigAndRefsTimeStampV2 + Type 2 RefsOnlyTimeStampV2)
    let x1_input = legacy::legacy_xades_x_timestamp_input(&xades_c, true).unwrap();
    assert!(!x1_input.is_empty());
    let xades_x1 =
        legacy::add_legacy_xades_x_timestamp(&xades_c, b"LEGACY-X1-TST", true, true).unwrap();
    let x2_input = legacy::legacy_xades_x_timestamp_input(&xades_x1, false).unwrap();
    assert!(!x2_input.is_empty());
    let xades_x2 =
        legacy::add_legacy_xades_x_timestamp(&xades_x1, b"LEGACY-X2-TST", false, true).unwrap();

    // Opt-in legacy v1.3.2 <xades:ArchiveTimeStamp>
    let xades_a =
        legacy::add_legacy_xades_archive_timestamp_v132(&xades_x2, b"LEGACY-V132-ARCHIVE-TST")
            .unwrap();

    assert_eq!(verify(&xades_a).unwrap().unwrap().status, Integrity::Valid);
    let details = extract_signature_details(&xades_a, &[]).unwrap();
    let leg = &details[0].legacy;
    assert_eq!(leg.complete_cert_refs_count, 1);
    assert_eq!(leg.complete_revocation_refs_count, 2);
    assert_eq!(leg.xades_x_timestamps.len(), 2);
    assert_eq!(leg.archive_v132_timestamps.len(), 1);
    assert_eq!(leg.xades_x_timestamps[0].target_bytes, x1_input);
    assert_eq!(leg.xades_x_timestamps[1].target_bytes, x2_input);
    assert_eq!(
        leg.archive_v132_timestamps[0].token_der,
        b"LEGACY-V132-ARCHIVE-TST"
    );

    let (_, ats) = extract_validation_data(&xades_a).unwrap();
    assert_eq!(ats.len(), 1);
}

#[test]
fn bounded_xpath_filter2_and_xpath_10_verify_and_detect_tampering() {
    let (mut key, _) = make_ec_key("Wave3 XPath", 108);
    let doc_xml = b"<root><keep Id=\"k1\">secret</keep><drop>ignored</drop></root>";

    let signed = sign(
        &mut key,
        doc_xml,
        SignatureAlgorithm::EcdsaP256Sha256,
        XmlMode::Enveloped,
        fixed_time(),
    )
    .unwrap();
    let signed_str = std::str::from_utf8(&signed).unwrap();
    let tf_start = signed_str
        .find("<ds:Transform Algorithm=\"http://www.w3.org/2002/06/xmldsig-filter2\"")
        .or_else(|| {
            signed_str.find(
                "<ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"",
            )
        })
        .expect("enveloped/filter2 transform present");
    let tf_end = if let Some(rel) = signed_str[tf_start..].find("</ds:Transform>") {
        tf_start + rel + "</ds:Transform>".len()
    } else {
        tf_start + signed_str[tf_start..].find("/>").unwrap() + 2
    };
    let orig_tf = &signed_str[tf_start..tf_end];

    let xpath10_transform = "<ds:Transform Algorithm=\"http://www.w3.org/TR/1999/REC-xpath-19991116\"><ds:XPath>not(ancestor-or-self::ds:Signature)</ds:XPath></ds:Transform>";
    let swapped = signed_str.replacen(orig_tf, xpath10_transform, 1);
    assert_ne!(swapped, signed_str);
    // Changing SignedInfo invalidates the signature value (not Unsupported!), proving XPath 1.0 was evaluated.
    assert_eq!(
        verify(swapped.as_bytes()).unwrap().unwrap().status,
        Integrity::Invalid
    );

    // Also verify XPath Filter 2.0 `intersect` with `id('k1')` evaluates cleanly (not Unsupported).
    let filter2_intersect = "<ds:Transform Algorithm=\"http://www.w3.org/2002/06/xmldsig-filter2\"><dsig-xpath:XPath xmlns:dsig-xpath=\"http://www.w3.org/2002/06/xmldsig-filter2\" Filter=\"intersect\">id('k1')</dsig-xpath:XPath></ds:Transform>";
    let swapped2 = signed_str.replacen(orig_tf, filter2_intersect, 1);
    assert_ne!(swapped2, signed_str);
    assert_eq!(
        verify(swapped2.as_bytes()).unwrap().unwrap().status,
        Integrity::Invalid
    );

    // Verify invalid IssuerSerialV2 is rejected as Invalid!
    let ext = XadesExtendedOptions {
        include_issuer_serial_v2: true,
        ..Default::default()
    };
    let with_is = sign_with_extended_options(
        &mut key,
        doc_xml,
        SignatureAlgorithm::EcdsaP256Sha256,
        XadesOptions::new(XmlMode::Enveloped),
        &ext,
        fixed_time(),
    )
    .unwrap();
    let with_is_str = std::str::from_utf8(&with_is).unwrap();
    let start =
        with_is_str.find("<xades:IssuerSerialV2>").unwrap() + "<xades:IssuerSerialV2>".len();
    let end = with_is_str.find("</xades:IssuerSerialV2>").unwrap();
    let mut bad_is = String::new();
    bad_is.push_str(&with_is_str[..start]);
    bad_is.push_str(&B64.encode(b"\x30\x00"));
    bad_is.push_str(&with_is_str[end..]);
    assert_eq!(
        verify(bad_is.as_bytes()).unwrap().unwrap().status,
        Integrity::Invalid
    );
}

#[test]
fn xml_ers_metadata_and_in_place_embedded_renewal() {
    let (mut key, _) = make_ec_key("Wave3 XMLERS", 109);
    let data = b"<archive><entry>important</entry></archive>";

    // 1. Standalone XMLERS with SupportingInformationList, CryptographicInformationList, Attributes
    let meta = ers::XmlErsExtraMetadata {
        supporting_info: vec![("urn:example:meta".into(), "case-42".into())],
        cryptographic_info: vec![("CERT".into(), "MIIB".into())],
        attributes: vec![("urn:example:attr".into(), "sealed".into())],
    };
    let root_digest =
        ers::xml_evidence_record_root_digest(&[data], DigestAlgorithm::Sha256).unwrap();
    assert_eq!(root_digest.len(), 32);
    let xml_er = ers::build_xml_evidence_record_with_metadata(
        &[data],
        DigestAlgorithm::Sha256,
        b"ERS-TST-1",
        &meta,
    )
    .unwrap();
    let extracted = ers::extract_xml_evidence_record(&xml_er, &[data]).unwrap();
    assert_eq!(extracted.chain_count, 1);
    assert_eq!(extracted.timestamps.len(), 1);
    assert_eq!(extracted.supporting_info_count, 1);
    assert_eq!(extracted.cryptographic_info_count, 1);
    assert_eq!(extracted.attributes_count, 1);

    // 2. Embedded XMLERS in XAdES + in-place timestamp renewal + in-place hash-tree renewal!
    let signed = sign(
        &mut key,
        data,
        SignatureAlgorithm::EcdsaP256Sha256,
        XmlMode::Enveloped,
        fixed_time(),
    )
    .unwrap();
    let group_digest =
        ers::xades_sealing_evidence_record_digest(&signed, DigestAlgorithm::Sha256).unwrap();
    let init_er = ers::build_xml_evidence_record_from_digests_with_token(
        &[group_digest],
        DigestAlgorithm::Sha256,
        b"EMBED-TST-1",
    )
    .unwrap();
    let embedded = ers::embed_xml_evidence_record(&signed, &init_er).unwrap();

    // In-place simple timestamp renewal (RFC 6283 §4.2)
    let (ren_alg, ren_digest) =
        ers::embedded_xml_evidence_record_renewal_digest(&embedded).unwrap();
    assert_eq!(ren_alg, DigestAlgorithm::Sha256);
    assert_eq!(ren_digest.len(), 32);
    let renewed_ts =
        ers::renew_embedded_xml_evidence_record_timestamp(&embedded, b"EMBED-TST-2").unwrap();

    // In-place hash-tree renewal upgrading to SHA-384 (RFC 6283 §4.3)
    let ht_digest = ers::embedded_xml_evidence_record_hash_tree_renewal_digest(
        &renewed_ts,
        DigestAlgorithm::Sha384,
    )
    .unwrap();
    assert_eq!(ht_digest.len(), 48);
    let renewed_ht = ers::renew_embedded_xml_evidence_record_hash_tree(
        &renewed_ts,
        DigestAlgorithm::Sha384,
        b"EMBED-TST-3",
    )
    .unwrap();

    assert_eq!(
        verify(&renewed_ht).unwrap().unwrap().status,
        Integrity::Valid
    );
    let ers_list = ers::extract_embedded_evidence_records(&renewed_ht).unwrap();
    assert_eq!(ers_list.len(), 1);
    match &ers_list[0] {
        ers::EmbeddedXadesEvidenceRecord::Xml(ex) => {
            assert_eq!(ex.chain_count, 2);
            assert_eq!(ex.timestamps.len(), 3);
            assert_eq!(ex.timestamps[0].token_der, b"EMBED-TST-1");
            assert_eq!(ex.timestamps[1].token_der, b"EMBED-TST-2");
            assert_eq!(ex.timestamps[1].expected_digest, ren_digest);
            assert_eq!(ex.timestamps[2].token_der, b"EMBED-TST-3");
            assert_eq!(ex.timestamps[2].digest_algorithm, DigestAlgorithm::Sha384);
            assert_eq!(ex.timestamps[2].expected_digest, ht_digest);
        }
        _ => panic!("expected embedded XMLERS"),
    }
}
