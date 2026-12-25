use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64_URL, Engine};
use ciborium::Value as CborValue;
use firmica_cbades::cose::{
    build_sig_structure_sign1, cbor_int, decode_cbor_bounded, encode_cbor, ALG_ES256, HDR_ALG,
    TAG_COSE_SIGN1,
};
use firmica_eaa::{
    create_cwt_status_list, create_jwt_status_list, issue_mdoc, issue_sd_jwt,
    mdoc::TAG_EMBEDDED_CBOR,
    present_sd_jwt,
    sd_jwt::SD_JWT_VC_TYP,
    status_list::{JWT_STATUS_LIST_TYP, MAX_STATUS_LIST_DECOMPRESSED_BYTES},
    verify_mdoc, verify_sd_jwt, verify_status_list, EaaError, MdocIssueOptions, MdocValidityInfo,
    SdJwtIssueOptions, SdJwtStatusReference, TokenStatusListFormat, TokenStatusValue,
};
use firmica_signing::{
    software_key::SoftwareKey, CertificateIdentity, DigestAlgorithm, SignatureAlgorithm,
    SigningCapability, SigningKey,
};
use flate2::{write::ZlibEncoder, Compression};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{X509Builder, X509NameBuilder},
};
use serde_json::{json, Map};
use std::{
    collections::BTreeMap,
    io::Write,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn generate_ec_p256_software_key(cn: &str) -> (SoftwareKey, Vec<u8>, Vec<u8>, Vec<u8>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let mut ctx = openssl::bn::BigNumContext::new().unwrap();
    let mut x_bn = BigNum::new().unwrap();
    let mut y_bn = BigNum::new().unwrap();
    ec.public_key()
        .affine_coordinates_gfp(&group, &mut x_bn, &mut y_bn, &mut ctx)
        .unwrap();
    let x = x_bn.to_vec_padded(32).unwrap();
    let y = y_bn.to_vec_padded(32).unwrap();

    let pkey = PKey::from_ec_key(ec).unwrap();
    let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();

    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();

    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(
        BigNum::from_u32(42)
            .unwrap()
            .to_asn1_integer()
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(&pkey).unwrap();
    b.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    b.set_not_after(Asn1Time::days_from_now(365).unwrap().as_ref())
        .unwrap();
    b.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_der = b.build().to_der().unwrap();

    let identity = CertificateIdentity {
        certificate_der: cert_der.clone(),
        additional_certificates: Vec::new(),
    };
    let key = SoftwareKey::from_pkcs8_der(&pkcs8_der, identity).unwrap();
    (key, cert_der, x, y)
}

#[test]
fn sd_jwt_vc_issuance_selective_disclosure_kb_jwt_and_tamper_rejection() {
    let (mut issuer_key, issuer_cert, _, _) = generate_ec_p256_software_key("EU PID Issuer");
    let (mut holder_key, _, hx, hy) = generate_ec_p256_software_key("Wallet Holder");

    let holder_jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": B64_URL.encode(&hx),
        "y": B64_URL.encode(&hy),
    });

    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut plain = Map::new();
    plain.insert("issuing_country".into(), json!("ES"));

    let opts = SdJwtIssueOptions {
        typ: SD_JWT_VC_TYP.into(),
        vct: "urn:eudi:pid:1".into(),
        issuer: "https://pid.example.eu".into(),
        subject: Some("did:example:holder-123".into()),
        issued_at: now,
        expires_at: Some(now + Duration::from_secs(86_400)),
        sd_alg: DigestAlgorithm::Sha256,
        plain_claims: plain,
        selective_claims: vec![
            ("given_name".into(), json!("Ada"), "salt-given-1".into()),
            (
                "family_name".into(),
                json!("Lovelace"),
                "salt-family-2".into(),
            ),
            (
                "birth_date".into(),
                json!("1815-12-10"),
                "salt-birth-3".into(),
            ),
        ],
        holder_jwk: Some(holder_jwk),
        status_reference: Some(SdJwtStatusReference {
            uri: "https://status.example.eu/pid/1".into(),
            index: 7,
        }),
        decoy_count: 2,
    };

    let issued = issue_sd_jwt(&mut issuer_key, SignatureAlgorithm::EcdsaP256Sha256, &opts).unwrap();

    // Full credential verification (all 3 claims disclosed, no kb+jwt)
    let full = verify_sd_jwt(&issued, None, None, None).unwrap();
    assert_eq!(full.typ.as_deref(), Some(SD_JWT_VC_TYP));
    assert_eq!(full.vct.as_deref(), Some("urn:eudi:pid:1"));
    assert_eq!(full.issuer_cert_der, issuer_cert);
    assert_eq!(full.disclosure_count, 3);
    assert_eq!(full.disclosed_claims.get("given_name"), Some(&json!("Ada")));
    assert_eq!(
        full.disclosed_claims.get("family_name"),
        Some(&json!("Lovelace"))
    );
    assert_eq!(
        full.disclosed_claims.get("birth_date"),
        Some(&json!("1815-12-10"))
    );
    assert!(!full.disclosed_claims.contains_key("_sd"));
    assert_eq!(
        full.status_reference,
        Some(SdJwtStatusReference {
            uri: "https://status.example.eu/pid/1".into(),
            index: 7,
        })
    );

    // Selective disclosure presentation: disclose ONLY given_name + Holder kb+jwt
    let presented = present_sd_jwt(
        &issued,
        &["given_name"],
        Some((
            &mut holder_key,
            SignatureAlgorithm::EcdsaP256Sha256,
            "https://rp.example.eu",
            "nonce-xyz-999",
            now + Duration::from_secs(60),
        )),
    )
    .unwrap();

    let verified = verify_sd_jwt(
        &presented,
        Some("https://rp.example.eu"),
        Some("nonce-xyz-999"),
        None,
    )
    .unwrap();
    assert_eq!(verified.disclosure_count, 1);
    assert_eq!(
        verified.disclosed_claims.get("given_name"),
        Some(&json!("Ada"))
    );
    assert!(!verified.disclosed_claims.contains_key("family_name"));
    assert!(!verified.disclosed_claims.contains_key("birth_date"));
    let kb = verified.key_binding.expect("kb+jwt verified");
    assert!(kb.sd_hash_matched);
    assert_eq!(kb.audience, "https://rp.example.eu");
    assert_eq!(kb.nonce, "nonce-xyz-999");

    // Wrong verifier nonce or audience MUST fail closed
    assert_eq!(
        verify_sd_jwt(
            &presented,
            Some("https://rp.example.eu"),
            Some("wrong-nonce"),
            None
        ),
        Err(EaaError::InvalidKeyBinding)
    );
    assert_eq!(
        verify_sd_jwt(
            &presented,
            Some("https://evil.example"),
            Some("nonce-xyz-999"),
            None
        ),
        Err(EaaError::InvalidKeyBinding)
    );

    // Extraneous / unmatched disclosure MUST fail closed (RFC 9901 §7.1)
    let bogus_disc = B64_URL.encode(br#"["salt-x","role","admin"]"#);
    let injected = format!("{issued}{bogus_disc}~");
    assert_eq!(
        verify_sd_jwt(&injected, None, None, None),
        Err(EaaError::InvalidDisclosure)
    );
}

#[test]
fn iso_18013_5_mdoc_round_trip_device_signed_and_tamper_detection() {
    let (mut issuer_key, issuer_cert, _, _) = generate_ec_p256_software_key("EU mDL Issuer");
    let (mut device_key, _, dx, dy) = generate_ec_p256_software_key("Holder Device");

    let device_cose_key = CborValue::Map(vec![
        (cbor_int(1), cbor_int(2)),  // kty = EC2
        (cbor_int(-1), cbor_int(1)), // crv = P-256
        (cbor_int(-2), CborValue::Bytes(dx)),
        (cbor_int(-3), CborValue::Bytes(dy)),
    ]);

    let mut namespaces = BTreeMap::new();
    namespaces.insert(
        "eu.europa.ec.eudi.pid.1".into(),
        vec![
            (
                "family_name".into(),
                CborValue::Text("Curie".into()),
                vec![0x11; 16],
            ),
            (
                "given_name".into(),
                CborValue::Text("Marie".into()),
                vec![0x22; 16],
            ),
            ("age_over_18".into(), CborValue::Bool(true), vec![0x33; 16]),
        ],
    );

    let opts = MdocIssueOptions {
        doc_type: "eu.europa.ec.eudi.pid.1".into(),
        digest_algorithm: DigestAlgorithm::Sha256,
        validity_info: MdocValidityInfo {
            signed: "2026-12-01T00:00:00Z".into(),
            valid_from: "2026-12-01T00:00:00Z".into(),
            valid_until: "2027-12-01T00:00:00Z".into(),
            expected_update: None,
        },
        namespaces,
        device_key_cose: Some(device_cose_key),
        status_reference: Some(SdJwtStatusReference {
            uri: "https://status.example.eu/mdoc/42".into(),
            index: 3,
        }),
    };

    let doc_cbor = issue_mdoc(&mut issuer_key, SignatureAlgorithm::EcdsaP256Sha256, &opts).unwrap();
    let verified = verify_mdoc(&doc_cbor, None, None).unwrap();
    assert_eq!(verified.len(), 1);
    let doc = &verified[0];
    assert_eq!(doc.doc_type, "eu.europa.ec.eudi.pid.1");
    assert_eq!(doc.issuer_cert_der, issuer_cert);
    assert_eq!(doc.attributes.len(), 3);
    assert_eq!(doc.attributes[0].element_identifier, "family_name");
    assert_eq!(
        doc.attributes[0].element_value,
        CborValue::Text("Curie".into())
    );
    assert_eq!(doc.device_signed_verified, None);
    assert_eq!(
        doc.status_reference,
        Some(SdJwtStatusReference {
            uri: "https://status.example.eu/mdoc/42".into(),
            index: 3,
        })
    );

    // Attach valid DeviceSigned over a SessionTranscript and wrap in DeviceResponse
    let transcript_val = CborValue::Array(vec![
        CborValue::Null,
        CborValue::Null,
        CborValue::Text("openid4vp-handover".into()),
    ]);
    let transcript_cbor = encode_cbor(&transcript_val).unwrap();
    let empty_dev_ns = CborValue::Tag(
        TAG_EMBEDDED_CBOR,
        Box::new(CborValue::Bytes(
            encode_cbor(&CborValue::Map(Vec::new())).unwrap(),
        )),
    );
    let dev_auth_struct = CborValue::Array(vec![
        CborValue::Text("DeviceAuthentication".into()),
        transcript_val,
        CborValue::Text("eu.europa.ec.eudi.pid.1".into()),
        empty_dev_ns.clone(),
    ]);
    let dev_auth_tagged = encode_cbor(&CborValue::Tag(
        TAG_EMBEDDED_CBOR,
        Box::new(CborValue::Bytes(encode_cbor(&dev_auth_struct).unwrap())),
    ))
    .unwrap();
    let protected_bytes = encode_cbor(&CborValue::Map(vec![(
        cbor_int(HDR_ALG),
        cbor_int(ALG_ES256),
    )]))
    .unwrap();
    let sig_structure = build_sig_structure_sign1(&protected_bytes, &[], &dev_auth_tagged).unwrap();
    let input_kind = SigningCapability::preferred_input(
        device_key.capabilities(),
        SignatureAlgorithm::EcdsaP256Sha256,
    )
    .unwrap();
    let raw_sig = input_kind
        .sign_message(
            &mut device_key,
            SignatureAlgorithm::EcdsaP256Sha256,
            &sig_structure,
        )
        .unwrap();
    let cose_sig = firmica_cbades::cose::encode_cose_signature(
        SignatureAlgorithm::EcdsaP256Sha256,
        &raw_sig.value,
    )
    .unwrap();
    let dev_cose_sign1 = CborValue::Tag(
        TAG_COSE_SIGN1,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(protected_bytes),
            CborValue::Map(Vec::new()),
            CborValue::Null,
            CborValue::Bytes(cose_sig),
        ])),
    );
    let device_signed = CborValue::Map(vec![
        (CborValue::Text("nameSpaces".into()), empty_dev_ns),
        (
            CborValue::Text("deviceAuth".into()),
            CborValue::Map(vec![(
                CborValue::Text("deviceSignature".into()),
                dev_cose_sign1,
            )]),
        ),
    ]);

    let mut doc_map = decode_cbor_bounded(&doc_cbor).unwrap().into_map().unwrap();
    doc_map.push((CborValue::Text("deviceSigned".into()), device_signed));
    let device_response = CborValue::Map(vec![
        (
            CborValue::Text("version".into()),
            CborValue::Text("1.0".into()),
        ),
        (
            CborValue::Text("documents".into()),
            CborValue::Array(vec![CborValue::Map(doc_map)]),
        ),
        (CborValue::Text("status".into()), cbor_int(0)),
    ]);
    let resp_cbor = encode_cbor(&device_response).unwrap();

    let verified_resp = verify_mdoc(&resp_cbor, Some(&transcript_cbor), None).unwrap();
    assert_eq!(verified_resp[0].device_signed_verified, Some(true));

    // Wrong session transcript MUST fail DeviceSigned verification
    let wrong_transcript =
        encode_cbor(&CborValue::Array(vec![CborValue::Text("wrong".into())])).unwrap();
    assert_eq!(
        verify_mdoc(&resp_cbor, Some(&wrong_transcript), None),
        Err(EaaError::InvalidKeyBinding)
    );

    // Tampering an attribute value MUST fail Tag-24 digest verification
    let mut tampered = doc_cbor.clone();
    let pos = tampered.windows(5).position(|w| w == b"Curie").unwrap();
    tampered[pos] = b'X';
    assert_eq!(
        verify_mdoc(&tampered, None, None),
        Err(EaaError::InvalidMdoc)
    );
}

#[test]
fn token_status_list_jwt_cwt_bit_widths_and_zip_bomb_protection() {
    let (mut key, cert_der, _, _) = generate_ec_p256_software_key("EU Status List Issuer");
    let now = SystemTime::now();
    let exp = now + Duration::from_secs(3600);

    // 2-bit status list supporting Valid(0), Invalid(1), Suspended(2), AppSpecific(3)
    let statuses = vec![
        TokenStatusValue::Valid,
        TokenStatusValue::Invalid,
        TokenStatusValue::Suspended,
        TokenStatusValue::ApplicationSpecific(3),
        TokenStatusValue::Valid,
    ];

    let jwt = create_jwt_status_list(
        &mut key,
        SignatureAlgorithm::EcdsaP256Sha256,
        "https://status.example.eu/list/1",
        &statuses,
        2,
        now,
        Some(exp),
        Some(300),
    )
    .unwrap();
    let parsed_jwt = verify_status_list(jwt.as_bytes(), None).unwrap();
    assert_eq!(parsed_jwt.format, TokenStatusListFormat::Jwt);
    assert_eq!(parsed_jwt.bits, 2);
    assert_eq!(parsed_jwt.issuer_cert_der, cert_der);
    assert_eq!(parsed_jwt.status_at(0), Some(TokenStatusValue::Valid));
    assert_eq!(parsed_jwt.status_at(1), Some(TokenStatusValue::Invalid));
    assert_eq!(parsed_jwt.status_at(2), Some(TokenStatusValue::Suspended));
    assert_eq!(
        parsed_jwt.status_at(3),
        Some(TokenStatusValue::ApplicationSpecific(3))
    );
    assert_eq!(parsed_jwt.status_at(4), Some(TokenStatusValue::Valid));
    assert!(parsed_jwt.is_valid_at(now + Duration::from_secs(60)));
    assert!(!parsed_jwt.is_valid_at(exp + Duration::from_secs(60)));

    // CWT (CBOR COSE_Sign1) status list with 1-bit entries
    let statuses_1bit = vec![
        TokenStatusValue::Valid,
        TokenStatusValue::Invalid,
        TokenStatusValue::Valid,
        TokenStatusValue::Invalid,
    ];
    let cwt = create_cwt_status_list(
        &mut key,
        SignatureAlgorithm::EcdsaP256Sha256,
        "https://status.example.eu/list/cwt",
        &statuses_1bit,
        1,
        now,
        Some(exp),
        Some(600),
    )
    .unwrap();
    let parsed_cwt = verify_status_list(&cwt, None).unwrap();
    assert_eq!(parsed_cwt.format, TokenStatusListFormat::Cwt);
    assert_eq!(parsed_cwt.bits, 1);
    assert_eq!(parsed_cwt.status_at(0), Some(TokenStatusValue::Valid));
    assert_eq!(parsed_cwt.status_at(1), Some(TokenStatusValue::Invalid));
    assert_eq!(parsed_cwt.status_at(3), Some(TokenStatusValue::Invalid));

    // Zip-bomb test: zlib-compressed 17 MiB of zeros (compresses to ~17 KiB) MUST return ZipBomb
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
    let chunk = vec![0u8; 64 * 1024];
    let total_chunks = (MAX_STATUS_LIST_DECOMPRESSED_BYTES / chunk.len()) + 2;
    for _ in 0..total_chunks {
        enc.write_all(&chunk).unwrap();
    }
    let bomb = enc.finish().unwrap();
    assert!(bomb.len() < 128 * 1024, "bomb should compress small");

    let header = json!({
        "alg": "ES256",
        "typ": JWT_STATUS_LIST_TYP,
    });
    let payload = json!({
        "sub": "https://status.example.eu/bomb",
        "iat": 1_800_000_000u64,
        "status_list": {
            "bits": 1,
            "lst": B64_URL.encode(&bomb),
        }
    });
    let h_b64 = B64_URL.encode(serde_json::to_vec(&header).unwrap());
    let p_b64 = B64_URL.encode(serde_json::to_vec(&payload).unwrap());
    let signing_input = format!("{h_b64}.{p_b64}");
    let input_kind =
        SigningCapability::preferred_input(key.capabilities(), SignatureAlgorithm::EcdsaP256Sha256)
            .unwrap();
    let raw_sig = input_kind
        .sign_message(
            &mut key,
            SignatureAlgorithm::EcdsaP256Sha256,
            signing_input.as_bytes(),
        )
        .unwrap();
    let cose_sig = firmica_cbades::cose::encode_cose_signature(
        SignatureAlgorithm::EcdsaP256Sha256,
        &raw_sig.value,
    )
    .unwrap();
    let bomb_jwt = format!("{signing_input}.{}", B64_URL.encode(cose_sig));

    assert_eq!(
        verify_status_list(bomb_jwt.as_bytes(), Some(&cert_der)),
        Err(EaaError::ZipBomb)
    );
}
