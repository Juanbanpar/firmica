use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use ciborium::Value as CborValue;
use firmica_cbades::cose::cbor_int;
use firmica_eaa::{
    build_credential_offer_uri_by_ref, build_issuer_metadata_url,
    build_openid4vp_session_transcript, build_proof_jwt, evaluate_dcql_query, issue_mdoc,
    issue_sd_jwt, parse_credential_offer_uri, parse_oid4vp_uri, parse_vp_request_object,
    present_mdoc_device_response, present_sd_jwt, public_jwk_from_cert_der, verify_mdoc,
    verify_proof_jwt, verify_proof_jwt_at, verify_sd_jwt, verify_vp_token_response,
    AuthorizationCodeGrant, AuthorizationRequest, ClaimPathSegment, ClaimQuery, ClientIdScheme,
    CredentialFormat, CredentialIssuerMetadata, CredentialOffer, CredentialOfferGrants,
    CredentialOfferSource, CredentialProof, CredentialQuery, CredentialQueryMeta,
    CredentialRequest, CredentialResponse, CredentialSetQuery, DcqlQuery, EaaError,
    MdocIssueOptions, MdocValidityInfo, NonceResponse, PreAuthorizedCodeGrant, ProofHeaderKey,
    ProofJwtOptions, ResponseMode, SdJwtIssueOptions, TxCodeInputMode, TxCodeSpec,
    VerifiedVpCredential, VpRequestSigner, VpTokenResponse, VpVerificationOptions,
    WalletCredential, OID4VP_RESPONSE_TYPE_VP_TOKEN,
};
use firmica_signing::{
    software_key::SoftwareKey, CertificateIdentity, DigestAlgorithm, SignatureAlgorithm,
    SigningCapability, SigningKey,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    x509::{extension::SubjectAlternativeName, X509Builder, X509NameBuilder, X509},
};
use serde_json::{json, Map};
use std::{
    collections::BTreeMap,
    time::{Duration, UNIX_EPOCH},
};

fn generate_ec_p256_key(cn: &str) -> (SoftwareKey, Vec<u8>, Vec<u8>, Vec<u8>) {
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
    let cert_der = build_self_signed_cert(&pkey, cn);
    let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();
    let identity = CertificateIdentity {
        certificate_der: cert_der.clone(),
        additional_certificates: Vec::new(),
    };
    let key = SoftwareKey::from_pkcs8_der(&pkcs8_der, identity).unwrap();
    (key, cert_der, x, y)
}

fn generate_rsa_2048_key(cn: &str) -> (SoftwareKey, Vec<u8>) {
    let rsa = Rsa::generate(2048).unwrap();
    let pkey = PKey::from_rsa(rsa).unwrap();
    let cert_der = build_self_signed_cert(&pkey, cn);
    let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();
    let identity = CertificateIdentity {
        certificate_der: cert_der.clone(),
        additional_certificates: Vec::new(),
    };
    let key = SoftwareKey::from_pkcs8_der(&pkcs8_der, identity).unwrap();
    (key, cert_der)
}

fn build_self_signed_cert(pkey: &PKey<openssl::pkey::Private>, cn: &str) -> Vec<u8> {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();

    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(
        BigNum::from_u32(7)
            .unwrap()
            .to_asn1_integer()
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(&name).unwrap();
    b.set_pubkey(pkey).unwrap();
    b.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    b.set_not_after(Asn1Time::days_from_now(365).unwrap().as_ref())
        .unwrap();
    b.sign(pkey, MessageDigest::sha256()).unwrap();
    b.build().to_der().unwrap()
}

fn generate_ec_p256_cert_with_san(
    cn: &str,
    dns_san: &str,
    issuer: Option<(&PKey<openssl::pkey::Private>, &X509)>,
) -> (SoftwareKey, Vec<u8>, X509, PKey<openssl::pkey::Private>) {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();

    let mut subj = X509NameBuilder::new().unwrap();
    subj.append_entry_by_text("CN", cn).unwrap();
    let subj = subj.build();

    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    b.set_serial_number(
        BigNum::from_u32(99)
            .unwrap()
            .to_asn1_integer()
            .unwrap()
            .as_ref(),
    )
    .unwrap();
    b.set_subject_name(&subj).unwrap();
    if let Some((_, ca_cert)) = issuer {
        b.set_issuer_name(ca_cert.subject_name()).unwrap();
    } else {
        b.set_issuer_name(&subj).unwrap();
    }
    b.set_pubkey(&pkey).unwrap();
    b.set_not_before(Asn1Time::days_from_now(0).unwrap().as_ref())
        .unwrap();
    b.set_not_after(Asn1Time::days_from_now(365).unwrap().as_ref())
        .unwrap();

    let ctx = if let Some((_, ca_cert)) = issuer {
        b.x509v3_context(Some(ca_cert), None)
    } else {
        b.x509v3_context(None, None)
    };
    let san_ext = SubjectAlternativeName::new()
        .dns(dns_san)
        .build(&ctx)
        .unwrap();
    b.append_extension(san_ext).unwrap();

    if let Some((ca_key, _)) = issuer {
        b.sign(ca_key, MessageDigest::sha256()).unwrap();
    } else {
        b.sign(&pkey, MessageDigest::sha256()).unwrap();
    }
    let cert = b.build();
    let cert_der = cert.to_der().unwrap();
    let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();
    let additional = issuer
        .map(|(_, ca)| vec![ca.to_der().unwrap()])
        .unwrap_or_default();
    let key = SoftwareKey::from_pkcs8_der(
        &pkcs8_der,
        CertificateIdentity {
            certificate_der: cert_der.clone(),
            additional_certificates: additional,
        },
    )
    .unwrap();
    (key, cert_der, cert, pkey)
}

fn sign_vp_jar(
    key: &mut SoftwareKey,
    header: serde_json::Value,
    req: &AuthorizationRequest,
) -> String {
    let hdr = B64_URL.encode(serde_json::to_vec(&header).unwrap());
    let pay = B64_URL.encode(serde_json::to_vec(req).unwrap());
    let signing_input = format!("{hdr}.{pay}");
    let input_kind =
        SigningCapability::preferred_input(key.capabilities(), SignatureAlgorithm::EcdsaP256Sha256)
            .unwrap();
    let raw_sig = input_kind
        .sign_message(
            key,
            SignatureAlgorithm::EcdsaP256Sha256,
            signing_input.as_bytes(),
        )
        .unwrap();
    let cose_sig = firmica_cbades::cose::encode_cose_signature(
        SignatureAlgorithm::EcdsaP256Sha256,
        &raw_sig.value,
    )
    .unwrap();
    format!("{signing_input}.{}", B64_URL.encode(cose_sig))
}

#[test]
fn oid4vci_credential_offer_uri_inline_and_by_ref_round_trip_and_rejections() {
    let offer = CredentialOffer {
        credential_issuer: "https://pid-issuer.example.eu/v1".into(),
        credential_configuration_ids: vec!["eu_pid_sd_jwt".into(), "eu_pid_mdoc".into()],
        grants: Some(CredentialOfferGrants {
            authorization_code: Some(AuthorizationCodeGrant {
                issuer_state: Some("iss-state-123".into()),
                authorization_server: Some("https://as.example.eu".into()),
            }),
            pre_authorized_code: Some(PreAuthorizedCodeGrant {
                pre_authorized_code: "SECRET_PRE_AUTH_CODE".into(),
                tx_code: Some(TxCodeSpec {
                    input_mode: Some(TxCodeInputMode::Numeric),
                    length: Some(6),
                    description: Some("Enter the 6-digit SMS PIN".into()),
                }),
                authorization_server: None,
            }),
        }),
    };

    // Debug output MUST redact pre-authorized_code
    assert!(!format!("{offer:?}").contains("SECRET_PRE_AUTH_CODE"));

    let uri = offer.to_offer_uri().unwrap();
    assert!(uri.starts_with("openid-credential-offer://?credential_offer="));
    assert_eq!(
        parse_credential_offer_uri(&uri).unwrap(),
        CredentialOfferSource::Inline(offer)
    );

    // By-reference offer URI
    let ref_uri =
        build_credential_offer_uri_by_ref("https://pid-issuer.example.eu/offers/abc?v=1").unwrap();
    assert_eq!(
        parse_credential_offer_uri(&ref_uri).unwrap(),
        CredentialOfferSource::ByReference {
            credential_offer_uri: "https://pid-issuer.example.eu/offers/abc?v=1".into(),
        }
    );

    // Reject SSRF / non-public / malformed / numeric-shorthand offer URIs
    for bad in [
        "https://pid-issuer.example.eu/?credential_offer={}",
        "openid-credential-offer://",
        "openid-credential-offer://?credential_offer_uri=http://issuer.example.eu/offer",
        "openid-credential-offer://?credential_offer_uri=https://127.0.0.1/offer",
        "openid-credential-offer://?credential_offer_uri=https://127.1/offer",
        "openid-credential-offer://?credential_offer_uri=https://0x7f.1/offer",
        "openid-credential-offer://?credential_offer_uri=https://0177.0.0.1/offer",
        "openid-credential-offer://?credential_offer_uri=https://2130706433/offer",
        "openid-credential-offer://?credential_offer_uri=https://169.254.169.254/latest",
        "openid-credential-offer://?credential_offer_uri=https://[::1]/offer",
        "openid-credential-offer://?credential_offer_uri=https://localhost/offer",
        "openid-credential-offer://?credential_offer=%7B%7D&credential_offer_uri=https://issuer.example.eu/o",
        "openid-credential-offer://?unknown=1",
    ] {
        assert!(
            parse_credential_offer_uri(bad).is_err(),
            "expected error for {bad}"
        );
    }

    // Numeric-shorthand hosts MUST also fail in CredentialOffer::validate & ClientIdScheme
    for bad_host in [
        "https://127.1/issuer",
        "https://0x7f.1/issuer",
        "https://0177.0.0.1/issuer",
        "https://2130706433/issuer",
    ] {
        let bad_offer = CredentialOffer {
            credential_issuer: bad_host.into(),
            credential_configuration_ids: vec!["pid".into()],
            grants: None,
        };
        assert_eq!(bad_offer.validate(), Err(EaaError::InvalidUri));
        assert!(ClientIdScheme::parse(&format!("redirect_uri:{bad_host}")).is_err());
    }
}

#[test]
fn oid4vci_issuer_metadata_well_known_and_requests_responses() {
    assert_eq!(
        build_issuer_metadata_url("https://issuer.example.eu").unwrap(),
        "https://issuer.example.eu/.well-known/openid-credential-issuer"
    );
    assert_eq!(
        build_issuer_metadata_url("https://issuer.example.eu/tenant/es").unwrap(),
        "https://issuer.example.eu/.well-known/openid-credential-issuer/tenant/es"
    );
    assert_eq!(
        build_issuer_metadata_url("https://10.0.0.1/issuer"),
        Err(EaaError::InvalidUri)
    );

    let meta_json = json!({
        "credential_issuer": "https://issuer.example.eu/es",
        "authorization_servers": ["https://auth.example.eu"],
        "credential_endpoint": "https://issuer.example.eu/es/credential",
        "nonce_endpoint": "https://issuer.example.eu/es/nonce",
        "deferred_credential_endpoint": "https://issuer.example.eu/es/deferred",
        "credential_configurations_supported": {
            "pid_dc_sd_jwt": {
                "format": "dc+sd-jwt",
                "vct": "urn:eudi:pid:1",
                "cryptographic_binding_methods_supported": ["jwk"],
                "proof_types_supported": {
                    "jwt": { "proof_signing_alg_values_supported": ["ES256", "RS256"] }
                }
            },
            "pid_vc_sd_jwt": {
                "format": "vc+sd-jwt",
                "vct": "urn:eudi:pid:1"
            },
            "pid_mdoc": {
                "format": "mso_mdoc",
                "doctype": "eu.europa.ec.eudi.pid.1"
            }
        }
    });
    let meta = CredentialIssuerMetadata::from_json(&serde_json::to_vec(&meta_json).unwrap())
        .expect("valid metadata");
    meta.validate(Some("https://issuer.example.eu/es")).unwrap();
    assert_eq!(
        meta.validate(Some("https://other.example.eu")),
        Err(EaaError::InvalidProtocolRequest)
    );
    assert_eq!(
        meta.credential_configurations_supported["pid_dc_sd_jwt"].format,
        CredentialFormat::DcSdJwt
    );
    assert_eq!(
        meta.credential_configurations_supported["pid_vc_sd_jwt"].format,
        CredentialFormat::VcSdJwt
    );
    assert_eq!(
        meta.credential_configurations_supported["pid_mdoc"].format,
        CredentialFormat::MsoMdoc
    );

    // CredentialRequest + immediate & deferred CredentialResponse + NonceResponse
    let req = CredentialRequest {
        credential_configuration_id: Some("pid_dc_sd_jwt".into()),
        proof: Some(CredentialProof {
            proof_type: "jwt".into(),
            jwt: Some("a.b.c".into()),
        }),
        ..Default::default()
    };
    let req_bytes = req.to_json_bytes().unwrap();
    assert_eq!(CredentialRequest::from_json(&req_bytes).unwrap(), req);

    let immediate =
        CredentialResponse::from_json(br#"{"credentials":[{"credential":"eyJ.eyJ.c2ln~"}]}"#)
            .unwrap();
    assert!(!immediate.is_deferred());
    assert_eq!(immediate.credential_strings(), vec!["eyJ.eyJ.c2ln~"]);

    let deferred =
        CredentialResponse::from_json(br#"{"transaction_id":"tx-999","interval":5}"#).unwrap();
    assert!(deferred.is_deferred());
    assert_eq!(deferred.transaction_id.as_deref(), Some("tx-999"));

    // Ambiguous (both credential and transaction_id) MUST fail closed
    assert_eq!(
        CredentialResponse::from_json(br#"{"credential":"abc","transaction_id":"tx-999"}"#),
        Err(EaaError::InvalidProtocolRequest)
    );

    let nonce =
        NonceResponse::from_json(br#"{"c_nonce":"n-123","c_nonce_expires_in":60}"#).unwrap();
    assert_eq!(nonce.c_nonce, "n-123");
}

#[test]
fn oid4vci_proof_jwt_ecdsa_p256_and_rsa_jwk_and_x5c_sign_verify_and_rejections() {
    let (mut ec_key, ec_cert, _, _) = generate_ec_p256_key("Wallet Holder EC");
    let (mut rsa_key, rsa_cert) = generate_rsa_2048_key("Wallet Holder RSA");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

    // 1. ECDSA P-256 with header `jwk`
    let ec_jwk_jwt = build_proof_jwt(
        &mut ec_key,
        SignatureAlgorithm::EcdsaP256Sha256,
        &ProofJwtOptions {
            issuer: Some("firmica-wallet".into()),
            audience: "https://issuer.example.eu".into(),
            issued_at: now,
            nonce: Some("c-nonce-ec-1".into()),
            header_key: ProofHeaderKey::Jwk,
        },
    )
    .unwrap();
    let v_ec = verify_proof_jwt(
        &ec_jwk_jwt,
        "https://issuer.example.eu",
        Some("c-nonce-ec-1"),
    )
    .expect("EC JWK proof valid");
    assert_eq!(v_ec.algorithm, SignatureAlgorithm::EcdsaP256Sha256);
    assert_eq!(v_ec.issuer.as_deref(), Some("firmica-wallet"));
    assert_eq!(v_ec.nonce.as_deref(), Some("c-nonce-ec-1"));
    assert_eq!(v_ec.jwk.as_ref().unwrap()["kty"], "EC");
    assert!(v_ec.x5c_der.is_empty());

    // Wrong audience or wrong nonce MUST fail closed
    assert_eq!(
        verify_proof_jwt(&ec_jwk_jwt, "https://evil.example.eu", Some("c-nonce-ec-1")),
        Err(EaaError::InvalidKeyBinding)
    );
    assert_eq!(
        verify_proof_jwt(
            &ec_jwk_jwt,
            "https://issuer.example.eu",
            Some("wrong-nonce")
        ),
        Err(EaaError::InvalidKeyBinding)
    );

    // 2. ECDSA P-256 with header `x5c`
    let ec_x5c_jwt = build_proof_jwt(
        &mut ec_key,
        SignatureAlgorithm::EcdsaP256Sha256,
        &ProofJwtOptions {
            issuer: None,
            audience: "https://issuer.example.eu".into(),
            issued_at: now,
            nonce: Some("c-nonce-ec-2".into()),
            header_key: ProofHeaderKey::X5c,
        },
    )
    .unwrap();
    let v_ec_x5c = verify_proof_jwt(
        &ec_x5c_jwt,
        "https://issuer.example.eu",
        Some("c-nonce-ec-2"),
    )
    .expect("EC x5c proof valid");
    assert_eq!(v_ec_x5c.x5c_der, vec![ec_cert]);
    assert!(v_ec_x5c.jwk.is_none());

    // 3. RSA-2048 (`RS256`) with header `jwk`
    let rsa_jwk_jwt = build_proof_jwt(
        &mut rsa_key,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &ProofJwtOptions {
            issuer: Some("firmica-wallet".into()),
            audience: "https://issuer.example.eu".into(),
            issued_at: now,
            nonce: Some("c-nonce-rsa-1".into()),
            header_key: ProofHeaderKey::Jwk,
        },
    )
    .unwrap();
    let v_rsa = verify_proof_jwt(
        &rsa_jwk_jwt,
        "https://issuer.example.eu",
        Some("c-nonce-rsa-1"),
    )
    .expect("RSA JWK proof valid");
    assert_eq!(v_rsa.algorithm, SignatureAlgorithm::RsaPkcs1v15Sha256);
    assert_eq!(v_rsa.jwk.as_ref().unwrap()["kty"], "RSA");

    // 4. RSA-2048 (`PS256`) with header `x5c`
    let rsa_x5c_jwt = build_proof_jwt(
        &mut rsa_key,
        SignatureAlgorithm::RsaPssSha256,
        &ProofJwtOptions {
            issuer: None,
            audience: "https://issuer.example.eu".into(),
            issued_at: now,
            nonce: Some("c-nonce-rsa-2".into()),
            header_key: ProofHeaderKey::X5c,
        },
    )
    .unwrap();
    let v_rsa_x5c = verify_proof_jwt(
        &rsa_x5c_jwt,
        "https://issuer.example.eu",
        Some("c-nonce-rsa-2"),
    )
    .expect("RSA PS256 x5c proof valid");
    assert_eq!(v_rsa_x5c.algorithm, SignatureAlgorithm::RsaPssSha256);
    assert_eq!(v_rsa_x5c.x5c_der, vec![rsa_cert]);

    // 5. Reject tampered RSA signature
    let mut parts: Vec<String> = rsa_jwk_jwt.split('.').map(ToOwned::to_owned).collect();
    let mut sig = B64_URL.decode(&parts[2]).unwrap();
    sig[0] ^= 0xFF;
    parts[2] = B64_URL.encode(&sig);
    let tampered = parts.join(".");
    assert_eq!(
        verify_proof_jwt(
            &tampered,
            "https://issuer.example.eu",
            Some("c-nonce-rsa-1")
        ),
        Err(EaaError::InvalidSignature)
    );

    // 6. Reject JWK containing private key field `d`
    let mut bad_jwk = public_jwk_from_cert_der(&ec_key.identity().certificate_der).unwrap();
    bad_jwk["d"] = json!("AAAA");
    let hdr = B64_URL.encode(
        serde_json::to_vec(&json!({
            "alg": "ES256",
            "typ": "openid4vci-proof+jwt",
            "jwk": bad_jwk,
        }))
        .unwrap(),
    );
    let pay = B64_URL.encode(
        serde_json::to_vec(&json!({
            "aud": "https://issuer.example.eu",
            "iat": 1_800_000_000u64,
        }))
        .unwrap(),
    );
    let forged = format!("{hdr}.{pay}.{}", B64_URL.encode([0u8; 64]));
    assert_eq!(
        verify_proof_jwt(&forged, "https://issuer.example.eu", None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 7. iat freshness & clock-skew bounds via verify_proof_jwt_at
    assert!(verify_proof_jwt_at(
        &ec_jwk_jwt,
        "https://issuer.example.eu",
        Some("c-nonce-ec-1"),
        now + Duration::from_secs(30),
        Duration::from_secs(300),
        Duration::from_secs(60),
    )
    .is_ok());
    // Stale proof (> max_age) MUST fail
    assert_eq!(
        verify_proof_jwt_at(
            &ec_jwk_jwt,
            "https://issuer.example.eu",
            Some("c-nonce-ec-1"),
            now + Duration::from_secs(600),
            Duration::from_secs(300),
            Duration::from_secs(60),
        ),
        Err(EaaError::InvalidKeyBinding)
    );
    // Far-future proof (> max_future_skew) MUST fail
    assert_eq!(
        verify_proof_jwt_at(
            &ec_jwk_jwt,
            "https://issuer.example.eu",
            Some("c-nonce-ec-1"),
            now - Duration::from_secs(120),
            Duration::from_secs(300),
            Duration::from_secs(60),
        ),
        Err(EaaError::InvalidKeyBinding)
    );
}

#[test]
fn oid4vp_uri_parsing_client_id_schemes_and_signed_request_object() {
    let dcql = DcqlQuery {
        credentials: vec![CredentialQuery {
            id: "pid_sd".into(),
            format: CredentialFormat::DcSdJwt,
            meta: Some(CredentialQueryMeta {
                vct_values: Some(vec!["urn:eudi:pid:1".into()]),
                doctype_value: None,
            }),
            claims: Some(vec![ClaimQuery {
                id: Some("gn".into()),
                path: vec![ClaimPathSegment::Key("given_name".into())],
                values: None,
                intent_to_retain: None,
            }]),
            claim_sets: None,
            multiple: None,
            require_cryptographic_holder_binding: Some(true),
        }],
        credential_sets: None,
    };

    // 1. x509_san_dns + direct_post round-trip
    let req = AuthorizationRequest {
        response_type: Some(OID4VP_RESPONSE_TYPE_VP_TOKEN.into()),
        response_mode: Some(ResponseMode::DirectPost),
        client_id: "x509_san_dns:rp.example.eu".into(),
        response_uri: Some("https://rp.example.eu/vp/callback".into()),
        nonce: Some("nonce-123".into()),
        state: Some("state-456".into()),
        dcql_query: Some(dcql.clone()),
        ..Default::default()
    };
    let uri = req.to_uri().unwrap();
    let parsed = parse_oid4vp_uri(&uri).unwrap();
    assert_eq!(parsed, req);
    assert_eq!(
        parsed.parsed_client_id().unwrap(),
        ClientIdScheme::X509SanDns("rp.example.eu".into())
    );

    // 2. All OID4VP 1.0 client_id schemes
    let hash_b64 = B64_URL.encode([0xABu8; 32]);
    assert_eq!(
        ClientIdScheme::parse("redirect_uri:https://rp.example.eu/cb").unwrap(),
        ClientIdScheme::RedirectUri("https://rp.example.eu/cb".into())
    );
    assert_eq!(
        ClientIdScheme::parse(&format!("x509_hash:{hash_b64}")).unwrap(),
        ClientIdScheme::X509Hash(hash_b64)
    );
    assert_eq!(
        ClientIdScheme::parse("verifier_attestation:https://rp.example.eu").unwrap(),
        ClientIdScheme::VerifierAttestation("https://rp.example.eu".into())
    );
    // Reject unknown prefix & private redirect_uri
    assert!(ClientIdScheme::parse("unknown_scheme:foo").is_err());
    assert!(ClientIdScheme::parse("redirect_uri:https://127.0.0.1/cb").is_err());
    assert!(ClientIdScheme::parse("x509_san_dns:localhost").is_err());

    // 3. redirect_uri: client_id MUST match response_uri for direct_post.jwt
    let mut bad_redir = req.clone();
    bad_redir.response_mode = Some(ResponseMode::DirectPostJwt);
    bad_redir.client_id = "redirect_uri:https://other.example.eu/cb".into();
    assert_eq!(bad_redir.validate(), Err(EaaError::InvalidProtocolRequest));

    // 4. By-reference request_uri
    let by_ref = AuthorizationRequest {
        client_id: "x509_san_dns:rp.example.eu".into(),
        request_uri: Some("https://rp.example.eu/requests/42".into()),
        request_uri_method: Some("post".into()),
        ..Default::default()
    };
    let by_ref_uri = by_ref.to_uri().unwrap();
    assert_eq!(parse_oid4vp_uri(&by_ref_uri).unwrap(), by_ref);

    // 5. Fragment response_mode
    let frag = AuthorizationRequest {
        response_type: Some(OID4VP_RESPONSE_TYPE_VP_TOKEN.into()),
        response_mode: Some(ResponseMode::Fragment),
        client_id: "redirect_uri:https://rp.example.eu/frag".into(),
        redirect_uri: Some("https://rp.example.eu/frag".into()),
        nonce: Some("nonce-frag".into()),
        dcql_query: Some(dcql),
        ..Default::default()
    };
    assert_eq!(parse_oid4vp_uri(&frag.to_uri().unwrap()).unwrap(), frag);

    // 6. Cryptographic `client_id` binding & outer `expected_client_id` enforcement
    let (_, ca_cert_der, ca_cert, ca_pkey) =
        generate_ec_p256_cert_with_san("EU Verifier CA", "ca.example.eu", None);
    let (mut ca_signed_key, leaf_der, _, _) = generate_ec_p256_cert_with_san(
        "rp.example.eu",
        "rp.example.eu",
        Some((&ca_pkey, &ca_cert)),
    );
    let (mut wrong_san_key, wrong_san_der, _, _) = generate_ec_p256_cert_with_san(
        "other.example.eu",
        "other.example.eu",
        Some((&ca_pkey, &ca_cert)),
    );
    let (mut self_signed_san_key, self_signed_san_der, _, _) =
        generate_ec_p256_cert_with_san("rp.example.eu", "rp.example.eu", None);

    // 6a. x509_san_dns: valid CA-signed leaf with matching dNSName SAN
    let valid_san_jar = sign_vp_jar(
        &mut ca_signed_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [B64_STD.encode(&leaf_der), B64_STD.encode(&ca_cert_der)],
        }),
        &req,
    );
    let verified_san =
        parse_vp_request_object(&valid_san_jar, "x509_san_dns:rp.example.eu", None).unwrap();
    assert_eq!(verified_san.request, req);
    assert_eq!(
        verified_san.signer,
        VpRequestSigner::X509Chain(vec![leaf_der.clone(), ca_cert_der.clone()])
    );

    // 6b. x509_san_dns: mismatched outer expected_client_id MUST fail closed
    assert_eq!(
        parse_vp_request_object(&valid_san_jar, "x509_san_dns:other.example.eu", None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 6c. x509_san_dns: wrong SAN in leaf cert MUST fail closed
    let wrong_san_jar = sign_vp_jar(
        &mut wrong_san_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [B64_STD.encode(&wrong_san_der), B64_STD.encode(&ca_cert_der)],
        }),
        &req,
    );
    assert_eq!(
        parse_vp_request_object(&wrong_san_jar, "x509_san_dns:rp.example.eu", None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 6d. x509_san_dns: self-signed x5c claiming arbitrary SAN MUST fail closed
    let self_signed_jar = sign_vp_jar(
        &mut self_signed_san_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [B64_STD.encode(&self_signed_san_der)],
        }),
        &req,
    );
    assert_eq!(
        parse_vp_request_object(&self_signed_jar, "x509_san_dns:rp.example.eu", None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 6e. x509_san_dns: bare `jwk` header MUST fail closed
    let jwk_only_jar = sign_vp_jar(
        &mut ca_signed_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "jwk": public_jwk_from_cert_der(&leaf_der).unwrap(),
        }),
        &req,
    );
    assert_eq!(
        parse_vp_request_object(&jwk_only_jar, "x509_san_dns:rp.example.eu", None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 6f. x509_san_dns: unsigned plain JSON MUST fail closed
    let unsigned_san_json = serde_json::to_string(&req).unwrap();
    assert_eq!(
        parse_vp_request_object(&unsigned_san_json, "x509_san_dns:rp.example.eu", None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 6g. x509_hash: valid matching leaf DER SHA-256 succeeds; wrong hash & jwk-only fail closed
    let leaf_hash = B64_URL.encode(firmica_signing::certificate_fingerprint(&leaf_der));
    let mut hash_req = req.clone();
    hash_req.client_id = format!("x509_hash:{leaf_hash}");
    let valid_hash_jar = sign_vp_jar(
        &mut ca_signed_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [B64_STD.encode(&leaf_der)],
        }),
        &hash_req,
    );
    let verified_hash =
        parse_vp_request_object(&valid_hash_jar, &hash_req.client_id, None).unwrap();
    assert_eq!(
        verified_hash.signer,
        VpRequestSigner::X509Chain(vec![leaf_der.clone()])
    );

    let wrong_hash_jar = sign_vp_jar(
        &mut wrong_san_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [B64_STD.encode(&wrong_san_der)],
        }),
        &hash_req,
    );
    assert_eq!(
        parse_vp_request_object(&wrong_hash_jar, &hash_req.client_id, None),
        Err(EaaError::InvalidKeyBinding)
    );
    let hash_jwk_only = sign_vp_jar(
        &mut ca_signed_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "jwk": public_jwk_from_cert_der(&leaf_der).unwrap(),
        }),
        &hash_req,
    );
    assert_eq!(
        parse_vp_request_object(&hash_jwk_only, &hash_req.client_id, None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 6h. redirect_uri: unsigned JSON accepted; signed JWS MUST be rejected (OID4VP 1.0 §5.9.3)
    let mut redir_req = req.clone();
    redir_req.client_id = "redirect_uri:https://rp.example.eu/vp/callback".into();
    let unsigned_redir = serde_json::to_string(&redir_req).unwrap();
    let verified_redir =
        parse_vp_request_object(&unsigned_redir, &redir_req.client_id, None).unwrap();
    assert_eq!(verified_redir.signer, VpRequestSigner::Unsigned);
    let signed_redir = sign_vp_jar(
        &mut ca_signed_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [B64_STD.encode(&leaf_der)],
        }),
        &redir_req,
    );
    assert_eq!(
        parse_vp_request_object(&signed_redir, &redir_req.client_id, None),
        Err(EaaError::InvalidKeyBinding)
    );

    // 6i. verifier_attestation: fails closed on both unsigned JSON and signed JWS
    let mut att_req = req.clone();
    att_req.client_id = "verifier_attestation:https://rp.example.eu".into();
    assert_eq!(
        parse_vp_request_object(
            &serde_json::to_string(&att_req).unwrap(),
            &att_req.client_id,
            None,
        ),
        Err(EaaError::InvalidKeyBinding)
    );
    let signed_att = sign_vp_jar(
        &mut ca_signed_key,
        json!({
            "alg": "ES256",
            "typ": "oauth-authz-req+jwt",
            "x5c": [B64_STD.encode(&leaf_der)],
        }),
        &att_req,
    );
    assert_eq!(
        parse_vp_request_object(&signed_att, &att_req.client_id, None),
        Err(EaaError::UnsupportedAlgorithm)
    );
}

#[test]
fn dcql_matching_and_vp_token_verification_for_sd_jwt_vc_and_iso_18013_5_mdoc() {
    let (mut issuer_key, _, _, _) = generate_ec_p256_key("EU PID Issuer");
    let (mut holder_key, _, hx, hy) = generate_ec_p256_key("Wallet Holder");
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

    // Issue real SD-JWT VC PID
    let holder_jwk = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": B64_URL.encode(&hx),
        "y": B64_URL.encode(&hy),
    });
    let mut plain = Map::new();
    plain.insert("issuing_country".into(), json!("ES"));
    plain.insert(
        "address".into(),
        json!({ "locality": "Madrid", "postal_code": "28001" }),
    );
    let sd_jwt_compact = issue_sd_jwt(
        &mut issuer_key,
        SignatureAlgorithm::EcdsaP256Sha256,
        &SdJwtIssueOptions {
            typ: "dc+sd-jwt".into(),
            vct: "urn:eudi:pid:1".into(),
            issuer: "https://pid.example.eu".into(),
            subject: Some("holder-1".into()),
            issued_at: now,
            expires_at: Some(now + Duration::from_secs(86_400)),
            sd_alg: DigestAlgorithm::Sha256,
            plain_claims: plain,
            selective_claims: vec![
                ("given_name".into(), json!("Ada"), "salt-1".into()),
                ("family_name".into(), json!("Lovelace"), "salt-2".into()),
            ],
            holder_jwk: Some(holder_jwk),
            status_reference: None,
            decoy_count: 1,
        },
    )
    .unwrap();
    let verified_sd = verify_sd_jwt(&sd_jwt_compact, None, None, None).unwrap();

    // Issue real ISO/IEC 18013-5 mdoc mDL
    let device_cose_key = CborValue::Map(vec![
        (cbor_int(1), cbor_int(2)),
        (cbor_int(-1), cbor_int(1)),
        (cbor_int(-2), CborValue::Bytes(hx)),
        (cbor_int(-3), CborValue::Bytes(hy)),
    ]);
    let mut namespaces = BTreeMap::new();
    namespaces.insert(
        "org.iso.18013.5.1".into(),
        vec![
            (
                "family_name".into(),
                CborValue::Text("Lovelace".into()),
                vec![0x11; 16],
            ),
            ("age_over_18".into(), CborValue::Bool(true), vec![0x22; 16]),
        ],
    );
    let mdoc_doc_cbor = issue_mdoc(
        &mut issuer_key,
        SignatureAlgorithm::EcdsaP256Sha256,
        &MdocIssueOptions {
            doc_type: "org.iso.18013.5.1.mDL".into(),
            digest_algorithm: DigestAlgorithm::Sha256,
            validity_info: MdocValidityInfo {
                signed: "2026-12-01T00:00:00Z".into(),
                valid_from: "2026-12-01T00:00:00Z".into(),
                valid_until: "2027-12-01T00:00:00Z".into(),
                expected_update: None,
            },
            namespaces,
            device_key_cose: Some(device_cose_key),
            status_reference: None,
        },
    )
    .unwrap();
    let verified_mdoc = verify_mdoc(&mdoc_doc_cbor, None, None).unwrap().remove(0);

    // Combined DCQL query requesting both SD-JWT VC PID and ISO 18013-5 mDL
    let dcql = DcqlQuery {
        credentials: vec![
            CredentialQuery {
                id: "eu_pid".into(),
                format: CredentialFormat::DcSdJwt,
                meta: Some(CredentialQueryMeta {
                    vct_values: Some(vec!["urn:eudi:pid:1".into()]),
                    doctype_value: None,
                }),
                claims: Some(vec![
                    ClaimQuery {
                        id: Some("gn".into()),
                        path: vec![ClaimPathSegment::Key("given_name".into())],
                        values: Some(vec![json!("Ada")]),
                        intent_to_retain: None,
                    },
                    ClaimQuery {
                        id: Some("city".into()),
                        path: vec![
                            ClaimPathSegment::Key("address".into()),
                            ClaimPathSegment::Key("locality".into()),
                        ],
                        values: Some(vec![json!("Madrid")]),
                        intent_to_retain: None,
                    },
                ]),
                claim_sets: None,
                multiple: Some(false),
                require_cryptographic_holder_binding: Some(true),
            },
            CredentialQuery {
                id: "eu_mdl".into(),
                format: CredentialFormat::MsoMdoc,
                meta: Some(CredentialQueryMeta {
                    vct_values: None,
                    doctype_value: Some("org.iso.18013.5.1.mDL".into()),
                }),
                claims: Some(vec![
                    ClaimQuery {
                        id: None,
                        path: vec![
                            ClaimPathSegment::Key("org.iso.18013.5.1".into()),
                            ClaimPathSegment::Key("age_over_18".into()),
                        ],
                        values: Some(vec![json!(true)]),
                        intent_to_retain: Some(false),
                    },
                    ClaimQuery {
                        id: None,
                        path: vec![
                            ClaimPathSegment::Key("org.iso.18013.5.1".into()),
                            ClaimPathSegment::Key("family_name".into()),
                        ],
                        values: None,
                        intent_to_retain: Some(false),
                    },
                ]),
                claim_sets: None,
                multiple: Some(false),
                require_cryptographic_holder_binding: Some(true),
            },
        ],
        credential_sets: Some(vec![CredentialSetQuery {
            options: vec![vec!["eu_pid".into(), "eu_mdl".into()]],
            required: true,
            purpose: Some(json!("Verify identity and driving entitlement")),
        }]),
    };

    // Deterministic DCQL evaluation
    let eval = evaluate_dcql_query(
        &dcql,
        &[
            WalletCredential::SdJwt(&verified_sd),
            WalletCredential::Mdoc(&verified_mdoc),
        ],
    )
    .unwrap();
    assert!(eval.satisfied);
    assert!(eval.missing_query_ids.is_empty());
    assert_eq!(eval.matches["eu_pid"][0].credential_index, 0);
    assert_eq!(eval.matches["eu_mdl"][0].credential_index, 1);

    // Missing mDL -> unsatisfied with missing_query_ids == ["eu_mdl"]
    let partial = evaluate_dcql_query(&dcql, &[WalletCredential::SdJwt(&verified_sd)]).unwrap();
    assert!(!partial.satisfied);
    assert_eq!(partial.missing_query_ids, vec!["eu_mdl"]);

    // Build holder-bound OpenID4VP VpTokenResponse for BOTH credentials!
    let client_id = "x509_san_dns:verifier.example.eu";
    let response_uri = "https://verifier.example.eu/vp/direct_post";
    let nonce = "verifier-nonce-2026-xyz";
    let state = "session-state-99";

    let sd_presentation = present_sd_jwt(
        &sd_jwt_compact,
        &["given_name"],
        Some((
            &mut holder_key,
            SignatureAlgorithm::EcdsaP256Sha256,
            client_id,
            nonce,
            now + Duration::from_secs(30),
        )),
    )
    .unwrap();

    let transcript =
        build_openid4vp_session_transcript(client_id, nonce, response_uri, None).unwrap();
    let mdoc_device_resp = present_mdoc_device_response(
        &mdoc_doc_cbor,
        &mut holder_key,
        SignatureAlgorithm::EcdsaP256Sha256,
        &transcript,
    )
    .unwrap();

    let mut vp_resp = VpTokenResponse::new(Some(state.into()));
    vp_resp.add_sd_jwt("eu_pid", sd_presentation);
    vp_resp.add_mdoc_cbor("eu_mdl", &mdoc_device_resp);

    // Verify valid presentation
    let verified_vp = verify_vp_token_response(
        &vp_resp,
        Some(&dcql),
        &VpVerificationOptions {
            expected_client_id: client_id,
            expected_nonce: nonce,
            expected_response_uri: Some(response_uri),
            expected_state: Some(state),
            jwk_thumbprint: None,
            custom_session_transcript_cbor: None,
            fallback_issuer_cert_der: None,
        },
    )
    .expect("valid holder-bound SD-JWT VC + mdoc VP response");
    assert_eq!(verified_vp.state.as_deref(), Some(state));
    assert!(verified_vp.dcql_evaluation.unwrap().satisfied);
    assert!(matches!(
        &verified_vp.presentations["eu_pid"][0],
        VerifiedVpCredential::SdJwt(sd) if sd.key_binding.is_some()
    ));
    assert!(matches!(
        &verified_vp.presentations["eu_mdl"][0],
        VerifiedVpCredential::Mdoc(md) if md.device_signed_verified == Some(true)
    ));

    // Reject replayed/wrong nonce
    assert_eq!(
        verify_vp_token_response(
            &vp_resp,
            Some(&dcql),
            &VpVerificationOptions {
                expected_client_id: client_id,
                expected_nonce: "replayed-other-nonce",
                expected_response_uri: Some(response_uri),
                expected_state: Some(state),
                jwk_thumbprint: None,
                custom_session_transcript_cbor: None,
                fallback_issuer_cert_der: None,
            },
        )
        .unwrap_err(),
        EaaError::InvalidKeyBinding
    );

    // Reject wrong audience (`client_id`)
    assert_eq!(
        verify_vp_token_response(
            &vp_resp,
            Some(&dcql),
            &VpVerificationOptions {
                expected_client_id: "x509_san_dns:evil.example.eu",
                expected_nonce: nonce,
                expected_response_uri: Some(response_uri),
                expected_state: Some(state),
                jwk_thumbprint: None,
                custom_session_transcript_cbor: None,
                fallback_issuer_cert_der: None,
            },
        )
        .unwrap_err(),
        EaaError::InvalidKeyBinding
    );

    // Reject wrong `response_uri` (breaks mdoc OpenID4VPHandover transcript!)
    assert_eq!(
        verify_vp_token_response(
            &vp_resp,
            Some(&dcql),
            &VpVerificationOptions {
                expected_client_id: client_id,
                expected_nonce: nonce,
                expected_response_uri: Some("https://evil.example.eu/steal"),
                expected_state: Some(state),
                jwk_thumbprint: None,
                custom_session_transcript_cbor: None,
                fallback_issuer_cert_der: None,
            },
        )
        .unwrap_err(),
        EaaError::InvalidKeyBinding
    );

    // Reject stripped `kb+jwt` on SD-JWT VC when holder binding is required
    let mut stripped_kb = VpTokenResponse::new(Some(state.into()));
    stripped_kb.add_sd_jwt("eu_pid", sd_jwt_compact);
    stripped_kb.add_mdoc_cbor("eu_mdl", &mdoc_device_resp);
    assert_eq!(
        verify_vp_token_response(
            &stripped_kb,
            Some(&dcql),
            &VpVerificationOptions {
                expected_client_id: client_id,
                expected_nonce: nonce,
                expected_response_uri: Some(response_uri),
                expected_state: Some(state),
                jwk_thumbprint: None,
                custom_session_transcript_cbor: None,
                fallback_issuer_cert_der: None,
            },
        )
        .unwrap_err(),
        EaaError::InvalidKeyBinding
    );

    // Reject stripped `DeviceSigned` on mdoc when holder binding is required
    let mut stripped_dev = VpTokenResponse::new(Some(state.into()));
    stripped_dev.add_mdoc_cbor("eu_mdl", &mdoc_doc_cbor);
    assert_eq!(
        verify_vp_token_response(
            &stripped_dev,
            None,
            &VpVerificationOptions {
                expected_client_id: client_id,
                expected_nonce: nonce,
                expected_response_uri: Some(response_uri),
                expected_state: Some(state),
                jwk_thumbprint: None,
                custom_session_transcript_cbor: None,
                fallback_issuer_cert_der: None,
            },
        )
        .unwrap_err(),
        EaaError::InvalidKeyBinding
    );

    // DCQL claim_sets preference order & alternative credential_sets + VpTokenResponse Draft 24 / 1.0 JSON parsing
    let alt_dcql = DcqlQuery {
        credentials: vec![
            CredentialQuery {
                id: "pid_alt".into(),
                format: CredentialFormat::DcSdJwt,
                meta: Some(CredentialQueryMeta {
                    vct_values: Some(vec!["urn:eudi:pid:1".into()]),
                    doctype_value: None,
                }),
                claims: Some(vec![
                    ClaimQuery {
                        id: Some("missing_claim".into()),
                        path: vec![ClaimPathSegment::Key("nonexistent".into())],
                        values: None,
                        intent_to_retain: None,
                    },
                    ClaimQuery {
                        id: Some("given".into()),
                        path: vec![ClaimPathSegment::Key("given_name".into())],
                        values: None,
                        intent_to_retain: None,
                    },
                ]),
                claim_sets: Some(vec![vec!["missing_claim".into()], vec!["given".into()]]),
                multiple: None,
                require_cryptographic_holder_binding: Some(true),
            },
            CredentialQuery {
                id: "optional_cred".into(),
                format: CredentialFormat::MsoMdoc,
                meta: Some(CredentialQueryMeta {
                    vct_values: None,
                    doctype_value: Some("urn:nonexistent:doc".into()),
                }),
                claims: None,
                claim_sets: None,
                multiple: None,
                require_cryptographic_holder_binding: None,
            },
        ],
        credential_sets: Some(vec![
            CredentialSetQuery {
                options: vec![vec!["optional_cred".into()], vec!["pid_alt".into()]],
                required: true,
                purpose: None,
            },
            CredentialSetQuery {
                options: vec![vec!["optional_cred".into()]],
                required: false,
                purpose: None,
            },
        ]),
    };
    let alt_eval =
        evaluate_dcql_query(&alt_dcql, &[WalletCredential::SdJwt(&verified_sd)]).unwrap();
    assert!(alt_eval.satisfied);
    assert_eq!(
        alt_eval.matches["pid_alt"][0].matched_claims,
        vec![vec![ClaimPathSegment::Key("given_name".into())]]
    );

    let draft24_vp =
        VpTokenResponse::from_json(br#"{"vp_token":{"eu_pid":"a.b.c~"},"state":"s1"}"#).unwrap();
    assert_eq!(draft24_vp.vp_token["eu_pid"], vec!["a.b.c~"]);
    assert_eq!(draft24_vp.state.as_deref(), Some("s1"));
}
