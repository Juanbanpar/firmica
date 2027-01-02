use der::{
    asn1::{BitString, ObjectIdentifier},
    Decode, Encode,
};
use firmica_signing::{verification::Integrity, SignatureAlgorithm};
use firmica_validation::{
    validate_signature_etsi, CryptoAlgorithmStatus, CryptoValidationPolicy, EtsiValidationPolicy,
    RevocationStatus, SignatureValidationInput, TrustAnchor, ValidationIndication,
    ValidationSubIndication,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{
        extension::{BasicConstraints, KeyUsage},
        X509Name, X509,
    },
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::{
    crl::{CertificateList, TbsCertList},
    spki::AlgorithmIdentifierOwned,
    time::Time,
    Certificate, Version,
};

fn build_cert(
    cn: &str,
    serial: u32,
    subject_key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    is_ca: bool,
    md: MessageDigest,
) -> (X509, Vec<u8>) {
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();
    b.set_subject_name(&name).unwrap();
    if let Some((ic, _)) = issuer {
        b.set_issuer_name(ic.subject_name()).unwrap();
    } else {
        b.set_issuer_name(&name).unwrap();
    }
    b.set_pubkey(subject_key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    if is_ca {
        let mut bc = BasicConstraints::new();
        bc.critical().ca();
        b.append_extension(bc.build().unwrap()).unwrap();
        b.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
    } else {
        b.append_extension(BasicConstraints::new().build().unwrap())
            .unwrap();
        b.append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
    }
    let signer_key = issuer.map(|(_, k)| k).unwrap_or(subject_key);
    b.sign(signer_key, md).unwrap();
    let cert = b.build();
    let der = cert.to_der().unwrap();
    (cert, der)
}

fn build_crl_with_oid(
    issuer_der: &[u8],
    issuer_key: &PKey<Private>,
    sig_alg_oid: ObjectIdentifier,
    sign_fn: impl FnOnce(&[u8], &PKey<Private>) -> Vec<u8>,
) -> Vec<u8> {
    let issuer_parsed = Certificate::from_der(issuer_der).unwrap();
    let sig_alg = AlgorithmIdentifierOwned {
        oid: sig_alg_oid,
        parameters: Some(der::Any::null()),
    };
    let now = SystemTime::now();
    let tbs = TbsCertList {
        version: Version::V2,
        signature: sig_alg.clone(),
        issuer: issuer_parsed.tbs_certificate.subject,
        this_update: Time::try_from(now - Duration::from_secs(60)).unwrap(),
        next_update: Some(Time::try_from(now + Duration::from_secs(3600)).unwrap()),
        revoked_certificates: None,
        crl_extensions: None,
    };
    let tbs_der = tbs.to_der().unwrap();
    let sig_bytes = sign_fn(&tbs_der, issuer_key);
    let crl = CertificateList {
        tbs_cert_list: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&sig_bytes).unwrap(),
    };
    crl.to_der().unwrap()
}

#[test]
fn crypto_policy_accepts_brainpool_ed448_sha3_and_enforces_toggles() {
    let now = SystemTime::now();
    let policy = CryptoValidationPolicy::default();

    // Brainpool P-256r1 certificate
    let bp_key = PKey::from_ec_key(
        EcKey::generate(&EcGroup::from_curve_name(Nid::BRAINPOOL_P256R1).unwrap()).unwrap(),
    )
    .unwrap();
    let (_, bp_der) = build_cert(
        "Brainpool Leaf",
        1,
        &bp_key,
        None,
        false,
        MessageDigest::sha256(),
    );
    assert_eq!(
        policy.check_certificate_crypto(&bp_der, now),
        CryptoAlgorithmStatus::Accepted
    );
    let mut no_bp = policy.clone();
    no_bp.allow_brainpool = false;
    assert!(matches!(
        no_bp.check_certificate_crypto(&bp_der, now),
        CryptoAlgorithmStatus::Rejected(_)
    ));

    // Ed448 certificate
    let ed448_key = PKey::generate_ed448().unwrap();
    let (_, ed448_der) = build_cert(
        "Ed448 Leaf",
        2,
        &ed448_key,
        None,
        false,
        MessageDigest::null(),
    );
    assert_eq!(
        policy.check_certificate_crypto(&ed448_der, now),
        CryptoAlgorithmStatus::Accepted
    );
    let mut no_ed448 = policy.clone();
    no_ed448.allow_ed448 = false;
    assert!(matches!(
        no_ed448.check_certificate_crypto(&ed448_der, now),
        CryptoAlgorithmStatus::Rejected(_)
    ));

    // SHA3-256 signed RSA certificate
    let rsa_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (_, sha3_der) = build_cert(
        "SHA3-256 RSA Leaf",
        3,
        &rsa_key,
        None,
        false,
        MessageDigest::sha3_256(),
    );
    assert_eq!(
        policy.check_certificate_crypto(&sha3_der, now),
        CryptoAlgorithmStatus::Accepted
    );
    assert_eq!(
        policy.check_signature_algorithm(SignatureAlgorithm::RsaPkcs1v15Sha3_256, Some(2048), now),
        CryptoAlgorithmStatus::Accepted
    );
    assert_eq!(
        policy.check_signature_algorithm(SignatureAlgorithm::RsaPssSha3_512, Some(2048), now),
        CryptoAlgorithmStatus::Accepted
    );

    // SHA-1 rejected after 2013-01-01 (ETSI TS 119 312), accepted before 2013-01-01
    let before_2013 = UNIX_EPOCH + Duration::from_secs(1_300_000_000);
    assert_eq!(
        policy.check_signature_algorithm(
            SignatureAlgorithm::RsaPkcs1v15Sha1,
            Some(2048),
            before_2013
        ),
        CryptoAlgorithmStatus::Accepted
    );
    assert!(matches!(
        policy.check_signature_algorithm(SignatureAlgorithm::RsaPkcs1v15Sha1, Some(2048), now),
        CryptoAlgorithmStatus::ExpiredAt { .. }
    ));
}

#[test]
fn etsi_engine_rejects_sha1_signed_crl_under_modern_crypto_policy() {
    let ca_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (ca_cert, ca_der) = build_cert("Wave1 CA", 1, &ca_key, None, true, MessageDigest::sha256());

    let leaf_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let (_, leaf_der) = build_cert(
        "Wave1 Leaf",
        2,
        &leaf_key,
        Some((&ca_cert, &ca_key)),
        false,
        MessageDigest::sha256(),
    );

    let sig_check = firmica_signing::verification::SignatureCheck {
        status: Integrity::Valid,
        algorithm: Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        certificate_der: Some(leaf_der.clone()),
        subject: Some("CN=Wave1 Leaf".into()),
        issuer: Some("CN=Wave1 CA".into()),
        claimed_signing_time: None,
        policy: None,
        claimed_roles: Vec::new(),
        production_place: None,
        timestamp: None,
        is_countersignature: false,
        is_document_timestamp: false,
    };

    // 1. Build a valid SHA-256 signed CRL -> should pass revocation check.
    let sha256_crl = build_crl_with_oid(
        &ca_der,
        &ca_key,
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"), // sha256WithRSAEncryption
        |tbs, k| {
            let mut s = Signer::new(MessageDigest::sha256(), k).unwrap();
            s.sign_oneshot_to_vec(tbs).unwrap()
        },
    );

    let policy = EtsiValidationPolicy {
        trust_anchors: TrustAnchor {
            certificate_der: ca_der.clone(),
            label: Some("Wave1 CA".into()),
            qualified_service_type: None,
        }
        .into(),
        require_revocation_check: true,
        ..Default::default()
    };

    let ok_res = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: sig_check.clone(),
            embedded_certificates_der: vec![leaf_der.clone(), ca_der.clone()],
            embedded_crls_der: vec![sha256_crl],
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(ok_res.indication, ValidationIndication::TotalPassed);
    assert!(matches!(
        ok_res.leaf_revocation,
        Some(RevocationStatus::Good { .. })
    ));

    // 2. Build a CRL declaring sha1WithRSAEncryption (1.2.840.113549.1.1.5):
    //    CryptoValidationPolicy rejects expired SHA-1 on CRLs at current validation_time!
    let sha1_crl = build_crl_with_oid(
        &ca_der,
        &ca_key,
        ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5"), // sha1WithRSAEncryption
        |_, _| vec![0xAB; 256],
    );
    assert!(matches!(
        policy
            .crypto_policy
            .check_crl_crypto(&sha1_crl, policy.validation_time),
        CryptoAlgorithmStatus::ExpiredAt { .. }
    ));

    let bad_res = validate_signature_etsi(
        &SignatureValidationInput {
            format_label: "CAdES".into(),
            check: sig_check,
            embedded_certificates_der: vec![leaf_der, ca_der],
            embedded_crls_der: vec![sha1_crl],
            embedded_ocsps_der: Vec::new(),
            timestamps: Vec::new(),
            evidence_records: Vec::new(),
            suspicious_later_modification: false,
            is_ades: true,
        },
        &policy,
    );
    assert_eq!(bad_res.indication, ValidationIndication::Indeterminate);
    assert_eq!(
        bad_res.sub_indication,
        Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe)
    );
    assert!(matches!(
        bad_res.leaf_revocation,
        Some(RevocationStatus::Invalid)
    ));
}
