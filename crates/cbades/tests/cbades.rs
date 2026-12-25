//! Integration tests for ETSI TS 119 152-1 CB-AdES B-B, B-T, B-LT, B-LTA, multi-LTA,
//! detached payloads, `COSE_Sign` co-signing, `cSig` counter-signing, and PQC ML-DSA.

use der::{
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString, SetOfVec},
    Any, Decode, Encode, Sequence,
};
use firmica_cbades::{
    add_archive_timestamp, add_signature_timestamp, add_validation_data, archive_timestamp_input,
    cosign_multi, countersign_sign1, extract_validation_data, inspect_ltv, sign_multi, sign_sign1,
    verify, verify_detached, CbadesError, CbadesOptions, CbadesValidationData,
};
use firmica_signing::{
    format::{CommitmentType, SignatureProductionPlace},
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
    pkey::PKey,
    rsa::Rsa,
    sign::Signer as OsslSigner,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        X509Name, X509,
    },
};
use pkcs8::EncodePrivateKey;
use signature::{Keypair, Signer as SigSigner};
use std::time::{Duration, UNIX_EPOCH};
use x509_cert::{
    name::Name,
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
    Certificate, TbsCertificate, Version,
};

fn make_ec_key(cn: &str) -> (SoftwareKey, Vec<u8>) {
    let ec = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&pkey).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    cert.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_der = cert.build().to_der().unwrap();
    let pkcs8 = pkey.private_key_to_pkcs8().unwrap();
    let sk = SoftwareKey::from_pkcs8_der(
        &pkcs8,
        CertificateIdentity {
            certificate_der: cert_der.clone(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    (sk, cert_der)
}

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
    serial_number: u64,
    gen_time: GeneralizedTime,
}

/// Build a synthetic DER RFC 3161 `TimeStampToken` (CMS SignedData over `TSTInfo`)
/// signed by a synthetic RSA TSA key.
fn build_synthetic_tsa_token(data: &[u8], gen_secs: u64) -> (Vec<u8>, Vec<u8>) {
    let tsa_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Firmica Synthetic TSA")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(99).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&tsa_key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    cert.append_extension(BasicConstraints::new().build().unwrap())
        .unwrap();
    cert.append_extension(
        KeyUsage::new()
            .critical()
            .digital_signature()
            .build()
            .unwrap(),
    )
    .unwrap();
    cert.append_extension(
        ExtendedKeyUsage::new()
            .critical()
            .time_stamping()
            .build()
            .unwrap(),
    )
    .unwrap();
    cert.sign(&tsa_key, MessageDigest::sha256()).unwrap();
    let tsa_cert_der = cert.build().to_der().unwrap();
    let tsa_x509 = Certificate::from_der(&tsa_cert_der).unwrap();

    let sha256_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
    let tst_info = TstInfo {
        version: 1,
        policy: ObjectIdentifier::new_unwrap("1.2.3.4.5"),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: sha256_oid,
                parameters: None,
            },
            hashed_message: OctetString::new(DigestAlgorithm::Sha256.digest(data)).unwrap(),
        },
        serial_number: gen_secs,
        gen_time: GeneralizedTime::from_unix_duration(Duration::from_secs(gen_secs)).unwrap(),
    };
    let tst_der = tst_info.to_der().unwrap();
    let content_type_tst = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");

    // Sign via CAdES-like CMS SignedData with eContentType = id-ct-TSTInfo.
    let attr_ct =
        der::asn1::SetOfVec::try_from(vec![Any::encode_from(&content_type_tst).unwrap()]).unwrap();
    let attr_md = der::asn1::SetOfVec::try_from(vec![Any::encode_from(
        &OctetString::new(DigestAlgorithm::Sha256.digest(&tst_der)).unwrap(),
    )
    .unwrap()])
    .unwrap();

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
    let attr_scv2 = der::asn1::SetOfVec::try_from(vec![Any::encode_from(&sc_v2).unwrap()]).unwrap();

    #[derive(Sequence)]
    struct Attr {
        oid: ObjectIdentifier,
        values: SetOfVec<Any>,
    }
    let mut attrs_vec = [
        Attr {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3"),
            values: attr_ct,
        },
        Attr {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4"),
            values: attr_md,
        },
        Attr {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47"),
            values: attr_scv2,
        },
    ];
    attrs_vec.sort_by_key(|a| a.to_der().unwrap());
    let attrs_der_inner: Vec<u8> = attrs_vec.iter().flat_map(|a| a.to_der().unwrap()).collect();
    // SET OF Attribute (tag 0x31) for signing input
    let mut attrs_set = vec![0x31];
    encode_der_len(attrs_der_inner.len(), &mut attrs_set);
    attrs_set.extend_from_slice(&attrs_der_inner);

    let mut signer = OsslSigner::new(MessageDigest::sha256(), &tsa_key).unwrap();
    signer.update(&attrs_set).unwrap();
    let sig = signer.sign_to_vec().unwrap();

    let token = build_cms_tst_token(&tsa_x509, &tst_der, &attrs_der_inner, &sig);
    (token, tsa_cert_der)
}

fn encode_der_len(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    }
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    encode_der_len(body.len(), &mut out);
    out.extend_from_slice(body);
    out
}

fn build_cms_tst_token(
    cert: &Certificate,
    tst_der: &[u8],
    attrs_inner: &[u8],
    sig: &[u8],
) -> Vec<u8> {
    let sha256_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
        parameters: None,
    }
    .to_der()
    .unwrap();
    let rsa_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
        parameters: Some(Any::null()),
    }
    .to_der()
    .unwrap();
    let version3 = 3u8.to_der().unwrap();
    let version1 = 1u8.to_der().unwrap();
    let digest_algs = der_tlv(0x31, &sha256_alg);
    let econtent_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
        .to_der()
        .unwrap();
    let econtent_oct = OctetString::new(tst_der).unwrap().to_der().unwrap();
    let econtent_explicit = der_tlv(0xA0, &econtent_oct);
    let mut eci_body = econtent_oid;
    eci_body.extend_from_slice(&econtent_explicit);
    let eci = der_tlv(0x30, &eci_body);
    let certs = der_tlv(0xA0, &cert.to_der().unwrap());

    let mut ias_body = cert.tbs_certificate.issuer.to_der().unwrap();
    ias_body.extend_from_slice(&cert.tbs_certificate.serial_number.to_der().unwrap());
    let sid = der_tlv(0x30, &ias_body);

    let mut si_body = version1;
    si_body.extend_from_slice(&sid);
    si_body.extend_from_slice(&sha256_alg);
    si_body.extend_from_slice(&der_tlv(0xA0, attrs_inner));
    si_body.extend_from_slice(&rsa_alg);
    si_body.extend_from_slice(&OctetString::new(sig).unwrap().to_der().unwrap());
    let signer_infos = der_tlv(0x31, &der_tlv(0x30, &si_body));

    let mut sd_body = version3;
    sd_body.extend_from_slice(&digest_algs);
    sd_body.extend_from_slice(&eci);
    sd_body.extend_from_slice(&certs);
    sd_body.extend_from_slice(&signer_infos);
    let sd = der_tlv(0x30, &sd_body);

    let mut ci_body = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2")
        .to_der()
        .unwrap();
    ci_body.extend_from_slice(&der_tlv(0xA0, &sd));
    der_tlv(0x30, &ci_body)
}

#[test]
fn cbades_b_t_lt_lta_multi_lta_detached_cosign_and_countersign() {
    let (mut key1, cert1) = make_ec_key("CB-AdES Signer 1");
    let (mut key2, _) = make_ec_key("CB-AdES Signer 2");
    let signing_time = UNIX_EPOCH + Duration::from_secs(1_767_225_600);
    let payload = b"ETSI TS 119 152-1 CB-AdES payload bytes";

    let opts = CbadesOptions {
        content_type: Some("application/octet-stream".into()),
        production_place: Some(SignatureProductionPlace {
            city: Some("Brussels".into()),
            country_name: Some("BE".into()),
            ..Default::default()
        }),
        commitments: vec![CommitmentType::proof_of_origin()],
        ..Default::default()
    };

    // 1. CB-AdES-B-B
    let b_b = sign_sign1(
        &mut key1,
        payload,
        SignatureAlgorithm::EcdsaP256Sha256,
        &opts,
        signing_time,
    )
    .unwrap();
    let checks = verify(&b_b).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(
        checks[0].algorithm,
        Some(SignatureAlgorithm::EcdsaP256Sha256)
    );
    assert_eq!(
        checks[0].claimed_signing_time.as_deref(),
        Some("2026-01-01T00:00:00Z")
    );
    assert_eq!(
        checks[0]
            .production_place
            .as_ref()
            .and_then(|p| p.city.as_deref()),
        Some("Brussels")
    );

    // 2. Upgrade B-B -> B-T (`sigTst`)
    let val = firmica_cbades::cose::decode_cbor_bounded(&b_b).unwrap();
    let raw_sig = match val {
        ciborium::Value::Tag(18, inner) => {
            inner.into_array().unwrap()[3].clone().into_bytes().unwrap()
        }
        _ => panic!("expected Tag 18"),
    };
    let (sig_tst, tsa_cert) = build_synthetic_tsa_token(&raw_sig, 1_767_225_660);
    let b_t = add_signature_timestamp(&b_b, &sig_tst).unwrap();
    assert!(inspect_ltv(&b_t, None).unwrap().has_signature_timestamp);

    // 3. Upgrade B-T -> B-LT (`valData`)
    let b_lt = add_validation_data(
        &b_t,
        &CbadesValidationData {
            certificates_der: vec![tsa_cert, cert1],
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
        },
    )
    .unwrap();
    let lt_summary = inspect_ltv(&b_lt, None).unwrap();
    assert!(lt_summary.has_validation_data);
    assert_eq!(lt_summary.cert_count, 2);
    assert!(!extract_validation_data(&b_lt, None)
        .unwrap()
        .certificates_der
        .is_empty());

    // 4. Upgrade B-LT -> B-LTA + 2nd archive timestamp renewal!
    let arc1_in = archive_timestamp_input(&b_lt, None).unwrap();
    let (arc1_tst, _) = build_synthetic_tsa_token(&arc1_in, 1_767_225_720);
    let b_lta1 = add_archive_timestamp(&b_lt, None, &arc1_tst).unwrap();

    let arc2_in = archive_timestamp_input(&b_lta1, None).unwrap();
    let (arc2_tst, _) = build_synthetic_tsa_token(&arc2_in, 1_767_225_780);
    let b_lta2 = add_archive_timestamp(&b_lta1, None, &arc2_tst).unwrap();
    let lta_summary = inspect_ltv(&b_lta2, None).unwrap();
    assert_eq!(lta_summary.archive_timestamp_count, 2);

    // 5. Counter-sign (`cSig`)
    let countersigned = countersign_sign1(
        &b_lta2,
        &mut key2,
        SignatureAlgorithm::EcdsaP256Sha256,
        &CbadesOptions::default(),
        signing_time,
    )
    .unwrap();
    let cs_checks = verify(&countersigned).unwrap();
    assert_eq!(cs_checks.len(), 2);
    assert_eq!(cs_checks[0].status, Integrity::Valid);
    assert!(!cs_checks[0].is_countersignature);
    assert_eq!(cs_checks[1].status, Integrity::Valid);
    assert!(cs_checks[1].is_countersignature);

    // 6. Detached CB-AdES
    let detached_opts = CbadesOptions {
        detached: true,
        ..Default::default()
    };
    let det = sign_sign1(
        &mut key1,
        payload,
        SignatureAlgorithm::EcdsaP256Sha256,
        &detached_opts,
        signing_time,
    )
    .unwrap();
    assert_eq!(verify(&det), Err(CbadesError::InvalidOptions));
    assert_eq!(
        verify_detached(&det, Some(payload)).unwrap()[0].status,
        Integrity::Valid
    );
    assert_eq!(
        verify_detached(&det, Some(b"tampered payload")).unwrap()[0].status,
        Integrity::Invalid
    );

    // 7. Multi-signer `COSE_Sign` (Tag 98) + co-sign
    let multi1 = sign_multi(
        &mut key1,
        payload,
        SignatureAlgorithm::EcdsaP256Sha256,
        &CbadesOptions::default(),
        signing_time,
    )
    .unwrap();
    let multi2 = cosign_multi(
        &multi1,
        None,
        &mut key2,
        SignatureAlgorithm::EcdsaP256Sha256,
        &CbadesOptions::default(),
        signing_time,
    )
    .unwrap();
    let multi_checks = verify(&multi2).unwrap();
    assert_eq!(multi_checks.len(), 2);
    assert!(multi_checks.iter().all(|c| c.status == Integrity::Valid));
}

#[test]
fn cbades_supports_post_quantum_ml_dsa_65() {
    let seed = [0x42u8; 32].into();
    let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
    let pk = sk.verifying_key().encode();
    let oid = firmica_signing::pqc::OID_ML_DSA_65;
    let sig_alg = AlgorithmIdentifierOwned {
        oid,
        parameters: None,
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[1]).unwrap(),
        signature: sig_alg.clone(),
        issuer: "CN=CB-AdES PQC Signer".parse::<Name>().unwrap(),
        validity: Validity {
            not_before: Time::UtcTime(
                der::asn1::UtcTime::from_unix_duration(Duration::from_secs(1_735_689_600)).unwrap(),
            ),
            not_after: Time::UtcTime(
                der::asn1::UtcTime::from_unix_duration(Duration::from_secs(1_893_456_000)).unwrap(),
            ),
        },
        subject: "CN=CB-AdES PQC Signer".parse::<Name>().unwrap(),
        subject_public_key_info: SubjectPublicKeyInfoOwned {
            algorithm: sig_alg.clone(),
            subject_public_key: BitString::from_bytes(pk.as_slice()).unwrap(),
        },
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    let sig = sk.sign(&tbs.to_der().unwrap()).encode().to_vec();
    let cert_der = Certificate {
        tbs_certificate: tbs,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&sig).unwrap(),
    }
    .to_der()
    .unwrap();
    let mut soft_key = SoftwareKey::from_pkcs8_der(
        sk.to_pkcs8_der().unwrap().as_bytes(),
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();

    let cbades = sign_sign1(
        &mut soft_key,
        b"Post-Quantum CB-AdES payload",
        SignatureAlgorithm::MlDsa65,
        &CbadesOptions::default(),
        UNIX_EPOCH + Duration::from_secs(1_767_225_600),
    )
    .unwrap();
    let checks = verify(&cbades).unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(checks[0].algorithm, Some(SignatureAlgorithm::MlDsa65));
}
