use base64::{engine::general_purpose::STANDARD as B64, Engine};
use der::{
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString},
    Any, Decode, Encode, Sequence,
};
use firmica_signing::DigestAlgorithm;
use firmica_validation::{
    build_ocsp_request, build_ocsp_request_sha1, parse_trusted_list, verify_certificate_chain,
    verify_crl, verify_ocsp_response, ChainStatus, RevocationSource, RevocationStatus, TrustAnchor,
    TslError, SERVICE_STATUS_GRANTED, SERVICE_TYPE_CA_QC,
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
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        X509Name, X509,
    },
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::{
    crl::{CertificateList, RevokedCert, TbsCertList},
    ext::Extension,
    serial_number::SerialNumber,
    spki::AlgorithmIdentifierOwned,
    time::Time,
    Certificate, Version,
};

fn build_cert(
    cn: &str,
    serial: u32,
    subject_key: &PKey<Private>,
    issuer_cert: Option<(&X509, &PKey<Private>)>,
    is_ca: bool,
    pathlen: Option<u32>,
    ocsp_eku: bool,
) -> (X509, Vec<u8>) {
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();

    let mut b = X509::builder().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();
    b.set_subject_name(&name).unwrap();
    if let Some((ic, _)) = issuer_cert {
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
        if let Some(len) = pathlen {
            bc.pathlen(len);
        }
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

    if ocsp_eku {
        b.append_extension(
            ExtendedKeyUsage::new()
                .other("1.3.6.1.5.5.7.3.9")
                .build()
                .unwrap(),
        )
        .unwrap();
    }

    let signer_key = issuer_cert.map_or(subject_key, |(_, k)| k);
    b.sign(signer_key, MessageDigest::sha256()).unwrap();
    let cert = b.build();
    let der = cert.to_der().unwrap();
    (cert, der)
}

fn rsa_key() -> PKey<Private> {
    PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
}

#[test]
fn verifies_three_level_chain_constraints_and_pem_anchors() {
    let root_key = rsa_key();
    let inter_key = rsa_key();
    let leaf_key = rsa_key();

    let (root_x509, root_der) =
        build_cert("Test Root CA", 1, &root_key, None, true, Some(1), false);
    let (inter_x509, inter_der) = build_cert(
        "Test Intermediate CA",
        2,
        &inter_key,
        Some((&root_x509, &root_key)),
        true,
        Some(0),
        false,
    );
    let (_, leaf_der) = build_cert(
        "Test Signer",
        3,
        &leaf_key,
        Some((&inter_x509, &inter_key)),
        false,
        None,
        false,
    );

    let now = SystemTime::now() + Duration::from_secs(60);
    let pem = root_x509.to_pem().unwrap();
    let anchors = TrustAnchor::from_pem_bundle(&pem);
    assert_eq!(anchors.len(), 1);

    // Full valid 3-level chain.
    let res = verify_certificate_chain(&leaf_der, std::slice::from_ref(&inter_der), &anchors, now);
    assert!(matches!(
        res.status,
        ChainStatus::Trusted { chain_len: 3, .. }
    ));
    assert_eq!(res.issuer_der.as_deref(), Some(inter_der.as_slice()));

    // Missing trust anchor -> UntrustedRoot when root is supplied in intermediates.
    let untrusted =
        verify_certificate_chain(&leaf_der, &[inter_der.clone(), root_der.clone()], &[], now);
    assert_eq!(
        untrusted.status,
        ChainStatus::UntrustedRoot { chain_len: 3 }
    );

    // Missing intermediate -> IncompleteChain.
    let incomplete = verify_certificate_chain(&leaf_der, &[], &anchors, now);
    assert_eq!(incomplete.status, ChainStatus::IncompleteChain);

    // Far future clock -> ExpiredOrNotYetValid.
    let expired = verify_certificate_chain(
        &leaf_der,
        &[inter_der],
        &anchors,
        now + Duration::from_secs(60 * 60 * 24 * 60),
    );
    assert_eq!(expired.status, ChainStatus::ExpiredOrNotYetValid);

    // PathLen=0 root with intermediate CA -> ConstraintViolation.
    let (strict_root, _) = build_cert("Strict Root", 10, &root_key, None, true, Some(0), false);
    let (sub_ca, sub_der) = build_cert(
        "Sub CA",
        11,
        &inter_key,
        Some((&strict_root, &root_key)),
        true,
        None,
        false,
    );
    let (_, leaf2_der) = build_cert(
        "Leaf 2",
        12,
        &leaf_key,
        Some((&sub_ca, &inter_key)),
        false,
        None,
        false,
    );
    let strict_anchor = TrustAnchor::from_der(strict_root.to_der().unwrap()).unwrap();
    let violation = verify_certificate_chain(&leaf2_der, &[sub_der], &[strict_anchor], now);
    assert_eq!(violation.status, ChainStatus::ConstraintViolation);
}

#[test]
fn verifies_rfc5280_crl_good_revoked_and_stale() {
    let ca_key = rsa_key();
    let leaf_key = rsa_key();
    let (ca_x509, ca_der) = build_cert("CRL Issuer CA", 1, &ca_key, None, true, None, false);
    let (_, leaf_der) = build_cert(
        "CRL Subject",
        42,
        &leaf_key,
        Some((&ca_x509, &ca_key)),
        false,
        None,
        false,
    );

    let ca_cert = Certificate::from_der(&ca_der).unwrap();
    let now = UNIX_EPOCH + Duration::from_secs(1_760_000_000);
    let this_up = Time::GeneralTime(
        GeneralizedTime::from_system_time(now - Duration::from_secs(60)).unwrap(),
    );
    let next_up = Time::GeneralTime(
        GeneralizedTime::from_system_time(now + Duration::from_secs(3600)).unwrap(),
    );
    let sha256_rsa = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        parameters: Some(Any::null()),
    };

    let build_signed_crl = |revoked: Option<Vec<RevokedCert>>, signer: &PKey<Private>| -> Vec<u8> {
        let tbs = TbsCertList {
            version: Version::V2,
            signature: sha256_rsa.clone(),
            issuer: ca_cert.tbs_certificate.subject.clone(),
            this_update: this_up,
            next_update: Some(next_up),
            revoked_certificates: revoked,
            crl_extensions: None,
        };
        let tbs_der = tbs.to_der().unwrap();
        let mut s = Signer::new(MessageDigest::sha256(), signer).unwrap();
        s.update(&tbs_der).unwrap();
        let sig = s.sign_to_vec().unwrap();
        CertificateList {
            tbs_cert_list: tbs,
            signature_algorithm: sha256_rsa.clone(),
            signature: BitString::from_bytes(&sig).unwrap(),
        }
        .to_der()
        .unwrap()
    };

    let clean_crl = build_signed_crl(None, &ca_key);
    assert!(matches!(
        verify_crl(&clean_crl, &leaf_der, &ca_der, now),
        RevocationStatus::Good {
            source: RevocationSource::Crl,
            ..
        }
    ));

    // Stale CRL -> Invalid.
    assert_eq!(
        verify_crl(
            &clean_crl,
            &leaf_der,
            &ca_der,
            now + Duration::from_secs(7200)
        ),
        RevocationStatus::Invalid
    );

    // Wrong signer key -> Invalid.
    let rogue_key = rsa_key();
    let forged_crl = build_signed_crl(None, &rogue_key);
    assert_eq!(
        verify_crl(&forged_crl, &leaf_der, &ca_der, now),
        RevocationStatus::Invalid
    );

    // Revoked serial 42 with reason keyCompromise (1) -> ENUMERATED(1) = [0x0A, 0x01, 0x01].
    let reason_ext = Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.21"),
        critical: false,
        extn_value: OctetString::new(vec![0x0A, 0x01, 0x01]).unwrap(),
    };
    let revoked_entry = RevokedCert {
        serial_number: SerialNumber::from(42u32),
        revocation_date: this_up,
        crl_entry_extensions: Some(vec![reason_ext]),
    };
    let rev_crl = build_signed_crl(Some(vec![revoked_entry]), &ca_key);
    assert!(matches!(
        verify_crl(&rev_crl, &leaf_der, &ca_der, now),
        RevocationStatus::Revoked {
            source: RevocationSource::Crl,
            reason: Some(ref r),
            ..
        } if r == "keyCompromise"
    ));
}

#[test]
fn builds_ocsp_requests_and_verifies_direct_and_delegated_responses() {
    let ca_key = rsa_key();
    let responder_key = rsa_key();
    let leaf_key = rsa_key();

    let (ca_x509, ca_der) = build_cert("OCSP Issuer CA", 1, &ca_key, None, true, None, false);
    let (_, delegated_der) = build_cert(
        "Delegated OCSP Responder",
        2,
        &responder_key,
        Some((&ca_x509, &ca_key)),
        false,
        None,
        true,
    );
    let (_, bad_delegated_der) = build_cert(
        "Non-OCSP Cert",
        3,
        &responder_key,
        Some((&ca_x509, &ca_key)),
        false,
        None,
        false,
    );
    let (_, leaf_der) = build_cert(
        "OCSP Leaf",
        99,
        &leaf_key,
        Some((&ca_x509, &ca_key)),
        false,
        None,
        false,
    );

    // Build both SHA-256 and SHA-1 OCSPRequests.
    let req256 = build_ocsp_request(&leaf_der, &ca_der, DigestAlgorithm::Sha256).unwrap();
    let req1 = build_ocsp_request_sha1(&leaf_der, &ca_der).unwrap();
    assert!(!req256.is_empty() && !req1.is_empty());

    let ca_cert = Certificate::from_der(&ca_der).unwrap();
    let issuer_name_der = ca_cert.tbs_certificate.subject.to_der().unwrap();
    let issuer_key_bytes = ca_cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .unwrap();

    #[derive(Sequence)]
    struct TestCertId {
        hash_alg: AlgorithmIdentifierOwned,
        name_hash: OctetString,
        key_hash: OctetString,
        serial: SerialNumber,
    }

    let make_ocsp = |signer_cert_der: &Vec<u8>,
                     signer_key: &PKey<Private>,
                     embed_cert: bool,
                     cert_status_bytes: &[u8]|
     -> Vec<u8> {
        let signer_cert = Certificate::from_der(signer_cert_der).unwrap();
        let now = SystemTime::now();
        let produced_at = GeneralizedTime::from_system_time(now)
            .unwrap()
            .to_der()
            .unwrap();
        let this_update = GeneralizedTime::from_system_time(now - Duration::from_secs(10))
            .unwrap()
            .to_der()
            .unwrap();

        let cid = TestCertId {
            hash_alg: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
                parameters: Some(Any::null()),
            },
            name_hash: OctetString::new(DigestAlgorithm::Sha256.digest(&issuer_name_der)).unwrap(),
            key_hash: OctetString::new(DigestAlgorithm::Sha256.digest(issuer_key_bytes)).unwrap(),
            serial: SerialNumber::from(99u32),
        }
        .to_der()
        .unwrap();

        let mut sr_body = Vec::new();
        sr_body.extend_from_slice(&cid);
        sr_body.extend_from_slice(cert_status_bytes);
        sr_body.extend_from_slice(&this_update);
        let sr = wrap_tlv(0x30, &sr_body);
        let responses = wrap_tlv(0x30, &sr);

        let responder_name = signer_cert.tbs_certificate.subject.to_der().unwrap();
        let responder_id = wrap_tlv(0xA1, &responder_name);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&responder_id);
        tbs_body.extend_from_slice(&produced_at);
        tbs_body.extend_from_slice(&responses);
        let tbs = wrap_tlv(0x30, &tbs_body);

        let mut s = Signer::new(MessageDigest::sha256(), signer_key).unwrap();
        s.update(&tbs).unwrap();
        let sig = s.sign_to_vec().unwrap();

        let sha256_rsa = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
            parameters: Some(Any::null()),
        }
        .to_der()
        .unwrap();
        let sig_bits = BitString::from_bytes(&sig).unwrap().to_der().unwrap();

        let mut basic_body = Vec::new();
        basic_body.extend_from_slice(&tbs);
        basic_body.extend_from_slice(&sha256_rsa);
        basic_body.extend_from_slice(&sig_bits);
        if embed_cert {
            let certs_seq = wrap_tlv(0x30, signer_cert_der);
            basic_body.extend_from_slice(&wrap_tlv(0xA0, &certs_seq));
        }
        let basic = wrap_tlv(0x30, &basic_body);

        let oid = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1")
            .to_der()
            .unwrap();
        let oct = OctetString::new(basic).unwrap().to_der().unwrap();
        let mut rb_body = Vec::new();
        rb_body.extend_from_slice(&oid);
        rb_body.extend_from_slice(&oct);
        let resp_bytes = wrap_tlv(0xA0, &wrap_tlv(0x30, &rb_body));

        let mut ocsp_body = Vec::new();
        ocsp_body.extend_from_slice(&[0x0A, 0x01, 0x00]); // ENUMERATED successful(0)
        ocsp_body.extend_from_slice(&resp_bytes);
        wrap_tlv(0x30, &ocsp_body)
    };

    let now = SystemTime::now() + Duration::from_secs(5);

    // 1. Direct CA-signed OCSP Good ([0] IMPLICIT NULL = 0x80, 0x00).
    let good_direct = make_ocsp(&ca_der, &ca_key, false, &[0x80, 0x00]);
    assert!(matches!(
        verify_ocsp_response(&good_direct, &leaf_der, &ca_der, now),
        RevocationStatus::Good {
            source: RevocationSource::Ocsp,
            ..
        }
    ));

    // 2. Delegated OCSP responder with id-kp-OCSPSigning EKU -> Good.
    let good_delegated = make_ocsp(&delegated_der, &responder_key, true, &[0x80, 0x00]);
    assert!(matches!(
        verify_ocsp_response(&good_delegated, &leaf_der, &ca_der, now),
        RevocationStatus::Good {
            source: RevocationSource::Ocsp,
            ..
        }
    ));

    // 3. Delegated cert missing id-kp-OCSPSigning EKU -> Invalid!
    let bad_delegated = make_ocsp(&bad_delegated_der, &responder_key, true, &[0x80, 0x00]);
    assert_eq!(
        verify_ocsp_response(&bad_delegated, &leaf_der, &ca_der, now),
        RevocationStatus::Invalid
    );

    // 4. Revoked ([1] IMPLICIT RevokedInfo).
    let rev_time = GeneralizedTime::from_system_time(now - Duration::from_secs(60))
        .unwrap()
        .to_der()
        .unwrap();
    let rev_status = wrap_tlv(0xA1, &rev_time);
    let revoked_resp = make_ocsp(&ca_der, &ca_key, false, &rev_status);
    assert!(matches!(
        verify_ocsp_response(&revoked_resp, &leaf_der, &ca_der, now),
        RevocationStatus::Revoked {
            source: RevocationSource::Ocsp,
            ..
        }
    ));
}

#[test]
fn parses_etsi_ts119612_tsl_and_rejects_dtd() {
    let ca_key = rsa_key();
    let leaf_key = rsa_key();
    let (ca_x509, ca_der) = build_cert("FNMT Synthetic CA", 1, &ca_key, None, true, None, false);
    let (_, leaf_der) = build_cert(
        "Ciudadano Test",
        2,
        &leaf_key,
        Some((&ca_x509, &ca_key)),
        false,
        None,
        false,
    );
    let (_, withdrawn_der) = build_cert("Withdrawn CA", 3, &ca_key, None, true, None, false);

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>152</TSLSequenceNumber>
    <SchemeTerritory>ES</SchemeTerritory>
    <NextUpdate><dateTime>2027-01-01T00:00:00Z</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="es">FNMT-RCM</Name></TSPName></TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="es">AC FNMT Usuarios</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
          </ServiceInformation>
        </TSPService>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="es">Withdrawn CA</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/withdrawn</ServiceStatus>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#,
        B64.encode(&ca_der),
        B64.encode(&withdrawn_der)
    );

    let summary = parse_trusted_list(xml.as_bytes()).unwrap();
    assert_eq!(summary.scheme_territory.as_deref(), Some("ES"));
    assert_eq!(summary.sequence_number, Some(152));
    assert_eq!(summary.anchors.len(), 1);
    assert_eq!(
        summary.anchors[0].label.as_deref(),
        Some("AC FNMT Usuarios")
    );
    assert_eq!(
        summary.anchors[0].qualified_service_type.as_deref(),
        Some(SERVICE_TYPE_CA_QC)
    );

    let now = SystemTime::now() + Duration::from_secs(60);
    let chain = verify_certificate_chain(&leaf_der, &[], &summary.anchors, now);
    assert!(matches!(
        chain.status,
        ChainStatus::Trusted { chain_len: 2, .. }
    ));
    assert_eq!(
        chain
            .matched_anchor
            .as_ref()
            .and_then(|a| a.qualified_service_type.as_deref()),
        Some(SERVICE_TYPE_CA_QC)
    );

    let dtd_xml = b"<!DOCTYPE foo [<!ENTITY xxe 'bad'>]><TrustServiceStatusList/>";
    assert_eq!(parse_trusted_list(dtd_xml), Err(TslError::Invalid));
}

fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(tag);
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(body.len() as u8);
    } else {
        out.push(0x82);
        out.push((body.len() >> 8) as u8);
        out.push((body.len() & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}
