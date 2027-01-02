use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize, C14nMode};
use der::{
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString},
    Any, Decode, Encode, Sequence,
};
use firmica_signing::DigestAlgorithm;
use firmica_validation::{
    assess_document_signing, build_ocsp_request, build_ocsp_request_sha1, parse_iso8601_time,
    parse_trusted_list, parse_verified_trusted_list, parse_verified_trusted_list_with_policy,
    verify_certificate_chain, verify_crl, verify_ocsp_response, ChainStatus, RevocationSource,
    RevocationStatus, TrustAnchor, TslError, TslVerificationPolicy, ASI_FOR_ESIGNATURES,
    QUALIFIER_NOT_QUALIFIED, QUALIFIER_QC_WITH_QSCD, SERVICE_STATUS_GRANTED,
    SERVICE_STATUS_WITHDRAWN, SERVICE_TYPE_CA_QC, TSL_TYPE_EU_GENERIC, TSL_TYPE_EU_LOTL,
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

fn sign_tsl_enveloped(
    unsigned_tsl_xml: &str,
    signer_cert_der: &[u8],
    signer_key: &PKey<Private>,
) -> String {
    let root_c14n = canonicalize::<&str>(unsigned_tsl_xml, C14nMode::Exclusive, None, &[]).unwrap();
    let root_digest = B64.encode(DigestAlgorithm::Sha256.digest(&root_c14n));

    let signed_props = concat!(
        r#"<xades:SignedProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Id="tsl-signed-props">"#,
        r#"<xades:SignedSignatureProperties><xades:SigningTime>2026-01-01T00:00:00Z</xades:SigningTime></xades:SignedSignatureProperties>"#,
        r#"</xades:SignedProperties>"#
    );
    let props_c14n = canonicalize::<&str>(signed_props, C14nMode::Exclusive, None, &[]).unwrap();
    let props_digest = B64.encode(DigestAlgorithm::Sha256.digest(&props_c14n));

    let signed_info = format!(
        concat!(
            r#"<ds:SignedInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
            r#"<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
            r#"<ds:Reference URI="">"#,
            r#"<ds:Transforms>"#,
            r#"<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>"#,
            r#"<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"</ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<ds:DigestValue>{root_digest}</ds:DigestValue>"#,
            r#"</ds:Reference>"#,
            r##"<ds:Reference URI="#tsl-signed-props" Type="http://uri.etsi.org/01903#SignedProperties">"##,
            r#"<ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms>"#,
            r#"<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<ds:DigestValue>{props_digest}</ds:DigestValue>"#,
            r#"</ds:Reference>"#,
            r#"</ds:SignedInfo>"#
        ),
        root_digest = root_digest,
        props_digest = props_digest
    );
    let si_c14n = canonicalize::<&str>(&signed_info, C14nMode::Exclusive, None, &[]).unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), signer_key).unwrap();
    signer.update(&si_c14n).unwrap();
    let sig_val = B64.encode(signer.sign_to_vec().unwrap());

    let signature_block = format!(
        concat!(
            r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#" Id="tsl-sig">"#,
            "{signed_info}",
            "<ds:SignatureValue>{sig_val}</ds:SignatureValue>",
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>{cert}</ds:X509Certificate></ds:X509Data></ds:KeyInfo>",
            r##"<ds:Object><xades:QualifyingProperties xmlns:xades="http://uri.etsi.org/01903/v1.3.2#" Target="#tsl-sig">{signed_props}</xades:QualifyingProperties></ds:Object>"##,
            "</ds:Signature>"
        ),
        signed_info = signed_info,
        sig_val = sig_val,
        cert = B64.encode(signer_cert_der),
        signed_props = signed_props
    );

    let close_tag = "</TrustServiceStatusList>";
    let pos = unsigned_tsl_xml.rfind(close_tag).unwrap();
    let mut out = String::with_capacity(unsigned_tsl_xml.len() + signature_block.len());
    out.push_str(&unsigned_tsl_xml[..pos]);
    out.push_str(&signature_block);
    out.push_str(close_tag);
    out
}

#[test]
fn verifies_signed_eu_lotl_to_member_state_tsl_and_rejects_tampering() {
    let oj_key = rsa_key();
    let es_signer_key = rsa_key();
    let rogue_key = rsa_key();
    let ca_key = rsa_key();

    let (_, oj_cert_der) = build_cert("EU OJ LOTL Signer", 1, &oj_key, None, false, None, false);
    let (_, es_signer_der) = build_cert(
        "ES TSL Scheme Operator",
        2,
        &es_signer_key,
        None,
        false,
        None,
        false,
    );
    let (_, rogue_der) = build_cert("Rogue TSL Signer", 3, &rogue_key, None, false, None, false);
    let (_, ca_der) = build_cert("ES Qualified CA", 4, &ca_key, None, true, None, false);

    let now = SystemTime::now() + Duration::from_secs(60);
    let next_update_future =
        firmica_validation::format_iso8601_time(now + Duration::from_secs(86_400 * 10));
    let next_update_past =
        firmica_validation::format_iso8601_time(now - Duration::from_secs(86_400));

    let unsigned_lotl = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>350</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_LOTL}</TSLType>
    <SchemeTerritory>EU</SchemeTerritory>
    <ListIssueDateTime>2026-01-01T00:00:00Z</ListIssueDateTime>
    <NextUpdate><dateTime>{next_update_future}</dateTime></NextUpdate>
    <PointersToOtherTSL>
      <OtherTSLPointer>
        <ServiceDigitalIdentities>
          <ServiceDigitalIdentity>
            <DigitalId><X509Certificate>{es_signer}</X509Certificate></DigitalId>
          </ServiceDigitalIdentity>
        </ServiceDigitalIdentities>
        <TSLLocation>https://sedeaplicaciones.minetur.gob.es/Prestadores/TSL/TSL.xml</TSLLocation>
        <AdditionalInformation>
          <OtherInformation><SchemeTerritory>ES</SchemeTerritory></OtherInformation>
          <OtherInformation><TSLType>{TSL_TYPE_EU_GENERIC}</TSLType></OtherInformation>
          <OtherInformation><MimeType>application/vnd.etsi.tsl+xml</MimeType></OtherInformation>
        </AdditionalInformation>
      </OtherTSLPointer>
    </PointersToOtherTSL>
  </SchemeInformation>
</TrustServiceStatusList>"#,
        es_signer = B64.encode(&es_signer_der)
    );

    let signed_lotl = sign_tsl_enveloped(&unsigned_lotl, &oj_cert_der, &oj_key);
    let oj_anchor = TrustAnchor::from_der(oj_cert_der.clone()).unwrap();

    // 1. Unsigned LOTL is rejected by verified parser.
    assert_eq!(
        parse_verified_trusted_list(
            unsigned_lotl.as_bytes(),
            std::slice::from_ref(&oj_anchor),
            now
        ),
        Err(TslError::Unsigned)
    );

    // 2. Signed LOTL verifies against pinned OJ pivot certificate.
    let lotl_summary = parse_verified_trusted_list(
        signed_lotl.as_bytes(),
        std::slice::from_ref(&oj_anchor),
        now,
    )
    .unwrap();
    assert!(lotl_summary.signature_verified);
    assert_eq!(lotl_summary.tsl_type.as_deref(), Some(TSL_TYPE_EU_LOTL));
    let es_ptr = lotl_summary.pointer_for_territory("es").unwrap();
    assert_eq!(es_ptr.signing_certificates.len(), 1);

    // 3. Build and sign the ES Member State TSL using the LOTL-endorsed ES signer.
    let unsigned_es_tsl = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>200</TSLSequenceNumber>
    <TSLType>{TSL_TYPE_EU_GENERIC}</TSLType>
    <SchemeTerritory>ES</SchemeTerritory>
    <NextUpdate><dateTime>{next_update_future}</dateTime></NextUpdate>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="es">ES TSP</Name></TSPName></TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="es">ES Qualified CA</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
            <StatusStartingTime>2024-01-01T00:00:00Z</StatusStartingTime>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#,
        ca = B64.encode(&ca_der)
    );
    let signed_es_tsl = sign_tsl_enveloped(&unsigned_es_tsl, &es_signer_der, &es_signer_key);
    let es_summary =
        parse_verified_trusted_list(signed_es_tsl.as_bytes(), &es_ptr.signing_certificates, now)
            .unwrap();
    assert!(es_summary.signature_verified);
    assert_eq!(es_summary.anchors.len(), 1);

    // 4. Tampering with the TSL body invalidates the signature.
    let tampered = signed_es_tsl.replace("ES Qualified CA", "Rogue Qualified CA");
    assert_eq!(
        parse_verified_trusted_list(tampered.as_bytes(), &es_ptr.signing_certificates, now),
        Err(TslError::InvalidSignature)
    );

    // 5. Valid signature by an untrusted signer is rejected.
    let rogue_signed = sign_tsl_enveloped(&unsigned_es_tsl, &rogue_der, &rogue_key);
    assert_eq!(
        parse_verified_trusted_list(rogue_signed.as_bytes(), &es_ptr.signing_certificates, now),
        Err(TslError::UntrustedSigner)
    );

    // 6. Signer expired at verification time -> SignerExpired.
    assert_eq!(
        parse_verified_trusted_list(
            signed_es_tsl.as_bytes(),
            &es_ptr.signing_certificates,
            now + Duration::from_secs(86_400 * 60),
        ),
        Err(TslError::SignerExpired)
    );

    // 7. Expired TSL NextUpdate rejected under default policy, allowed when policy disables NextUpdate check.
    let expired_unsigned = unsigned_es_tsl.replace(&next_update_future, &next_update_past);
    let expired_signed = sign_tsl_enveloped(&expired_unsigned, &es_signer_der, &es_signer_key);
    assert_eq!(
        parse_verified_trusted_list(expired_signed.as_bytes(), &es_ptr.signing_certificates, now),
        Err(TslError::Expired)
    );
    let historical = parse_verified_trusted_list_with_policy(
        expired_signed.as_bytes(),
        &es_ptr.signing_certificates,
        now,
        &TslVerificationPolicy {
            enforce_next_update: false,
            allow_sha1_reference_digest: false,
            ..TslVerificationPolicy::default()
        },
    )
    .unwrap();
    assert!(historical.signature_verified);
}

#[test]
fn parses_service_history_intervals_and_qualification_criteria() {
    let ca_key = rsa_key();
    let leaf_key = rsa_key();
    let (ca_x509, ca_der) = build_cert("Historical CA", 1, &ca_key, None, true, None, false);
    let (_, leaf_der) = build_cert(
        "Historical Leaf",
        2,
        &leaf_key,
        Some((&ca_x509, &ca_key)),
        false,
        None,
        false,
    );

    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>10</TSLSequenceNumber>
    <SchemeTerritory>ES</SchemeTerritory>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="en">Hist TSP</Name></TSPName></TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Historical CA/QC</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>{SERVICE_STATUS_WITHDRAWN}</ServiceStatus>
            <StatusStartingTime>2025-06-01T00:00:00Z</StatusStartingTime>
          </ServiceInformation>
          <ServiceHistory>
            <ServiceHistoryInstance>
              <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
              <ServiceName><Name xml:lang="en">Historical CA/QC</Name></ServiceName>
              <ServiceDigitalIdentity>
                <DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId>
              </ServiceDigitalIdentity>
              <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
              <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>
              <ServiceInformationExtensions>
                <Extension Critical="true">
                  <AdditionalServiceInformation>
                    <URI>{ASI_FOR_ESIGNATURES}</URI>
                  </AdditionalServiceInformation>
                </Extension>
                <Extension Critical="true">
                  <Qualifications>
                    <QualificationElement>
                      <Qualifiers>
                        <Qualifier uri="{QUALIFIER_QC_WITH_QSCD}"/>
                      </Qualifiers>
                      <CriteriaList assert="all">
                        <KeyUsage>
                          <KeyUsageBit name="digitalSignature">true</KeyUsageBit>
                          <KeyUsageBit name="keyCertSign">false</KeyUsageBit>
                        </KeyUsage>
                      </CriteriaList>
                    </QualificationElement>
                    <QualificationElement>
                      <Qualifiers>
                        <Qualifier uri="{QUALIFIER_NOT_QUALIFIED}"/>
                      </Qualifiers>
                      <CriteriaList assert="all">
                        <KeyUsage>
                          <KeyUsageBit name="nonRepudiation">true</KeyUsageBit>
                        </KeyUsage>
                      </CriteriaList>
                    </QualificationElement>
                  </Qualifications>
                </Extension>
              </ServiceInformationExtensions>
            </ServiceHistoryInstance>
          </ServiceHistory>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#,
        ca = B64.encode(&ca_der)
    );

    let summary = parse_trusted_list(xml.as_bytes()).unwrap();
    assert!(!summary.signature_verified);
    // Withdrawn currently, so `anchors` is empty.
    assert!(summary.anchors.is_empty());
    assert_eq!(summary.services.len(), 1);

    let svc = summary.find_service_for_anchor(&ca_der).unwrap();
    let t_before = parse_iso8601_time("2019-12-31T23:59:59Z").unwrap();
    let t_active = parse_iso8601_time("2023-05-01T12:00:00Z").unwrap();
    let t_after = parse_iso8601_time("2025-06-01T00:00:00Z").unwrap();

    assert!(svc.interval_at(t_before).is_none());
    let active_interval = svc.interval_at(t_active).unwrap();
    assert!(active_interval.is_granted());
    assert_eq!(active_interval.end_time, Some(t_after));
    assert_eq!(
        active_interval.additional_service_info,
        vec![ASI_FOR_ESIGNATURES.to_owned()]
    );
    assert_eq!(active_interval.qualifications.len(), 2);

    // Historical anchor lookup restores the CA at 2023-05-01, not at 2025-06-01.
    assert_eq!(summary.anchors_at(t_active).len(), 1);
    assert!(summary.anchors_at(t_after).is_empty());
    let after_interval = svc.interval_at(t_after).unwrap();
    assert!(!after_interval.is_granted());
    assert_eq!(after_interval.status, SERVICE_STATUS_WITHDRAWN);

    // Evaluate QualificationElement CriteriaList against the synthetic leaf certificate
    // (which has digitalSignature=true, keyCertSign=false, nonRepudiation=false).
    let leaf_assessment =
        assess_document_signing(&leaf_der, SystemTime::now() + Duration::from_secs(60)).unwrap();
    assert!(active_interval.qualifications[0]
        .criteria
        .matches_certificate(&leaf_assessment));
    assert!(!active_interval.qualifications[1]
        .criteria
        .matches_certificate(&leaf_assessment));
}

#[test]
fn parses_eu_dss_constraint_xml_policy_and_rejects_malformed_or_dtd() {
    use firmica_validation::{
        parse_iso8601_time, parse_validation_policy_xml, ConstraintLevel, ValidationPolicyXmlError,
    };

    let dss_xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<ConstraintsParameters Name="Custom Strict eIDAS Policy" xmlns="http://dss.esig.europa.eu/validation/policy">
  <Description>Test policy modeled after EU DSS 6.5.2 constraint.xml</Description>
  <SignatureConstraints>
    <AcceptablePolicies Level="FAIL">
      <Id>urn:oid:2.16.724.1.3.1.1.2.1.9</Id>
    </AcceptablePolicies>
    <BasicSignatureConstraints>
      <SigningCertificate>
        <RevocationDataAvailable Level="WARN" />
        <KeyUsage Level="INFORM" />
      </SigningCertificate>
    </BasicSignatureConstraints>
  </SignatureConstraints>
  <Cryptographic Level="FAIL">
    <AcceptableEncryptionAlgo>
      <Algo>RSA</Algo>
      <Algo>RSASSA-PSS</Algo>
      <Algo>ECDSA</Algo>
      <Algo>EdDSA</Algo>
    </AcceptableEncryptionAlgo>
    <AlgoExpirationDate Level="FAIL" Format="yyyy-MM-dd">
      <Algo Date="2012-08-01">SHA1</Algo>
      <Algo Date="2035-01-01">SHA256</Algo>
      <Algo Date="2019-10-01" Size="1536">RSA</Algo>
      <Algo Date="2029-01-01" Size="1900">RSA</Algo>
      <Algo Size="3000">RSA</Algo>
    </AlgoExpirationDate>
  </Cryptographic>
  <eIDAS>
    <TLWellSigned Level="FAIL" />
  </eIDAS>
</ConstraintsParameters>"#;

    let parsed = parse_validation_policy_xml(dss_xml).unwrap();
    assert_eq!(parsed.name.as_deref(), Some("Custom Strict eIDAS Policy"));
    assert!(parsed
        .description
        .as_deref()
        .unwrap()
        .contains("EU DSS 6.5.2"));
    assert_eq!(
        parsed.policy.expected_signature_policy.as_deref(),
        Some("urn:oid:2.16.724.1.3.1.1.2.1.9")
    );
    assert_eq!(
        parsed.policy.constraint_levels.revocation_missing,
        ConstraintLevel::Warn
    );
    assert_eq!(
        parsed.policy.constraint_levels.signing_cert_constraints,
        ConstraintLevel::Inform
    );
    assert_eq!(
        parsed.policy.constraint_levels.crypto_constraints,
        ConstraintLevel::Fail
    );
    assert!(parsed.policy.require_trusted_list_signature);
    assert!(parsed.policy.crypto_policy.allow_ed25519);
    assert!(parsed.policy.crypto_policy.allow_ecdsa_nist);
    assert_eq!(
        parsed.policy.crypto_policy.sha1_expiration,
        parse_iso8601_time("2012-08-01T00:00:00Z")
    );
    assert_eq!(parsed.policy.crypto_policy.rsa_key_size_rules.len(), 2);
    assert_eq!(
        parsed.policy.crypto_policy.rsa_key_size_rules[0].min_bits,
        1900
    );
    assert_eq!(
        parsed.policy.crypto_policy.rsa_key_size_rules[1].min_bits,
        3000
    );

    // Reject DTD / XXE
    let dtd = b"<!DOCTYPE foo><ConstraintsParameters/>";
    assert_eq!(
        parse_validation_policy_xml(dtd).unwrap_err(),
        ValidationPolicyXmlError::InvalidXml
    );

    // Reject unrecognized Level
    let bad_level = br#"<ConstraintsParameters xmlns="http://dss.esig.europa.eu/validation/policy"><Cryptographic Level="BOGUS"/></ConstraintsParameters>"#;
    assert_eq!(
        parse_validation_policy_xml(bad_level).unwrap_err(),
        ValidationPolicyXmlError::Unsupported
    );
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

#[test]
fn trust_anchor_pool_supports_pinned_ocsp_indirect_crl_and_strict_crl_crypto() {
    use firmica_validation::{
        peek_crl_cache_next_update, peek_ocsp_cache_next_update, verify_crl_detailed,
        verify_ocsp_response_detailed, CryptoAlgorithmStatus, CryptoValidationPolicy,
        RevocationCheckOptions, TrustAnchorPool,
    };

    let ca_key = rsa_key();
    let pinned_ocsp_key = rsa_key();
    let indirect_crl_key = rsa_key();
    let leaf_key = rsa_key();

    let (ca_x509, ca_der) = build_cert("Pool Revocation CA", 1, &ca_key, None, true, None, false);
    // Standalone pinned OCSP/QC anchor (self-signed, no OCSP EKU, NOT embedded in OCSP response).
    let (_, pinned_ocsp_der) = build_cert(
        "Pinned TSL OCSP/QC Responder",
        10,
        &pinned_ocsp_key,
        None,
        false,
        None,
        false,
    );
    // Standalone indirect CRL/QC issuer (has cRLSign via is_ca=true).
    let (_, indirect_crl_der) = build_cert(
        "Indirect TSL CRL/QC Issuer",
        11,
        &indirect_crl_key,
        None,
        true,
        None,
        false,
    );
    let (_, leaf_der) = build_cert(
        "Pool Revocation Leaf",
        77,
        &leaf_key,
        Some((&ca_x509, &ca_key)),
        false,
        None,
        false,
    );

    let now = SystemTime::now() + Duration::from_secs(60);
    let pool = TrustAnchorPool::from([
        TrustAnchor::from_der(pinned_ocsp_der.clone()).unwrap(),
        TrustAnchor::from_der(indirect_crl_der.clone()).unwrap(),
    ]);
    let opts = RevocationCheckOptions {
        trust_anchors: pool,
        ..RevocationCheckOptions::default()
    };

    // 1. Pinned OCSP responder with embed_cert = false must verify Good via `trust_anchors`.
    let ca_cert = Certificate::from_der(&ca_der).unwrap();
    let issuer_name_der = ca_cert.tbs_certificate.subject.to_der().unwrap();
    let issuer_key_bytes = ca_cert
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .as_bytes()
        .unwrap();
    let ocsp_signer_cert = Certificate::from_der(&pinned_ocsp_der).unwrap();

    #[derive(Sequence)]
    struct TestCertId {
        hash_alg: AlgorithmIdentifierOwned,
        name_hash: OctetString,
        key_hash: OctetString,
        serial: SerialNumber,
    }
    let build_ocsp_with_status = |cert_status_bytes: &[u8]| -> Vec<u8> {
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
            serial: SerialNumber::from(77u32),
        }
        .to_der()
        .unwrap();
        let mut sr_body = Vec::new();
        sr_body.extend_from_slice(&cid);
        sr_body.extend_from_slice(cert_status_bytes);
        sr_body.extend_from_slice(&this_update);
        let responses = wrap_tlv(0x30, &wrap_tlv(0x30, &sr_body));
        let responder_id = wrap_tlv(
            0xA1,
            &ocsp_signer_cert.tbs_certificate.subject.to_der().unwrap(),
        );
        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&responder_id);
        tbs_body.extend_from_slice(&produced_at);
        tbs_body.extend_from_slice(&responses);
        let tbs = wrap_tlv(0x30, &tbs_body);
        let mut s = Signer::new(MessageDigest::sha256(), &pinned_ocsp_key).unwrap();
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
        let basic = wrap_tlv(0x30, &basic_body);
        let oid = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1")
            .to_der()
            .unwrap();
        let oct = OctetString::new(basic).unwrap().to_der().unwrap();
        let mut rb_body = Vec::new();
        rb_body.extend_from_slice(&oid);
        rb_body.extend_from_slice(&oct);
        let mut resp_body = vec![0x0A, 0x01, 0x00];
        resp_body.extend_from_slice(&wrap_tlv(0xA0, &wrap_tlv(0x30, &rb_body)));
        wrap_tlv(0x30, &resp_body)
    };

    let good_ocsp = build_ocsp_with_status(&[0x80, 0x00]);
    let ocsp_det = verify_ocsp_response_detailed(&good_ocsp, &leaf_der, &ca_der, now, &opts);
    assert!(
        matches!(ocsp_det.status, RevocationStatus::Good { .. }),
        "pinned OCSP/QC anchor in trust_anchors must verify Good, got {:?}",
        ocsp_det.status
    );
    assert!(peek_ocsp_cache_next_update(&good_ocsp).is_some());

    // Transient OCSP `Unknown` ([0x82, 0x00]) must be rejected by pre-cache peek.
    let unknown_ocsp = build_ocsp_with_status(&[0x82, 0x00]);
    assert!(peek_ocsp_cache_next_update(&unknown_ocsp).is_none());

    // 2. Indirect CRL issuer located solely in `trust_anchors` must verify Good.
    let indirect_cert = Certificate::from_der(&indirect_crl_der).unwrap();
    let idp_val = wrap_tlv(0x30, &[0x84, 0x01, 0xFF]); // indirectCRL [4] BOOLEAN TRUE
    let idp_ext = Extension {
        extn_id: ObjectIdentifier::new_unwrap("2.5.29.28"),
        critical: true,
        extn_value: OctetString::new(idp_val).unwrap(),
    };
    let sig_alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11"),
        parameters: Some(Any::null()),
    };
    let tbs_crl = TbsCertList {
        version: Version::V2,
        signature: sig_alg.clone(),
        issuer: indirect_cert.tbs_certificate.subject,
        this_update: Time::try_from(now - Duration::from_secs(120)).unwrap(),
        next_update: Some(Time::try_from(now + Duration::from_secs(3600)).unwrap()),
        revoked_certificates: None,
        crl_extensions: Some(vec![idp_ext]),
    };
    let tbs_crl_der = tbs_crl.to_der().unwrap();
    let mut signer = Signer::new(MessageDigest::sha256(), &indirect_crl_key).unwrap();
    signer.update(&tbs_crl_der).unwrap();
    let crl_sig = signer.sign_to_vec().unwrap();
    let indirect_crl = CertificateList {
        tbs_cert_list: tbs_crl,
        signature_algorithm: sig_alg,
        signature: BitString::from_bytes(&crl_sig).unwrap(),
    }
    .to_der()
    .unwrap();

    let crl_det = verify_crl_detailed(&indirect_crl, &leaf_der, &ca_der, now, &opts);
    assert!(
        matches!(crl_det.status, RevocationStatus::Good { .. }),
        "indirect CRL/QC issuer in trust_anchors must verify Good, got {:?}",
        crl_det.status
    );

    // 3. O(1) `check_crl_crypto` and `peek_crl_cache_next_update` accept valid CRL
    //    and reject X.509 certificates or malformed BIT STRINGs.
    let policy = CryptoValidationPolicy::default();
    assert_eq!(
        policy.check_crl_crypto(&indirect_crl, now),
        CryptoAlgorithmStatus::Accepted
    );
    assert!(peek_crl_cache_next_update(&indirect_crl).is_some());

    // Passing an X.509 certificate as a CRL must be rejected.
    assert!(matches!(
        policy.check_crl_crypto(&ca_der, now),
        CryptoAlgorithmStatus::Rejected(_)
    ));
    assert!(peek_crl_cache_next_update(&ca_der).is_none());

    // Malformed BIT STRING (empty 03 00) must be rejected.
    let bad_bitstring = &[
        0x30, 0x2f, 0x30, 0x1d, 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03,
        0x02, 0x30, 0x00, 0x17, 0x0d, b'2', b'5', b'0', b'1', b'0', b'1', b'0', b'0', b'0', b'0',
        b'0', b'0', b'Z', 0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
        0x03, 0x00,
    ];
    assert!(matches!(
        policy.check_crl_crypto(bad_bitstring, now),
        CryptoAlgorithmStatus::Rejected(_)
    ));
}

#[test]
fn trust_anchor_pool_cow_isolation_iteration_and_tsl_policy_enforcement() {
    use firmica_validation::{EtsiValidationPolicy, TrustAnchorPool};

    // Empty const-constructed pool iterates cleanly with zero items.
    const EMPTY_POOL: TrustAnchorPool = TrustAnchorPool::new();
    assert!(EMPTY_POOL.is_empty());
    assert_eq!((&EMPTY_POOL).into_iter().count(), 0);

    let key1 = rsa_key();
    let key2 = rsa_key();
    let (_, ca1_der) = build_cert("Pool CA One", 201, &key1, None, true, None, false);
    let (_, ca2_der) = build_cert("Pool CA Two", 202, &key2, None, true, None, false);
    let anchor1 = TrustAnchor::from_der(ca1_der.clone()).unwrap();
    let anchor2 = TrustAnchor::from_der(ca2_der.clone()).unwrap();
    let bogus = TrustAnchor {
        certificate_der: b"not-valid-der".to_vec(),
        label: Some("Bogus CA".to_owned()),
        qualified_service_type: None,
    };

    // Invalid DER anchors are skipped uniformly by from_anchors, From<Vec>, and FromIterator.
    let empty_from_bogus = TrustAnchorPool::from_anchors(std::slice::from_ref(&bogus));
    assert!(empty_from_bogus.is_empty());
    let pool_a = TrustAnchorPool::from(vec![anchor1.clone(), bogus.clone()]);
    assert_eq!(pool_a.len(), 1);
    let pool_from_iter: TrustAnchorPool = [anchor1.clone(), bogus].into_iter().collect();
    assert_eq!(pool_from_iter.len(), 1);

    // Clone shares storage cheaply; mutating the clone via CoW does not mutate the original.
    let mut pool_b = pool_a.clone();
    pool_b.push(anchor2.clone());
    assert_eq!(pool_a.len(), 1);
    assert_eq!(pool_b.len(), 2);
    let collected: Vec<&[u8]> = (&pool_b)
        .into_iter()
        .map(|a| a.certificate_der.as_slice())
        .collect();
    assert_eq!(collected, vec![ca1_der.as_slice(), ca2_der.as_slice()]);

    // EtsiValidationPolicy::offline_with_trusted_lists must keep `trust_anchors` empty so
    // `require_trusted_list_signature` is enforced rather than bypassed via static anchor copy.
    let tsl_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <SchemeTerritory>ES</SchemeTerritory>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>
            <ServiceDigitalIdentity>
              <DigitalId>
                <X509Certificate>{}</X509Certificate>
              </DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#,
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &ca1_der)
    );
    let summary = parse_trusted_list(tsl_xml.as_bytes()).unwrap();
    let mut policy = EtsiValidationPolicy::offline_with_trusted_lists(vec![summary]);
    assert!(policy.trust_anchors.is_empty());

    let now = SystemTime::now();
    // Unsigned TSL allowed when require_trusted_list_signature == false.
    assert_eq!(policy.effective_anchor_pool_at(now, now).len(), 1);
    // Flipping require_trusted_list_signature == true now rejects the unsigned TSL cleanly.
    policy.require_trusted_list_signature = true;
    assert!(policy.effective_anchor_pool_at(now, now).is_empty());
}
