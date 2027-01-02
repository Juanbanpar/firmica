//! End-to-end tests for ETSI TS 119 411-5 V2.1.1 1-QWAC & 2-QWAC validation,
//! Compact JAdES `TLS-Certificate-Binding-v1` creation/verification, SAN wildcard matching,
//! and EU DSS 6.5.2 `XmlValidationQWACProcess` reporting.

#![cfg(all(feature = "jades", feature = "validation"))]

use base64::{engine::general_purpose::STANDARD as B64_STD, Engine};
use der::{asn1::ObjectIdentifier, Encode};
use firmica_engine::{
    dns_name_matches, export_dss_qwac_report_json, export_dss_qwac_report_xml, extract_hostname,
    parse_trusted_list, sign_tls_certificate_binding, validate_qwac,
    verify_tls_certificate_binding, CertificateIdentity, DigestAlgorithm, EtsiValidationPolicy,
    QwacProfile, QwacValidationInput, SignatureAlgorithm, TrustAnchor, ValidationIndication,
    ASI_FOR_WSA, OID_EKU_SERVER_AUTH, OID_EKU_TLS_BINDING, OID_POLICY_QCP_WEB,
    OID_POLICY_QNCP_WEB_GEN, SERVICE_STATUS_GRANTED, SERVICE_TYPE_CA_QC,
};
use firmica_signing::software_key::SoftwareKey;
use openssl::{
    asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    x509::{
        extension::{BasicConstraints, KeyUsage, SubjectAlternativeName},
        X509Extension, X509Name, X509,
    },
};
use std::time::{Duration, SystemTime};

fn der_seq(body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.push(0x81);
        out.push(body.len() as u8);
    }
    out.extend_from_slice(body);
    out
}

/// Encode QCStatements extension (`1.3.6.1.5.5.7.1.3`) with `id-etsi-qcs-QcCompliance`
/// (`0.4.0.1862.1.1`) and `id-etsi-qcs-QcType` (`0.4.0.1862.1.6`) = `[id-etsi-qct-web]`.
fn encode_qc_web_statements_der() -> Vec<u8> {
    let qc_compliance = der_seq(
        &ObjectIdentifier::new_unwrap("0.4.0.1862.1.1")
            .to_der()
            .unwrap(),
    );
    let qct_web_seq = der_seq(
        &ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.3")
            .to_der()
            .unwrap(),
    );
    let mut qc_type_inner = ObjectIdentifier::new_unwrap("0.4.0.1862.1.6")
        .to_der()
        .unwrap();
    qc_type_inner.extend_from_slice(&qct_web_seq);
    let qc_type = der_seq(&qc_type_inner);
    let mut all = qc_compliance;
    all.extend_from_slice(&qc_type);
    der_seq(&all)
}

fn make_ca() -> (PKey<Private>, X509, Vec<u8>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "EU QTSP Web CA")
        .unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(&name).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    cert.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .unwrap(),
    )
    .unwrap();
    cert.sign(&key, MessageDigest::sha256()).unwrap();
    let x509 = cert.build();
    let der = x509.to_der().unwrap();
    (key, x509, der)
}

#[allow(clippy::too_many_arguments)]
fn make_leaf(
    cn: &str,
    san_dns: &str,
    policy_oid: Option<ObjectIdentifier>,
    eku_oid: Option<ObjectIdentifier>,
    include_qc_web: bool,
    issuer_key: &PKey<Private>,
    issuer_cert: &X509,
    serial_num: u32,
) -> (Vec<u8>, Vec<u8>) {
    let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(serial_num).unwrap()).unwrap())
        .unwrap();
    cert.set_subject_name(&name).unwrap();
    cert.set_issuer_name(issuer_cert.subject_name()).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::days_from_now(180).unwrap())
        .unwrap();
    let ctx = cert.x509v3_context(Some(issuer_cert), None);
    let san = SubjectAlternativeName::new()
        .dns(san_dns)
        .build(&ctx)
        .unwrap();
    let ku = KeyUsage::new()
        .critical()
        .digital_signature()
        .build()
        .unwrap();
    let pol = policy_oid.map(|oid| {
        let pol_info = der_seq(&oid.to_der().unwrap());
        let pol_seq = der_seq(&pol_info);
        X509Extension::new_from_der(
            &Asn1Object::from_str("2.5.29.32").unwrap(),
            false,
            &Asn1OctetString::new_from_bytes(&pol_seq).unwrap(),
        )
        .unwrap()
    });
    let eku = eku_oid.map(|oid| {
        let eku_seq = der_seq(&oid.to_der().unwrap());
        X509Extension::new_from_der(
            &Asn1Object::from_str("2.5.29.37").unwrap(),
            false,
            &Asn1OctetString::new_from_bytes(&eku_seq).unwrap(),
        )
        .unwrap()
    });
    let qc = include_qc_web.then(|| {
        X509Extension::new_from_der(
            &Asn1Object::from_str("1.3.6.1.5.5.7.1.3").unwrap(),
            false,
            &Asn1OctetString::new_from_bytes(&encode_qc_web_statements_der()).unwrap(),
        )
        .unwrap()
    });
    cert.append_extension(san).unwrap();
    cert.append_extension(ku).unwrap();
    if let Some(p) = pol {
        cert.append_extension(p).unwrap();
    }
    if let Some(e) = eku {
        cert.append_extension(e).unwrap();
    }
    if let Some(q) = qc {
        cert.append_extension(q).unwrap();
    }
    cert.sign(issuer_key, MessageDigest::sha256()).unwrap();
    let der = cert.build().to_der().unwrap();
    let pkcs8 = key.private_key_to_pkcs8().unwrap();
    (pkcs8, der)
}

fn make_eutl_policy(ca_der: Vec<u8>, at_time: SystemTime) -> EtsiValidationPolicy {
    let mut anchor = TrustAnchor::from_der(ca_der.clone()).unwrap();
    anchor.qualified_service_type = Some(SERVICE_TYPE_CA_QC.to_string());
    let ca_b64 = B64_STD.encode(&ca_der);
    let tsl_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLVersionIdentifier>5</TSLVersionIdentifier>
    <TSLSequenceNumber>1</TSLSequenceNumber>
    <SchemeTerritory>EU</SchemeTerritory>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="en">EU QTSP</Name></TSPName></TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">EU QTSP Web CA</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{ca_b64}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
            <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>
            <ServiceInformationExtensions>
              <Extension Critical="true">
                <AdditionalServiceInformation>
                  <URI>{ASI_FOR_WSA}</URI>
                </AdditionalServiceInformation>
              </Extension>
            </ServiceInformationExtensions>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#
    );
    let mut tsl = parse_trusted_list(tsl_xml.as_bytes()).unwrap();
    tsl.signature_verified = true;
    EtsiValidationPolicy {
        trust_anchors: anchor.into(),
        trusted_lists: vec![tsl],
        validation_time: at_time,
        require_revocation_check: false,
        ..Default::default()
    }
}

#[test]
fn validates_1_qwac_2_qwac_and_tls_supported_by_2_qwac() {
    let now = SystemTime::now() + Duration::from_secs(60);
    let (ca_key, ca_x509, ca_der) = make_ca();
    let policy = make_eutl_policy(ca_der.clone(), now);

    // 1. Direct 1-QWAC certificate (QCP-w + serverAuth + QcCompliance + QCT_WEB)
    let (_, qwac1_der) = make_leaf(
        "bank.example.eu",
        "*.example.eu",
        Some(OID_POLICY_QCP_WEB),
        Some(OID_EKU_SERVER_AUTH),
        true,
        &ca_key,
        &ca_x509,
        10,
    );
    let r1 = validate_qwac(
        &QwacValidationInput {
            website_url: Some("https://bank.example.eu/login".into()),
            tls_cert_chain_der: vec![qwac1_der.clone()],
            ..Default::default()
        },
        &policy,
    );
    assert_eq!(r1.profile, QwacProfile::Qwac1, "errors: {:?}", r1.errors);
    assert_eq!(r1.indication, ValidationIndication::TotalPassed);
    assert!(r1.domain_matched);

    // Domain mismatch on 1-QWAC must fail closed to NotQwac.
    let r1_wrong_host = validate_qwac(
        &QwacValidationInput {
            website_url: Some("https://evil.other.eu".into()),
            tls_cert_chain_der: vec![qwac1_der],
            ..Default::default()
        },
        &policy,
    );
    assert_eq!(r1_wrong_host.profile, QwacProfile::NotQwac);
    assert!(!r1_wrong_host.domain_matched);

    // 2. Standard (non-qualified) TLS certificate + 2-QWAC certificate + Compact JAdES binding
    let (tls_ca_key, tls_ca_x509, _) = make_ca();
    let (_, tls_leaf_der) = make_leaf(
        "portal.example.eu",
        "portal.example.eu",
        None,
        Some(OID_EKU_SERVER_AUTH),
        false,
        &tls_ca_key,
        &tls_ca_x509,
        20,
    );
    let (_, other_tls_der) = make_leaf(
        "other.example.eu",
        "other.example.eu",
        None,
        Some(OID_EKU_SERVER_AUTH),
        false,
        &tls_ca_key,
        &tls_ca_x509,
        21,
    );

    let (qwac2_pkcs8, qwac2_der) = make_leaf(
        "portal.example.eu",
        "portal.example.eu",
        Some(OID_POLICY_QNCP_WEB_GEN),
        Some(OID_EKU_TLS_BINDING),
        true,
        &ca_key,
        &ca_x509,
        30,
    );
    let mut qwac2_key = SoftwareKey::from_pkcs8_der(
        &qwac2_pkcs8,
        CertificateIdentity {
            certificate_der: qwac2_der.clone(),
            additional_certificates: vec![ca_der],
        },
    )
    .unwrap();

    // Standalone 2-QWAC certificate check yields Qwac2.
    let r2_standalone = validate_qwac(
        &QwacValidationInput {
            website_url: Some("https://portal.example.eu".into()),
            tls_cert_chain_der: vec![qwac2_der],
            ..Default::default()
        },
        &policy,
    );
    assert_eq!(
        r2_standalone.profile,
        QwacProfile::Qwac2,
        "errors: {:?}",
        r2_standalone.errors
    );

    // Create ETSI TS 119 411-5 Annex B Compact JAdES TLS-Certificate-Binding-v1.
    let iat = now - Duration::from_secs(60);
    let exp = now + Duration::from_secs(3600);
    let binding_jws = sign_tls_certificate_binding(
        &mut qwac2_key,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        &[tls_leaf_der.as_slice()],
        DigestAlgorithm::Sha256,
        iat,
        exp,
        Some("qwac2-key-1"),
    )
    .unwrap();

    let parsed = verify_tls_certificate_binding(&binding_jws).unwrap();
    assert!(parsed.covers_certificate(&tls_leaf_der));
    assert!(!parsed.covers_certificate(&other_tls_der));
    assert!(parsed.is_valid_at(now));

    // Full 2-QWAC website validation yields TlsByQwac2!
    let r2 = validate_qwac(
        &QwacValidationInput {
            website_url: Some("https://portal.example.eu/dashboard".into()),
            tls_cert_chain_der: vec![tls_leaf_der.clone()],
            tls_binding_jws: Some(binding_jws.clone()),
            ..Default::default()
        },
        &policy,
    );
    assert_eq!(
        r2.profile,
        QwacProfile::TlsByQwac2,
        "errors: {:?}",
        r2.errors
    );
    assert_eq!(r2.indication, ValidationIndication::TotalPassed);
    assert!(r2.binding_check.as_ref().unwrap().covers_tls_certificate);

    // Wrong TLS cert not covered by sigD must fail closed!
    let r2_unbound = validate_qwac(
        &QwacValidationInput {
            website_url: Some("https://portal.example.eu".into()),
            tls_cert_chain_der: vec![other_tls_der],
            tls_binding_jws: Some(binding_jws.clone()),
            ..Default::default()
        },
        &policy,
    );
    assert_eq!(r2_unbound.profile, QwacProfile::NotQwac);
    assert!(
        !r2_unbound
            .binding_check
            .as_ref()
            .unwrap()
            .covers_tls_certificate
    );

    // Expired binding must fail closed!
    let expired_policy = EtsiValidationPolicy {
        validation_time: exp + Duration::from_secs(10),
        ..policy
    };
    let r2_expired = validate_qwac(
        &QwacValidationInput {
            website_url: Some("https://portal.example.eu".into()),
            tls_cert_chain_der: vec![tls_leaf_der],
            tls_binding_jws: Some(binding_jws),
            ..Default::default()
        },
        &expired_policy,
    );
    assert_eq!(r2_expired.profile, QwacProfile::NotQwac);
    assert!(
        !r2_expired
            .binding_check
            .as_ref()
            .unwrap()
            .within_validity_window
    );

    // DSS XML & JSON report exports
    let xml = export_dss_qwac_report_xml(&r2);
    assert!(xml.contains("<QWACProfile>TLS certificate supported by 2-QWAC</QWACProfile>"));
    assert!(xml.contains("<CoversTLSCertificate>true</CoversTLSCertificate>"));
    let json = export_dss_qwac_report_json(&r2);
    assert!(json.contains("\"qwacProfile\": \"TLS certificate supported by 2-QWAC\""));

    // Hostname & RFC 6125 wildcard checks
    assert_eq!(
        extract_hostname("https://Bank.Example.EU:8443/path").as_deref(),
        Some("bank.example.eu")
    );
    assert!(dns_name_matches("*.example.eu", "bank.example.eu"));
    assert!(!dns_name_matches("*.example.eu", "example.eu"));
    assert!(!dns_name_matches("*.example.eu", "a.b.example.eu"));
    assert!(!dns_name_matches("*.eu", "example.eu"));
}
