#![cfg(all(feature = "cades", feature = "validation"))]

use firmica_engine::{
    validate_document, validate_document_with_options, DigestAlgorithm, DocumentValidationOptions,
    EtsiValidationPolicy, PoeKind, SignatureAlgorithm, TrustAnchor, ValidationIndication,
};
use firmica_signing::{
    format::{CadesOptions, ContentMode, Format},
    software_key::SoftwareKey,
    CertificateIdentity,
};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    rsa::Rsa,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        X509Builder, X509NameBuilder,
    },
};
use std::{fs, process::Command, time::SystemTime};

fn gen_ca_signer_and_tsa() -> (Vec<u8>, SoftwareKey, Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let signer_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let tsa_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();

    let mut ca_name = X509NameBuilder::new().unwrap();
    ca_name
        .append_entry_by_nid(Nid::COMMONNAME, "Wave7 ERS Root CA")
        .unwrap();
    let ca_name = ca_name.build();
    let mut ca_b = X509Builder::new().unwrap();
    ca_b.set_version(2).unwrap();
    ca_b.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(1).unwrap()).unwrap())
        .unwrap();
    ca_b.set_subject_name(&ca_name).unwrap();
    ca_b.set_issuer_name(&ca_name).unwrap();
    ca_b.set_pubkey(&ca_key).unwrap();
    ca_b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    ca_b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    ca_b.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    ca_b.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()
            .unwrap(),
    )
    .unwrap();
    ca_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let ca_x = ca_b.build();
    let ca_der = ca_x.to_der().unwrap();

    let mut s_name = X509NameBuilder::new().unwrap();
    s_name
        .append_entry_by_nid(Nid::COMMONNAME, "Wave7 ERS Signer")
        .unwrap();
    let s_name = s_name.build();
    let mut s_b = X509Builder::new().unwrap();
    s_b.set_version(2).unwrap();
    s_b.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(2).unwrap()).unwrap())
        .unwrap();
    s_b.set_subject_name(&s_name).unwrap();
    s_b.set_issuer_name(&ca_name).unwrap();
    s_b.set_pubkey(&signer_key).unwrap();
    s_b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    s_b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    s_b.append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    s_b.append_extension(
        KeyUsage::new()
            .critical()
            .digital_signature()
            .non_repudiation()
            .build()
            .unwrap(),
    )
    .unwrap();
    s_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let s_der = s_b.build().to_der().unwrap();

    let mut t_name = X509NameBuilder::new().unwrap();
    t_name
        .append_entry_by_nid(Nid::COMMONNAME, "Wave7 ERS TSA")
        .unwrap();
    let t_name = t_name.build();
    let mut t_b = X509Builder::new().unwrap();
    t_b.set_version(2).unwrap();
    t_b.set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(3).unwrap()).unwrap())
        .unwrap();
    t_b.set_subject_name(&t_name).unwrap();
    t_b.set_issuer_name(&ca_name).unwrap();
    t_b.set_pubkey(&tsa_key).unwrap();
    t_b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    t_b.set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    t_b.append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    t_b.append_extension(
        ExtendedKeyUsage::new()
            .critical()
            .time_stamping()
            .build()
            .unwrap(),
    )
    .unwrap();
    t_b.sign(&ca_key, MessageDigest::sha256()).unwrap();
    let t_x = t_b.build();

    let sw = SoftwareKey::from_pkcs8_der(
        &signer_key.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: s_der,
            additional_certificates: vec![ca_der.clone()],
        },
    )
    .unwrap();

    (
        ca_der,
        sw,
        t_x.to_pem().unwrap(),
        tsa_key.private_key_to_pem_pkcs8().unwrap(),
        ca_x.to_pem().unwrap(),
    )
}

fn openssl_tsa_reply(
    req_der: &[u8],
    tsa_cert_pem: &[u8],
    tsa_key_pem: &[u8],
    ca_cert_pem: &[u8],
) -> Vec<u8> {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("firmica-wave7-tsa-{}-{nonce}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let req_path = dir.join("req.tsq");
    let resp_path = dir.join("resp.tsr");
    let cert_path = dir.join("tsa.crt");
    let key_path = dir.join("tsa.key");
    let ca_path = dir.join("ca.crt");
    let serial_path = dir.join("tsa.srl");
    let cfg_path = dir.join("tsa.cnf");
    fs::write(&req_path, req_der).unwrap();
    fs::write(&cert_path, tsa_cert_pem).unwrap();
    fs::write(&key_path, tsa_key_pem).unwrap();
    fs::write(&ca_path, ca_cert_pem).unwrap();
    fs::write(&serial_path, "01\n").unwrap();
    fs::write(
        &cfg_path,
        format!(
            "[tsa]\ndefault_tsa = tsa_config\n[tsa_config]\nserial = {}\ndigests = sha256, sha384, sha512\ndefault_policy = 1.2.3.4.1\nsigner_cert = {}\nsigner_key = {}\ncerts = {}\nsigner_digest = sha256\ness_cert_id_alg = sha256\n",
            serial_path.display(),
            cert_path.display(),
            key_path.display(),
            ca_path.display(),
        ),
    )
    .unwrap();
    let out = Command::new("openssl")
        .args([
            "ts",
            "-reply",
            "-config",
            cfg_path.to_str().unwrap(),
            "-queryfile",
            req_path.to_str().unwrap(),
            "-out",
            resp_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl ts -reply failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let bytes = fs::read(&resp_path).unwrap();
    let _ = fs::remove_dir_all(&dir);
    bytes
}

#[test]
fn engine_integrates_embedded_and_external_evidence_records_as_etsi_poes() {
    let (ca_der, mut key, tsa_cert_pem, tsa_key_pem, ca_pem) = gen_ca_signer_and_tsa();
    let doc = b"Wave 7 ERS POE integration test payload".to_vec();

    // 1. Create a plain CAdES-B-B signature (NO signature timestamp).
    let cades_b = firmica_engine::signing::sign(
        "doc.bin",
        &doc,
        &mut key,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        Format::Cades(CadesOptions::new(ContentMode::Attached)),
    )
    .unwrap();

    // 2. Embed an RFC 4998 ASN.1 Evidence Record inside the CAdES signature!
    let cades_with_er = firmica_cades::ers::add_embedded_evidence_record(
        &cades_b,
        None,
        DigestAlgorithm::Sha256,
        1001,
        |req| {
            Ok::<_, std::convert::Infallible>(openssl_tsa_reply(
                req,
                &tsa_cert_pem,
                &tsa_key_pem,
                &ca_pem,
            ))
        },
    )
    .unwrap();

    let policy = EtsiValidationPolicy {
        validation_time: SystemTime::now(),
        trust_anchors: TrustAnchor::from_der(ca_der).unwrap().into(),
        require_revocation_check: false,
        ..Default::default()
    };

    let embedded_report = validate_document(&cades_with_er, None, &policy);
    assert_eq!(embedded_report.signatures.len(), 1);
    let sig = &embedded_report.signatures[0];
    assert_eq!(sig.indication, ValidationIndication::TotalPassed);
    assert!(
        sig.poes
            .iter()
            .any(|p| p.kind == PoeKind::EvidenceRecord && p.tsa_trusted),
        "expected embedded ERS to inject trusted PoeKind::EvidenceRecord POE, got {:?}",
        sig.poes
    );

    // 3. Create an external detached RFC 4998 ASN.1 Evidence Record over `cades_b` and pass it
    //    via `validate_document_with_evidence_records`.
    let external_ers = firmica_cades::ers::create_evidence_record(
        &[cades_b.as_slice()],
        DigestAlgorithm::Sha256,
        2002,
        |req| {
            Ok::<_, std::convert::Infallible>(openssl_tsa_reply(
                req,
                &tsa_cert_pem,
                &tsa_key_pem,
                &ca_pem,
            ))
        },
    )
    .unwrap();

    let external_report = validate_document_with_options(
        &cades_b,
        None,
        &policy,
        &DocumentValidationOptions {
            external_evidence_records: &[external_ers.as_slice()],
            ..DocumentValidationOptions::default()
        },
    );
    assert_eq!(external_report.signatures.len(), 1);
    let ext_sig = &external_report.signatures[0];
    assert_eq!(ext_sig.indication, ValidationIndication::TotalPassed);
    assert!(
        ext_sig
            .poes
            .iter()
            .any(|p| p.kind == PoeKind::EvidenceRecord && p.tsa_trusted),
        "expected external ERS to inject trusted PoeKind::EvidenceRecord POE"
    );
}
