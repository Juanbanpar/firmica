//! Integration tests for RFC 4998 ASN.1 ERS and RFC 6283 XMLERS in `firmica-engine`.

#![cfg(all(feature = "cades", feature = "xades", feature = "validation"))]

use der::{
    asn1::{GeneralizedTime, ObjectIdentifier, OctetString, Uint},
    Any, Decode, Encode, Reader, SliceReader, Tag, Tagged,
};
use firmica_engine::{
    ers::{
        create_asn1_evidence_record, create_xml_evidence_record,
        renew_asn1_evidence_record_hash_tree, renew_asn1_evidence_record_timestamp,
        renew_xml_evidence_record_hash_tree, renew_xml_evidence_record_timestamp,
        verify_evidence_record, ErsError, EvidenceRecordFormat,
    },
    DigestAlgorithm, Integrity,
};
#[cfg(feature = "asic")]
use firmica_engine::{
    ers::{embed_evidence_record, verify_embedded_evidence_records},
    format::{AsicContainerKind, AsicSignatureFormat, ContentMode, Format, XmlMode},
    signing::sign,
    CertificateIdentity, SignatureAlgorithm,
};
#[cfg(feature = "asic")]
use firmica_signing::software_key::SoftwareKey;
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
        X509Builder, X509NameBuilder,
    },
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct LocalTsa {
    key: PKey<Private>,
    cert_der: Vec<u8>,
}

impl LocalTsa {
    fn new() -> Self {
        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "Firmica ERS Test TSA")
            .unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = Asn1Integer::from_bn(&BigNum::from_u32(77).unwrap()).unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        builder
            .append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        builder
            .append_extension(
                KeyUsage::new()
                    .critical()
                    .digital_signature()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        builder
            .append_extension(
                ExtendedKeyUsage::new()
                    .critical()
                    .time_stamping()
                    .build()
                    .unwrap(),
            )
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert_der = builder.build().to_der().unwrap();
        Self { key, cert_der }
    }

    fn reply(&self, req_der: &[u8], gen_time: SystemTime, serial: u8) -> Result<Vec<u8>, ()> {
        let (message_imprint_der, nonce_der) = parse_tsq(req_der);
        let token_der =
            self.mint_timestamp_token(&message_imprint_der, nonce_der.as_deref(), gen_time, serial);
        let status_info = wrap_tlv(0x30, &[0x02, 0x01, 0x00]);
        let mut resp_body = Vec::new();
        resp_body.extend_from_slice(&status_info);
        resp_body.extend_from_slice(&token_der);
        Ok(wrap_tlv(0x30, &resp_body))
    }

    fn mint_timestamp_token(
        &self,
        message_imprint_der: &[u8],
        nonce_der: Option<&[u8]>,
        gen_time: SystemTime,
        serial: u8,
    ) -> Vec<u8> {
        let version = [0x02, 0x01, 0x01];
        let policy = ObjectIdentifier::new_unwrap("1.2.3.4.1").to_der().unwrap();
        let serial_der = Uint::new(&[serial]).unwrap().to_der().unwrap();
        let gen_time_der = GeneralizedTime::from_system_time(gen_time)
            .unwrap()
            .to_der()
            .unwrap();

        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&version);
        tst_body.extend_from_slice(&policy);
        tst_body.extend_from_slice(message_imprint_der);
        tst_body.extend_from_slice(&serial_der);
        tst_body.extend_from_slice(&gen_time_der);
        if let Some(nonce) = nonce_der {
            tst_body.extend_from_slice(nonce);
        }
        let tst_info_der = wrap_tlv(0x30, &tst_body);

        let ct_attr = build_attr(
            "1.2.840.113549.1.9.3",
            &ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
                .to_der()
                .unwrap(),
        );
        let tst_digest = DigestAlgorithm::Sha256.digest(&tst_info_der);
        let md_attr = build_attr(
            "1.2.840.113549.1.9.4",
            &OctetString::new(tst_digest).unwrap().to_der().unwrap(),
        );
        let cert_hash = DigestAlgorithm::Sha256.digest(&self.cert_der);
        let ess_cert_v2 = wrap_tlv(
            0x30,
            &OctetString::new(cert_hash).unwrap().to_der().unwrap(),
        );
        let scv2 = wrap_tlv(0x30, &wrap_tlv(0x30, &ess_cert_v2));
        let scv2_attr = build_attr("1.2.840.113549.1.9.16.2.47", &scv2);

        let mut attrs = vec![ct_attr, md_attr, scv2_attr];
        attrs.sort();
        let mut attrs_body = Vec::new();
        for a in &attrs {
            attrs_body.extend_from_slice(a);
        }
        let signed_attrs_set = wrap_tlv(0x31, &attrs_body);
        let signed_attrs_implicit = wrap_tlv(0xA0, &attrs_body);

        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).unwrap();
        signer.update(&signed_attrs_set).unwrap();
        let sig_bytes = signer.sign_to_vec().unwrap();

        let (issuer_der, cert_serial_der) = extract_issuer_and_serial(&self.cert_der);
        let ias = wrap_tlv(0x30, &[issuer_der, cert_serial_der].concat());

        let sha256_alg = alg_id("2.16.840.1.101.3.4.2.1");
        let rsa_alg = alg_id("1.2.840.113549.1.1.1");

        let mut si_body = Vec::new();
        si_body.extend_from_slice(&[0x02, 0x01, 0x01]);
        si_body.extend_from_slice(&ias);
        si_body.extend_from_slice(&sha256_alg);
        si_body.extend_from_slice(&signed_attrs_implicit);
        si_body.extend_from_slice(&rsa_alg);
        si_body.extend_from_slice(&OctetString::new(sig_bytes).unwrap().to_der().unwrap());
        let signer_info = wrap_tlv(0x30, &si_body);

        let mut eci_body = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
            .to_der()
            .unwrap();
        eci_body.extend_from_slice(&wrap_tlv(
            0xA0,
            &OctetString::new(tst_info_der).unwrap().to_der().unwrap(),
        ));
        let eci = wrap_tlv(0x30, &eci_body);

        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&[0x02, 0x01, 0x03]);
        sd_body.extend_from_slice(&wrap_tlv(0x31, &sha256_alg));
        sd_body.extend_from_slice(&eci);
        sd_body.extend_from_slice(&wrap_tlv(0xA0, &self.cert_der));
        sd_body.extend_from_slice(&wrap_tlv(0x31, &signer_info));
        let signed_data = wrap_tlv(0x30, &sd_body);

        let mut ci_body = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2")
            .to_der()
            .unwrap();
        ci_body.extend_from_slice(&wrap_tlv(0xA0, &signed_data));
        wrap_tlv(0x30, &ci_body)
    }
}

fn parse_tsq(req_der: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let outer = Any::from_der(req_der).unwrap();
    let mut r = SliceReader::new(outer.value()).unwrap();
    let _version = Any::decode(&mut r).unwrap();
    let message_imprint = Any::decode(&mut r).unwrap().to_der().unwrap();
    let mut nonce = None;
    while !r.is_finished() {
        let item = Any::decode(&mut r).unwrap();
        if item.tag() == Tag::Integer {
            nonce = Some(item.to_der().unwrap());
        }
    }
    (message_imprint, nonce)
}

fn extract_issuer_and_serial(cert_der: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let cert = Any::from_der(cert_der).unwrap();
    let mut r = SliceReader::new(cert.value()).unwrap();
    let tbs = Any::decode(&mut r).unwrap();
    let mut tr = SliceReader::new(tbs.value()).unwrap();
    let first = Any::decode(&mut tr).unwrap();
    let serial = if first.tag().is_context_specific() {
        Any::decode(&mut tr).unwrap()
    } else {
        first
    };
    let _sig_alg = Any::decode(&mut tr).unwrap();
    let issuer = Any::decode(&mut tr).unwrap();
    (issuer.to_der().unwrap(), serial.to_der().unwrap())
}

fn build_attr(oid: &str, value_der: &[u8]) -> Vec<u8> {
    let mut body = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
    body.extend_from_slice(&wrap_tlv(0x31, value_der));
    wrap_tlv(0x30, &body)
}

fn alg_id(oid: &str) -> Vec<u8> {
    let mut body = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
    body.extend_from_slice(&[0x05, 0x00]);
    wrap_tlv(0x30, &body)
}

fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn ts_at(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

#[test]
fn asn1_ers_create_renew_and_tamper_detection() {
    let tsa = LocalTsa::new();
    let doc1 = b"Archived tax record 2026-Q1";
    let doc2 = b"Archived audit log 2026-Q1";
    let doc3 = b"Archived balance sheet 2026-Q1";
    let t1 = ts_at(1_770_000_000);
    let t2 = ts_at(1_770_003_600);
    let t3 = ts_at(1_770_007_200);

    // 1. Single-document ASN.1 ERS
    let er_single = create_asn1_evidence_record(&[doc1], DigestAlgorithm::Sha256, 101, |req| {
        tsa.reply(req, t1, 1)
    })
    .unwrap();
    let check_single = verify_evidence_record(&er_single, &[doc1]).unwrap();
    assert_eq!(check_single.format, EvidenceRecordFormat::Asn1Ers);
    assert_eq!(check_single.status, Integrity::Valid);
    assert_eq!(check_single.chain_count, 1);
    assert_eq!(check_single.timestamps.len(), 1);
    assert_eq!(check_single.timestamps[0].status, Integrity::Valid);

    // Tampered single document fails integrity
    let tampered = verify_evidence_record(&er_single, &[b"Tampered tax record"]).unwrap();
    assert_eq!(tampered.status, Integrity::Invalid);

    // 2. Multi-document ASN.1 ERS + simple timestamp renewal (§5.2) + hash-tree renewal (§5.3)
    let er_multi =
        create_asn1_evidence_record(&[doc1, doc2, doc3], DigestAlgorithm::Sha256, 201, |req| {
            tsa.reply(req, t1, 2)
        })
        .unwrap();
    let check_multi = verify_evidence_record(&er_multi, &[doc3, doc1, doc2]).unwrap();
    assert_eq!(check_multi.status, Integrity::Valid);
    assert_eq!(check_multi.chain_count, 1);
    assert_eq!(check_multi.timestamps.len(), 1);

    // Simple timestamp renewal (§5.2)
    let er_ts_renewed =
        renew_asn1_evidence_record_timestamp(&er_multi, 202, |req| tsa.reply(req, t2, 3)).unwrap();
    let check_ts = verify_evidence_record(&er_ts_renewed, &[doc1, doc2, doc3]).unwrap();
    assert_eq!(check_ts.status, Integrity::Valid);
    assert_eq!(check_ts.chain_count, 1);
    assert_eq!(check_ts.timestamps.len(), 2);
    assert!(check_ts
        .timestamps
        .iter()
        .all(|t| t.status == Integrity::Valid));

    // Hash-tree renewal (§5.3) upgrading SHA-256 -> SHA-384
    let er_ht_renewed = renew_asn1_evidence_record_hash_tree(
        &er_ts_renewed,
        &[doc1, doc2, doc3],
        DigestAlgorithm::Sha384,
        203,
        |req| tsa.reply(req, t3, 4),
    )
    .unwrap();
    let check_ht = verify_evidence_record(&er_ht_renewed, &[doc1, doc2, doc3]).unwrap();
    assert_eq!(check_ht.status, Integrity::Valid);
    assert_eq!(check_ht.chain_count, 2);
    assert_eq!(check_ht.timestamps.len(), 3);
    assert!(check_ht
        .timestamps
        .iter()
        .all(|t| t.status == Integrity::Valid));

    // Missing/altered document in renewed hash-tree fails
    let bad_ht = verify_evidence_record(&er_ht_renewed, &[doc1, doc2, b"wrong"]).unwrap();
    assert_eq!(bad_ht.status, Integrity::Invalid);

    // Malformed garbage rejected
    assert_eq!(
        verify_evidence_record(b"not an evidence record", &[doc1]),
        Err(ErsError::Unsupported)
    );
}

#[test]
fn xml_ers_create_renew_and_tamper_detection() {
    let tsa = LocalTsa::new();
    let doc1 = b"XMLERS archived contract 2026";
    let doc2 = b"XMLERS archived annex 2026";
    let doc3 = b"XMLERS archived receipt 2026";
    let t1 = ts_at(1_770_010_000);
    let t2 = ts_at(1_770_013_600);
    let t3 = ts_at(1_770_017_200);

    // 1. Single-document RFC 6283 XMLERS
    let xml_single = create_xml_evidence_record(&[doc1], DigestAlgorithm::Sha256, 301, |req| {
        tsa.reply(req, t1, 10)
    })
    .unwrap();
    let xml_str = std::str::from_utf8(&xml_single).unwrap();
    assert!(xml_str.contains("urn:ietf:params:xml:ns:ers"));
    assert!(xml_str.contains(r#"Type="RFC3161""#));

    let check_single = verify_evidence_record(&xml_single, &[doc1]).unwrap();
    assert_eq!(check_single.format, EvidenceRecordFormat::XmlErs);
    assert_eq!(check_single.status, Integrity::Valid);
    assert_eq!(check_single.chain_count, 1);
    assert_eq!(check_single.timestamps.len(), 1);
    assert_eq!(check_single.timestamps[0].status, Integrity::Valid);

    // Tampered data object rejected
    let tampered = verify_evidence_record(&xml_single, &[b"Tampered contract"]).unwrap();
    assert_eq!(tampered.status, Integrity::Invalid);

    // 2. Multi-document XMLERS + simple timestamp renewal (§4.2) + hash-tree renewal (§4.3)
    let xml_multi =
        create_xml_evidence_record(&[doc1, doc2, doc3], DigestAlgorithm::Sha256, 401, |req| {
            tsa.reply(req, t1, 11)
        })
        .unwrap();
    let check_multi = verify_evidence_record(&xml_multi, &[doc2, doc3, doc1]).unwrap();
    assert_eq!(check_multi.status, Integrity::Valid);
    assert_eq!(check_multi.chain_count, 1);
    assert_eq!(check_multi.timestamps.len(), 1);

    // Simple timestamp renewal (§4.2)
    let xml_ts_renewed =
        renew_xml_evidence_record_timestamp(&xml_multi, 402, |req| tsa.reply(req, t2, 12)).unwrap();
    let check_ts = verify_evidence_record(&xml_ts_renewed, &[doc1, doc2, doc3]).unwrap();
    assert_eq!(check_ts.status, Integrity::Valid);
    assert_eq!(check_ts.chain_count, 1);
    assert_eq!(check_ts.timestamps.len(), 2);
    assert!(check_ts
        .timestamps
        .iter()
        .all(|t| t.status == Integrity::Valid));

    // Hash-tree renewal (§4.3) upgrading SHA-256 -> SHA-384
    let xml_ht_renewed = renew_xml_evidence_record_hash_tree(
        &xml_ts_renewed,
        &[doc1, doc2, doc3],
        DigestAlgorithm::Sha384,
        403,
        |req| tsa.reply(req, t3, 13),
    )
    .unwrap();
    let check_ht = verify_evidence_record(&xml_ht_renewed, &[doc1, doc2, doc3]).unwrap();
    assert_eq!(check_ht.status, Integrity::Valid);
    assert_eq!(check_ht.chain_count, 2);
    assert_eq!(check_ht.timestamps.len(), 3);
    assert!(check_ht
        .timestamps
        .iter()
        .all(|t| t.status == Integrity::Valid));

    // Tampered document fails renewed XMLERS
    let bad_ht = verify_evidence_record(&xml_ht_renewed, &[doc1, doc2, b"wrong"]).unwrap();
    assert_eq!(bad_ht.status, Integrity::Invalid);

    // DOCTYPE XXE payload rejected
    let xxe = b"<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><EvidenceRecord xmlns='urn:ietf:params:xml:ns:ers'/>";
    assert_eq!(
        verify_evidence_record(xxe, &[doc1]),
        Err(ErsError::Unsupported)
    );
}

#[cfg(feature = "asic")]
#[test]
fn embedded_ers_in_cades_xades_and_asice_round_trip_and_detect_tampering() {
    let tsa = LocalTsa::new();
    let t1 = ts_at(1_770_020_000);

    // Build an in-process ECDSA P-256 SoftwareKey for signing CAdES, XAdES, and ASiC-E.
    let group = openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::X9_62_PRIME256V1).unwrap();
    let pkey = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", "Embedded ERS Signer")
        .unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(88).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    builder
        .append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .non_repudiation()
                .build()
                .unwrap(),
        )
        .unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_der = builder.build().to_der().unwrap();
    let pkcs8_der = pkey.private_key_to_pkcs8().unwrap();
    let mut key = SoftwareKey::from_pkcs8_der(
        &pkcs8_der,
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    let alg = SignatureAlgorithm::EcdsaP256Sha256;

    // 1. CAdES attached & detached id-aa-er-internal
    let cades_att = sign(
        "doc.bin",
        b"embedded cades payload".to_vec(),
        &mut key,
        alg,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    let cades_er = embed_evidence_record(
        &cades_att,
        None,
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        501,
        |req| tsa.reply(req, t1, 21),
    )
    .unwrap();
    let cades_checks = verify_embedded_evidence_records(&cades_er, None).unwrap();
    assert_eq!(cades_checks.len(), 1);
    assert_eq!(cades_checks[0].format, EvidenceRecordFormat::Asn1Ers);
    assert_eq!(cades_checks[0].status, Integrity::Valid);

    let cades_det = sign(
        "doc.bin",
        b"embedded detached cades".to_vec(),
        &mut key,
        alg,
        Format::cades(ContentMode::Detached),
    )
    .unwrap();
    let cades_det_er = embed_evidence_record(
        &cades_det,
        Some(b"embedded detached cades"),
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        502,
        |req| tsa.reply(req, t1, 22),
    )
    .unwrap();
    assert_eq!(
        verify_embedded_evidence_records(&cades_det_er, Some(b"embedded detached cades")).unwrap()
            [0]
        .status,
        Integrity::Valid
    );
    assert_eq!(
        verify_embedded_evidence_records(&cades_det_er, Some(b"wrong detached bytes")).unwrap()[0]
            .status,
        Integrity::Invalid
    );

    // 2. XAdES SealingEvidenceRecords (both XMLERS and ASN.1 ERS)
    let xades_env = sign(
        "doc.xml",
        b"<doc><value>original</value></doc>".to_vec(),
        &mut key,
        alg,
        Format::xades(XmlMode::Enveloped),
    )
    .unwrap();
    let xades_xml_er = embed_evidence_record(
        &xades_env,
        None,
        EvidenceRecordFormat::XmlErs,
        DigestAlgorithm::Sha256,
        503,
        |req| tsa.reply(req, t1, 23),
    )
    .unwrap();
    let x_xml_checks = verify_embedded_evidence_records(&xades_xml_er, None).unwrap();
    assert_eq!(x_xml_checks.len(), 1);
    assert_eq!(x_xml_checks[0].format, EvidenceRecordFormat::XmlErs);
    assert_eq!(x_xml_checks[0].status, Integrity::Valid);

    // Tampering with signed XML content invalidates embedded XMLERS
    let tampered_xades = String::from_utf8(xades_xml_er)
        .unwrap()
        .replace("original", "tampered");
    assert_eq!(
        verify_embedded_evidence_records(tampered_xades.as_bytes(), None).unwrap()[0].status,
        Integrity::Invalid
    );

    let xades_asn1_er = embed_evidence_record(
        &xades_env,
        None,
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        504,
        |req| tsa.reply(req, t1, 24),
    )
    .unwrap();
    let x_asn1_checks = verify_embedded_evidence_records(&xades_asn1_er, None).unwrap();
    assert_eq!(x_asn1_checks.len(), 1);
    assert_eq!(x_asn1_checks[0].format, EvidenceRecordFormat::Asn1Ers);
    assert_eq!(x_asn1_checks[0].status, Integrity::Valid);

    // 3. ASiC-E META-INF/evidencerecord001.ers and .xml
    let asice = sign(
        "doc.bin",
        b"asice embedded ers payload".to_vec(),
        &mut key,
        alg,
        Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades),
    )
    .unwrap();
    let asice_asn1_er = embed_evidence_record(
        &asice,
        None,
        EvidenceRecordFormat::Asn1Ers,
        DigestAlgorithm::Sha256,
        505,
        |req| tsa.reply(req, t1, 25),
    )
    .unwrap();
    let a_asn1_checks = verify_embedded_evidence_records(&asice_asn1_er, None).unwrap();
    assert_eq!(a_asn1_checks.len(), 1);
    assert_eq!(a_asn1_checks[0].format, EvidenceRecordFormat::Asn1Ers);
    assert_eq!(a_asn1_checks[0].status, Integrity::Valid);

    let asice_xml_er = embed_evidence_record(
        &asice,
        None,
        EvidenceRecordFormat::XmlErs,
        DigestAlgorithm::Sha256,
        506,
        |req| tsa.reply(req, t1, 26),
    )
    .unwrap();
    let a_xml_checks = verify_embedded_evidence_records(&asice_xml_er, None).unwrap();
    assert_eq!(a_xml_checks.len(), 1);
    assert_eq!(a_xml_checks[0].format, EvidenceRecordFormat::XmlErs);
    assert_eq!(a_xml_checks[0].status, Integrity::Valid);
}
