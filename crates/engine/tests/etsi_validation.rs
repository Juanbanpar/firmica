#![cfg(all(
    feature = "cades",
    feature = "pades",
    feature = "xades",
    feature = "asic",
    feature = "jades",
    feature = "validation"
))]

use der::{
    asn1::{BitString, GeneralizedTime, ObjectIdentifier, OctetString, Uint},
    Any, Decode, Encode, Reader, SliceReader, Tag, Tagged,
};
use firmica_engine::{
    format::{
        AsicContainerKind, AsicSignatureFormat, ContentMode, DocMdpPermission, Format,
        JadesSerialization, PdfFieldLock, PdfOptions, XmlMode,
    },
    format_iso8601_time,
    ltv::{embed_validation_data, upgrade_archive_timestamp, LtvError, ValidationMaterial},
    parse_trusted_list,
    signing::{sign, sign_with_timestamp, ApprovalError},
    validate_document,
    verification::{verify, Verification},
    CertificateIdentity, CertificateQualification, ConstraintLevel, CryptoValidationPolicy,
    DigestAlgorithm, EtsiValidationPolicy, Integrity, ReportError, ReportExportOptions,
    SignatureAlgorithm, SignatureQualification, TrustAnchor, ValidationConstraintLevels,
    ValidationIndication, ValidationSubIndication, ASI_FOR_ESIGNATURES, ETSI_VALIDATION_REPORT_NS,
    QUALIFIER_NOT_QUALIFIED, QUALIFIER_QC_WITH_QSCD, SERVICE_STATUS_GRANTED,
    SERVICE_STATUS_WITHDRAWN, SERVICE_TYPE_CA_QC, SERVICE_TYPE_QTST,
};
use firmica_signing::software_key::SoftwareKey;
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    base64::encode_block,
    bn::BigNum,
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509NameBuilder, X509,
    },
};
use std::time::{Duration, SystemTime};

const PDF: &[u8] = include_bytes!("fixtures/document.pdf");

struct TestPki {
    ca_der: Vec<u8>,
    ca_subject_der: Vec<u8>,
    ca_key: PKey<Private>,
    tsa_cert_der: Vec<u8>,
    tsa_issuer_der: Vec<u8>,
    tsa_serial_der: Vec<u8>,
    tsa_key: PKey<Private>,
    leaf_der: Vec<u8>,
    leaf_key: PKey<Private>,
}

impl TestPki {
    fn new(leaf_days_valid: u32) -> Self {
        let ca_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let tsa_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let leaf_key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();

        let mut ca_name = X509NameBuilder::new().unwrap();
        ca_name
            .append_entry_by_nid(Nid::COMMONNAME, "ETSI Validation Test CA")
            .unwrap();
        let ca_name = ca_name.build();

        let mut ca = X509Builder::new().unwrap();
        ca.set_version(2).unwrap();
        ca.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        ca.set_subject_name(&ca_name).unwrap();
        ca.set_issuer_name(&ca_name).unwrap();
        ca.set_pubkey(&ca_key).unwrap();
        ca.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        ca.set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        ca.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        ca.append_extension(
            KeyUsage::new()
                .critical()
                .key_cert_sign()
                .crl_sign()
                .build()
                .unwrap(),
        )
        .unwrap();
        let ski = SubjectKeyIdentifier::new()
            .build(&ca.x509v3_context(None, None))
            .unwrap();
        ca.append_extension(ski).unwrap();
        ca.sign(&ca_key, MessageDigest::sha256()).unwrap();
        let ca_cert = ca.build();
        let ca_der = ca_cert.to_der().unwrap();
        let ca_subject_der = ca_cert.subject_name().to_der().unwrap();

        let (tsa_x509, tsa_cert_der) = build_leaf(
            "ETSI Validation TSA",
            2,
            &tsa_key,
            &ca_cert,
            &ca_key,
            180,
            true,
        );
        let tsa_issuer_der = tsa_x509.issuer_name().to_der().unwrap();
        let tsa_serial_der = Uint::new(&[2]).unwrap().to_der().unwrap();

        let (_, leaf_der) = build_leaf(
            "ETSI Validation Signer",
            3,
            &leaf_key,
            &ca_cert,
            &ca_key,
            leaf_days_valid,
            false,
        );

        Self {
            ca_der,
            ca_subject_der,
            ca_key,
            tsa_cert_der,
            tsa_issuer_der,
            tsa_serial_der,
            tsa_key,
            leaf_der,
            leaf_key,
        }
    }

    fn software_key(&self) -> SoftwareKey {
        SoftwareKey::from_pkcs8_der(
            &self.leaf_key.private_key_to_pkcs8().unwrap(),
            CertificateIdentity {
                certificate_der: self.leaf_der.clone(),
                additional_certificates: vec![self.ca_der.clone()],
            },
        )
        .unwrap()
    }

    fn sign_crl(
        &self,
        this_update: SystemTime,
        next_update: SystemTime,
        revoked: Option<(u8, SystemTime)>,
    ) -> Vec<u8> {
        let sha256_rsa = alg_id_with_null("1.2.840.113549.1.1.11");
        let this_up = GeneralizedTime::from_system_time(this_update)
            .unwrap()
            .to_der()
            .unwrap();
        let next_up = GeneralizedTime::from_system_time(next_update)
            .unwrap()
            .to_der()
            .unwrap();

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]); // version v2(1)
        tbs_body.extend_from_slice(&sha256_rsa);
        tbs_body.extend_from_slice(&self.ca_subject_der);
        tbs_body.extend_from_slice(&this_up);
        tbs_body.extend_from_slice(&next_up);

        if let Some((serial, rev_time)) = revoked {
            let serial_der = Uint::new(&[serial]).unwrap().to_der().unwrap();
            let rev_date = GeneralizedTime::from_system_time(rev_time)
                .unwrap()
                .to_der()
                .unwrap();
            let mut ext_body = ObjectIdentifier::new_unwrap("2.5.29.21").to_der().unwrap();
            ext_body.extend_from_slice(
                &OctetString::new(vec![0x0A, 0x01, 0x01])
                    .unwrap()
                    .to_der()
                    .unwrap(),
            );
            let entry_exts = wrap_tlv(0x30, &wrap_tlv(0x30, &ext_body));
            let mut entry_body = Vec::new();
            entry_body.extend_from_slice(&serial_der);
            entry_body.extend_from_slice(&rev_date);
            entry_body.extend_from_slice(&entry_exts);
            tbs_body.extend_from_slice(&wrap_tlv(0x30, &wrap_tlv(0x30, &entry_body)));
        }

        let tbs_der = wrap_tlv(0x30, &tbs_body);
        let mut signer = Signer::new(MessageDigest::sha256(), &self.ca_key).unwrap();
        signer.update(&tbs_der).unwrap();
        let sig = signer.sign_to_vec().unwrap();

        let mut crl_body = Vec::new();
        crl_body.extend_from_slice(&tbs_der);
        crl_body.extend_from_slice(&sha256_rsa);
        crl_body.extend_from_slice(&BitString::from_bytes(&sig).unwrap().to_der().unwrap());
        wrap_tlv(0x30, &crl_body)
    }

    /// Mint an RFC 3161 `TimeStampResp` matching `req_der`'s `messageImprint` and optional `nonce`
    /// with an explicit `genTime`.
    fn reply_rfc3161(&self, req_der: &[u8], gen_time: SystemTime, serial: u8) -> Vec<u8> {
        let (message_imprint_der, nonce_der) = parse_tsq(req_der);
        let token_der =
            self.mint_timestamp_token(&message_imprint_der, nonce_der.as_deref(), gen_time, serial);
        // PKIStatusInfo { status INTEGER granted(0) }
        let status_info = wrap_tlv(0x30, &[0x02, 0x01, 0x00]);
        let mut resp_body = Vec::new();
        resp_body.extend_from_slice(&status_info);
        resp_body.extend_from_slice(&token_der);
        wrap_tlv(0x30, &resp_body)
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
        let cert_hash = DigestAlgorithm::Sha256.digest(&self.tsa_cert_der);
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

        let mut signer = Signer::new(MessageDigest::sha256(), &self.tsa_key).unwrap();
        signer.update(&signed_attrs_set).unwrap();
        let sig = signer.sign_to_vec().unwrap();

        let mut ias_body = Vec::new();
        ias_body.extend_from_slice(&self.tsa_issuer_der);
        ias_body.extend_from_slice(&self.tsa_serial_der);
        let sid = wrap_tlv(0x30, &ias_body);

        let sha256_alg = alg_id_with_null("2.16.840.1.101.3.4.2.1");
        let rsa_enc_alg = alg_id_with_null("1.2.840.113549.1.1.1");

        let mut si_body = Vec::new();
        si_body.extend_from_slice(&[0x02, 0x01, 0x01]); // v1
        si_body.extend_from_slice(&sid);
        si_body.extend_from_slice(&sha256_alg);
        si_body.extend_from_slice(&signed_attrs_implicit);
        si_body.extend_from_slice(&rsa_enc_alg);
        si_body.extend_from_slice(&OctetString::new(sig).unwrap().to_der().unwrap());
        let signer_infos = wrap_tlv(0x31, &wrap_tlv(0x30, &si_body));

        let mut eci_body = Vec::new();
        eci_body.extend_from_slice(
            &ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4")
                .to_der()
                .unwrap(),
        );
        eci_body.extend_from_slice(&wrap_tlv(
            0xA0,
            &OctetString::new(tst_info_der).unwrap().to_der().unwrap(),
        ));
        let eci = wrap_tlv(0x30, &eci_body);

        let mut certs_body = Vec::new();
        certs_body.extend_from_slice(&self.tsa_cert_der);
        certs_body.extend_from_slice(&self.ca_der);
        let certs_implicit = wrap_tlv(0xA0, &certs_body);

        let mut sd_body = Vec::new();
        sd_body.extend_from_slice(&[0x02, 0x01, 0x03]); // v3
        sd_body.extend_from_slice(&wrap_tlv(0x31, &sha256_alg));
        sd_body.extend_from_slice(&eci);
        sd_body.extend_from_slice(&certs_implicit);
        sd_body.extend_from_slice(&signer_infos);
        let sd = wrap_tlv(0x30, &sd_body);

        let mut ci_body = Vec::new();
        ci_body.extend_from_slice(
            &ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2")
                .to_der()
                .unwrap(),
        );
        ci_body.extend_from_slice(&wrap_tlv(0xA0, &sd));
        wrap_tlv(0x30, &ci_body)
    }
}

fn parse_tsq(req_der: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let outer = Any::from_der(req_der).unwrap();
    let mut reader = SliceReader::new(outer.value()).unwrap();
    let _version = Any::decode(&mut reader).unwrap();
    let mi = Any::decode(&mut reader).unwrap();
    let mi_der = mi.to_der().unwrap();
    let mut nonce = None;
    while !reader.is_finished() {
        let item = Any::decode(&mut reader).unwrap();
        if item.tag() == Tag::Integer {
            nonce = Some(item.to_der().unwrap());
        }
    }
    (mi_der, nonce)
}

fn alg_id_with_null(oid: &str) -> Vec<u8> {
    let mut body = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
    body.extend_from_slice(&[0x05, 0x00]); // NULL
    wrap_tlv(0x30, &body)
}

fn build_leaf(
    cn: &str,
    serial: u32,
    subject_key: &PKey<Private>,
    ca_cert: &X509,
    ca_key: &PKey<Private>,
    days_valid: u32,
    is_tsa: bool,
) -> (X509, Vec<u8>) {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    let name = name.build();

    let mut b = X509Builder::new().unwrap();
    b.set_version(2).unwrap();
    let sn = Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap();
    b.set_serial_number(&sn).unwrap();
    b.set_subject_name(&name).unwrap();
    b.set_issuer_name(ca_cert.subject_name()).unwrap();
    b.set_pubkey(subject_key).unwrap();
    b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    b.set_not_after(&Asn1Time::days_from_now(days_valid).unwrap())
        .unwrap();
    b.append_extension(BasicConstraints::new().critical().build().unwrap())
        .unwrap();
    if is_tsa {
        b.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
        b.append_extension(
            ExtendedKeyUsage::new()
                .critical()
                .time_stamping()
                .build()
                .unwrap(),
        )
        .unwrap();
    } else {
        b.append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .non_repudiation()
                .build()
                .unwrap(),
        )
        .unwrap();
        b.append_extension(
            ExtendedKeyUsage::new()
                .other("1.3.6.1.5.5.7.3.36")
                .build()
                .unwrap(),
        )
        .unwrap();
    }
    b.sign(ca_key, MessageDigest::sha256()).unwrap();
    let cert = b.build();
    let der = cert.to_der().unwrap();
    (cert, der)
}

fn build_attr(oid: &str, val_der: &[u8]) -> Vec<u8> {
    let mut body = ObjectIdentifier::new_unwrap(oid).to_der().unwrap();
    body.extend_from_slice(&wrap_tlv(0x31, val_der));
    wrap_tlv(0x30, &body)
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
fn validates_all_five_formats_lta_with_embedded_evidence_only() {
    let pki = TestPki::new(30);
    let now = SystemTime::now() + Duration::from_secs(120);
    let crl = pki.sign_crl(
        now - Duration::from_secs(60),
        now + Duration::from_secs(86_400 * 7),
        None,
    );
    let material = ValidationMaterial {
        certificates: vec![pki.ca_der.clone(), pki.tsa_cert_der.clone()],
        crls: vec![crl],
        ocsps: Vec::new(),
    };
    let mut key = pki.software_key();
    let alg = SignatureAlgorithm::RsaPkcs1v15Sha256;

    let make_lta = |name: &str,
                    payload: Vec<u8>,
                    fmt: Format,
                    nonce: u64,
                    serial_base: u8,
                    key: &mut SoftwareKey|
     -> Vec<u8> {
        let bt = sign_with_timestamp(name, payload, key, alg, fmt, nonce, |req| {
            Ok::<_, ApprovalError>(pki.reply_rfc3161(req, now, serial_base))
        })
        .unwrap();
        let blt = embed_validation_data(&bt, None, &material).unwrap();
        upgrade_archive_timestamp(&blt, None, DigestAlgorithm::Sha256, nonce + 1000, |req| {
            Ok::<_, LtvError>(pki.reply_rfc3161(
                req,
                now + Duration::from_secs(10),
                serial_base + 1,
            ))
        })
        .unwrap()
    };

    let cades_lta = make_lta(
        "doc.bin",
        b"ETSI 319 102-1 CAdES payload".to_vec(),
        Format::cades(ContentMode::Attached),
        10,
        10,
        &mut key,
    );
    let pades_lta = make_lta(
        "doc.pdf",
        PDF.to_vec(),
        Format::Pades(PdfOptions::default()),
        20,
        20,
        &mut key,
    );
    let xades_lta = make_lta(
        "doc.xml",
        b"<doc><item>ETSI</item></doc>".to_vec(),
        Format::xades(XmlMode::Enveloped),
        30,
        30,
        &mut key,
    );
    let asic_lta = make_lta(
        "doc.txt",
        b"ETSI ASiC-E payload".to_vec(),
        Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades),
        40,
        40,
        &mut key,
    );
    let jades_lta = make_lta(
        "doc.json",
        br#"{"etsi":true}"#.to_vec(),
        Format::jades(JadesSerialization::FlattenedJson),
        50,
        50,
        &mut key,
    );

    // Validate ALL FIVE formats at `now` AND 60 days later (past leaf 30-day expiry!),
    // supplying ONLY the CA trust anchor (zero external CRLs or intermediates!).
    let ca_anchor = TrustAnchor::from_der(pki.ca_der.clone()).unwrap();
    let policy_now = EtsiValidationPolicy {
        validation_time: now + Duration::from_secs(60),
        trust_anchors: vec![ca_anchor.clone()],
        ..EtsiValidationPolicy::default()
    };
    let policy_after_expiry = EtsiValidationPolicy {
        validation_time: now + Duration::from_secs(86_400 * 60),
        trust_anchors: vec![ca_anchor],
        ..EtsiValidationPolicy::default()
    };

    for (label, doc) in [
        ("CAdES-LTA", &cades_lta),
        ("PAdES-LTA", &pades_lta),
        ("XAdES-LTA", &xades_lta),
        ("ASiC-E-LTA", &asic_lta),
        ("JAdES-LTA", &jades_lta),
    ] {
        let rep_now = validate_document(doc, None, &policy_now);
        assert_eq!(rep_now.signatures.len(), 1, "{label} sig count at now");
        assert_eq!(
            rep_now.signatures[0].indication,
            ValidationIndication::TotalPassed,
            "{label} at now failed: {:?} ({:?})",
            rep_now.signatures[0].sub_indication,
            rep_now.signatures[0].errors
        );

        let rep_past = validate_document(doc, None, &policy_after_expiry);
        assert_eq!(
            rep_past.signatures.len(),
            1,
            "{label} sig count after expiry"
        );
        assert_eq!(
            rep_past.signatures[0].indication,
            ValidationIndication::TotalPassed,
            "{label} after cert expiry with POE failed: {:?} ({:?})",
            rep_past.signatures[0].sub_indication,
            rep_past.signatures[0].errors
        );
        assert!(
            rep_past.signatures[0].best_signature_time < policy_after_expiry.validation_time,
            "{label} should establish historical Best Signature Time from POE"
        );
    }

    // Regression (Wave 0): PAdES B-B + /DSS + /DocTimeStamp (NO CMS signature timestamp!)
    // must still attach the later /DocTimeStamp revision as a DocumentTimestamp POE and align
    // `signature_for_verification_index` cleanly when `/DocTimeStamp` precedes the signature
    // in reverse `%%EOF` order.
    let pades_bb = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut key,
        alg,
        Format::Pades(PdfOptions::default()),
    )
    .unwrap();
    let pades_lt = embed_validation_data(&pades_bb, None, &material).unwrap();
    let pades_docts_only =
        upgrade_archive_timestamp(&pades_lt, None, DigestAlgorithm::Sha256, 777, |req| {
            Ok::<_, LtvError>(pki.reply_rfc3161(req, now + Duration::from_secs(15), 77))
        })
        .unwrap();
    let raw_ver = firmica_engine::verification::verify(&pades_docts_only, None);
    let firmica_engine::verification::Verification::Signatures(raw_sigs) = raw_ver else {
        panic!("expected PAdES signatures + DocTimeStamp");
    };
    assert_eq!(raw_sigs.len(), 2);
    assert!(raw_sigs[0].check.is_document_timestamp);
    assert!(!raw_sigs[1].check.is_document_timestamp);

    let rep_docts_after_expiry = validate_document(&pades_docts_only, None, &policy_after_expiry);
    assert_eq!(rep_docts_after_expiry.signatures.len(), 1);
    assert_eq!(
        rep_docts_after_expiry.signatures[0].indication,
        ValidationIndication::TotalPassed,
        "PAdES DocTimeStamp-only POE failed after expiry: {:?} ({:?})",
        rep_docts_after_expiry.signatures[0].sub_indication,
        rep_docts_after_expiry.signatures[0].errors
    );
    assert!(rep_docts_after_expiry.signatures[0]
        .poes
        .iter()
        .any(|p| p.kind == firmica_engine::PoeKind::DocumentTimestamp));
    assert!(rep_docts_after_expiry
        .signature_for_verification_index(&raw_sigs, 0)
        .is_none());
    assert!(rep_docts_after_expiry
        .signature_for_verification_index(&raw_sigs, 1)
        .is_some());
}

#[test]
fn distinguishes_poe_expiry_revocation_crypto_policy_and_tsl_qualification() {
    let pki = TestPki::new(10);
    let now = SystemTime::now() + Duration::from_secs(120);
    let mut key = pki.software_key();
    let alg = SignatureAlgorithm::RsaPkcs1v15Sha256;

    let cades_b = sign(
        "doc.bin",
        b"ETSI policy matrix".to_vec(),
        &mut key,
        alg,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    let cades_t = sign_with_timestamp(
        "doc.bin",
        b"ETSI policy matrix".to_vec(),
        &mut key,
        alg,
        Format::cades(ContentMode::Attached),
        200,
        |req| Ok::<_, ApprovalError>(pki.reply_rfc3161(req, now, 60)),
    )
    .unwrap();

    let ca_anchor = TrustAnchor::from_der(pki.ca_der.clone()).unwrap();
    let good_crl = pki.sign_crl(
        now - Duration::from_secs(60),
        now + Duration::from_secs(86_400 * 5),
        None,
    );

    // 1. Missing trust anchor -> Indeterminate / NoCertificateChainFound
    let untrusted = validate_document(
        &cades_b,
        None,
        &EtsiValidationPolicy {
            validation_time: now,
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        untrusted.signatures[0].indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        untrusted.signatures[0].sub_indication,
        Some(ValidationSubIndication::NoCertificateChainFound)
    );

    // 2. Trusted chain, missing revocation with require_revocation_check = true -> CertificateChainGeneralFailure
    let no_rev = validate_document(
        &cades_b,
        None,
        &EtsiValidationPolicy {
            validation_time: now,
            trust_anchors: vec![ca_anchor.clone()],
            require_revocation_check: true,
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        no_rev.signatures[0].indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        no_rev.signatures[0].sub_indication,
        Some(ValidationSubIndication::CertificateChainGeneralFailure)
    );

    // 3. B-B validated after leaf 10-day expiry with NO POE -> OutOfBoundsNoPoe
    let expired_no_poe = validate_document(
        &cades_b,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(86_400 * 20),
            trust_anchors: vec![ca_anchor.clone()],
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        expired_no_poe.signatures[0].indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        expired_no_poe.signatures[0].sub_indication,
        Some(ValidationSubIndication::OutOfBoundsNoPoe)
    );

    // 4. Revocation timing vs POE:
    let crl_rev_before = pki.sign_crl(
        now - Duration::from_secs(60),
        now + Duration::from_secs(86_400 * 5),
        Some((3, now - Duration::from_secs(30))),
    );
    let rev_no_poe = validate_document(
        &cades_b,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(30),
            trust_anchors: vec![ca_anchor.clone()],
            extra_crls_der: vec![crl_rev_before.clone()],
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        rev_no_poe.signatures[0].indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        rev_no_poe.signatures[0].sub_indication,
        Some(ValidationSubIndication::RevokedNoPoe)
    );

    let rev_before_poe = validate_document(
        &cades_t,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(30),
            trust_anchors: vec![ca_anchor.clone()],
            extra_crls_der: vec![crl_rev_before],
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        rev_before_poe.signatures[0].indication,
        ValidationIndication::TotalFailed
    );
    assert_eq!(
        rev_before_poe.signatures[0].sub_indication,
        Some(ValidationSubIndication::Revoked)
    );

    let crl_rev_after = pki.sign_crl(
        now - Duration::from_secs(60),
        now + Duration::from_secs(86_400 * 5),
        Some((3, now + Duration::from_secs(60))),
    );
    let rev_after_poe = validate_document(
        &cades_t,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(120),
            trust_anchors: vec![ca_anchor.clone()],
            extra_crls_der: vec![crl_rev_after],
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        rev_after_poe.signatures[0].indication,
        ValidationIndication::TotalPassed
    );

    // 5. ETSI TS 119 312 crypto policy expiration vs POE:
    let strict_crypto = CryptoValidationPolicy::default_etsi_119_312()
        .with_digest_expiration(DigestAlgorithm::Sha256, now + Duration::from_secs(60));
    let crypto_no_poe = validate_document(
        &cades_b,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(120),
            trust_anchors: vec![ca_anchor.clone()],
            extra_crls_der: vec![good_crl.clone()],
            crypto_policy: strict_crypto.clone(),
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        crypto_no_poe.signatures[0].indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        crypto_no_poe.signatures[0].sub_indication,
        Some(ValidationSubIndication::CryptoConstraintsFailureNoPoe)
    );

    let crypto_with_poe = validate_document(
        &cades_t,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(120),
            trust_anchors: vec![ca_anchor],
            extra_crls_der: vec![good_crl.clone()],
            crypto_policy: strict_crypto,
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        crypto_with_poe.signatures[0].indication,
        ValidationIndication::TotalPassed
    );

    // 6. ETSI TS 119 172-4 qualification via TSL ServiceHistory + Qualifications overrule:
    let t_start = format_iso8601_time(now - Duration::from_secs(86_400));
    let t_withdrawn = format_iso8601_time(now + Duration::from_secs(86_400));
    let tsl_xml = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<TrustServiceStatusList xmlns="http://uri.etsi.org/02231/v2#">
  <SchemeInformation>
    <TSLSequenceNumber>1</TSLSequenceNumber>
    <SchemeTerritory>ES</SchemeTerritory>
  </SchemeInformation>
  <TrustServiceProviderList>
    <TrustServiceProvider>
      <TSPInformation><TSPName><Name xml:lang="en">Synthetic QTSP</Name></TSPName></TSPInformation>
      <TSPServices>
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Synthetic CA/QC</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>{SERVICE_STATUS_WITHDRAWN}</ServiceStatus>
            <StatusStartingTime>{t_withdrawn}</StatusStartingTime>
          </ServiceInformation>
          <ServiceHistory>
            <ServiceHistoryInstance>
              <ServiceTypeIdentifier>{SERVICE_TYPE_CA_QC}</ServiceTypeIdentifier>
              <ServiceName><Name xml:lang="en">Synthetic CA/QC</Name></ServiceName>
              <ServiceDigitalIdentity>
                <DigitalId><X509Certificate>{ca}</X509Certificate></DigitalId>
              </ServiceDigitalIdentity>
              <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
              <StatusStartingTime>{t_start}</StatusStartingTime>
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
        <TSPService>
          <ServiceInformation>
            <ServiceTypeIdentifier>{SERVICE_TYPE_QTST}</ServiceTypeIdentifier>
            <ServiceName><Name xml:lang="en">Synthetic QTST</Name></ServiceName>
            <ServiceDigitalIdentity>
              <DigitalId><X509Certificate>{tsa}</X509Certificate></DigitalId>
            </ServiceDigitalIdentity>
            <ServiceStatus>{SERVICE_STATUS_GRANTED}</ServiceStatus>
            <StatusStartingTime>{t_start}</StatusStartingTime>
          </ServiceInformation>
        </TSPService>
      </TSPServices>
    </TrustServiceProvider>
  </TrustServiceProviderList>
</TrustServiceStatusList>"#,
        ca = encode_block(&pki.ca_der),
        tsa = encode_block(&pki.tsa_cert_der),
    );
    let tsl = parse_trusted_list(tsl_xml.as_bytes()).unwrap();

    let qes_rep = validate_document(
        &cades_t,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(60),
            trusted_lists: vec![tsl.clone()],
            extra_crls_der: vec![good_crl.clone()],
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        qes_rep.signatures[0].indication,
        ValidationIndication::TotalPassed
    );
    assert_eq!(
        qes_rep.signatures[0].certificate_qualification,
        CertificateQualification::CertForEsigQualifiedWithQscd
    );
    assert_eq!(
        qes_rep.signatures[0].signature_qualification,
        SignatureQualification::Qes
    );
    assert!(qes_rep.signatures[0].timestamps[0].tsa_qualified);

    // 7. ETSI TS 119 102-2 XML & JSON report serialization (full + compact digest-only + empty).
    let xml_full = qes_rep
        .to_etsi_xml(&ReportExportOptions::default())
        .unwrap();
    assert!(xml_full.contains(ETSI_VALIDATION_REPORT_NS));
    assert!(xml_full.contains("urn:etsi:019102:mainindication:total-passed"));
    assert!(xml_full.contains("urn:etsi:019172:qes"));
    assert!(xml_full.contains("<vr:base64>"));
    assert!(xml_full.contains("<vr:ValidationConstraintsEvaluationReport>"));

    let compact_opts = ReportExportOptions {
        include_raw_objects: false,
        include_building_blocks: false,
        pretty: false,
    };
    let xml_compact = qes_rep.to_etsi_xml(&compact_opts).unwrap();
    assert!(xml_compact.contains("<vr:DigestAlgAndValue>"));
    assert!(!xml_compact.contains("<vr:base64>"));
    assert!(!xml_compact.contains("<vr:ValidationConstraintsEvaluationReport>"));

    let json_full = qes_rep
        .to_etsi_json(&ReportExportOptions::default())
        .unwrap();
    assert!(json_full.contains("\"mainIndication\": \"TOTAL_PASSED\""));
    assert!(json_full.contains("\"signatureQualification\": \"QESig\""));
    assert!(json_full.contains("\"tsaQualified\": true"));

    let empty_rep = validate_document(b"<unsigned/>", None, &EtsiValidationPolicy::default());
    assert!(empty_rep.unsigned);
    assert_eq!(
        empty_rep.to_etsi_xml(&ReportExportOptions::default()),
        Err(ReportError::EmptyReport)
    );
    assert_eq!(
        empty_rep.to_etsi_json(&ReportExportOptions::default()),
        Err(ReportError::EmptyReport)
    );

    let nq_xml = tsl_xml.replace(QUALIFIER_QC_WITH_QSCD, QUALIFIER_NOT_QUALIFIED);
    let nq_tsl = parse_trusted_list(nq_xml.as_bytes()).unwrap();
    let ades_rep = validate_document(
        &cades_t,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(60),
            trusted_lists: vec![nq_tsl],
            extra_crls_der: vec![good_crl],
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        ades_rep.signatures[0].indication,
        ValidationIndication::TotalPassed
    );
    assert_eq!(
        ades_rep.signatures[0].signature_qualification,
        SignatureQualification::Ades
    );

    let require_signed = validate_document(
        &cades_t,
        None,
        &EtsiValidationPolicy {
            validation_time: now + Duration::from_secs(60),
            trusted_lists: vec![tsl],
            require_trusted_list_signature: true,
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        require_signed.signatures[0].indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        require_signed.signatures[0].sub_indication,
        Some(ValidationSubIndication::NoCertificateChainFound)
    );
}

#[test]
fn verifies_docmdp_certification_jades_sigd_signed_reports_and_constraint_levels() {
    let pki = TestPki::new(30);
    let now = SystemTime::now() + Duration::from_secs(120);
    let mut key = pki.software_key();
    let alg = SignatureAlgorithm::RsaPkcs1v15Sha256;

    // 1. PAdES DocMDP certification (/P 1 blocks further signatures; /P 2 allows approval sigs;
    //    certifying an already-signed PDF fails closed).
    let certified_p1 = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut key,
        alg,
        Format::Pades(PdfOptions {
            certification_level: Some(DocMdpPermission::NoChanges),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    let Verification::Signatures(sigs_p1) = verify(&certified_p1, None) else {
        panic!("expected PAdES signature");
    };
    assert_eq!(
        sigs_p1[0].pdf_certification_level,
        Some(DocMdpPermission::NoChanges)
    );
    assert!(sign(
        "doc.pdf",
        certified_p1,
        &mut key,
        alg,
        Format::Pades(PdfOptions::default()),
    )
    .is_err());

    let certified_p2 = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut key,
        alg,
        Format::Pades(PdfOptions {
            certification_level: Some(DocMdpPermission::FormFillAndSign),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    let Verification::Signatures(sigs_p2) = verify(&certified_p2, None) else {
        panic!("expected certified P2 PAdES signature");
    };
    assert_eq!(
        sigs_p2[0].pdf_certification_level,
        Some(DocMdpPermission::FormFillAndSign)
    );
    // Second approval signature allowed on /P 2, but second certification signature rejected.
    assert!(sign(
        "doc.pdf",
        certified_p2.clone(),
        &mut key,
        alg,
        Format::Pades(PdfOptions {
            certification_level: Some(DocMdpPermission::FormFillAndSign),
            ..PdfOptions::default()
        }),
    )
    .is_err());
    let cosigned_p2 = sign(
        "doc.pdf",
        certified_p2,
        &mut key,
        alg,
        Format::Pades(PdfOptions::default()),
    )
    .unwrap();
    let Verification::Signatures(both) = verify(&cosigned_p2, None) else {
        panic!("expected 2 PAdES signatures");
    };
    assert_eq!(both.len(), 2);
    assert!(both.iter().all(|s| s.check.status == Integrity::Valid));

    // 1b. PAdES FieldMDP / Lock (All, Include, Exclude) + rejection of empty field list.
    let locked_all = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut key,
        alg,
        Format::Pades(PdfOptions {
            field_lock: Some(PdfFieldLock::All),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    let Verification::Signatures(sigs_lock_all) = verify(&locked_all, None) else {
        panic!("expected PAdES FieldMDP All signature");
    };
    assert_eq!(sigs_lock_all[0].check.status, Integrity::Valid);
    assert_eq!(sigs_lock_all[0].pdf_field_lock, Some(PdfFieldLock::All));

    let locked_inc = sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut key,
        alg,
        Format::Pades(PdfOptions {
            field_lock: Some(PdfFieldLock::Include(vec!["Amount".into(), "Date".into()])),
            ..PdfOptions::default()
        }),
    )
    .unwrap();
    let Verification::Signatures(sigs_lock_inc) = verify(&locked_inc, None) else {
        panic!("expected PAdES FieldMDP Include signature");
    };
    assert_eq!(sigs_lock_inc[0].check.status, Integrity::Valid);
    assert_eq!(
        sigs_lock_inc[0].pdf_field_lock,
        Some(PdfFieldLock::Include(vec!["Amount".into(), "Date".into(),]))
    );
    // Empty Include field list fails closed.
    assert!(sign(
        "doc.pdf",
        PDF.to_vec(),
        &mut key,
        alg,
        Format::Pades(PdfOptions {
            field_lock: Some(PdfFieldLock::Include(Vec::new())),
            ..PdfOptions::default()
        }),
    )
    .is_err());

    // 1c. JAdES General JSON multi-signature + B-T / B-LT / B-LTA.
    let jades_gen_1 = sign(
        "payload.json",
        b"{\"doc\":\"general-jades\"}".to_vec(),
        &mut key,
        alg,
        Format::jades(JadesSerialization::GeneralJson),
    )
    .unwrap();
    let jades_gen_str = std::str::from_utf8(&jades_gen_1).unwrap();
    assert!(jades_gen_str.contains("\"signatures\""));
    let jades_gen_2 = firmica_jades::cosign_general_json(
        jades_gen_str,
        &mut key,
        alg,
        &firmica_jades::JadesOptions::default(),
        now,
    )
    .unwrap();
    let Verification::Signatures(gen_sigs) = verify(jades_gen_2.as_bytes(), None) else {
        panic!("expected 2 General JSON JAdES signatures");
    };
    assert_eq!(gen_sigs.len(), 2);
    assert!(gen_sigs.iter().all(|s| s.check.status == Integrity::Valid));

    let jades_gen_bt = sign_with_timestamp(
        "payload.json",
        b"{\"doc\":\"general-lta\"}".to_vec(),
        &mut key,
        alg,
        Format::jades(JadesSerialization::GeneralJson),
        901,
        |req| Ok(pki.reply_rfc3161(req, now, 31)),
    )
    .unwrap();
    let jades_gen_blt = embed_validation_data(
        &jades_gen_bt,
        None,
        &ValidationMaterial {
            certificates: vec![pki.ca_der.clone()],
            crls: vec![pki.sign_crl(now, now + std::time::Duration::from_secs(86400), None)],
            ocsps: Vec::new(),
        },
    )
    .unwrap();
    let jades_gen_blta =
        upgrade_archive_timestamp(&jades_gen_blt, None, DigestAlgorithm::Sha256, 902, |req| {
            Ok::<_, LtvError>(pki.reply_rfc3161(req, now, 32))
        })
        .unwrap();
    let gen_lta_summary = firmica_jades::inspect_ltv(&jades_gen_blta).unwrap();
    assert_eq!(gen_lta_summary.archive_timestamps.len(), 1);
    assert_eq!(
        gen_lta_summary.archive_timestamps[0].status,
        Integrity::Valid
    );

    // 2. JAdES sigD detached modes (ObjectIdByURIHash & HttpHeaders with b64:false).
    let docs = [
        firmica_jades::JadesDetachedDocument {
            uri: "contract.txt",
            bytes: b"Detached contract payload",
            content_type: Some("text/plain"),
        },
        firmica_jades::JadesDetachedDocument {
            uri: "annex.bin",
            bytes: b"\x01\x02\x03\x04",
            content_type: Some("application/octet-stream"),
        },
    ];
    let detached_uri_sig = firmica_jades::sign_detached_uri_hash_json(
        &mut key,
        &docs,
        alg,
        &firmica_jades::JadesOptions::default(),
        now,
    )
    .unwrap();
    assert!(!detached_uri_sig.contains("\"payload\""));
    let checked =
        firmica_jades::verify_detached_uri_hash(detached_uri_sig.as_bytes(), &docs).unwrap();
    assert_eq!(checked[0].status, Integrity::Valid);
    // Calling verify() without detached docs fails closed!
    let without_docs = firmica_jades::verify(detached_uri_sig.as_bytes()).unwrap();
    assert_eq!(without_docs[0].status, Integrity::Unsupported);
    // Tampered detached document fails!
    let tampered_docs = [
        firmica_jades::JadesDetachedDocument {
            uri: "contract.txt",
            bytes: b"Tampered contract payload",
            content_type: Some("text/plain"),
        },
        docs[1],
    ];
    let tampered =
        firmica_jades::verify_detached_uri_hash(detached_uri_sig.as_bytes(), &tampered_docs)
            .unwrap();
    assert_eq!(tampered[0].status, Integrity::Invalid);

    let headers = [
        firmica_jades::JadesHttpHeader {
            name: "Content-Type",
            value: "application/json",
        },
        firmica_jades::JadesHttpHeader {
            name: "X-Custom",
            value: "alpha",
        },
        firmica_jades::JadesHttpHeader {
            name: "X-Custom",
            value: "beta",
        },
    ];
    let http_sig = firmica_jades::sign_detached_http_headers_json(
        &mut key,
        &headers,
        alg,
        &firmica_jades::JadesOptions::default(),
        now,
    )
    .unwrap();
    let checked_http =
        firmica_jades::verify_detached_http_headers(http_sig.as_bytes(), &headers).unwrap();
    assert_eq!(checked_http[0].status, Integrity::Valid);
    let bad_headers = [
        firmica_jades::JadesHttpHeader {
            name: "Content-Type",
            value: "text/plain",
        },
        headers[1],
        headers[2],
    ];
    let tampered_http =
        firmica_jades::verify_detached_http_headers(http_sig.as_bytes(), &bad_headers).unwrap();
    assert_eq!(tampered_http[0].status, Integrity::Invalid);

    // 3. Per-constraint policy levels (`ConstraintLevel::Warn` + `expected_signature_policy`)
    //    and signed ETSI TS 119 102-2 XML validation reports.
    let ca_anchor = TrustAnchor::from_der(pki.ca_der.clone()).unwrap();
    let warn_policy = EtsiValidationPolicy {
        validation_time: now,
        trust_anchors: vec![ca_anchor.clone()],
        constraint_levels: ValidationConstraintLevels {
            revocation_missing: ConstraintLevel::Warn,
            ..ValidationConstraintLevels::default()
        },
        ..EtsiValidationPolicy::default()
    };
    let rep_warn = validate_document(&cosigned_p2, None, &warn_policy);
    assert_eq!(
        rep_warn.signatures[0].indication,
        ValidationIndication::TotalPassed
    );
    assert!(!rep_warn.signatures[0].warnings.is_empty());

    let policy_mismatch = validate_document(
        &cosigned_p2,
        None,
        &EtsiValidationPolicy {
            expected_signature_policy: Some("2.16.724.1.3.1.1.2.1.9".into()),
            ..warn_policy
        },
    );
    assert_eq!(
        policy_mismatch.signatures[0].indication,
        ValidationIndication::Indeterminate
    );
    assert_eq!(
        policy_mismatch.signatures[0].sub_indication,
        Some(ValidationSubIndication::PolicyProcessingError)
    );

    // Signed ETSI TS 119 102-2 XML report verifies as an enveloped XAdES-B-B signature!
    let signed_vr_xml = rep_warn
        .to_signed_etsi_xml(&mut key, alg, &ReportExportOptions::default(), now)
        .unwrap();
    let Verification::Signatures(vr_sigs) = verify(&signed_vr_xml, None) else {
        panic!("expected enveloped XAdES signature on ETSI ValidationReport");
    };
    assert_eq!(vr_sigs.len(), 1);
    assert_eq!(vr_sigs[0].check.status, Integrity::Valid);
}

#[cfg(all(feature = "xades", feature = "jades", feature = "cades"))]
#[test]
fn revision2_xades_countersign_ext_ts_jades_detached_ts_and_pool_merging() {
    use firmica_engine::signing::{
        sign_bytes, sign_bytes_with_timestamp_and_password, ApprovalError, ExternalSignError,
        PreparedExternalSignature,
    };
    use firmica_engine::verification::{
        verify_with_trust, QualifiedTrustStatus, TrustVerificationOptions,
    };
    use firmica_signing::format::{
        ContentMode, Format, JadesSerialization, SignOperation, XadesOptions, XmlMode,
    };
    use firmica_signing::{SigningInput, SigningKey};
    use firmica_validation::{TrustAnchorPool, SERVICE_TYPE_CA_QC};

    let pki = TestPki::new(365);
    // Capture `now` after key generation with a margin past second-rounded `notBefore`.
    let now = SystemTime::now() + Duration::from_secs(60);
    let mut key = pki.software_key();
    let alg = key.default_algorithm().unwrap();

    // 1. XAdES countersignature external two-phase signing with RFC 3161 timestamp
    //    must locate `<ds:Signature Id="...">` (not `<ds:SignatureValue Id="...">`).
    let xml_doc = b"<root><item>hello</item></root>";
    let base_xades = sign_bytes(
        "doc.xml",
        xml_doc,
        &mut key,
        alg,
        Format::Xades(XadesOptions::new(XmlMode::Enveloped)),
    )
    .unwrap();
    let mut cs_opts = XadesOptions::new(XmlMode::Enveloped);
    cs_opts.operation = SignOperation::Countersign;
    let cs_format = Format::Xades(cs_opts);
    let prepared_cs = PreparedExternalSignature::prepare_at(
        "doc.xml",
        base_xades,
        key.identity(),
        alg,
        cs_format,
        now,
        None,
    )
    .unwrap();
    let cs_sig = key
        .sign(alg, SigningInput::Message(prepared_cs.tbs_bytes().unwrap()))
        .unwrap();
    let ts_cs_xades = prepared_cs
        .finalize_with_timestamp(&cs_sig.value, DigestAlgorithm::Sha256, 71, |tsq| {
            Ok::<_, ExternalSignError>(pki.reply_rfc3161(tsq, now, 71))
        })
        .expect("XAdES countersign external finalize_with_timestamp must succeed");
    let Verification::Signatures(cs_sigs) = verify(&ts_cs_xades, None) else {
        panic!("expected verified XAdES signatures");
    };
    assert_eq!(cs_sigs.len(), 2);
    assert!(cs_sigs.iter().all(|s| s.check.status == Integrity::Valid));
    assert!(
        cs_sigs.iter().any(|s| s.check.timestamp.is_some()),
        "countersignature timestamp must be present"
    );

    // 2. `Format::jades_detached` in timestamped signing must omit payload bytes
    //    and in two-phase external signing must verify cleanly with detached original.
    let secret_payload = b"CONFIDENTIAL_DETACHED_PAYLOAD_MUST_NOT_APPEAR_IN_JWS";
    let detached_fmt = Format::jades_detached(JadesSerialization::FlattenedJson);
    assert!(detached_fmt.label().contains("detached"));
    let jades_bt_detached = sign_bytes_with_timestamp_and_password(
        "payload.bin",
        secret_payload,
        &mut key,
        alg,
        detached_fmt.clone(),
        DigestAlgorithm::Sha256,
        72,
        None,
        |tsq| Ok::<_, ApprovalError>(pki.reply_rfc3161(tsq, now, 72)),
    )
    .expect("detached JAdES-B-T must succeed");
    let jades_str = std::str::from_utf8(&jades_bt_detached).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(jades_str).unwrap();
    assert!(
        parsed.get("payload").is_none() || parsed["payload"].as_str() == Some(""),
        "detached JAdES-B-T must not embed raw payload: {jades_str}"
    );
    match verify(&jades_bt_detached, Some(secret_payload)) {
        Verification::Signatures(sigs) => {
            assert_eq!(sigs.len(), 1);
            assert_eq!(sigs[0].check.status, Integrity::Valid);
            assert!(sigs[0].check.timestamp.is_some());
        }
        other => panic!("expected valid detached JAdES-B-T, got {other:?}"),
    }

    // Two-phase external detached JAdES + timestamp
    let prepared_jades = PreparedExternalSignature::prepare_at(
        "payload.bin",
        secret_payload.to_vec(),
        key.identity(),
        alg,
        detached_fmt,
        now,
        None,
    )
    .unwrap();
    let jades_raw_sig = key
        .sign(
            alg,
            SigningInput::Message(prepared_jades.tbs_bytes().unwrap()),
        )
        .unwrap();
    let ext_jades_bt = prepared_jades
        .finalize_with_timestamp(&jades_raw_sig.value, DigestAlgorithm::Sha256, 73, |tsq| {
            Ok::<_, ExternalSignError>(pki.reply_rfc3161(tsq, now, 73))
        })
        .expect("external detached JAdES finalize_with_timestamp must succeed");
    match verify(&ext_jades_bt, Some(secret_payload)) {
        Verification::Signatures(sigs) => {
            assert_eq!(sigs[0].check.status, Integrity::Valid);
            assert!(sigs[0].check.timestamp.is_some());
        }
        other => panic!("expected valid external detached JAdES-B-T, got {other:?}"),
    }

    // 3. `TrustAnchorPool::extend` must upgrade a plain root with TSL qualification metadata,
    //    and `TrustVerificationOptions` must merge `trust_anchor_pool` + `trust_anchors`.
    let plain_ca = TrustAnchor::from_der(pki.ca_der.clone()).unwrap();
    let mut qualified_ca = TrustAnchor::from_der(pki.ca_der.clone()).unwrap();
    qualified_ca.qualified_service_type = Some(SERVICE_TYPE_CA_QC.into());
    qualified_ca.label = Some("Test QTSP".into());

    let mut pool = TrustAnchorPool::from(vec![plain_ca.clone()]);
    assert!(!pool.has_qualified_anchors());
    pool.extend([qualified_ca.clone()]);
    assert!(pool.has_qualified_anchors());
    assert_eq!(pool.len(), 1);

    let cms = sign_bytes(
        "msg.bin",
        b"trust-pool-merge-test",
        &mut key,
        alg,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    let trust_opts = TrustVerificationOptions {
        trust_anchors: vec![qualified_ca],
        trust_anchor_pool: Some(std::sync::Arc::new(TrustAnchorPool::from(vec![plain_ca]))),
        reference_time: now,
        ..TrustVerificationOptions::default()
    };
    match verify_with_trust(&cms, None, &trust_opts) {
        Verification::Signatures(sigs) => {
            assert_eq!(
                sigs[0].trust.qualified_trust,
                QualifiedTrustStatus::GrantedCaQc {
                    provider_label: Some("Test QTSP".into())
                }
            );
        }
        other => panic!("expected verified trust, got {other:?}"),
    }

    // 4. `DocumentValidationReport::validation_report_context()` propagates `validation_time`.
    let empty_report = validate_document(
        b"not a signature",
        None,
        &EtsiValidationPolicy {
            validation_time: now,
            ..EtsiValidationPolicy::default()
        },
    );
    assert_eq!(
        empty_report
            .validation_report_context(None, None, None)
            .validation_time,
        Some(now)
    );
}
