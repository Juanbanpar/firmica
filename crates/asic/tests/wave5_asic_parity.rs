use der::{
    asn1::{ObjectIdentifier, OctetString, UintRef},
    Decode, Encode, Sequence,
};
use firmica_asic::{
    add_archive_timestamp_for_entry, add_signature_timestamp_for_entry,
    add_validation_data_for_entry, cosign_asic_e, cosign_asic_s, countersign_asic,
    create_asic_e_archive_timestamp, create_asic_e_timestamp, create_asic_s_timestamp, ers,
    inspect_ltv, sign_asic_e, sign_asic_s, signature_timestamp_input_for_entry, verify, AsicError,
    AsicKind, AsicPayload, AsicSignatureKind, AsicSigningOptions, AsicValidationData,
    ASIC_E_MIMETYPE, ASIC_S_MIMETYPE,
};
use firmica_signing::{
    format::CountersignTarget, software_key::SoftwareKey, verification::Integrity,
    CertificateIdentity, DigestAlgorithm, SignatureAlgorithm,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer as OsslSigner,
    x509::{X509Builder, X509NameBuilder},
};
use std::{
    io::{Cursor, Read, Write},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use x509_cert::{spki::AlgorithmIdentifierOwned, Certificate};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

fn make_ec_key(cn: &str, serial: u32) -> (SoftwareKey, Vec<u8>) {
    let ec = EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let sn = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&sn).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    let cert_der = builder.build().to_der().unwrap();
    let key = SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: cert_der.clone(),
            additional_certificates: Vec::new(),
        },
    )
    .unwrap();
    (key, cert_der)
}

fn fixed_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_760_000_000)
}

fn der_wrap(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = content.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 65536 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(content);
    out
}

struct MockTsa {
    pkey: PKey<Private>,
    cert_der: Vec<u8>,
}

impl MockTsa {
    fn new() -> Self {
        let pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "Wave5 Mock TSA").unwrap();
        let name = name.build();
        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let sn = BigNum::from_u32(777).unwrap().to_asn1_integer().unwrap();
        builder.set_serial_number(&sn).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        let eku = openssl::x509::extension::ExtendedKeyUsage::new()
            .critical()
            .time_stamping()
            .build()
            .unwrap();
        builder.append_extension(eku).unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        Self {
            pkey,
            cert_der: builder.build().to_der().unwrap(),
        }
    }

    fn token_for_data(&self, data: &[u8]) -> Vec<u8> {
        self.token_for_digest(
            DigestAlgorithm::Sha256,
            &DigestAlgorithm::Sha256.digest(data),
            None,
        )
    }

    fn token_for_digest(
        &self,
        alg: DigestAlgorithm,
        digest_bytes: &[u8],
        nonce: Option<u64>,
    ) -> Vec<u8> {
        let alg_oid = match alg {
            DigestAlgorithm::Sha256 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"),
            DigestAlgorithm::Sha384 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2"),
            DigestAlgorithm::Sha512 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3"),
            _ => panic!("unsupported mock TSA alg"),
        };
        let sha256_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let tst_info_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
        let signed_data_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
        let ct_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
        let md_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
        let ess_v2_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
        let rsa_sha256_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

        let alg_seq = der_wrap(0x30, &alg_oid.to_der().unwrap());
        let mut msg_imprint = Vec::new();
        msg_imprint.extend_from_slice(&alg_seq);
        msg_imprint.extend_from_slice(
            &OctetString::new(digest_bytes.to_vec())
                .unwrap()
                .to_der()
                .unwrap(),
        );
        let mut tst_body = Vec::new();
        tst_body.extend_from_slice(&1u8.to_der().unwrap());
        tst_body.extend_from_slice(
            &ObjectIdentifier::new_unwrap("1.2.3.4.5.88")
                .to_der()
                .unwrap(),
        );
        tst_body.extend_from_slice(&der_wrap(0x30, &msg_imprint));
        tst_body.extend_from_slice(&UintRef::new(&[1]).unwrap().to_der().unwrap());
        tst_body.extend_from_slice(&der_wrap(0x18, b"20261010120000Z"));
        if let Some(n) = nonce {
            let be = n.to_be_bytes();
            let trimmed = be
                .iter()
                .position(|&b| b != 0)
                .map(|i| &be[i..])
                .unwrap_or(&[0]);
            tst_body.extend_from_slice(&UintRef::new(trimmed).unwrap().to_der().unwrap());
        }
        let tst_der = der_wrap(0x30, &tst_body);

        let attr_ct = der_wrap(
            0x30,
            &[
                ct_oid.to_der().unwrap(),
                der_wrap(0x31, &tst_info_oid.to_der().unwrap()),
            ]
            .concat(),
        );
        let attr_md = der_wrap(
            0x30,
            &[
                md_oid.to_der().unwrap(),
                der_wrap(
                    0x31,
                    &OctetString::new(DigestAlgorithm::Sha256.digest(&tst_der))
                        .unwrap()
                        .to_der()
                        .unwrap(),
                ),
            ]
            .concat(),
        );
        let ess_cert_id = der_wrap(
            0x30,
            &OctetString::new(DigestAlgorithm::Sha256.digest(&self.cert_der))
                .unwrap()
                .to_der()
                .unwrap(),
        );
        let attr_ess = der_wrap(
            0x30,
            &[
                ess_v2_oid.to_der().unwrap(),
                der_wrap(0x31, &der_wrap(0x30, &der_wrap(0x30, &ess_cert_id))),
            ]
            .concat(),
        );
        let mut attrs = [attr_ct, attr_md, attr_ess];
        attrs.sort();
        let attrs_inner: Vec<u8> = attrs.concat();
        let signed_attrs_set = der_wrap(0x31, &attrs_inner);
        let signed_attrs_implicit = der_wrap(0xA0, &attrs_inner);

        let mut ossl_signer = OsslSigner::new(MessageDigest::sha256(), &self.pkey).unwrap();
        ossl_signer.update(&signed_attrs_set).unwrap();
        let sig_bytes = ossl_signer.sign_to_vec().unwrap();

        let tsa_x509 = Certificate::from_der(&self.cert_der).unwrap();
        let sid = der_wrap(
            0x30,
            &[
                tsa_x509.tbs_certificate.issuer.to_der().unwrap(),
                tsa_x509.tbs_certificate.serial_number.to_der().unwrap(),
            ]
            .concat(),
        );
        let alg_sha256 = der_wrap(0x30, &sha256_oid.to_der().unwrap());
        let alg_rsa_sha256 = der_wrap(
            0x30,
            &[rsa_sha256_oid.to_der().unwrap(), vec![0x05, 0x00]].concat(),
        );
        let mut si = Vec::new();
        si.extend_from_slice(&1u8.to_der().unwrap());
        si.extend_from_slice(&sid);
        si.extend_from_slice(&alg_sha256);
        si.extend_from_slice(&signed_attrs_implicit);
        si.extend_from_slice(&alg_rsa_sha256);
        si.extend_from_slice(&OctetString::new(sig_bytes).unwrap().to_der().unwrap());
        let si_der = der_wrap(0x30, &si);

        let eci = der_wrap(
            0x30,
            &[
                tst_info_oid.to_der().unwrap(),
                der_wrap(0xA0, &OctetString::new(tst_der).unwrap().to_der().unwrap()),
            ]
            .concat(),
        );
        let mut sd = Vec::new();
        sd.extend_from_slice(&3u8.to_der().unwrap());
        sd.extend_from_slice(&der_wrap(0x31, &alg_sha256));
        sd.extend_from_slice(&eci);
        sd.extend_from_slice(&der_wrap(0xA0, &self.cert_der));
        sd.extend_from_slice(&der_wrap(0x31, &si_der));
        let sd_der = der_wrap(0x30, &sd);

        der_wrap(
            0x30,
            &[signed_data_oid.to_der().unwrap(), der_wrap(0xA0, &sd_der)].concat(),
        )
    }

    fn exchange_tsq(&self, tsq_der: &[u8]) -> Result<Vec<u8>, ()> {
        #[derive(Sequence)]
        struct MsgImprint {
            hash_algorithm: AlgorithmIdentifierOwned,
            hashed_message: OctetString,
        }
        #[derive(Sequence)]
        struct TimeStampReq {
            version: u8,
            message_imprint: MsgImprint,
            req_policy: Option<ObjectIdentifier>,
            nonce: Option<der::asn1::Uint>,
            cert_req: Option<bool>,
        }
        let req = TimeStampReq::from_der(tsq_der).map_err(|_| ())?;
        let alg = match req.message_imprint.hash_algorithm.oid.to_string().as_str() {
            "2.16.840.1.101.3.4.2.1" => DigestAlgorithm::Sha256,
            "2.16.840.1.101.3.4.2.2" => DigestAlgorithm::Sha384,
            "2.16.840.1.101.3.4.2.3" => DigestAlgorithm::Sha512,
            _ => return Err(()),
        };
        let nonce_val = req.nonce.map(|n| {
            let mut buf = [0u8; 8];
            let bytes = n.as_bytes();
            buf[8 - bytes.len()..].copy_from_slice(bytes);
            u64::from_be_bytes(buf)
        });
        let tst = self.token_for_digest(
            alg,
            req.message_imprint.hashed_message.as_bytes(),
            nonce_val,
        );
        let status_info = der_wrap(0x30, &0u8.to_der().unwrap());
        Ok(der_wrap(0x30, &[status_info, tst].concat()))
    }
}

fn opts(kind: AsicSignatureKind) -> AsicSigningOptions {
    AsicSigningOptions {
        signature_kind: kind,
        algorithm: SignatureAlgorithm::EcdsaP256Sha256,
        signing_time: fixed_time(),
        policy: None,
        claimed_roles: vec!["signer".into()],
    }
}

#[test]
fn cosign_and_countersign_asic_s_and_asic_e_including_mixed_and_per_entry_ltv() {
    let (mut key1, cert1) = make_ec_key("Wave5 Signer 1", 301);
    let (mut key2, cert2) = make_ec_key("Wave5 Signer 2", 302);
    let tsa = MockTsa::new();

    let payload = AsicPayload {
        name: "contract.txt",
        mime_type: Some("text/plain"),
        bytes: b"ASiC co-sign and counter-sign payload",
    };

    // 1. ASiC-S CAdES co-sign + counter-sign
    let asics_c = sign_asic_s(&mut key1, payload, opts(AsicSignatureKind::Cades)).unwrap();
    let asics_c_co = cosign_asic_s(&asics_c, &mut key2, opts(AsicSignatureKind::Cades)).unwrap();
    let ver = verify(&asics_c_co).unwrap();
    assert_eq!(ver.signatures.len(), 2);
    assert!(ver
        .signatures
        .iter()
        .all(|s| s.signature.status == Integrity::Valid));
    // Rejects mixing XAdES into CAdES ASiC-S
    assert_eq!(
        cosign_asic_s(&asics_c, &mut key2, opts(AsicSignatureKind::Xades)),
        Err(AsicError::UnsupportedContainer)
    );
    let asics_c_cs = countersign_asic(
        &asics_c,
        &mut key2,
        opts(AsicSignatureKind::Cades),
        None,
        CountersignTarget::Leafs,
    )
    .unwrap();
    let ver_cs = verify(&asics_c_cs).unwrap();
    assert_eq!(ver_cs.signatures.len(), 2);
    assert!(ver_cs
        .signatures
        .iter()
        .any(|s| s.signature.is_countersignature));
    assert!(ver_cs
        .signatures
        .iter()
        .all(|s| s.signature.status == Integrity::Valid));

    // 2. ASiC-S XAdES co-sign + counter-sign (unified firmica-xades verification!)
    let asics_x = sign_asic_s(&mut key1, payload, opts(AsicSignatureKind::Xades)).unwrap();
    let asics_x_co = cosign_asic_s(&asics_x, &mut key2, opts(AsicSignatureKind::Xades)).unwrap();
    let ver_x = verify(&asics_x_co).unwrap();
    assert_eq!(ver_x.signatures.len(), 2);
    assert!(ver_x
        .signatures
        .iter()
        .all(|s| s.signature.status == Integrity::Valid));

    let asics_x_cs = countersign_asic(
        &asics_x,
        &mut key2,
        opts(AsicSignatureKind::Xades),
        None,
        CountersignTarget::Leafs,
    )
    .unwrap();
    let ver_x_cs = verify(&asics_x_cs).unwrap();
    assert_eq!(ver_x_cs.signatures.len(), 2);
    assert!(ver_x_cs
        .signatures
        .iter()
        .any(|s| s.signature.is_countersignature));
    assert!(ver_x_cs
        .signatures
        .iter()
        .all(|s| s.signature.status == Integrity::Valid));

    // 3. ASiC-E co-sign (CAdES + XAdES mixed container, append to existing XAdES, + per-entry LTV!)
    let files = [
        payload,
        AsicPayload {
            name: "docs/annex.xml",
            mime_type: Some("application/xml"),
            bytes: b"<annex>ok</annex>",
        },
    ];
    let asice_c1 = sign_asic_e(&mut key1, &files, opts(AsicSignatureKind::Cades)).unwrap();
    let asice_c2 =
        cosign_asic_e(&asice_c1, &mut key2, opts(AsicSignatureKind::Cades), false).unwrap();
    // Add XAdES signature into the SAME ASiC-E container, then append another XAdES signature into it!
    let asice_mixed =
        cosign_asic_e(&asice_c2, &mut key1, opts(AsicSignatureKind::Xades), false).unwrap();
    let asice_mixed_2 = cosign_asic_e(
        &asice_mixed,
        &mut key2,
        opts(AsicSignatureKind::Xades),
        true,
    )
    .unwrap();
    let ver_m = verify(&asice_mixed_2).unwrap();
    assert_eq!(ver_m.signatures.len(), 4);
    assert!(ver_m
        .signatures
        .iter()
        .all(|s| s.signature.status == Integrity::Valid));

    // Per-entry LTV targeting: upgrade specifically `META-INF/signature001.p7s` AND `META-INF/signatures001.xml`!
    let t1_in =
        signature_timestamp_input_for_entry(&asice_mixed_2, Some("META-INF/signature001.p7s"))
            .unwrap();
    let upgraded_1 = add_signature_timestamp_for_entry(
        &asice_mixed_2,
        Some("META-INF/signature001.p7s"),
        &tsa.token_for_data(&t1_in),
    )
    .unwrap();
    let upgraded_2 = add_validation_data_for_entry(
        &upgraded_1,
        Some("META-INF/signatures001.xml"),
        &AsicValidationData {
            certificates: vec![cert1, cert2],
            crls: vec![],
            ocsps: vec![],
        },
    )
    .unwrap();
    let upgraded_3 = add_archive_timestamp_for_entry(
        &upgraded_2,
        Some("META-INF/signatures001.xml"),
        DigestAlgorithm::Sha256,
        |imprint| Ok::<_, ()>(tsa.token_for_data(imprint)),
    )
    .unwrap();
    let ltv_summary = inspect_ltv(&upgraded_3).unwrap();
    assert_eq!(ltv_summary.certificate_value_count, 4);
    assert_eq!(ltv_summary.archive_timestamps.len(), 1);
    assert_eq!(ltv_summary.archive_timestamps[0].status, Integrity::Valid);
}

#[test]
fn standalone_timestamp_containers_and_asic_s_e_ers_in_place_renewal() {
    let tsa = MockTsa::new();
    let payload = AsicPayload {
        name: "report.pdf",
        mime_type: Some("application/pdf"),
        bytes: b"%PDF-1.7 synthetic report bytes",
    };
    let payload2 = AsicPayload {
        name: "meta/info.xml",
        mime_type: Some("application/xml"),
        bytes: b"<info>42</info>",
    };

    // 1. Standalone ASiC-S timestamp container (META-INF/timestamp.tst)
    let tst = tsa.token_for_data(payload.bytes);
    let ts_asics = create_asic_s_timestamp(payload, &tst).unwrap();
    let ver_s = verify(&ts_asics).unwrap();
    assert_eq!(ver_s.kind, AsicKind::Simple);
    assert!(ver_s.signatures.is_empty());
    assert_eq!(ver_s.timestamps.len(), 1);
    assert_eq!(ver_s.timestamps[0].timestamp.status, Integrity::Valid);
    assert_eq!(ver_s.timestamps[0].timestamp_file, "META-INF/timestamp.tst");

    // 2. Standalone ASiC-E timestamp container (ASiCManifest001.xml -> timestamp001.tst)
    let ts_asice =
        create_asic_e_timestamp(&[payload, payload2], DigestAlgorithm::Sha256, |manifest| {
            Ok::<_, ()>(tsa.token_for_data(manifest))
        })
        .unwrap();
    let ver_e = verify(&ts_asice).unwrap();
    assert_eq!(ver_e.kind, AsicKind::Extended);
    assert_eq!(ver_e.timestamps.len(), 1);
    assert_eq!(ver_e.timestamps[0].timestamp.status, Integrity::Valid);
    assert!(!ver_e.timestamps[0].is_archive_timestamp);

    // 3. Standalone ASiC-E archive-timestamp container (ASiCArchiveManifest.xml -> timestamp001.tst)
    let arc_asice = create_asic_e_archive_timestamp(
        &[payload, payload2],
        DigestAlgorithm::Sha256,
        |manifest| Ok::<_, ()>(tsa.token_for_data(manifest)),
    )
    .unwrap();
    let ver_arc = verify(&arc_asice).unwrap();
    assert_eq!(ver_arc.timestamps.len(), 1);
    assert!(ver_arc.timestamps[0].is_archive_timestamp);
    assert_eq!(ver_arc.timestamps[0].timestamp.status, Integrity::Valid);

    // 4. Standalone ASiC-S ERS (both ASN.1 and XMLERS) + in-place timestamp & hash-tree renewal!
    for er_kind in [
        ers::AsicEvidenceRecordKind::Asn1Ers,
        ers::AsicEvidenceRecordKind::XmlErs,
    ] {
        let er_asics = ers::create_asic_s_evidence_record(
            payload,
            er_kind,
            DigestAlgorithm::Sha256,
            501,
            |tsq| tsa.exchange_tsq(tsq),
        )
        .unwrap();
        let renewed_ts =
            ers::renew_evidence_record_timestamp(&er_asics, None, 502, |tsq| tsa.exchange_tsq(tsq))
                .unwrap();
        let renewed_ht = ers::renew_evidence_record_hash_tree(
            &renewed_ts,
            None,
            DigestAlgorithm::Sha384,
            503,
            |tsq| tsa.exchange_tsq(tsq),
        )
        .unwrap();
        let checks = ers::verify_evidence_records(&renewed_ht).unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Integrity::Valid);
        assert_eq!(checks[0].chain_count, 2);
        assert_eq!(checks[0].timestamps.len(), 3);
    }

    // 5. Embedded ERS in ASiC-E + in-place renewal (ASN.1 + XMLERS)
    let (mut key1, _) = make_ec_key("Wave5 ERS Signer", 303);
    let signed_e = sign_asic_e(
        &mut key1,
        &[payload, payload2],
        opts(AsicSignatureKind::Cades),
    )
    .unwrap();
    for er_kind in [
        ers::AsicEvidenceRecordKind::Asn1Ers,
        ers::AsicEvidenceRecordKind::XmlErs,
    ] {
        let with_er =
            ers::add_evidence_record(&signed_e, er_kind, DigestAlgorithm::Sha256, 601, |tsq| {
                tsa.exchange_tsq(tsq)
            })
            .unwrap();
        let renewed =
            ers::renew_evidence_record_timestamp(&with_er, None, 602, |tsq| tsa.exchange_tsq(tsq))
                .unwrap();
        let renewed_ht = ers::renew_evidence_record_hash_tree(
            &renewed,
            None,
            DigestAlgorithm::Sha384,
            603,
            |tsq| tsa.exchange_tsq(tsq),
        )
        .unwrap();
        let checks = ers::verify_evidence_records(&renewed_ht).unwrap();
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, Integrity::Valid);
        assert_eq!(checks[0].chain_count, 2);
        assert_eq!(checks[0].timestamps.len(), 3);
    }
}

#[test]
fn zip_comment_and_meta_inf_heuristics_fallback_when_mimetype_entry_absent() {
    let (mut key, _) = make_ec_key("Wave5 Fallback", 304);
    let payload = AsicPayload {
        name: "hello.txt",
        mime_type: Some("text/plain"),
        bytes: b"hello fallback",
    };

    let strip_mimetype = |zip_bytes: &[u8], comment: Option<&str>| -> Vec<u8> {
        let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
        let mut out = Cursor::new(Vec::new());
        {
            let mut writer = ZipWriter::new(&mut out);
            if let Some(c) = comment {
                writer.set_comment(c).unwrap();
            }
            for idx in 0..archive.len() {
                let mut entry = archive.by_index(idx).unwrap();
                let name = entry.name().unwrap().into_owned();
                if name == "mimetype" {
                    continue;
                }
                let mut data = Vec::new();
                entry.read_to_end(&mut data).unwrap();
                writer
                    .start_file(
                        &name,
                        SimpleFileOptions::default()
                            .compression_method(CompressionMethod::Deflated),
                    )
                    .unwrap();
                writer.write_all(&data).unwrap();
            }
            writer.finish().unwrap();
        }
        out.into_inner()
    };

    // ASiC-S via ZIP comment AND via META-INF heuristic
    let asics = sign_asic_s(&mut key, payload, opts(AsicSignatureKind::Cades)).unwrap();
    let by_comment = strip_mimetype(&asics, Some(&format!("mimetype={ASIC_S_MIMETYPE}")));
    let by_heur = strip_mimetype(&asics, None);
    for candidate in [by_comment, by_heur] {
        let ver = verify(&candidate).unwrap();
        assert_eq!(ver.kind, AsicKind::Simple);
        assert_eq!(ver.signatures[0].signature.status, Integrity::Valid);
    }

    // ASiC-E via ZIP comment AND via META-INF heuristic
    let asice = sign_asic_e(&mut key, &[payload], opts(AsicSignatureKind::Xades)).unwrap();
    let by_comment_e = strip_mimetype(&asice, Some(&format!("mimetype={ASIC_E_MIMETYPE}")));
    let by_heur_e = strip_mimetype(&asice, None);
    for candidate in [by_comment_e, by_heur_e] {
        let ver = verify(&candidate).unwrap();
        assert_eq!(ver.kind, AsicKind::Extended);
        assert_eq!(ver.signatures[0].signature.status, Integrity::Valid);
    }
}
