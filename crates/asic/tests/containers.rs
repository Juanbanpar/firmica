use firmica_asic::{
    sign_asic_e, sign_asic_s, verify, AsicError, AsicKind, AsicPayload, AsicSignatureKind,
    AsicSigningOptions, ASIC_E_MIMETYPE, ASIC_S_MIMETYPE,
};
use firmica_signing::software_key::SoftwareKey;
use firmica_signing::{
    format::SignaturePolicy, verification::Integrity, CertificateIdentity, SignatureAlgorithm,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::PKey,
    rsa::Rsa,
    x509::{X509Builder, X509NameBuilder},
};
use std::{
    io::{Cursor, Read, Write},
    time::SystemTime,
};
use zip::{write::SimpleFileOptions, CompressionMethod, ZipArchive, ZipWriter};

fn software_key(alg: SignatureAlgorithm, cn: &str) -> SoftwareKey {
    let pkey = match alg {
        SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
        _ => PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
    };
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_text("CN", cn).unwrap();
    let name = name.build();
    let mut builder = X509Builder::new().unwrap();
    builder.set_version(2).unwrap();
    let serial = BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap();
    builder.set_serial_number(&serial).unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    if alg.is_ed25519() {
        builder.sign(&pkey, MessageDigest::null()).unwrap();
    } else {
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
    }
    let cert_der = builder.build().to_der().unwrap();
    SoftwareKey::from_pkcs8_der(
        &pkey.private_key_to_pkcs8().unwrap(),
        CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        },
    )
    .unwrap()
}

fn rewrite_zip_entry(zip_bytes: &[u8], target: &str, replacement: &[u8]) -> Vec<u8> {
    let mut archive = ZipArchive::new(Cursor::new(zip_bytes)).unwrap();
    let mut out = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut out);
        for idx in 0..archive.len() {
            let mut entry = archive.by_index(idx).unwrap();
            let name = entry.name().unwrap().into_owned();
            let method = entry.compression();
            let mut data = Vec::new();
            entry.read_to_end(&mut data).unwrap();
            let opts = SimpleFileOptions::default().compression_method(method);
            writer.start_file(&name, opts).unwrap();
            if name == target {
                writer.write_all(replacement).unwrap();
            } else {
                writer.write_all(&data).unwrap();
            }
        }
        writer.finish().unwrap();
    }
    out.into_inner()
}

#[test]
fn asic_s_cades_and_xades_round_trip_with_rsa_pss_and_ed25519_and_reject_tampering() {
    for (sig_kind, alg) in [
        (AsicSignatureKind::Cades, SignatureAlgorithm::RsaPssSha256),
        (AsicSignatureKind::Cades, SignatureAlgorithm::Ed25519),
        (AsicSignatureKind::Xades, SignatureAlgorithm::RsaPssSha384),
        (AsicSignatureKind::Xades, SignatureAlgorithm::Ed25519),
    ] {
        let mut key = software_key(alg, "ASiC-S Signer");
        let payload = AsicPayload {
            name: "contract.txt",
            mime_type: Some("text/plain"),
            bytes: b"Signed under ETSI EN 319 162-1 ASiC-S",
        };
        let container = sign_asic_s(
            &mut key,
            payload,
            AsicSigningOptions {
                signature_kind: sig_kind,
                algorithm: alg,
                signing_time: SystemTime::now(),
                policy: Some(SignaturePolicy::age_19()),
                claimed_roles: vec!["signer".into()],
            },
        )
        .unwrap();

        // Entry 0 MUST be stored uncompressed `mimetype`.
        let mut zip = ZipArchive::new(Cursor::new(&container)).unwrap();
        let first = zip.by_index(0).unwrap();
        assert_eq!(first.name().unwrap().as_ref(), "mimetype");
        assert_eq!(first.compression(), CompressionMethod::Stored);
        drop(first);

        let verified = verify(&container).unwrap();
        assert_eq!(verified.kind, AsicKind::Simple);
        assert_eq!(verified.signatures.len(), 1);
        let record = &verified.signatures[0];
        assert_eq!(record.signature.status, Integrity::Valid);
        assert_eq!(record.signature.algorithm, Some(alg));
        assert_eq!(record.covered_files, vec!["contract.txt".to_owned()]);
        assert_eq!(record.signature.claimed_roles, vec!["signer".to_owned()]);

        // Tampering with the payload invalidates the container signature.
        let tampered = rewrite_zip_entry(&container, "contract.txt", b"Tampered bytes!");
        let checked = verify(&tampered).unwrap();
        assert_eq!(checked.signatures[0].signature.status, Integrity::Invalid);
    }
}

#[test]
fn asic_e_cades_and_xades_multi_file_round_trip_and_tamper_detection() {
    let payloads = [
        AsicPayload {
            name: "invoice.xml",
            mime_type: Some("application/xml"),
            bytes: b"<invoice><total>100.00</total></invoice>",
        },
        AsicPayload {
            name: "attachments/receipt 1.txt",
            mime_type: Some("text/plain"),
            bytes: b"Receipt attachment bytes",
        },
    ];

    for (sig_kind, alg) in [
        (
            AsicSignatureKind::Cades,
            SignatureAlgorithm::RsaPkcs1v15Sha256,
        ),
        (AsicSignatureKind::Cades, SignatureAlgorithm::Ed25519),
        (AsicSignatureKind::Xades, SignatureAlgorithm::RsaPssSha256),
        (AsicSignatureKind::Xades, SignatureAlgorithm::Ed25519),
    ] {
        let mut key = software_key(alg, "ASiC-E Signer");
        let container = sign_asic_e(
            &mut key,
            &payloads,
            AsicSigningOptions {
                signature_kind: sig_kind,
                algorithm: alg,
                signing_time: SystemTime::now(),
                policy: None,
                claimed_roles: Vec::new(),
            },
        )
        .unwrap();

        let verified = verify(&container).unwrap();
        assert_eq!(verified.kind, AsicKind::Extended);
        assert_eq!(verified.signatures.len(), 1);
        let record = &verified.signatures[0];
        assert_eq!(record.signature.status, Integrity::Valid);
        assert_eq!(record.signature.algorithm, Some(alg));
        assert_eq!(
            record.covered_files,
            vec![
                "invoice.xml".to_owned(),
                "attachments/receipt 1.txt".to_owned(),
            ]
        );

        // Tampering with the nested attachment breaks verification.
        let tampered = rewrite_zip_entry(
            &container,
            "attachments/receipt 1.txt",
            b"Modified attachment",
        );
        match sig_kind {
            // CAdES manifest hash mismatch fails container validation immediately.
            AsicSignatureKind::Cades => {
                assert_eq!(verify(&tampered), Err(AsicError::InvalidContainer))
            }
            // XAdES reference digest mismatch marks the signature Invalid.
            AsicSignatureKind::Xades => {
                let checked = verify(&tampered).unwrap();
                assert_eq!(checked.signatures[0].signature.status, Integrity::Invalid);
            }
        }
    }
}

#[test]
fn rejects_unsafe_zip_containers_and_invalid_mimetypes() {
    // 1. Compressed mimetype must fail closed.
    let mut compressed_mime = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut compressed_mime);
        w.start_file(
            "mimetype",
            SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
        )
        .unwrap();
        w.write_all(ASIC_S_MIMETYPE.as_bytes()).unwrap();
        w.finish().unwrap();
    }
    assert_eq!(
        verify(&compressed_mime.into_inner()),
        Err(AsicError::InvalidContainer)
    );

    // 2. Non-ASiC mimetype returns UnsupportedContainer.
    let mut wrong_mime = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut wrong_mime);
        w.start_file(
            "mimetype",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        w.write_all(b"application/vnd.oasis.opendocument.text")
            .unwrap();
        w.finish().unwrap();
    }
    assert_eq!(
        verify(&wrong_mime.into_inner()),
        Err(AsicError::UnsupportedContainer)
    );

    // 3. Path traversal entry (`../evil.txt`) must fail closed.
    let mut traversal = Cursor::new(Vec::new());
    {
        let mut w = ZipWriter::new(&mut traversal);
        w.start_file(
            "mimetype",
            SimpleFileOptions::default().compression_method(CompressionMethod::Stored),
        )
        .unwrap();
        w.write_all(ASIC_E_MIMETYPE.as_bytes()).unwrap();
        w.start_file("../evil.txt", SimpleFileOptions::default())
            .unwrap();
        w.write_all(b"escape").unwrap();
        w.finish().unwrap();
    }
    assert_eq!(
        verify(&traversal.into_inner()),
        Err(AsicError::InvalidContainer)
    );

    // 4. ASiC-S rejects nested payload paths on encode.
    let mut key = software_key(SignatureAlgorithm::Ed25519, "Bad Path");
    assert_eq!(
        sign_asic_s(
            &mut key,
            AsicPayload {
                name: "sub/file.txt",
                mime_type: None,
                bytes: b"hello",
            },
            AsicSigningOptions {
                signature_kind: AsicSignatureKind::Cades,
                algorithm: SignatureAlgorithm::Ed25519,
                signing_time: SystemTime::now(),
                policy: None,
                claimed_roles: Vec::new(),
            },
        ),
        Err(AsicError::InvalidName)
    );
}

#[test]
fn asic_s_and_asic_e_ltv_t_lt_lta_chaining_and_tamper_detection() {
    use der::{
        asn1::{ObjectIdentifier, OctetString, UintRef},
        Encode,
    };
    use firmica_asic::{
        add_archive_timestamp, add_signature_timestamp, add_validation_data, inspect_ltv,
        signature_timestamp_input, AsicValidationData,
    };
    use firmica_signing::{DigestAlgorithm, SigningKey};
    use openssl::{
        sign::Signer as OsslSigner,
        x509::extension::{ExtendedKeyUsage, KeyUsage},
    };

    let der_wrap = |tag: u8, body: &[u8]| -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            let len_bytes = body.len().to_be_bytes();
            let first = len_bytes.iter().position(|&b| b != 0).unwrap();
            let slice = &len_bytes[first..];
            out.push(0x80 | slice.len() as u8);
            out.extend_from_slice(slice);
        }
        out.extend_from_slice(body);
        out
    };

    // Build a synthetic self-signed TSA key + cert with critical id-kp-timeStamping EKU.
    let tsa_pkey = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
    let mut tsa_name = X509NameBuilder::new().unwrap();
    tsa_name
        .append_entry_by_text("CN", "ASiC Synthetic TSA")
        .unwrap();
    let tsa_name = tsa_name.build();
    let mut tsa_builder = X509Builder::new().unwrap();
    tsa_builder.set_version(2).unwrap();
    tsa_builder
        .set_serial_number(&BigNum::from_u32(77).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    tsa_builder.set_subject_name(&tsa_name).unwrap();
    tsa_builder.set_issuer_name(&tsa_name).unwrap();
    tsa_builder.set_pubkey(&tsa_pkey).unwrap();
    tsa_builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    tsa_builder
        .set_not_after(&Asn1Time::days_from_now(30).unwrap())
        .unwrap();
    tsa_builder
        .append_extension(KeyUsage::new().digital_signature().build().unwrap())
        .unwrap();
    tsa_builder
        .append_extension(
            ExtendedKeyUsage::new()
                .critical()
                .time_stamping()
                .build()
                .unwrap(),
        )
        .unwrap();
    tsa_builder
        .sign(&tsa_pkey, MessageDigest::sha256())
        .unwrap();
    let tsa_cert_der = tsa_builder.build().to_der().unwrap();
    let tsa_x509 = <x509_cert::Certificate as der::Decode>::from_der(&tsa_cert_der).unwrap();

    let issue_tst = |target: &[u8], gen_time: &[u8]| -> Vec<u8> {
        let sha256_oid = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
        let tst_info_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
        let signed_data_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
        let ct_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
        let md_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
        let ess_v2_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
        let rsa_sha256_oid = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");

        let alg_sha256 = der_wrap(0x30, &sha256_oid.to_der().unwrap());
        let mut msg_imprint = Vec::new();
        msg_imprint.extend_from_slice(&alg_sha256);
        msg_imprint.extend_from_slice(
            &OctetString::new(DigestAlgorithm::Sha256.digest(target))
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
        tst_body.extend_from_slice(&der_wrap(0x18, gen_time));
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
            &OctetString::new(DigestAlgorithm::Sha256.digest(&tsa_cert_der))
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
        // Canonical DER SET ordering by raw bytes.
        let mut attrs = [attr_ct, attr_md, attr_ess];
        attrs.sort();
        let attrs_inner: Vec<u8> = attrs.concat();
        let signed_attrs_set = der_wrap(0x31, &attrs_inner);
        let signed_attrs_implicit = der_wrap(0xA0, &attrs_inner);

        let mut ossl_signer = OsslSigner::new(MessageDigest::sha256(), &tsa_pkey).unwrap();
        ossl_signer.update(&signed_attrs_set).unwrap();
        let sig_bytes = ossl_signer.sign_to_vec().unwrap();

        let sid = der_wrap(
            0x30,
            &[
                tsa_x509.tbs_certificate.issuer.to_der().unwrap(),
                tsa_x509.tbs_certificate.serial_number.to_der().unwrap(),
            ]
            .concat(),
        );
        let sig_alg = der_wrap(0x30, &rsa_sha256_oid.to_der().unwrap());
        let signer_info = der_wrap(
            0x30,
            &[
                1u8.to_der().unwrap(),
                sid,
                alg_sha256.clone(),
                signed_attrs_implicit,
                sig_alg,
                OctetString::new(sig_bytes).unwrap().to_der().unwrap(),
            ]
            .concat(),
        );
        let eci = der_wrap(
            0x30,
            &[
                tst_info_oid.to_der().unwrap(),
                der_wrap(0xA0, &OctetString::new(tst_der).unwrap().to_der().unwrap()),
            ]
            .concat(),
        );
        let sd = der_wrap(
            0x30,
            &[
                3u8.to_der().unwrap(),
                der_wrap(0x31, &alg_sha256),
                eci,
                der_wrap(0xA0, &tsa_cert_der),
                der_wrap(0x31, &signer_info),
            ]
            .concat(),
        );
        der_wrap(
            0x30,
            &[signed_data_oid.to_der().unwrap(), der_wrap(0xA0, &sd)].concat(),
        )
    };

    let mut key = software_key(SignatureAlgorithm::RsaPssSha256, "ASiC LTV Signer");
    let validation = AsicValidationData {
        certificates: vec![tsa_cert_der.clone()],
        crls: Vec::new(),
        ocsps: vec![vec![0x30, 0x03, 0x0A, 0x01, 0x00]],
    };
    let payload = AsicPayload {
        name: "contract.bin",
        mime_type: Some("application/octet-stream"),
        bytes: b"ASiC B-T/B-LT/B-LTA payload",
    };

    for (kind, sig_kind) in [
        (AsicKind::Simple, AsicSignatureKind::Cades),
        (AsicKind::Simple, AsicSignatureKind::Xades),
        (AsicKind::Extended, AsicSignatureKind::Cades),
        (AsicKind::Extended, AsicSignatureKind::Xades),
    ] {
        let opts = AsicSigningOptions {
            signature_kind: sig_kind,
            algorithm: SignatureAlgorithm::RsaPssSha256,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        };
        let bb = match kind {
            AsicKind::Simple => sign_asic_s(&mut key, payload, opts).unwrap(),
            AsicKind::Extended => sign_asic_e(&mut key, &[payload], opts).unwrap(),
        };

        // B-T
        let ts_in = signature_timestamp_input(&bb).unwrap();
        let ts_tok = issue_tst(&ts_in, b"20261220090000Z");
        let bt = add_signature_timestamp(&bb, &ts_tok).unwrap();
        let ver_bt = verify(&bt).unwrap();
        assert_eq!(ver_bt.signatures[0].signature.status, Integrity::Valid);
        assert_eq!(
            ver_bt.signatures[0]
                .signature
                .timestamp
                .as_ref()
                .unwrap()
                .status,
            Integrity::Valid
        );

        // B-LT
        let blt = add_validation_data(&bt, &validation).unwrap();
        assert_eq!(
            verify(&blt).unwrap().signatures[0].signature.status,
            Integrity::Valid
        );

        // B-LTA (first archive timestamp)
        let blta1 = add_archive_timestamp(&blt, DigestAlgorithm::Sha256, |imprint| {
            Ok::<_, ()>(issue_tst(imprint, b"20261220090100Z"))
        })
        .unwrap();
        assert_eq!(
            verify(&blta1).unwrap().signatures[0].signature.status,
            Integrity::Valid
        );
        let summary1 = inspect_ltv(&blta1).unwrap();
        assert!(summary1.certificate_value_count >= 1);
        assert_eq!(summary1.ocsp_value_count, 1);
        assert_eq!(summary1.archive_timestamps.len(), 1);
        assert_eq!(summary1.archive_timestamps[0].status, Integrity::Valid);

        // Chained 2nd archive timestamp (for ASiC-E CAdES this tests ASiCArchiveManifest001.xml Rootfile="true" chaining!)
        // First add renewal validation data (for ASiC-E CAdES this must NOT mutate already-archived signature001.p7s).
        let renewal_validation = AsicValidationData {
            certificates: vec![tsa_cert_der.clone()],
            crls: Vec::new(),
            ocsps: vec![vec![0x30, 0x03, 0x0A, 0x01, 0x01]],
        };
        let blta1_lt = add_validation_data(&blta1, &renewal_validation).unwrap();
        let blta2 = add_archive_timestamp(&blta1_lt, DigestAlgorithm::Sha256, |imprint| {
            Ok::<_, ()>(issue_tst(imprint, b"20261220090200Z"))
        })
        .unwrap();
        let summary2 = inspect_ltv(&blta2).unwrap();
        assert_eq!(summary2.archive_timestamps.len(), 2);
        assert!(summary2
            .archive_timestamps
            .iter()
            .all(|ts| ts.status == Integrity::Valid));
        let (extracted2, extracted_ats2) = firmica_asic::extract_validation_data(&blta2).unwrap();
        assert_eq!(extracted_ats2.len(), 2);
        assert!(extracted_ats2
            .iter()
            .all(|ts| ts.status == Integrity::Valid));
        assert!(extracted2
            .ocsps
            .contains(&vec![0x30, 0x03, 0x0A, 0x01, 0x01]));

        // Tampering with payload invalidates archive verification.
        let tampered = rewrite_zip_entry(&blta1, "contract.bin", b"tampered!");
        let tampered_summary = inspect_ltv(&tampered);
        assert!(
            tampered_summary.is_err()
                || tampered_summary
                    .unwrap()
                    .archive_timestamps
                    .iter()
                    .any(|ts| ts.status != Integrity::Valid)
        );
    }

    let _ = key.identity();
}
