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
