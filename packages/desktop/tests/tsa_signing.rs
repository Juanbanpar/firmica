//! End-to-end RFC 3161 timestamping tests for `ApprovedSignature::sign_with_timestamp`
//! across CAdES-T, PAdES-T, and XAdES-T, cross-verified against `openssl ts -reply`.

use firmica_core::signing::{ApprovalError, SigningReview};
use firmica_core::verification::{verify, SignatureFormat, Verification};
use firmica_signing::{
    format::{ContentMode, Format, PdfOptions, XmlMode},
    verification::Integrity,
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    x509::{
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
        X509Builder, X509NameBuilder,
    },
};
use std::process::Command;

struct OpenSslKey {
    key: PKey<Private>,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
}

impl OpenSslKey {
    fn generate(cn: &str, tsa: bool) -> (Self, Vec<u8>, Vec<u8>) {
        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        let name = name.build();

        let mut builder = X509Builder::new().unwrap();
        builder.set_version(2).unwrap();
        let serial = BigNum::from_u32(if tsa { 2 } else { 1 })
            .unwrap()
            .to_asn1_integer()
            .unwrap();
        builder.set_serial_number(&serial).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&key).unwrap();
        let not_before = Asn1Time::days_from_now(0).unwrap();
        let not_after = Asn1Time::days_from_now(30).unwrap();
        builder.set_not_before(&not_before).unwrap();
        builder.set_not_after(&not_after).unwrap();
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
        if tsa {
            builder
                .append_extension(
                    ExtendedKeyUsage::new()
                        .critical()
                        .time_stamping()
                        .build()
                        .unwrap(),
                )
                .unwrap();
        }
        let ski = SubjectKeyIdentifier::new()
            .build(&builder.x509v3_context(None, None))
            .unwrap();
        builder.append_extension(ski).unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = builder.build();
        let cert_der = cert.to_der().unwrap();
        let cert_pem = cert.to_pem().unwrap();
        let key_pem = key.private_key_to_pem_pkcs8().unwrap();

        let identity = CertificateIdentity {
            certificate_der: cert_der,
            additional_certificates: Vec::new(),
        };
        let capabilities = vec![SigningCapability {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            input: InputKind::Message,
        }];
        (
            Self {
                key,
                identity,
                capabilities,
            },
            cert_pem,
            key_pem,
        )
    }
}

impl SigningKey for OpenSslKey {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }

    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        if algorithm != SignatureAlgorithm::RsaPkcs1v15Sha256 {
            return Err(SigningError::UnsupportedOperation);
        }
        let SigningInput::Message(message) = input else {
            return Err(SigningError::UnsupportedOperation);
        };
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key)
            .map_err(|_| SigningError::InvalidSignature)?;
        signer
            .update(message)
            .map_err(|_| SigningError::InvalidSignature)?;
        let value = signer
            .sign_to_vec()
            .map_err(|_| SigningError::InvalidSignature)?;
        Ok(Signature { algorithm, value })
    }
}

fn openssl_tsa_reply(
    dir: &std::path::Path,
    tsa_cert_pem: &[u8],
    tsa_key_pem: &[u8],
    query_der: &[u8],
) -> Vec<u8> {
    let cert_path = dir.join("tsa.crt");
    let key_path = dir.join("tsa.key");
    let serial_path = dir.join("tsa.srl");
    let cnf_path = dir.join("tsa.cnf");
    let query_path = dir.join("req.tsq");
    let reply_path = dir.join("resp.tsr");

    std::fs::write(&cert_path, tsa_cert_pem).unwrap();
    std::fs::write(&key_path, tsa_key_pem).unwrap();
    if !serial_path.exists() {
        std::fs::write(&serial_path, b"01\n").unwrap();
    }
    let cnf_path_str = |p: &std::path::Path| p.to_string_lossy().replace('\\', "/");
    let cnf = format!(
        "[tsa]\ndefault_tsa = tsa_config\n[tsa_config]\nserial = {}\ncrypto_device = builtin\nsigner_cert = {}\nsigner_key = {}\nsigner_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256, sha384, sha512\naccuracy = secs:1\ness_cert_id_chain = no\n",
        cnf_path_str(&serial_path),
        cnf_path_str(&cert_path),
        cnf_path_str(&key_path),
    );
    std::fs::write(&cnf_path, cnf).unwrap();
    std::fs::write(&query_path, query_der).unwrap();

    let output = Command::new("openssl")
        .args(["ts", "-reply", "-config"])
        .arg(&cnf_path)
        .arg("-queryfile")
        .arg(&query_path)
        .arg("-out")
        .arg(&reply_path)
        .output()
        .expect("openssl ts -reply must execute");
    assert!(
        output.status.success(),
        "openssl ts -reply failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(&reply_path).unwrap()
}

#[test]
fn approved_signature_produces_verified_cades_pades_and_xades_t_with_openssl_tsa() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut signer, _, _) = OpenSslKey::generate("Firmica Signer", false);
    let (_, tsa_cert_pem, tsa_key_pem) = OpenSslKey::generate("Firmica Test TSA", true);

    let pdf_bytes = include_bytes!("../../../tests/fixtures/documents/document.pdf");
    let xml_bytes = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><doc><item>Hello</item></doc>";
    let raw_bytes = b"Firmica RFC 3161 test payload";

    let cases: [(&str, &[u8], Format, SignatureFormat); 3] = [
        (
            "payload.bin",
            raw_bytes,
            Format::cades(ContentMode::Attached),
            SignatureFormat::Cades,
        ),
        (
            "document.pdf",
            pdf_bytes,
            Format::Pades(PdfOptions::default()),
            SignatureFormat::Pades,
        ),
        (
            "invoice.xml",
            xml_bytes,
            Format::xades(XmlMode::Enveloped),
            SignatureFormat::Xades,
        ),
    ];

    let mut captured_first_query: Option<Vec<u8>> = None;
    for (idx, (name, bytes, format, expected_format)) in cases.into_iter().enumerate() {
        let nonce = 0xCAFE_0001_u64 + idx as u64;
        let review = SigningReview::prepare(
            name.to_owned(),
            bytes.to_vec(),
            signer.identity(),
            signer.capabilities(),
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            format,
        )
        .unwrap();

        let signed = review
            .approve()
            .sign_with_timestamp(
                &mut signer,
                firmica_signing::DigestAlgorithm::Sha256,
                nonce,
                |req_der| {
                    // Verify raw document bytes are never leaked in the TSA query.
                    assert!(
                        !req_der.windows(raw_bytes.len()).any(|w| w == raw_bytes),
                        "TSA query must contain only signature hash, never document bytes"
                    );
                    if captured_first_query.is_none() {
                        captured_first_query = Some(req_der.to_vec());
                    }
                    Ok(openssl_tsa_reply(
                        tmp.path(),
                        &tsa_cert_pem,
                        &tsa_key_pem,
                        req_der,
                    ))
                },
            )
            .unwrap();

        let Verification::Signatures(signatures) = verify(&signed, None) else {
            panic!("expected verified signatures for {name}");
        };
        assert_eq!(signatures.len(), 1);
        let sig = &signatures[0];
        assert_eq!(sig.format, expected_format, "format mismatch for {name}");
        assert_eq!(
            sig.check.status,
            Integrity::Valid,
            "signature invalid for {name}"
        );
        let ts = sig
            .check
            .timestamp
            .as_ref()
            .unwrap_or_else(|| panic!("expected embedded RFC 3161 timestamp for {name}"));
        assert_eq!(ts.status, Integrity::Valid, "timestamp invalid for {name}");
        assert!(ts.gen_time.is_some(), "expected gen_time for {name}");
        assert!(
            ts.tsa_subject
                .as_deref()
                .is_some_and(|s| s.contains("Firmica Test TSA")),
            "unexpected TSA subject: {:?}",
            ts.tsa_subject
        );
    }

    // Tampered TSA response (wrong nonce) must fail closed with TimestampFailed.
    let review = SigningReview::prepare(
        "payload.bin".to_owned(),
        raw_bytes.to_vec(),
        signer.identity(),
        signer.capabilities(),
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    let replayed_query = captured_first_query.expect("captured query");
    let err = review
        .approve()
        .sign_with_timestamp(
            &mut signer,
            firmica_signing::DigestAlgorithm::Sha256,
            0x1111_2222,
            |_req_der| {
                // Replay a valid TSA reply bound to a different signature and nonce.
                Ok(openssl_tsa_reply(
                    tmp.path(),
                    &tsa_cert_pem,
                    &tsa_key_pem,
                    &replayed_query,
                ))
            },
        )
        .unwrap_err();
    assert_eq!(err, ApprovalError::TimestampFailed);
}

#[test]
fn standalone_pdf_doc_timestamp_works_on_unsigned_and_signed_pdfs() {
    let tmp = tempfile::tempdir().unwrap();
    let (mut signer, _, _) = OpenSslKey::generate("Firmica Signer", false);
    let (_, tsa_cert_pem, tsa_key_pem) = OpenSslKey::generate("Firmica DocTSA", true);
    let pdf_bytes = include_bytes!("../../../tests/fixtures/documents/document.pdf");

    // 1. Standalone RFC 3161 Document Timestamp on an unsigned PDF.
    let stamped_unsigned = firmica_core::signing::timestamp_pdf(
        pdf_bytes,
        firmica_signing::DigestAlgorithm::Sha256,
        0xBEEF_0001,
        None,
        |req| {
            assert!(
                !req.windows(b"%PDF-".len()).any(|w| w == b"%PDF-"),
                "TSA query must contain only the SHA-256 ByteRange digest, never PDF bytes"
            );
            Ok(openssl_tsa_reply(
                tmp.path(),
                &tsa_cert_pem,
                &tsa_key_pem,
                req,
            ))
        },
    )
    .unwrap();
    assert!(stamped_unsigned.starts_with(pdf_bytes));

    let Verification::Signatures(sigs) = verify(&stamped_unsigned, None) else {
        panic!("expected verified PDF document timestamp");
    };
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].format, SignatureFormat::Pades);
    assert_eq!(sigs[0].check.status, Integrity::Valid);
    assert!(sigs[0].check.is_document_timestamp);
    assert_eq!(sigs[0].later_pdf_revision, Some(false));
    let ts = sigs[0].check.timestamp.as_ref().unwrap();
    assert_eq!(ts.status, Integrity::Valid);
    assert!(ts.gen_time.is_some());
    assert!(ts
        .tsa_subject
        .as_deref()
        .is_some_and(|s| s.contains("Firmica DocTSA")));

    // 2. Append a DocTimeStamp revision on top of an already-signed PAdES PDF.
    let review = SigningReview::prepare(
        "document.pdf".to_owned(),
        pdf_bytes.to_vec(),
        signer.identity(),
        signer.capabilities(),
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        Format::Pades(PdfOptions::default()),
    )
    .unwrap();
    let signed_pdf = review.approve().sign(&mut signer).unwrap();

    let stamped_signed = firmica_core::signing::timestamp_pdf(
        &signed_pdf,
        firmica_signing::DigestAlgorithm::Sha256,
        0xBEEF_0002,
        None,
        |req| {
            Ok(openssl_tsa_reply(
                tmp.path(),
                &tsa_cert_pem,
                &tsa_key_pem,
                req,
            ))
        },
    )
    .unwrap();
    assert!(stamped_signed.starts_with(&signed_pdf));

    let Verification::Signatures(two_revisions) = verify(&stamped_signed, None) else {
        panic!("expected two verified revisions (PAdES + DocTimeStamp)");
    };
    assert_eq!(two_revisions.len(), 2);
    let sig_rev = two_revisions
        .iter()
        .find(|rev| !rev.check.is_document_timestamp)
        .expect("expected PAdES signature revision");
    let ts_rev = two_revisions
        .iter()
        .find(|rev| rev.check.is_document_timestamp)
        .expect("expected DocTimeStamp revision");
    assert_eq!(sig_rev.check.status, Integrity::Valid);
    assert_eq!(sig_rev.later_pdf_revision, Some(true));
    assert_eq!(ts_rev.check.status, Integrity::Valid);
    assert_eq!(ts_rev.later_pdf_revision, Some(false));

    // 3. Cross-check with Poppler `pdfsig` when available on the host.
    if let Ok(pdfsig_path) = Command::new("pdfsig").arg("-v").output() {
        if pdfsig_path.status.success() {
            let out_pdf = tmp.path().join("stamped.pdf");
            std::fs::write(&out_pdf, &stamped_signed).unwrap();
            let pdfsig = Command::new("pdfsig")
                .args(["-nocert"])
                .arg(&out_pdf)
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&pdfsig.stdout);
            assert!(
                stdout.contains("Signature #1:") && stdout.contains("Signature #2:"),
                "expected Poppler pdfsig to recognize both PAdES signature and DocTimeStamp:\n{stdout}"
            );
            assert!(
                stdout.contains("ETSI.RFC3161") || stdout.contains("Signature is Valid"),
                "unexpected pdfsig output:\n{stdout}"
            );
        }
    }

    // 4. Zero nonce fails closed immediately.
    assert_eq!(
        firmica_core::signing::timestamp_pdf(
            pdf_bytes,
            firmica_signing::DigestAlgorithm::Sha256,
            0,
            None,
            |_| Ok(Vec::new())
        )
        .unwrap_err(),
        ApprovalError::TimestampFailed
    );

    // 5. Crypto-agile SHA-384 and SHA-512 RFC 3161 TSA message imprints verify end-to-end.
    for (idx, digest_alg) in [
        firmica_signing::DigestAlgorithm::Sha384,
        firmica_signing::DigestAlgorithm::Sha512,
    ]
    .into_iter()
    .enumerate()
    {
        let stamped_agile = firmica_core::signing::timestamp_pdf(
            pdf_bytes,
            digest_alg,
            0xA611_0001 + idx as u64,
            None,
            |req| {
                Ok(openssl_tsa_reply(
                    tmp.path(),
                    &tsa_cert_pem,
                    &tsa_key_pem,
                    req,
                ))
            },
        )
        .unwrap();
        let Verification::Signatures(agile_sigs) = verify(&stamped_agile, None) else {
            panic!("expected verified agile DocTimeStamp for {digest_alg:?}");
        };
        assert_eq!(agile_sigs.len(), 1);
        assert_eq!(agile_sigs[0].check.status, Integrity::Valid);
        assert!(agile_sigs[0].check.is_document_timestamp);
        assert_eq!(
            agile_sigs[0].check.timestamp.as_ref().unwrap().status,
            Integrity::Valid
        );
    }
}
