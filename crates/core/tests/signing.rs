#![cfg(feature = "signing")]

mod support;

use firmica_core::signing::{ApprovalError, SigningReview};
use firmica_signing::{
    format::{ContentMode, Format},
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES},
    CertificateIdentity, InputKind, SignatureAlgorithm, SigningCapability, SigningError,
    SigningKey,
};
use firmica_validation::AssessmentError;
use sha2::{Digest, Sha256};
use support::review::{CountingKey, CERTIFICATE, EC};

const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
const DOCUMENT: &[u8] = b"document\x00\xff\r\n";

#[test]
fn formats_remain_bound_to_review_and_share_one_use_certificate_checks() {
    use firmica_signing::format::{
        AsicContainerKind, AsicSignatureFormat, JadesSerialization, PdfOptions, XmlMode,
    };
    let pdf = include_bytes!("../../../tests/fixtures/documents/document.pdf");
    for (format, document) in [
        (Format::Pades(PdfOptions::default()), pdf.as_slice()),
        (Format::xades(XmlMode::Enveloped), b"<document/>".as_slice()),
        (Format::xades(XmlMode::Enveloping), DOCUMENT),
        (Format::xades(XmlMode::Detached), DOCUMENT),
        (
            Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades),
            DOCUMENT,
        ),
        (
            Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Xades),
            DOCUMENT,
        ),
        (
            Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades),
            DOCUMENT,
        ),
        (
            Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades),
            DOCUMENT,
        ),
        (Format::jades(JadesSerialization::FlattenedJson), DOCUMENT),
        (Format::jades(JadesSerialization::Compact), DOCUMENT),
    ] {
        let mut key = CountingKey::new();
        let pending = SigningReview::prepare(
            "test".into(),
            document.to_vec(),
            key.identity(),
            key.capabilities(),
            EC,
            format.clone(),
        )
        .unwrap();
        assert_eq!(pending.format(), &format);
        assert_eq!(key.calls, 0);
        assert!(pending.approve().sign(&mut key).is_err());
        assert_eq!(
            key.calls, 1,
            "a format must reach the existing provider exactly once"
        );
        let approved = SigningReview::prepare(
            "test".into(),
            document.to_vec(),
            key.identity(),
            key.capabilities(),
            EC,
            format,
        )
        .unwrap()
        .approve();
        key.identity
            .additional_certificates
            .push(CERTIFICATE.to_vec());
        assert_eq!(approved.sign(&mut key), Err(ApprovalError::IdentityChanged));
        assert_eq!(key.calls, 1);
    }
    let key = CountingKey::new();
    assert!(matches!(
        SigningReview::prepare(
            "test".into(),
            DOCUMENT.to_vec(),
            key.identity(),
            key.capabilities(),
            EC,
            Format::Pades(PdfOptions::default())
        ),
        Err(ApprovalError::Pades(_))
    ));
    assert!(matches!(
        SigningReview::prepare(
            "test".into(),
            b"<!DOCTYPE r><r/>".to_vec(),
            key.identity(),
            key.capabilities(),
            EC,
            Format::xades(XmlMode::Enveloped)
        ),
        Err(ApprovalError::Xades(_))
    ));
    assert_eq!(key.calls, 0);
}

fn review(key: &CountingKey) -> SigningReview {
    SigningReview::prepare(
        "synthetic.bin".into(),
        DOCUMENT.to_vec(),
        key.identity(),
        key.capabilities(),
        EC,
        ContentMode::Detached,
    )
    .unwrap()
}

#[test]
fn prepares_review_from_public_metadata() {
    let identity = CertificateIdentity {
        certificate_der: CERTIFICATE.to_vec(),
        additional_certificates: Vec::new(),
    };
    let capabilities = [SigningCapability {
        algorithm: EC,
        input: InputKind::Message,
    }];
    let pending = SigningReview::prepare(
        "synthetic.bin".into(),
        DOCUMENT.to_vec(),
        &identity,
        &capabilities,
        EC,
        ContentMode::Detached,
    )
    .unwrap();
    assert_eq!(pending.document_name(), "synthetic.bin");
    assert_eq!(pending.document_size(), DOCUMENT.len());
    assert_eq!(
        pending.document_hash(),
        &<[u8; 32]>::from(Sha256::digest(DOCUMENT))
    );
    assert_eq!(pending.algorithm(), EC);
    assert_eq!(pending.format(), &Format::cades(ContentMode::Detached));
    assert_eq!(
        pending.certificate().fingerprint(),
        &<[u8; 32]>::from(Sha256::digest(CERTIFICATE))
    );
    assert_eq!(pending.certificate().unchecked_checks().len(), 4);
}

#[test]
fn approval_consumes_one_attempt_and_propagates_provider_failure() {
    let mut key = CountingKey::new();
    let approved = review(&key).approve();
    assert_eq!(key.calls, 0);
    assert_eq!(
        approved.sign(&mut key),
        Err(ApprovalError::Cades(firmica_cades::CadesError::Signing(
            SigningError::BackendFailure
        )))
    );
    assert_eq!(key.calls, 1);
}

#[test]
fn changed_leaf_or_additional_certificates_block_execution() {
    for change_leaf in [false, true] {
        let mut key = CountingKey::new();
        let approved = review(&key).approve();
        if change_leaf {
            key.identity.certificate_der.push(0);
        } else {
            key.identity
                .additional_certificates
                .push(CERTIFICATE.to_vec());
        }
        assert_eq!(approved.sign(&mut key), Err(ApprovalError::IdentityChanged));
        assert_eq!(key.calls, 0);
    }
}

#[test]
fn lost_capability_blocks_execution_without_using_the_key() {
    let mut key = CountingKey::new();
    let approved = review(&key).approve();
    key.capabilities.clear();
    assert_eq!(
        approved.sign(&mut key),
        Err(ApprovalError::UnsupportedAlgorithm)
    );
    assert_eq!(key.calls, 0);
}

#[test]
fn preflight_rejects_invalid_names_limits_certificates_and_algorithms() {
    let mut key = CountingKey::new();
    for name in [String::new(), " \n\t".into(), "x".repeat(4097)] {
        assert_eq!(
            SigningReview::prepare(
                name,
                vec![],
                key.identity(),
                key.capabilities(),
                EC,
                ContentMode::Attached
            )
            .err(),
            Some(ApprovalError::InvalidDocumentName)
        );
    }
    assert_eq!(
        SigningReview::prepare(
            "test".into(),
            vec![],
            key.identity(),
            key.capabilities(),
            RSA,
            ContentMode::Attached
        )
        .err(),
        Some(ApprovalError::UnsupportedAlgorithm)
    );
    assert_eq!(
        SigningReview::prepare(
            "test".into(),
            vec![0; MAX_CONTENT_BYTES + 1],
            key.identity(),
            key.capabilities(),
            EC,
            ContentMode::Attached
        )
        .err(),
        Some(ApprovalError::InputTooLarge)
    );
    key.identity.additional_certificates = vec![CERTIFICATE.to_vec(); MAX_CERTIFICATES];
    assert_eq!(
        SigningReview::prepare(
            "test".into(),
            vec![],
            key.identity(),
            key.capabilities(),
            EC,
            ContentMode::Attached
        )
        .err(),
        Some(ApprovalError::InputTooLarge)
    );
    key.identity.additional_certificates.clear();
    key.identity.certificate_der = vec![0; MAX_CERTIFICATE_BYTES + 1];
    assert_eq!(
        SigningReview::prepare(
            "test".into(),
            vec![],
            key.identity(),
            key.capabilities(),
            EC,
            ContentMode::Attached
        )
        .err(),
        Some(ApprovalError::InputTooLarge)
    );
    key.identity.certificate_der = vec![0];
    assert_eq!(
        SigningReview::prepare(
            "test".into(),
            vec![],
            key.identity(),
            key.capabilities(),
            EC,
            ContentMode::Attached
        )
        .err(),
        Some(ApprovalError::Assessment(
            AssessmentError::InvalidCertificate
        ))
    );
    assert_eq!(key.calls, 0);
}

#[test]
fn empty_documents_are_supported() {
    let mut key = CountingKey::new();
    let pending = SigningReview::prepare(
        "empty.bin".into(),
        vec![],
        key.identity(),
        key.capabilities(),
        EC,
        ContentMode::Attached,
    )
    .unwrap();
    assert_eq!(pending.document_size(), 0);
    assert!(pending.approve().sign(&mut key).is_err());
    assert_eq!(key.calls, 1);
}

#[test]
fn malformed_additional_certificate_is_rejected_before_the_private_key() {
    let mut key = CountingKey::new();
    key.identity.additional_certificates.push(vec![0]);
    let approved = review(&key).approve();
    assert_eq!(
        approved.sign(&mut key),
        Err(ApprovalError::Cades(
            firmica_cades::CadesError::InvalidCertificate
        ))
    );
    assert_eq!(key.calls, 0);
}

#[test]
fn pdf_review_resolves_last_page_and_expands_metadata_placeholders() {
    use firmica_signing::format::{
        Appearance, AppearanceStyle, PageTarget, PdfOptions, SignaturePlacement, SignatureTemplate,
    };

    let pdf = include_bytes!("../../../tests/fixtures/documents/document.pdf").to_vec();
    let key = CountingKey::new();
    let options = PdfOptions {
        appearance: Some(Appearance {
            placements: vec![SignaturePlacement {
                page: 1,
                rectangle: [20.0, 20.0, 240.0, 90.0],
            }],
            text: String::new(),
            template: Some(SignatureTemplate {
                body: "Firmado por $$SUBJECTCN$$\nMotivo: $$REASON$$\nLugar: $$LOCATION$$".into(),
                spanish: true,
            }),
            drawing: Vec::new(),
            rubric_image: None,
            embedded_font: None,
            style: AppearanceStyle::default(),
        }),
        deferred_pages: vec![PageTarget::FromEnd(1)],
        reason: Some("Aprobación".into()),
        location: Some("A Coruña".into()),
        contact_info: Some("soporte@ejemplo.es".into()),
        ..PdfOptions::default()
    };
    let prepared = SigningReview::prepare(
        "doc.pdf".into(),
        pdf,
        key.identity(),
        key.capabilities(),
        EC,
        Format::Pades(options),
    )
    .unwrap();
    let Format::Pades(resolved) = prepared.format() else {
        panic!("expected PAdES format");
    };
    assert!(resolved.deferred_pages.is_empty());
    let appearance = resolved.appearance.as_ref().unwrap();
    assert!(appearance.template.is_none());
    assert_eq!(appearance.primary_page(), Some(1));
    assert!(appearance.text.contains("Motivo: Aprobación"));
    assert!(appearance.text.contains("Lugar: A Coruña"));
    assert!(prepared.pdf_preview().is_some());
    assert_eq!(key.calls, 0);
}

#[test]
fn certificate_filters_match_and_reject_assessed_certificates() {
    use firmica_core::signing::matches_certificate_filters;
    use firmica_protocol::{signing::SelectCertRequest, ProtocolRequest};
    use firmica_validation::assess_document_signing;
    use std::time::UNIX_EPOCH;

    fn b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0];
            let b1 = chunk.get(1).copied().unwrap_or(0);
            let b2 = chunk.get(2).copied().unwrap_or(0);
            out.push(TABLE[(b0 >> 2) as usize] as char);
            out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(b2 & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    let valid_at = assess_document_signing(CERTIFICATE, UNIX_EPOCH)
        .unwrap()
        .not_before();
    let assessment = assess_document_signing(CERTIFICATE, valid_at).unwrap();
    let fingerprint_hex: String = assessment
        .fingerprint()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    let decode_filters = |props: &str| {
        let encoded = b64url(props.as_bytes());
        let uri =
            ProtocolRequest::parse(&format!("afirma://selectcert?ver=4&properties={encoded}"))
                .unwrap();
        SelectCertRequest::decode(&uri).unwrap().filters().clone()
    };

    assert!(matches_certificate_filters(
        &assessment,
        &decode_filters("")
    ));
    assert!(matches_certificate_filters(
        &assessment,
        &decode_filters(&format!(
            "filters=nonexpired:;signingcert:;keyusage.digitalsignature:true;thumbprint:sha-256:{fingerprint_hex}"
        ))
    ));
    assert!(matches_certificate_filters(
        &assessment,
        &decode_filters(&format!(
            "filters=subject.contains:{};issuer.contains:{}",
            assessment.subject_name().unwrap().to_lowercase(),
            assessment.issuer_name().unwrap().to_uppercase(),
        ))
    ));
    assert!(!matches_certificate_filters(
        &assessment,
        &decode_filters("filters=subject.contains:nonexistent-holder")
    ));
    assert!(!matches_certificate_filters(
        &assessment,
        &decode_filters("filters=policyid:2.16.724.1.2.2.2.3")
    ));
    // OR across numbered clauses: first fails, second matches.
    assert!(matches_certificate_filters(
        &assessment,
        &decode_filters("filters.1=subject.contains:nope\nfilters.2=nonexpired:;signingcert:")
    ));
    // Expired assessment fails `nonexpired:`.
    let expired = assess_document_signing(CERTIFICATE, UNIX_EPOCH).unwrap();
    assert!(!matches_certificate_filters(
        &expired,
        &decode_filters("filters=nonexpired:")
    ));

    // Wave 3C filters: singular `filter=`, sha-1 thumbprint, encodedcert, authcert, nonqualified,
    // and compound RFC 2254 expressions with wildcards and negation.
    let sha1_hex: String = assessment
        .sha1_fingerprint()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let encoded_cert = b64url(CERTIFICATE);
    let cn = assessment.subject_name().unwrap();
    assert!(matches_certificate_filters(
        &assessment,
        &decode_filters(&format!(
            "filter=thumbprint:sha-1:{sha1_hex};encodedcert:{encoded_cert};nonqualified:;subject.rfc2254:(&(CN=*{cn}*)(!(O=NoSuchOrg)))"
        ))
    ));
    assert_eq!(
        matches_certificate_filters(&assessment, &decode_filters("filter=authcert:")),
        assessment.is_auth_certificate()
    );
    assert!(!matches_certificate_filters(
        &assessment,
        &decode_filters("filter=qualified:")
    ));
    assert!(!matches_certificate_filters(
        &assessment,
        &decode_filters("filter=sscd:")
    ));
    assert!(!matches_certificate_filters(
        &assessment,
        &decode_filters(&format!("filter=subject.rfc2254:(!(CN=*{cn}*))"))
    ));
}

#[test]
fn sign_with_timestamp_fails_closed_before_invoking_key() {
    use firmica_signing::format::{CadesOptions, SignOperation};

    let mut key = CountingKey::new();
    let review = SigningReview::prepare(
        "doc.txt".into(),
        DOCUMENT.to_vec(),
        key.identity(),
        key.capabilities(),
        EC,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    let mut called_tsa = false;
    assert_eq!(
        review.approve().sign_with_timestamp(
            &mut key,
            firmica_signing::DigestAlgorithm::Sha256,
            0,
            |_| {
                called_tsa = true;
                Ok(Vec::new())
            },
        ),
        Err(ApprovalError::TimestampFailed)
    );
    assert_eq!(key.calls, 0, "zero nonce must fail before calling key");
    assert!(!called_tsa);

    let mut countersign_format = CadesOptions::new(ContentMode::Attached);
    countersign_format.operation = SignOperation::Countersign;
    let fake_cms = b"not-a-cms".to_vec();
    let _ = fake_cms;
    // Preflight identity mismatch fails before touching key or TSA.
    let mut key2 = CountingKey::new();
    let review2 = SigningReview::prepare(
        "doc.txt".into(),
        DOCUMENT.to_vec(),
        key2.identity(),
        key2.capabilities(),
        EC,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    key2.identity
        .additional_certificates
        .push(CERTIFICATE.to_vec());
    assert_eq!(
        review2.approve().sign_with_timestamp(
            &mut key2,
            firmica_signing::DigestAlgorithm::Sha256,
            0x1234_5678,
            |_| {
                called_tsa = true;
                Ok(Vec::new())
            },
        ),
        Err(ApprovalError::IdentityChanged)
    );
    assert_eq!(key2.calls, 0);
    assert!(!called_tsa);
}
