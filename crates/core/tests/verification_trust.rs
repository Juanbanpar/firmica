#![cfg(feature = "signing")]

use firmica_core::verification::{
    evaluate_signature_trust, ChainStatus, DocumentSignature, QualifiedTrustStatus,
    SignatureFormat, TrustAnchor, TrustEvaluation, TrustVerificationOptions, SERVICE_TYPE_CA_QC,
};
use firmica_signing::{
    verification::{Integrity, SignatureCheck},
    SignatureAlgorithm,
};
use std::time::{Duration, UNIX_EPOCH};

const CERTIFICATE: &[u8] =
    include_bytes!("../../../tests/fixtures/certificates/document-signer.der");

fn sample_jades_signature() -> DocumentSignature {
    DocumentSignature {
        format: SignatureFormat::Jades,
        check: SignatureCheck {
            subject: Some("CN=Document Signer".into()),
            issuer: Some("CN=Document Signer".into()),
            status: Integrity::Valid,
            algorithm: Some(SignatureAlgorithm::EcdsaP256Sha256),
            claimed_signing_time: Some("2026-06-01T12:00:00Z".into()),
            policy: None,
            claimed_roles: Vec::new(),
            production_place: None,
            is_countersignature: false,
            is_document_timestamp: false,
            timestamp: None,
            certificate_der: Some(CERTIFICATE.to_vec()),
        },
        certificate: None,
        later_pdf_revision: None,
        pdf_later_revision_kind: None,
        pdf_has_dss: false,
        pdf_reason: None,
        pdf_location: None,
        pdf_contact_info: None,
        pdf_certification_level: None,
        pdf_field_lock: None,
        trust: TrustEvaluation::default(),
    }
}

#[test]
fn evaluate_signature_trust_distinguishes_trusted_tsl_anchor_and_untrusted_root() {
    let sig = sample_jades_signature();
    // Fixture certificate validity window is 2026-10-17 .. 2036-10-14.
    let reference_time = UNIX_EPOCH + Duration::from_secs(1_800_000_000);

    let mut anchor = TrustAnchor::from_der(CERTIFICATE.to_vec()).unwrap();
    anchor.label = Some("AC Synthetic Qualified".into());
    anchor.qualified_service_type = Some(SERVICE_TYPE_CA_QC.into());

    let trusted_opts = TrustVerificationOptions {
        trust_anchors: vec![anchor],
        extra_certificates_der: Vec::new(),
        ocsp_responses_der: Vec::new(),
        crls_der: Vec::new(),
        reference_time,
    };
    let trusted = evaluate_signature_trust(&sig, &trusted_opts);
    assert!(matches!(
        trusted.chain,
        Some(ChainStatus::Trusted { chain_len: 1, .. })
    ));
    assert_eq!(
        trusted.qualified_trust,
        QualifiedTrustStatus::GrantedCaQc {
            provider_label: Some("AC Synthetic Qualified".into())
        }
    );

    let untrusted_opts = TrustVerificationOptions {
        trust_anchors: Vec::new(),
        extra_certificates_der: Vec::new(),
        ocsp_responses_der: Vec::new(),
        crls_der: Vec::new(),
        reference_time,
    };
    let untrusted = evaluate_signature_trust(&sig, &untrusted_opts);
    assert_eq!(
        untrusted.chain,
        Some(ChainStatus::UntrustedRoot { chain_len: 1 })
    );
    assert_eq!(untrusted.qualified_trust, QualifiedTrustStatus::NotChecked);
}
