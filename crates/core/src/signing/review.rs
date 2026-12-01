use super::{ApprovalError, ApprovedSignature};
use firmica_signing::{
    format::Format, limits::MAX_CONTENT_BYTES, CertificateIdentity, SignatureAlgorithm,
    SigningCapability,
};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use sha2::{Digest, Sha256};
use std::time::SystemTime;

/// Immutable review of one owned document, algorithm, format choices and identity.
///
/// Has no signing operation, `Clone` or `Debug`. Drop to cancel. Neither the
/// document nor certificate identity can be replaced after construction.
pub struct SigningReview {
    name: String,
    pub(super) document: Vec<u8>,
    document_hash: [u8; 32],
    pub(super) identity: CertificateIdentity,
    pub(super) algorithm: SignatureAlgorithm,
    pub(super) format: Format,
    assessment: CertificateAssessment,
}

impl SigningReview {
    /// Prepare a review from public identity metadata and advertised capabilities.
    ///
    /// Owns the exact bytes to avoid a file changing between review and signing.
    /// Empty binary content is supported; PDF/enveloped XML require valid structure.
    /// Certificate validity uses the local system clock. The display name is an untrusted label.
    ///
    /// # Errors
    /// Rejects input limits, malformed leaf certificates, local certificate
    /// restrictions and unsupported algorithms. Additional certificates are bounded
    /// here and parsed by the encoder before any private-key operation.
    pub fn prepare(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
    ) -> Result<Self, ApprovalError> {
        Self::prepare_at(
            name,
            document,
            identity,
            capabilities,
            algorithm,
            format,
            SystemTime::now(),
        )
    }

    fn prepare_at(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
        now: SystemTime,
    ) -> Result<Self, ApprovalError> {
        if name.len() > 4096 || name.trim().is_empty() {
            return Err(ApprovalError::InvalidDocumentName);
        }
        if document.len() > MAX_CONTENT_BYTES || !identity.within_limits() {
            return Err(ApprovalError::InputTooLarge);
        }
        require_capability(capabilities, algorithm)?;
        let assessment = permitted_assessment(&identity.certificate_der, now)?;
        let format = format.into();
        match &format {
            Format::Cades(_) => {}
            Format::Pades(options) => firmica_pades::preflight(&document, options)?,
            Format::Xades(mode) => firmica_xades::preflight(&document, *mode)?,
        }
        Ok(Self {
            name,
            document_hash: Sha256::digest(&document).into(),
            document,
            identity: identity.clone(),
            algorithm,
            format,
            assessment,
        })
    }

    /// Selected document's untrusted display label. Escape it when rendering.
    pub fn document_name(&self) -> &str {
        &self.name
    }

    /// Exact number of selected bytes, including for detached signatures.
    pub fn document_size(&self) -> usize {
        self.document.len()
    }

    /// SHA-256 of the exact document bytes retained by this review.
    pub fn document_hash(&self) -> &[u8; 32] {
        &self.document_hash
    }

    /// Explicitly chosen hash/key algorithm; no implicit algorithm selection.
    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }

    /// Fixed format, content placement and appearance to show before approval.
    pub fn format(&self) -> &Format {
        &self.format
    }

    /// Leaf claims, local restrictions and unperformed trust/revocation checks.
    pub fn certificate(&self) -> &CertificateAssessment {
        &self.assessment
    }

    /// Record explicit approval of this exact review, consuming the pending state.
    ///
    /// Call only after presenting the document name, size/hash, selected certificate,
    /// algorithm, format/appearance choices and **all unperformed checks**. Local constraints do
    /// not establish issuer authenticity, chain trust, revocation or qualification;
    /// consent must not describe the certificate as trusted or fully validated.
    /// Approval is neither cloneable nor reusable after an execution attempt.
    pub fn approve(self) -> ApprovedSignature {
        ApprovedSignature(self)
    }
}

pub(super) fn require_capability(
    capabilities: &[SigningCapability],
    algorithm: SignatureAlgorithm,
) -> Result<(), ApprovalError> {
    if SigningCapability::preferred_input(capabilities, algorithm).is_some() {
        Ok(())
    } else {
        Err(ApprovalError::UnsupportedAlgorithm)
    }
}

pub(super) fn permitted_assessment(
    encoded: &[u8],
    now: SystemTime,
) -> Result<CertificateAssessment, ApprovalError> {
    let assessment = assess_document_signing(encoded, now)?;
    if !assessment.permits_local_signing() {
        return Err(ApprovalError::CertificateRestricted(
            assessment.restrictions().to_vec(),
        ));
    }
    Ok(assessment)
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_signing::format::ContentMode;
    use firmica_signing::SigningKey;
    use firmica_signing::{
        limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES},
        InputKind, Signature, SigningError, SigningInput,
    };
    use firmica_validation::{AssessmentError, Restriction};
    use std::time::{Duration, UNIX_EPOCH};

    const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    const EC: SignatureAlgorithm = SignatureAlgorithm::EcdsaP256Sha256;
    // Public, self-signed P-256 certificate with CA:FALSE, digitalSignature and
    // documentSigning EKU. No private key is retained. Tests derive their clock from
    // its encoded period, so they remain deterministic after the fixture expires.
    const CERTIFICATE: &[u8] =
        include_bytes!("../../../../tests/fixtures/certificates/document-signer.der");
    const DOCUMENT: &[u8] = b"document\x00\xff\r\n";

    #[test]
    fn formats_remain_bound_to_review_and_share_one_use_certificate_checks() {
        use firmica_signing::format::{PdfOptions, XmlMode};
        let pdf = include_bytes!("../../../../tests/fixtures/documents/document.pdf");
        for (format, document) in [
            (Format::Pades(PdfOptions::default()), pdf.as_slice()),
            (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
            (Format::Xades(XmlMode::Enveloping), DOCUMENT),
            (Format::Xades(XmlMode::Detached), DOCUMENT),
        ] {
            let mut key = CountingKey::new();
            let pending = SigningReview::prepare_at(
                "test".into(),
                document.to_vec(),
                key.identity(),
                key.capabilities(),
                EC,
                format.clone(),
                period().0,
            )
            .unwrap();
            assert_eq!(pending.format(), &format);
            assert_eq!(key.calls, 0);
            assert!(pending.approve().sign_at(&mut key, period().0).is_err());
            assert_eq!(
                key.calls, 1,
                "a format must reach the existing provider exactly once"
            );
            let approved = SigningReview::prepare_at(
                "test".into(),
                document.to_vec(),
                key.identity(),
                key.capabilities(),
                EC,
                format,
                period().0,
            )
            .unwrap()
            .approve();
            key.identity
                .additional_certificates
                .push(CERTIFICATE.to_vec());
            assert_eq!(
                approved.sign_at(&mut key, period().0),
                Err(ApprovalError::IdentityChanged)
            );
            assert_eq!(key.calls, 1);
        }
        let key = CountingKey::new();
        assert!(matches!(
            SigningReview::prepare_at(
                "test".into(),
                DOCUMENT.to_vec(),
                key.identity(),
                key.capabilities(),
                EC,
                Format::Pades(PdfOptions::default()),
                period().0
            ),
            Err(ApprovalError::Pades(_))
        ));
        assert!(matches!(
            SigningReview::prepare_at(
                "test".into(),
                b"<!DOCTYPE r><r/>".to_vec(),
                key.identity(),
                key.capabilities(),
                EC,
                Format::Xades(XmlMode::Enveloped),
                period().0
            ),
            Err(ApprovalError::Xades(_))
        ));
        assert_eq!(key.calls, 0);
    }

    struct CountingKey {
        identity: CertificateIdentity,
        capabilities: Vec<SigningCapability>,
        calls: usize,
    }

    impl CountingKey {
        fn new() -> Self {
            Self {
                identity: CertificateIdentity {
                    certificate_der: CERTIFICATE.to_vec(),
                    additional_certificates: Vec::new(),
                },
                capabilities: vec![SigningCapability {
                    algorithm: EC,
                    input: InputKind::Message,
                }],
                calls: 0,
            }
        }
    }

    impl SigningKey for CountingKey {
        fn identity(&self) -> &CertificateIdentity {
            &self.identity
        }
        fn capabilities(&self) -> &[SigningCapability] {
            &self.capabilities
        }
        fn sign(
            &mut self,
            _: SignatureAlgorithm,
            _: SigningInput<'_>,
        ) -> Result<Signature, SigningError> {
            self.calls += 1;
            Err(SigningError::BackendFailure)
        }
    }

    fn period() -> (SystemTime, SystemTime) {
        let report = assess_document_signing(CERTIFICATE, UNIX_EPOCH).unwrap();
        (report.not_before(), report.not_after())
    }
    fn review(key: &CountingKey) -> SigningReview {
        SigningReview::prepare_at(
            "synthetic.bin".into(),
            DOCUMENT.to_vec(),
            key.identity(),
            key.capabilities(),
            EC,
            ContentMode::Detached,
            period().0,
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
        let pending = SigningReview::prepare_at(
            "synthetic.bin".into(),
            DOCUMENT.to_vec(),
            &identity,
            &capabilities,
            EC,
            ContentMode::Detached,
            period().0,
        )
        .unwrap();
        assert_eq!(pending.document_name(), "synthetic.bin");
        assert_eq!(pending.document_size(), DOCUMENT.len());
        assert_eq!(
            pending.document_hash(),
            &<[u8; 32]>::from(Sha256::digest(DOCUMENT))
        );
        assert_eq!(pending.algorithm(), EC);
        assert_eq!(pending.format(), &Format::Cades(ContentMode::Detached));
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
            approved.sign_at(&mut key, period().0),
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
            assert_eq!(
                approved.sign_at(&mut key, period().0),
                Err(ApprovalError::IdentityChanged)
            );
            assert_eq!(key.calls, 0);
        }
    }

    #[test]
    fn lost_capability_blocks_execution_without_using_the_key() {
        let mut key = CountingKey::new();
        let approved = review(&key).approve();
        key.capabilities.clear();
        assert_eq!(
            approved.sign_at(&mut key, period().0),
            Err(ApprovalError::UnsupportedAlgorithm)
        );
        assert_eq!(key.calls, 0);
    }

    #[test]
    fn expiry_and_clock_rollback_are_rechecked_after_approval() {
        let (start, end) = period();
        // Windows SystemTime uses 100 ns intervals; 1 ns arithmetic rounds to zero.
        for (time, expected) in [
            (start - Duration::from_millis(1), Restriction::NotYetValid),
            (end + Duration::from_millis(1), Restriction::Expired),
        ] {
            let mut key = CountingKey::new();
            let approved = review(&key).approve();
            assert_eq!(
                approved.sign_at(&mut key, time),
                Err(ApprovalError::CertificateRestricted(vec![expected]))
            );
            assert_eq!(key.calls, 0);
        }
    }

    #[test]
    fn preflight_rejects_invalid_names_limits_certificates_and_algorithms() {
        let mut key = CountingKey::new();
        let now = period().0;
        for name in [String::new(), " \n\t".into(), "x".repeat(4097)] {
            assert_eq!(
                SigningReview::prepare_at(
                    name,
                    vec![],
                    key.identity(),
                    key.capabilities(),
                    EC,
                    ContentMode::Attached,
                    now
                )
                .err(),
                Some(ApprovalError::InvalidDocumentName)
            );
        }
        assert_eq!(
            SigningReview::prepare_at(
                "test".into(),
                vec![],
                key.identity(),
                key.capabilities(),
                RSA,
                ContentMode::Attached,
                now
            )
            .err(),
            Some(ApprovalError::UnsupportedAlgorithm)
        );
        assert_eq!(
            SigningReview::prepare_at(
                "test".into(),
                vec![0; MAX_CONTENT_BYTES + 1],
                key.identity(),
                key.capabilities(),
                EC,
                ContentMode::Attached,
                now
            )
            .err(),
            Some(ApprovalError::InputTooLarge)
        );
        key.identity.additional_certificates = vec![CERTIFICATE.to_vec(); MAX_CERTIFICATES];
        assert_eq!(
            SigningReview::prepare_at(
                "test".into(),
                vec![],
                key.identity(),
                key.capabilities(),
                EC,
                ContentMode::Attached,
                now
            )
            .err(),
            Some(ApprovalError::InputTooLarge)
        );
        key.identity.additional_certificates.clear();
        key.identity.certificate_der = vec![0; MAX_CERTIFICATE_BYTES + 1];
        assert_eq!(
            SigningReview::prepare_at(
                "test".into(),
                vec![],
                key.identity(),
                key.capabilities(),
                EC,
                ContentMode::Attached,
                now
            )
            .err(),
            Some(ApprovalError::InputTooLarge)
        );
        key.identity.certificate_der = vec![0];
        assert_eq!(
            SigningReview::prepare_at(
                "test".into(),
                vec![],
                key.identity(),
                key.capabilities(),
                EC,
                ContentMode::Attached,
                now
            )
            .err(),
            Some(ApprovalError::Assessment(
                AssessmentError::InvalidCertificate
            ))
        );
        assert_eq!(key.calls, 0);
    }

    #[test]
    fn expired_certificate_cannot_be_prepared_and_empty_documents_are_supported() {
        let mut key = CountingKey::new();
        assert_eq!(
            SigningReview::prepare_at(
                "test".into(),
                vec![],
                key.identity(),
                key.capabilities(),
                EC,
                ContentMode::Attached,
                period().1 + Duration::from_secs(1)
            )
            .err(),
            Some(ApprovalError::CertificateRestricted(vec![
                Restriction::Expired
            ]))
        );
        let pending = SigningReview::prepare_at(
            "empty.bin".into(),
            vec![],
            key.identity(),
            key.capabilities(),
            EC,
            ContentMode::Attached,
            period().0,
        )
        .unwrap();
        assert_eq!(pending.document_size(), 0);
        assert!(pending.approve().sign_at(&mut key, period().0).is_err());
        assert_eq!(key.calls, 1);
    }

    #[test]
    fn malformed_additional_certificate_is_rejected_before_the_private_key() {
        let mut key = CountingKey::new();
        key.identity.additional_certificates.push(vec![0]);
        let approved = review(&key).approve();
        assert_eq!(
            approved.sign_at(&mut key, period().0),
            Err(ApprovalError::Cades(
                firmica_cades::CadesError::InvalidCertificate
            ))
        );
        assert_eq!(key.calls, 0);
    }
}
