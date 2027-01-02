use super::{ApprovalError, ApprovedSignature};
use firmica_signing::{
    format::Format, limits::MAX_CONTENT_BYTES, CertificateIdentity, SignatureAlgorithm,
    SigningCapability,
};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::SystemTime};

/// Immutable review of one owned document, algorithm, format choices and identity.
///
/// Has no signing operation, `Clone` or `Debug`. Drop to cancel. Neither the
/// document nor certificate identity can be replaced after construction.
pub struct SigningReview {
    pub(super) name: String,
    pub(super) document: Vec<u8>,
    document_hash: [u8; 32],
    pub(super) identity: CertificateIdentity,
    pub(super) algorithm: SignatureAlgorithm,
    pub(super) format: Format,
    pub(super) pdf_password: Option<secrecy::SecretString>,
    assessment: CertificateAssessment,
    pdf_preview: Option<Arc<[u8]>>,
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
    /// restrictions, disabled format features and unsupported algorithms. Additional
    /// certificates are bounded here and parsed by the encoder before any private-key operation.
    pub fn prepare(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
    ) -> Result<Self, ApprovalError> {
        Self::prepare_with_pdf_password(
            name,
            document,
            identity,
            capabilities,
            algorithm,
            format,
            None,
        )
    }

    /// Password-aware variant of [`Self::prepare`] supporting user- or owner-password
    /// encrypted PDFs.
    pub fn prepare_with_pdf_password(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
        pdf_password: Option<secrecy::SecretString>,
    ) -> Result<Self, ApprovalError> {
        Self::prepare_at_with_pdf_password(
            name,
            document,
            identity,
            capabilities,
            algorithm,
            format,
            firmica_validation::current_time(),
            pdf_password,
        )
    }

    /// Deterministic-clock variant of [`Self::prepare`] evaluating certificate
    /// constraints and visible-signature templates at `now`.
    pub fn prepare_at(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
        now: SystemTime,
    ) -> Result<Self, ApprovalError> {
        Self::prepare_at_with_pdf_password(
            name,
            document,
            identity,
            capabilities,
            algorithm,
            format,
            now,
            None,
        )
    }

    /// Deterministic-clock and password-aware variant of [`Self::prepare`].
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_at_with_pdf_password(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
        now: SystemTime,
        pdf_password: Option<secrecy::SecretString>,
    ) -> Result<Self, ApprovalError> {
        Self::prepare_inner(
            name,
            document,
            identity,
            capabilities,
            algorithm,
            format,
            now,
            pdf_password,
            true,
        )
    }

    /// Non-interactive preparation path used by [`super::external::PreparedExternalSignature`]:
    /// enforces the exact same limits, certificate checks, and format preflight without
    /// constructing a throwaway unsigned PDF preview copy.
    #[cfg(feature = "validation")]
    #[allow(clippy::too_many_arguments)]
    pub(super) fn prepare_headless_at(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
        now: SystemTime,
        pdf_password: Option<secrecy::SecretString>,
    ) -> Result<Self, ApprovalError> {
        Self::prepare_inner(
            name,
            document,
            identity,
            capabilities,
            algorithm,
            format,
            now,
            pdf_password,
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_inner(
        name: String,
        document: Vec<u8>,
        identity: &CertificateIdentity,
        capabilities: &[SigningCapability],
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
        now: SystemTime,
        pdf_password: Option<secrecy::SecretString>,
        generate_preview: bool,
    ) -> Result<Self, ApprovalError> {
        let _ = generate_preview;
        if name.len() > 4096 || name.trim().is_empty() {
            return Err(ApprovalError::InvalidDocumentName);
        }
        if document.len() > MAX_CONTENT_BYTES || !identity.within_limits() {
            return Err(ApprovalError::InputTooLarge);
        }
        require_capability(capabilities, algorithm)?;
        let assessment = permitted_assessment(&identity.certificate_der, now)?;
        let mut format = format.into();
        let pdf_preview = prepare_format_for_slice(
            &document,
            &assessment,
            now,
            &mut format,
            pdf_password.as_ref(),
            generate_preview,
        )?;
        Ok(Self {
            name,
            document_hash: Sha256::digest(&document).into(),
            document,
            identity: identity.clone(),
            algorithm,
            format,
            pdf_password,
            assessment,
            pdf_preview,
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

    /// Read-only access to the exact immutable document bytes retained by this review.
    ///
    /// Suitable for offline visual preview or read-only external inspection before consent;
    /// approval always signs these immutable bytes.
    pub fn document_bytes(&self) -> &[u8] {
        &self.document
    }

    /// SHA-256 of the exact document bytes retained by this review.
    pub fn document_hash(&self) -> &[u8; 32] {
        &self.document_hash
    }

    /// Optional PDF open password supplied for decrypting a password-protected PDF during
    /// preview and signing. Callers must never log or persist this secret.
    pub fn pdf_password(&self) -> Option<&secrecy::SecretString> {
        self.pdf_password.as_ref()
    }

    /// Unsigned visualization of the frozen visible PDF signature on its signed pages.
    pub fn pdf_preview(&self) -> Option<Arc<[u8]>> {
        self.pdf_preview.clone()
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

/// Extract signature-template display fields from an assessed leaf certificate.
pub fn template_fields_from_assessment(
    certificate: &CertificateAssessment,
) -> firmica_signing::format::TemplateFields {
    let serial_hex: String = certificate
        .serial()
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    firmica_signing::format::TemplateFields {
        subject_cn: certificate.subject_name().map(ToOwned::to_owned),
        issuer_cn: certificate.issuer_name().map(ToOwned::to_owned),
        subject_o: certificate.subject_organization().map(ToOwned::to_owned),
        given_name: certificate.subject_given_name().map(ToOwned::to_owned),
        surname: certificate.subject_surname().map(ToOwned::to_owned),
        subject_serial: certificate.subject_serial_number().map(ToOwned::to_owned),
        cert_serial: (!serial_hex.is_empty()).then_some(serial_hex),
        reason: None,
        location: None,
        contact_info: None,
    }
}

/// Extract signature-template display fields from a DER-encoded X.509 leaf certificate.
pub fn template_fields_from_der(
    certificate_der: &[u8],
) -> Option<firmica_signing::format::TemplateFields> {
    template_fields_from_der_at(certificate_der, firmica_validation::current_time())
}

/// Deterministic-clock variant of [`template_fields_from_der`].
pub fn template_fields_from_der_at(
    certificate_der: &[u8],
    now: SystemTime,
) -> Option<firmica_signing::format::TemplateFields> {
    let assessment = assess_document_signing(certificate_der, now).ok()?;
    Some(template_fields_from_assessment(&assessment))
}

#[cfg(feature = "pades")]
fn render_template(
    certificate: &CertificateAssessment,
    now: SystemTime,
    template: &firmica_signing::format::SignatureTemplate,
    reason: Option<String>,
    location: Option<String>,
    contact_info: Option<String>,
) -> Result<String, firmica_pades::PadesError> {
    use firmica_signing::format::{render_signature_template, TemplateDate};
    let at =
        der::DateTime::from_system_time(now).map_err(|_| firmica_pades::PadesError::InvalidTime)?;
    let mut fields = template_fields_from_assessment(certificate);
    fields.reason = reason;
    fields.location = location;
    fields.contact_info = contact_info;
    let date = TemplateDate {
        year: at.year(),
        month: at.month(),
        day: at.day(),
        hour: at.hour(),
        minute: at.minutes(),
        second: at.seconds(),
    };
    Ok(render_signature_template(template, &fields, Some(date)))
}

pub(super) fn prepare_format_for_slice(
    document: &[u8],
    assessment: &CertificateAssessment,
    now: SystemTime,
    format: &mut Format,
    pdf_password: Option<&secrecy::SecretString>,
    generate_preview: bool,
) -> Result<Option<Arc<[u8]>>, ApprovalError> {
    #[cfg(not(feature = "pades"))]
    let _ = (assessment, now, pdf_password, generate_preview);
    #[cfg(not(any(feature = "pades", feature = "xades", feature = "cades")))]
    let _ = document;
    Ok(match format {
        #[cfg(feature = "pades")]
        Format::Pades(options) => {
            let reason = options.reason.clone();
            let location = options.location.clone();
            let contact_info = options.contact_info.clone();
            if let Some(appearance) = &mut options.appearance {
                if let Some(template) = appearance.template.take() {
                    appearance.text = render_template(
                        assessment,
                        now,
                        &template,
                        reason,
                        location,
                        contact_info,
                    )?;
                }
            }
            firmica_pades::resolve_pages_with_password(document, options, pdf_password)?;
            if generate_preview {
                firmica_pades::preview_with_password(document, options, pdf_password)?
                    .map(Arc::from)
            } else {
                None
            }
        }
        #[cfg(feature = "xades")]
        Format::Xades(options) => {
            match options.operation {
                firmica_signing::format::SignOperation::Sign => {
                    if options.facturae {
                        firmica_xades::preflight_facturae(document)?;
                    } else {
                        firmica_xades::preflight(document, options.mode)?;
                    }
                }
                firmica_signing::format::SignOperation::Cosign => {
                    if options.facturae {
                        return Err(firmica_xades::XadesError::InvalidXml.into());
                    }
                    firmica_xades::preflight_cosign(document, options.mode)?;
                }
                firmica_signing::format::SignOperation::Countersign => {
                    if options.facturae {
                        return Err(firmica_xades::XadesError::InvalidXml.into());
                    }
                    firmica_xades::preflight_countersign(document, options.countersign_target)?;
                }
            }
            None
        }
        #[cfg(feature = "cades")]
        Format::Cades(options) => {
            match options.operation {
                firmica_signing::format::SignOperation::Sign => {}
                firmica_signing::format::SignOperation::Cosign => {
                    firmica_cades::preflight_cosign(document)?;
                }
                firmica_signing::format::SignOperation::Countersign => {
                    firmica_cades::preflight_countersign(document)?;
                }
            }
            None
        }
        #[cfg(feature = "asic")]
        Format::Asic(_) => None,
        #[cfg(feature = "jades")]
        Format::Jades(_) => None,
        #[cfg(feature = "cbades")]
        Format::Cbades(_) => None,
        _ => return Err(ApprovalError::UnsupportedFormat),
    })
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

#[cfg(all(test, feature = "cades"))]
mod tests {
    use super::*;
    use firmica_signing::{
        format::ContentMode, InputKind, Signature, SigningError, SigningInput, SigningKey,
    };
    use firmica_validation::Restriction;
    use std::time::{Duration, UNIX_EPOCH};

    const EC: SignatureAlgorithm = SignatureAlgorithm::EcdsaP256Sha256;
    const CERTIFICATE: &[u8] = include_bytes!("../../tests/fixtures/document-signer.der");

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

    fn prepare_at_start(key: &CountingKey) -> SigningReview {
        SigningReview::prepare_at(
            "synthetic.bin".into(),
            b"document".to_vec(),
            key.identity(),
            key.capabilities(),
            EC,
            ContentMode::Detached,
            period().0,
        )
        .unwrap()
    }

    #[test]
    fn expiry_and_clock_rollback_are_rechecked_after_approval() {
        let (start, end) = period();
        for (time, expected) in [
            (start - Duration::from_millis(1), Restriction::NotYetValid),
            (end + Duration::from_millis(1), Restriction::Expired),
        ] {
            let mut key = CountingKey::new();
            let approved = prepare_at_start(&key).approve();
            assert_eq!(
                approved.sign_at(&mut key, time),
                Err(ApprovalError::CertificateRestricted(vec![expected]))
            );
            assert_eq!(key.calls, 0);
        }
    }

    #[test]
    fn expired_certificate_cannot_be_prepared() {
        let key = CountingKey::new();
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
    }
}
