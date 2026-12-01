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
#[path = "../../tests/support/review.rs"]
mod test_support;

#[cfg(test)]
mod tests {
    use super::test_support::{CountingKey, CERTIFICATE, EC};
    use super::*;
    use firmica_signing::{format::ContentMode, SigningKey};
    use firmica_validation::Restriction;
    use std::time::{Duration, UNIX_EPOCH};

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
        // Windows SystemTime uses 100 ns intervals; 1 ns arithmetic rounds to zero.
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
