use super::{
    review::{permitted_assessment, require_capability},
    ApprovalError, SigningReview,
};
use firmica_cades::SigningOptions;
use firmica_signing::{format::Format, SigningKey};
use std::time::SystemTime;

/// Approval for one execution attempt. Has no `Clone` or `Debug` implementation.
pub struct ApprovedSignature(pub(super) SigningReview);

impl ApprovedSignature {
    /// Recheck the selected identity, capability, and certificate constraints, then sign.
    ///
    /// Consumes approval on success or failure. Uses the local clock immediately
    /// before encoding; the resulting claimed signing time is not trusted time.
    /// The provider must honor the [`SigningKey`] contract, including verification
    /// against its selected certificate. Perform this blocking work off the main thread.
    ///
    /// **Before publishing any returned bytes**, complete the provider's required
    /// cleanup and check its result (for example, `WorkerKey::close`). Cleanup failure
    /// must discard the signature. This borrowed-key API does not close the provider.
    ///
    /// # Errors
    /// Identity changes, lost capability, newly applicable restrictions and encoder/
    /// provider errors return no output. Preflight failures do not invoke the key.
    pub fn sign(self, key: &mut dyn SigningKey) -> Result<Vec<u8>, ApprovalError> {
        self.sign_at(key, SystemTime::now())
    }

    pub(super) fn sign_at(
        self,
        key: &mut dyn SigningKey,
        now: SystemTime,
    ) -> Result<Vec<u8>, ApprovalError> {
        let review = self.0;
        if key.identity() != &review.identity {
            return Err(ApprovalError::IdentityChanged);
        }
        require_capability(key.capabilities(), review.algorithm)?;
        let assessment = permitted_assessment(&review.identity.certificate_der, now)?;
        Ok(match review.format {
            Format::Cades(options) => {
                let signing_options = SigningOptions {
                    algorithm: review.algorithm,
                    mode: options.mode,
                    signing_time: assessment.assessed_at(),
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                };
                match options.operation {
                    firmica_signing::format::SignOperation::Sign => {
                        firmica_cades::sign(key, &review.document, signing_options)?
                    }
                    firmica_signing::format::SignOperation::Cosign => {
                        firmica_cades::cosign(key, &review.document, signing_options)?
                    }
                    firmica_signing::format::SignOperation::Countersign => {
                        firmica_cades::countersign(key, &review.document, signing_options)?
                    }
                }
            }
            Format::Pades(options) => firmica_pades::sign(
                key,
                &review.document,
                review.algorithm,
                &options,
                assessment.assessed_at(),
            )?,
            Format::Xades(options) => match options.operation {
                firmica_signing::format::SignOperation::Sign => firmica_xades::sign(
                    key,
                    &review.document,
                    review.algorithm,
                    options,
                    assessment.assessed_at(),
                )?,
                firmica_signing::format::SignOperation::Cosign => firmica_xades::cosign(
                    key,
                    &review.document,
                    review.algorithm,
                    options,
                    assessment.assessed_at(),
                )?,
                firmica_signing::format::SignOperation::Countersign => {
                    return Err(firmica_xades::XadesError::InvalidXml.into());
                }
            },
        })
    }
}
