use crate::{CertificateCandidate, Error, ProviderKey};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};

/// Owns the selected key through review, signing and checked cleanup.
///
/// The certificate and capabilities presented for review are frozen. The
/// provider reference and live metadata are checked before each supported
/// operation. A backend failure invalidates further signing. Drop performs
/// best-effort cleanup and can block. Call [`Self::close`] before publishing output.
pub struct SigningSession {
    candidate: CertificateCandidate,
    key: Option<Box<dyn ProviderKey>>,
    failed: bool,
}

impl SigningSession {
    pub(crate) fn new(candidate: CertificateCandidate, key: Box<dyn ProviderKey>) -> Self {
        Self {
            candidate,
            key: Some(key),
            failed: false,
        }
    }

    /// Certificate metadata and key reference bound to this session.
    pub fn candidate(&self) -> &CertificateCandidate {
        &self.candidate
    }

    /// Confirm cleanup and consume the handle. Also used to cancel without signing.
    ///
    /// # Errors
    /// Returns any backend error reported during cleanup.
    pub fn close(mut self) -> Result<(), Error> {
        self.key.take().expect("open session").close()
    }

    /// Close while observing cancellation.
    ///
    /// # Errors
    /// Reports a failed or cancelled close. Discard all previous output.
    pub fn close_if_active(mut self, cancelled: &dyn Fn() -> bool) -> Result<(), Error> {
        self.key
            .take()
            .expect("open session")
            .close_if_active(cancelled)
    }

    /// Borrow with a cancellation predicate, which can also observe session expiry.
    pub fn cancellable_with<'a>(
        &'a mut self,
        cancelled: impl Fn() -> bool + 'a,
    ) -> impl SigningKey + 'a {
        CancellableKey {
            session: self,
            cancelled,
        }
    }

    fn sign_checked(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
        cancelled: impl Fn() -> bool,
    ) -> Result<Signature, SigningError> {
        let capability = SigningCapability {
            algorithm,
            input: input.kind(),
        };
        if !self.candidate.capabilities().contains(&capability) {
            return Err(SigningError::UnsupportedOperation);
        }
        if self.failed || cancelled() {
            self.failed = true;
            return Err(SigningError::BackendFailure);
        }

        let key = self.key.as_mut().expect("open session");
        let result = key
            .revalidate(self.candidate.reference())
            .map_err(|_| SigningError::BackendFailure)
            .and_then(|()| {
                if key.identity() != self.candidate.identity() {
                    return Err(SigningError::BackendFailure);
                }
                if !key.capabilities().contains(&capability) {
                    return Err(SigningError::UnsupportedOperation);
                }
                let signature = key.sign_if_active(algorithm, input, &cancelled)?;
                if cancelled() {
                    return Err(SigningError::BackendFailure);
                }
                Ok(signature)
            });
        self.failed = result.is_err();
        result
    }
}

impl SigningKey for SigningSession {
    fn identity(&self) -> &CertificateIdentity {
        self.candidate.identity()
    }

    fn capabilities(&self) -> &[SigningCapability] {
        self.candidate.capabilities()
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        self.sign_checked(algorithm, input, || false)
    }
}

struct CancellableKey<'a, F> {
    session: &'a mut SigningSession,
    cancelled: F,
}

impl<F: Fn() -> bool> SigningKey for CancellableKey<'_, F> {
    fn identity(&self) -> &CertificateIdentity {
        self.session.identity()
    }

    fn capabilities(&self) -> &[SigningCapability] {
        self.session.capabilities()
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        self.session.sign_checked(algorithm, input, &self.cancelled)
    }
}

impl Drop for SigningSession {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = key.close();
        }
    }
}
