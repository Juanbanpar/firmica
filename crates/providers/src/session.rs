use crate::{CertificateCandidate, Error, IdentityReference};
use firmica_key_worker::WorkerKey;
use std::sync::atomic::{AtomicBool, Ordering};

use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};

/// An opened key with provider-specific identity checks and ownership of its
/// resources. Backends must supply verified signatures as required by [`SigningKey`].
pub trait ProviderKey: SigningKey + Send {
    /// Check that the live key still corresponds to the selected reference.
    ///
    /// # Errors
    /// Reject changed or ambiguous identities. Do not prompt or perform a
    /// private-key operation. If a key can be replaced between this check and
    /// signing, the backend must bind the actual operation to the checked key.
    fn revalidate(&mut self, reference: &IdentityReference) -> Result<(), Error>;

    /// Sign if the caller is still active. Backends that acquire or authenticate
    /// a key during signing can check cancellation again before invoking it.
    ///
    /// # Errors
    /// Returns a signing error if cancelled or signing fails.
    fn sign_if_active(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Signature, SigningError> {
        if cancelled() {
            return Err(SigningError::BackendFailure);
        }
        self.sign(algorithm, input)
    }

    /// Release the session and any native resources, consuming the opened handle.
    ///
    /// # Errors
    /// Report detectable release failures. Discard any signature on failure.
    fn close(self: Box<Self>) -> Result<(), Error>;

    /// Close a key whose caller may cancel. Native backends still release the
    /// key. Worker-backed keys may terminate the process when cancelled.
    ///
    /// # Errors
    /// Reports cleanup failure or cancellation. Discard any prior output.
    fn close_if_active(self: Box<Self>, _cancelled: &dyn Fn() -> bool) -> Result<(), Error> {
        self.close()
    }
}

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

    /// Borrow this session with cancellation checks before validation and before
    /// invoking the private key. Callers must still check cancellation and close
    /// the session before publishing output.
    pub fn cancellable<'a>(&'a mut self, cancelled: &'a AtomicBool) -> impl SigningKey + 'a {
        self.cancellable_with(move || cancelled.load(Ordering::Acquire))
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

pub(crate) struct WorkerProviderKey {
    key: WorkerKey,
    reference: IdentityReference,
}

impl WorkerProviderKey {
    pub(crate) fn new(key: WorkerKey, reference: IdentityReference) -> Self {
        Self { key, reference }
    }
}

impl SigningKey for WorkerProviderKey {
    fn identity(&self) -> &CertificateIdentity {
        self.key.identity()
    }

    fn capabilities(&self) -> &[SigningCapability] {
        self.key.capabilities()
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        self.key.sign(algorithm, input)
    }
}

impl ProviderKey for WorkerProviderKey {
    fn revalidate(&mut self, reference: &IdentityReference) -> Result<(), Error> {
        // One worker owns the session. Its backend checks for native replacement
        // before signing; IPC failure invalidates the proxy without reconnecting.
        if reference != &self.reference {
            return Err(Error::StaleIdentity);
        }
        Ok(())
    }

    fn sign_if_active(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Signature, SigningError> {
        self.key.sign_if_active(algorithm, input, cancelled)
    }

    fn close_if_active(self: Box<Self>, cancelled: &dyn Fn() -> bool) -> Result<(), Error> {
        self.key.close_if_active(cancelled).map_err(Error::from)
    }

    fn close(self: Box<Self>) -> Result<(), Error> {
        self.key.close().map_err(Error::from)
    }
}
