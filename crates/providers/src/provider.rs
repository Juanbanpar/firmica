use crate::{CertificateCandidate, Credentials, Error, IdentityReference, ProviderId};
use firmica_signing::{Signature, SignatureAlgorithm, SigningError, SigningInput, SigningKey};

/// Explicit user selection to open in the owning provider.
#[derive(Clone, Copy)]
pub enum Selection<'a> {
    /// Public metadata previously returned by discovery.
    Candidate(&'a CertificateCandidate),
    /// A user-selected file whose identity cannot be discovered before unlocking.
    /// Only a provider configured with that exact file may accept this selection.
    Import(&'a IdentityReference),
}

impl Selection<'_> {
    /// Reference to reopen and bind to the signing session.
    pub fn reference(&self) -> &IdentityReference {
        match self {
            Self::Candidate(candidate) => candidate.reference(),
            Self::Import(reference) => reference,
        }
    }
}

/// One configured provider source. Discovery must never prompt or use a private
/// key. Opening may authenticate but must never sign or export key material.
pub trait Provider {
    /// Stable source identifier used by every identity returned by this provider.
    fn id(&self) -> &ProviderId;

    /// Whether this provider can be used on this host. Must never prompt.
    fn is_available(&self) -> bool;

    /// List public candidates without authentication or private-key operations.
    ///
    /// # Errors
    /// Return a provider error if discovery cannot be completed.
    fn discover(&self) -> Result<Vec<CertificateCandidate>, Error>;

    /// Open exactly the selected reference and return an independently owned key.
    /// Backends must check the reference and reject replacement or ambiguity.
    /// The registry compares the returned certificates with the selected candidate.
    ///
    /// # Errors
    /// Return a provider error if the identity cannot be opened or authenticated.
    /// Clean up any resources acquired before returning an error.
    fn open(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
    ) -> Result<Box<dyn ProviderKey>, Error>;

    /// Discover with a cancellation check. A synchronous native call may finish
    /// after cancellation. The registry discards its results.
    ///
    /// # Errors
    /// Reports the provider failure or cancellation.
    fn discover_if_active(
        &self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<CertificateCandidate>, Error> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        self.discover()
    }

    /// Open with a cancellation check. Worker-backed providers can abort IPC.
    ///
    /// # Errors
    /// Reports the provider failure or cancellation. The registry closes keys
    /// arriving after cancellation before returning.
    fn open_if_active(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ProviderKey>, Error> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        self.open(selection, credentials)
    }
}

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
