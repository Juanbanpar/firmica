use crate::{Error, IdentityReference, ProviderKey};
use firmica_key_worker::WorkerKey;
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};

pub(super) struct WorkerProviderKey {
    key: WorkerKey,
    reference: IdentityReference,
}

impl WorkerProviderKey {
    pub(super) fn new(key: WorkerKey, reference: IdentityReference) -> Self {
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
