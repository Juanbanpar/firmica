//! Legacy Java keystore selection backed by a controlled worker.

use crate::{
    session::WorkerProviderKey, Authentication, Availability, CertificateCandidate, Credentials,
    Error, IdentityReference, Provider, ProviderId, ProviderKey, Selection,
};
use firmica_key_worker::{JavaStore, WorkerError};
use firmica_signing::{InputKind, SigningCapability};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use std::path::Path;

pub use firmica_key_worker::{JavaFormat, MAX_JAVA_STORE_BYTES};

/// An immutable, password-authenticated legacy keystore snapshot.
pub struct JavaProvider {
    store: Option<JavaStore>,
    id: ProviderId,
}

impl JavaProvider {
    /// Authenticate the store password and retain its encrypted contents in the worker.
    /// Entry passwords are supplied separately to [Provider::open].
    ///
    /// # Errors
    /// Reports unsupported stores, invalid passwords and worker failures.
    pub fn load(
        executable: &Path,
        container: SecretBox<Vec<u8>>,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let bytes = container.expose_secret();
        if bytes.is_empty() || bytes.len() > MAX_JAVA_STORE_BYTES {
            return Err(WorkerError::InvalidInput.into());
        }
        let digest = Sha256::digest(bytes);
        let store = JavaStore::load(executable, container, password, cancelled)?;
        Ok(Self {
            store: Some(store),
            id: ProviderId::new(format!("java-{digest:x}")),
        })
    }

    /// Recognized format of the current snapshot, if it has not been consumed.
    pub fn format(&self) -> Option<JavaFormat> {
        self.store.as_ref().map(JavaStore::format)
    }

    /// Display alias of a candidate in this snapshot.
    pub fn alias(&self, reference: &IdentityReference) -> Option<&str> {
        if reference.provider() != &self.id {
            return None;
        }
        let &[index] = reference.key() else {
            return None;
        };
        self.store
            .as_ref()?
            .certificates()
            .iter()
            .find(|certificate| certificate.index == index)
            .map(|certificate| certificate.alias.as_str())
    }

    /// Close the loaded worker before selecting any key.
    ///
    /// # Errors
    /// Reports an unconfirmed worker exit.
    pub fn close(mut self) -> Result<(), Error> {
        self.store.take().map_or(Ok(()), JavaStore::close)?;
        Ok(())
    }
}

impl Provider for JavaProvider {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn is_available(&self) -> bool {
        self.store.is_some()
    }

    fn discover(&self) -> Result<Vec<CertificateCandidate>, Error> {
        let store = self.store.as_ref().ok_or(Error::Unavailable)?;
        Ok(store
            .certificates()
            .iter()
            .map(|certificate| {
                let capabilities = certificate
                    .algorithm
                    .map(|algorithm| {
                        [InputKind::Message, InputKind::Sha256Digest]
                            .map(|input| SigningCapability { algorithm, input })
                            .to_vec()
                    })
                    .unwrap_or_default();
                CertificateCandidate::new(
                    IdentityReference::new(self.id.clone(), vec![certificate.index]),
                    certificate.identity.clone(),
                    capabilities,
                    Authentication::Password,
                    if certificate.algorithm.is_some() {
                        Availability::Locked
                    } else {
                        Availability::PublicOnly
                    },
                )
            })
            .collect())
    }

    fn open(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
    ) -> Result<Box<dyn ProviderKey>, Error> {
        self.open_if_active(selection, credentials, &|| false)
    }

    fn open_if_active(
        &mut self,
        selection: Selection<'_>,
        credentials: Credentials,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Box<dyn ProviderKey>, Error> {
        let Selection::Candidate(candidate) = selection else {
            return Err(Error::StaleIdentity);
        };
        let reference = candidate.reference();
        let Some(entry) = self
            .store
            .as_ref()
            .and_then(|store| {
                store
                    .certificates()
                    .iter()
                    .find(|entry| reference.key() == [entry.index])
            })
            .filter(|entry| {
                reference.provider() == &self.id && candidate.identity() == &entry.identity
            })
        else {
            return Err(Error::StaleIdentity);
        };
        if entry.algorithm.is_none() {
            return Err(Error::NotSigningIdentity);
        }
        let Credentials::Password(password) = credentials else {
            return Err(Error::AuthenticationRequired);
        };
        let index = entry.index;
        let store = self.store.take().ok_or(Error::Unavailable)?;
        let key = store
            .unlock(index, password, cancelled)
            .map_err(|error| match error {
                WorkerError::Cancelled => Error::Cancelled,
                _ => error.into(),
            })?;
        Ok(Box::new(WorkerProviderKey::new(key, reference.clone())))
    }
}
