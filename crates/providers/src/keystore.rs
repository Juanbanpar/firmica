//! Selection from immutable keystore snapshots held by the controlled worker.

use crate::{
    session::WorkerProviderKey, Authentication, Availability, CertificateCandidate, Credentials,
    Error, IdentityReference, Provider, ProviderId, ProviderKey, Selection,
};
use firmica_certificates::MAX_PKCS12_BYTES;
use firmica_key_worker::{KeyStore, WorkerError};
use firmica_signing::{InputKind, SigningCapability};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha2::{Digest, Sha256};
use std::path::Path;

pub use firmica_key_worker::{JavaFormat, KeyStoreFormat, MAX_JAVA_STORE_BYTES};

/// An immutable keystore snapshot with explicit entry selection.
pub struct KeyStoreProvider {
    store: Option<KeyStore>,
    id: ProviderId,
}

impl KeyStoreProvider {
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
        Self::load_format(
            KeyStoreFormat::Java(JavaFormat::Jks),
            executable,
            container,
            password,
            cancelled,
        )
    }

    /// Load and enumerate a PKCS#12 snapshot without signing or exposing private keys.
    ///
    /// # Errors
    /// Rejects unrecognized protection, malformed stores, ambiguous associations and worker failures.
    pub fn load_pkcs12(
        executable: &Path,
        container: SecretBox<Vec<u8>>,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::load_format(
            KeyStoreFormat::Pkcs12,
            executable,
            container,
            password,
            cancelled,
        )
    }

    fn load_format(
        format: KeyStoreFormat,
        executable: &Path,
        container: SecretBox<Vec<u8>>,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let bytes = container.expose_secret();
        let (kind, maximum) = match format {
            KeyStoreFormat::Java(_) => ("java", MAX_JAVA_STORE_BYTES),
            KeyStoreFormat::Pkcs12 => ("pkcs12", MAX_PKCS12_BYTES),
        };
        if bytes.is_empty() || bytes.len() > maximum {
            return Err(WorkerError::InvalidInput.into());
        }
        let digest = Sha256::digest(bytes);
        let store = KeyStore::load(format, executable, container, password, cancelled)?;
        Ok(Self {
            store: Some(store),
            id: ProviderId::new(format!("{kind}-{digest:x}")),
        })
    }

    /// Recognized format of the current snapshot, if it has not been consumed.
    pub fn format(&self) -> Option<JavaFormat> {
        match self.store.as_ref()?.format() {
            KeyStoreFormat::Java(format) => Some(format),
            KeyStoreFormat::Pkcs12 => None,
        }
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
        self.store.take().map_or(Ok(()), KeyStore::close)?;
        Ok(())
    }
}

impl Provider for KeyStoreProvider {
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
                    if certificate.needs_password {
                        Authentication::Password
                    } else {
                        Authentication::None
                    },
                    match (certificate.algorithm, certificate.needs_password) {
                        (None, _) => Availability::PublicOnly,
                        (Some(_), true) => Availability::Locked,
                        (Some(_), false) => Availability::Available,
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
        let password = match (entry.needs_password, credentials) {
            (true, Credentials::Password(password)) => password,
            (false, Credentials::None) => SecretString::default(),
            _ => return Err(Error::AuthenticationRequired),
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
