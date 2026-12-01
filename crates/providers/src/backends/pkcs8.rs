//! Explicit file pairing for an encrypted PKCS#8 identity.

use super::worker::WorkerProviderKey;
use crate::{
    CertificateCandidate, Credentials, Error, IdentityReference, Provider, ProviderId, ProviderKey,
    Selection,
};
use firmica_key_worker::{WorkerError, WorkerKey};
use secrecy::{ExposeSecret, SecretBox};
use sha2::{Digest, Sha256};
use std::path::PathBuf;

pub use firmica_key_worker::{
    Pkcs8Certificates, MAX_PKCS8_CHAIN_BYTES, MAX_PKCS8_KEY_BYTES, MAX_PKCS8_LEAF_BYTES,
};

/// An immutable, explicitly selected encrypted key and public certificate pair.
pub struct Pkcs8Provider {
    executable: PathBuf,
    key: Option<SecretBox<Vec<u8>>>,
    certificates: Option<Pkcs8Certificates>,
    reference: IdentityReference,
}

impl Pkcs8Provider {
    /// Bind selection to the supplied key and certificate input bytes.
    ///
    /// # Errors
    /// Rejects empty required inputs and inputs exceeding worker limits.
    pub fn new(
        executable: PathBuf,
        key: SecretBox<Vec<u8>>,
        certificates: Pkcs8Certificates,
    ) -> Result<Self, Error> {
        let bytes = key.expose_secret();
        if bytes.is_empty()
            || bytes.len() > MAX_PKCS8_KEY_BYTES
            || certificates.leaf.is_empty()
            || certificates.leaf.len() > MAX_PKCS8_LEAF_BYTES
            || certificates.additional.len() > MAX_PKCS8_CHAIN_BYTES
        {
            return Err(WorkerError::InvalidInput.into());
        }
        let mut hash = Sha256::new();
        for section in [bytes, &certificates.leaf, &certificates.additional] {
            hash.update((section.len() as u64).to_be_bytes());
            hash.update(section);
        }
        let reference = IdentityReference::new(ProviderId::new("pkcs8"), hash.finalize().to_vec());
        Ok(Self {
            executable,
            key: Some(key),
            certificates: Some(certificates),
            reference,
        })
    }

    /// Opaque reference to these specific input bytes for explicit import.
    pub fn reference(&self) -> &IdentityReference {
        &self.reference
    }
}

impl Provider for Pkcs8Provider {
    fn id(&self) -> &ProviderId {
        self.reference.provider()
    }

    fn is_available(&self) -> bool {
        self.key.is_some()
    }

    fn discover(&self) -> Result<Vec<CertificateCandidate>, Error> {
        Ok(Vec::new())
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
        if !matches!(selection, Selection::Import(reference) if reference == &self.reference) {
            return Err(Error::StaleIdentity);
        }
        let Credentials::Password(password) = credentials else {
            return Err(Error::AuthenticationRequired);
        };
        let key = self.key.take().ok_or(Error::Unavailable)?;
        let certificates = self.certificates.take().ok_or(Error::Unavailable)?;
        let key =
            WorkerKey::import_pkcs8(&self.executable, key, certificates, password, cancelled)?;
        Ok(Box::new(WorkerProviderKey::new(
            key,
            self.reference.clone(),
        )))
    }
}
