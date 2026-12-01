//! Read-only NSS software certificate provider backed by the controlled key worker.
//!
//! Supported on Linux, Windows and macOS with NSS 3.98 or later for the worker’s
//! architecture. The directory must contain `cert9.db` and `key4.db`. The worker
//! uses the software slot. Configure external modules with the PKCS#11 provider.

use super::worker::WorkerProviderKey;
use crate::{
    Authentication, Availability, CertificateCandidate, Credentials, Error, IdentityReference,
    Provider, ProviderId, ProviderKey, Selection,
};
use firmica_key_worker::{discover_nss, WorkerError, WorkerKey};
use firmica_signing::{CertificateIdentity, InputKind, SigningCapability};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

/// A locally selected NSS SQL database. Each operation starts an isolated worker.
pub struct NssProvider {
    executable: PathBuf,
    directory: PathBuf,
    id: ProviderId,
}

impl NssProvider {
    /// Construct a local source without initializing NSS or opening files.
    ///
    /// # Errors
    /// Rejects relative database and worker paths.
    pub fn new(executable: PathBuf, directory: PathBuf) -> Result<Self, Error> {
        if !directory.is_absolute() || !executable.is_absolute() {
            return Err(WorkerError::InvalidInput.into());
        }
        let hash = Sha256::digest(directory.as_os_str().as_encoded_bytes());
        Ok(Self {
            executable,
            directory,
            id: ProviderId::new(format!("nss-{hash:x}")),
        })
    }
}

impl Provider for NssProvider {
    fn id(&self) -> &ProviderId {
        &self.id
    }

    fn is_available(&self) -> bool {
        true
    }

    fn discover(&self) -> Result<Vec<CertificateCandidate>, Error> {
        self.discover_if_active(&|| false)
    }

    fn discover_if_active(
        &self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Vec<CertificateCandidate>, Error> {
        Ok(discover_nss(&self.executable, &self.directory, cancelled)?
            .into_iter()
            .map(|certificate| {
                let (authentication, availability) = match (certificate.locked, certificate.has_key)
                {
                    (true, _) => (Authentication::Password, Availability::Locked),
                    (false, true) => (Authentication::None, Availability::Available),
                    (false, false) => (Authentication::None, Availability::PublicOnly),
                };
                CertificateCandidate::new(
                    IdentityReference::new(self.id.clone(), certificate.locator.to_vec()),
                    CertificateIdentity {
                        certificate_der: certificate.der,
                        additional_certificates: Vec::new(),
                    },
                    [InputKind::Message, InputKind::Sha256Digest]
                        .map(|input| SigningCapability {
                            algorithm: certificate.algorithm,
                            input,
                        })
                        .to_vec(),
                    authentication,
                    availability,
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
        if reference.provider() != &self.id {
            return Err(Error::StaleIdentity);
        }
        let locator = reference
            .key()
            .try_into()
            .map_err(|_| Error::StaleIdentity)?;
        let password = match (candidate.authentication(), credentials) {
            (Authentication::Password, Credentials::Password(password)) => password,
            (Authentication::None, Credentials::None) => SecretString::default(),
            _ => return Err(Error::AuthenticationRequired),
        };
        let key = WorkerKey::open_nss(
            &self.executable,
            &self.directory,
            locator,
            password,
            cancelled,
        )
        .map_err(|error| match error {
            WorkerError::NssIdentity => Error::StaleIdentity,
            _ => error.into(),
        })?;
        Ok(Box::new(WorkerProviderKey::new(key, reference.clone())))
    }
}
