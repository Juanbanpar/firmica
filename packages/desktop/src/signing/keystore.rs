use super::{packaged_worker, read_bounded, Error, Prepared};
use firmica_protocol::signing::CertificateStore;
use firmica_providers::{
    keystore::{JavaFormat, KeyStoreProvider, MAX_JAVA_STORE_BYTES},
    pkcs12::{WorkerError, MAX_PKCS12_BYTES},
    Authentication, Availability, CertificateCandidate, Credentials, Provider, Registry, Selection,
};
use firmica_signing::{format::Format, SignatureAlgorithm, SigningKey};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use secrecy::SecretString;
use std::{path::Path, time::SystemTime};

pub(crate) fn requested_format(store: CertificateStore) -> Option<JavaFormat> {
    match store {
        CertificateStore::Java | CertificateStore::JavaCaseExact => Some(JavaFormat::Jks),
        CertificateStore::Jceks => Some(JavaFormat::Jceks),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(crate) enum FileType {
    Java(Option<JavaFormat>),
    Pkcs12,
}

pub(crate) struct KeyStoreEntry {
    pub alias: String,
    pub candidate: CertificateCandidate,
    pub eligible: bool,
    pub assessment: Option<CertificateAssessment>,
}

pub(crate) struct KeyStoreSelection {
    provider: KeyStoreProvider,
    pub entries: Vec<KeyStoreEntry>,
    pub selected: Option<usize>,
}

impl KeyStoreSelection {
    pub(crate) fn load(
        path: &Path,
        password: SecretString,
        file_type: FileType,
        algorithm: Option<SignatureAlgorithm>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let worker = packaged_worker()?;
        Self::load_from(&worker, path, password, file_type, algorithm, cancelled)
    }

    pub(super) fn load_from(
        worker: &Path,
        path: &Path,
        password: SecretString,
        file_type: FileType,
        algorithm: Option<SignatureAlgorithm>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let provider = match file_type {
            FileType::Java(expected) => {
                let provider = KeyStoreProvider::load(
                    worker,
                    read_bounded(path, MAX_JAVA_STORE_BYTES)?,
                    password,
                    cancelled,
                )?;
                if expected.is_some() && expected != provider.format() {
                    provider.close()?;
                    return Err(firmica_providers::Error::from(WorkerError::InvalidInput).into());
                }
                provider
            }
            FileType::Pkcs12 => KeyStoreProvider::load_pkcs12(
                worker,
                read_bounded(path, MAX_PKCS12_BYTES)?,
                password,
                cancelled,
            )?,
        };
        let now = SystemTime::now();
        let entries = provider
            .discover()?
            .into_iter()
            .map(|candidate| {
                let alias = provider
                    .alias(candidate.reference())
                    .unwrap_or_default()
                    .to_owned();
                let assessment =
                    assess_document_signing(&candidate.identity().certificate_der, now).ok();
                let eligible = candidate.availability() != Availability::PublicOnly
                    && candidate.capabilities().iter().any(|capability| {
                        algorithm.is_none_or(|algorithm| capability.algorithm == algorithm)
                    })
                    && assessment
                        .as_ref()
                        .is_some_and(CertificateAssessment::permits_local_signing);
                KeyStoreEntry {
                    alias,
                    candidate,
                    eligible,
                    assessment,
                }
            })
            .collect::<Vec<_>>();
        let mut signing_entries = entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| entry.candidate.availability() != Availability::PublicOnly);
        let selected = if matches!(file_type, FileType::Pkcs12) {
            let first = signing_entries.next().filter(|(_, entry)| entry.eligible);
            first
                .filter(|_| signing_entries.next().is_none())
                .map(|(index, _)| index)
        } else {
            None
        };
        Ok(Self {
            provider,
            entries,
            selected,
        })
    }

    pub(crate) fn ready(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .is_some_and(|entry| entry.eligible)
    }

    pub(crate) fn algorithm(&self) -> Option<SignatureAlgorithm> {
        self.entries
            .get(self.selected?)
            .filter(|entry| entry.eligible)?
            .candidate
            .capabilities()
            .first()
            .map(|capability| capability.algorithm)
    }

    pub(crate) fn needs_password(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .is_some_and(|entry| {
                entry.eligible && entry.candidate.authentication() == Authentication::Password
            })
    }

    pub(crate) fn close(self) -> Result<(), Error> {
        Ok(self.provider.close()?)
    }

    pub(crate) fn prepare(
        self,
        (name, document): (String, Vec<u8>),
        password: SecretString,
        format: Format,
        algorithm: Option<SignatureAlgorithm>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Prepared, Error> {
        let Self {
            provider,
            entries,
            selected,
        } = self;
        let Some(entry) = selected
            .and_then(|index| entries.get(index))
            .filter(|entry| entry.eligible)
        else {
            provider.close()?;
            return Err(firmica_providers::Error::NotSigningIdentity.into());
        };
        let mut registry = Registry::default();
        registry.register(provider)?;
        let credentials = if entry.candidate.authentication() == Authentication::Password {
            Credentials::Password(password)
        } else {
            Credentials::None
        };
        let session = registry.open_if_active(
            Selection::Candidate(&entry.candidate),
            credentials,
            cancelled,
        )?;
        let algorithm = algorithm.unwrap_or_else(|| session.capabilities()[0].algorithm);
        Prepared::prepare(name, document, session, algorithm, format)
    }
}
