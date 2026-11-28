use super::{packaged_worker, read_bounded, Error, Prepared};
use firmica_protocol::signing::CertificateStore;
use firmica_providers::{
    java::{JavaFormat, JavaProvider, MAX_JAVA_STORE_BYTES},
    pkcs12::WorkerError,
    Availability, CertificateCandidate, Credentials, Provider, Registry, Selection,
};
use firmica_signing::{format::Format, SignatureAlgorithm, SigningKey};
use firmica_validation::assess_document_signing;
use secrecy::SecretString;
use std::{path::Path, time::SystemTime};

pub(crate) fn requested_format(store: CertificateStore) -> Option<JavaFormat> {
    match store {
        CertificateStore::Java | CertificateStore::JavaCaseExact => Some(JavaFormat::Jks),
        CertificateStore::Jceks => Some(JavaFormat::Jceks),
        _ => None,
    }
}

pub(crate) struct JavaEntry {
    pub alias: String,
    pub candidate: CertificateCandidate,
    pub eligible: bool,
}

pub(crate) struct JavaSelection {
    provider: JavaProvider,
    pub entries: Vec<JavaEntry>,
    pub selected: Option<usize>,
}

impl JavaSelection {
    pub(crate) fn load(
        path: &Path,
        password: SecretString,
        expected: Option<JavaFormat>,
        algorithm: Option<SignatureAlgorithm>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let worker = packaged_worker()?;
        Self::load_from(&worker, path, password, expected, algorithm, cancelled)
    }

    pub(super) fn load_from(
        worker: &Path,
        path: &Path,
        password: SecretString,
        expected: Option<JavaFormat>,
        algorithm: Option<SignatureAlgorithm>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let provider = JavaProvider::load(
            worker,
            read_bounded(path, MAX_JAVA_STORE_BYTES)?,
            password,
            cancelled,
        )?;
        if expected.is_some() && expected != provider.format() {
            provider.close()?;
            return Err(firmica_providers::Error::from(WorkerError::InvalidInput).into());
        }
        let now = SystemTime::now();
        let entries = provider
            .discover()?
            .into_iter()
            .map(|candidate| {
                let alias = provider
                    .alias(candidate.reference())
                    .unwrap_or_default()
                    .to_owned();
                let eligible = candidate.availability() != Availability::PublicOnly
                    && candidate.capabilities().iter().any(|capability| {
                        algorithm.is_none_or(|algorithm| capability.algorithm == algorithm)
                    })
                    && assess_document_signing(&candidate.identity().certificate_der, now)
                        .is_ok_and(|assessment| assessment.permits_local_signing());
                JavaEntry {
                    alias,
                    candidate,
                    eligible,
                }
            })
            .collect();
        Ok(Self {
            provider,
            entries,
            selected: None,
        })
    }

    pub(crate) fn ready(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .is_some_and(|entry| entry.eligible)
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
        let session = registry.open_if_active(
            Selection::Candidate(&entry.candidate),
            Credentials::Password(password),
            cancelled,
        )?;
        let algorithm = algorithm.unwrap_or_else(|| session.capabilities()[0].algorithm);
        Prepared::prepare(name, document, session, algorithm, format)
    }
}
