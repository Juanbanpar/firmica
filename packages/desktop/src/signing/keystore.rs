use super::{read_bounded, select_session_algorithm, DocumentInput, Error, Prepared};
use firmica_core::signing::matches_certificate_filters;
use firmica_protocol::signing::{CertificateFilters, CertificateStore};
use firmica_providers::{
    keystore::{
        JavaFormat, KeyStoreFormat, KeyStoreProvider, MAX_JAVA_STORE_BYTES, MAX_PKCS12_BYTES,
    },
    Authentication, Availability, CertificateCandidate, Credentials, Provider, Registry, Selection,
    WorkerError,
};
use firmica_signing::{format::Format, SignatureAlgorithm};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use secrecy::SecretString;
use std::{path::Path, time::SystemTime};

pub fn requested_format(store: CertificateStore) -> Option<JavaFormat> {
    match store {
        CertificateStore::Java | CertificateStore::JavaCaseExact => Some(JavaFormat::Jks),
        CertificateStore::Jceks => Some(JavaFormat::Jceks),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub enum FileType {
    Java(Option<JavaFormat>),
    Pkcs12,
}

pub struct KeyStoreEntry {
    pub alias: String,
    pub candidate: CertificateCandidate,
    pub eligible: bool,
    pub filtered_out: bool,
    pub assessment: Option<CertificateAssessment>,
}

pub struct KeyStoreSelection {
    provider: KeyStoreProvider,
    pub entries: Vec<KeyStoreEntry>,
    pub selected: Option<usize>,
}

impl KeyStoreSelection {
    pub fn load(
        worker: &Path,
        path: &Path,
        password: SecretString,
        file_type: FileType,
        algorithm: Option<SignatureAlgorithm>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::load_filtered(
            worker, path, password, file_type, algorithm, None, cancelled,
        )
    }

    pub fn load_filtered(
        worker: &Path,
        path: &Path,
        password: SecretString,
        file_type: FileType,
        algorithm: Option<SignatureAlgorithm>,
        filters: Option<&CertificateFilters>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::load_inner(
            worker, path, password, file_type, algorithm, filters, false, cancelled,
        )
    }

    /// Loads a keystore for certificate-only selection (`afirma://selectcert`),
    /// allowing valid non-signing/authentication certificates unless excluded by `filters`.
    pub fn load_for_selection(
        worker: &Path,
        path: &Path,
        password: SecretString,
        file_type: FileType,
        filters: Option<&CertificateFilters>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::load_inner(
            worker, path, password, file_type, None, filters, true, cancelled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn load_inner(
        worker: &Path,
        path: &Path,
        password: SecretString,
        file_type: FileType,
        algorithm: Option<SignatureAlgorithm>,
        filters: Option<&CertificateFilters>,
        selection_only: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let (format, expected, limit) = match file_type {
            FileType::Java(expected) => (
                KeyStoreFormat::Java(expected.unwrap_or(JavaFormat::Jks)),
                expected.map(KeyStoreFormat::Java),
                MAX_JAVA_STORE_BYTES,
            ),
            FileType::Pkcs12 => (KeyStoreFormat::Pkcs12, None, MAX_PKCS12_BYTES),
        };
        let provider = KeyStoreProvider::load(
            format,
            worker,
            read_bounded(path, limit)?,
            password,
            cancelled,
        )?;
        if expected.is_some() && expected != provider.format() {
            provider.close()?;
            return Err(firmica_providers::Error::from(WorkerError::InvalidInput).into());
        }
        let now = SystemTime::now();
        let cfg = crate::signing_config::load().unwrap_or_default();
        let agility = cfg.crypto_agility_policy();
        let effective_min_rsa = if algorithm.is_some() && !cfg.crypto.enforce_on_browser {
            2048
        } else {
            agility.min_rsa_bits
        };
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
                let browser_filtered_out = filters.is_some_and(|f| {
                    !f.is_empty()
                        && !assessment
                            .as_ref()
                            .is_some_and(|a| matches_certificate_filters(a, f))
                });
                let user_filtered_out = !selection_only
                    && !assessment
                        .as_ref()
                        .is_some_and(|a| cfg.keystore.matches_certificate(a, effective_min_rsa));
                let filtered_out = browser_filtered_out || user_filtered_out;
                let rsa_bits = assessment.as_ref().and_then(|a| a.rsa_modulus_bits());
                let eligible = if selection_only {
                    !filtered_out && assessment.is_some()
                } else {
                    !filtered_out
                        && candidate.availability() != Availability::PublicOnly
                        && candidate.capabilities().iter().any(|capability| {
                            if let Some(requested) = algorithm {
                                capability.algorithm == requested
                                    && (!cfg.crypto.enforce_on_browser
                                        || agility.permits(requested, rsa_bits))
                            } else {
                                agility.permits(capability.algorithm, rsa_bits)
                            }
                        })
                        && assessment
                            .as_ref()
                            .is_some_and(CertificateAssessment::permits_local_signing)
                };
                KeyStoreEntry {
                    alias,
                    candidate,
                    eligible,
                    filtered_out,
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

    pub fn ready(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .is_some_and(|entry| entry.eligible)
    }

    pub fn selected_assessment(&self) -> Option<&CertificateAssessment> {
        self.entries
            .get(self.selected?)
            .filter(|entry| entry.eligible)?
            .assessment
            .as_ref()
    }

    pub fn selected_alias(&self) -> Option<&str> {
        self.entries
            .get(self.selected?)
            .filter(|entry| entry.eligible)
            .map(|entry| entry.alias.as_str())
    }

    pub fn algorithm(&self) -> Option<SignatureAlgorithm> {
        self.entries
            .get(self.selected?)
            .filter(|entry| entry.eligible)?
            .candidate
            .capabilities()
            .first()
            .map(|capability| capability.algorithm)
    }

    pub fn needs_password(&self) -> bool {
        self.selected
            .and_then(|index| self.entries.get(index))
            .is_some_and(|entry| {
                entry.eligible && entry.candidate.authentication() == Authentication::Password
            })
    }

    pub fn close(self) -> Result<(), Error> {
        Ok(self.provider.close()?)
    }

    /// Extract the selected eligible leaf certificate DER and close the worker.
    ///
    /// Does not unlock any private key. Worker cleanup must succeed before the
    /// public certificate bytes are returned.
    pub fn into_selected_certificate(
        self,
    ) -> Result<(Vec<u8>, Option<CertificateAssessment>, String), Error> {
        let Self {
            provider,
            mut entries,
            selected,
        } = self;
        let selected = selected
            .filter(|&index| index < entries.len() && entries[index].eligible)
            .map(|index| entries.swap_remove(index));
        provider.close()?;
        let Some(entry) = selected else {
            return Err(firmica_providers::Error::NotSigningIdentity.into());
        };
        Ok((
            entry.candidate.identity().certificate_der.clone(),
            entry.assessment,
            entry.alias,
        ))
    }

    pub fn prepare(
        self,
        (name, document): (String, Vec<u8>),
        password: SecretString,
        format: Format,
        algorithm: Option<SignatureAlgorithm>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Prepared, Error> {
        self.prepare_batch(
            vec![DocumentInput {
                name,
                bytes: document,
                format,
                pdf_password: None,
            }],
            password,
            algorithm,
            cancelled,
        )
    }

    pub fn prepare_batch(
        self,
        documents: Vec<DocumentInput>,
        password: SecretString,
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
        let cfg = crate::signing_config::load().unwrap_or_default();
        let agility = cfg.crypto_agility_policy();
        let algorithm = match select_session_algorithm(
            &session,
            algorithm,
            &agility,
            cfg.crypto.enforce_on_browser,
        ) {
            Ok(selected) => selected,
            Err(error) => {
                session.close().map_err(Error::Provider)?;
                return Err(error);
            }
        };
        Prepared::prepare_batch(documents, session, algorithm)
    }
}
