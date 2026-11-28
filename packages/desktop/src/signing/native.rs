use super::{packaged_worker, read_document, Error, Prepared};
use crate::module_config;
#[cfg(target_os = "macos")]
use firmica_providers::macos::KeychainProvider;
#[cfg(target_os = "linux")]
use firmica_providers::nss::NssProvider;
#[cfg(windows)]
use firmica_providers::windows::{SystemStore, WindowsProvider};
use firmica_providers::{
    pkcs11::Pkcs11Provider, CertificateCandidate, Credentials, Provider, ProviderId, Registry,
    Selection,
};
use firmica_signing::{format::Format, SigningKey};
use std::{collections::HashMap, path::Path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeSource {
    #[cfg(windows)]
    CurrentUser,
    #[cfg(windows)]
    LocalMachine,
    #[cfg(target_os = "macos")]
    Keychain,
    #[cfg(target_os = "linux")]
    SharedNss,
    #[cfg(target_os = "linux")]
    Firefox,
    Pkcs11,
}

impl NativeSource {
    pub const ALL: &'static [Self] = &[
        #[cfg(windows)]
        Self::CurrentUser,
        #[cfg(windows)]
        Self::LocalMachine,
        #[cfg(target_os = "macos")]
        Self::Keychain,
        #[cfg(target_os = "linux")]
        Self::SharedNss,
        #[cfg(target_os = "linux")]
        Self::Firefox,
        Self::Pkcs11,
    ];
}

struct Sources {
    registry: Registry,
    labels: HashMap<ProviderId, String>,
    unavailable: bool,
}

fn registry(source: NativeSource, cancelled: &dyn Fn() -> bool) -> Result<Sources, Error> {
    let mut registry = Registry::default();
    let mut labels = HashMap::new();
    let mut unavailable = false;
    match source {
        #[cfg(windows)]
        NativeSource::CurrentUser => {
            registry.register(WindowsProvider::new(SystemStore::CurrentUserPersonal))?
        }
        #[cfg(windows)]
        NativeSource::LocalMachine => {
            registry.register(WindowsProvider::new(SystemStore::LocalMachinePersonal))?
        }
        #[cfg(target_os = "macos")]
        NativeSource::Keychain => registry.register(KeychainProvider::default())?,
        #[cfg(target_os = "linux")]
        NativeSource::SharedNss | NativeSource::Firefox => {
            let path = if source == NativeSource::SharedNss {
                crate::nss_config::shared_database()
            } else {
                crate::nss_config::selected_profile()
                    .map_err(|_| firmica_providers::Error::Unavailable)?
            }
            .ok_or(firmica_providers::Error::Unavailable)?;
            registry.register(NssProvider::new(packaged_worker()?, path)?)?;
        }
        NativeSource::Pkcs11 => {
            let worker = packaged_worker()?;
            for module in module_config::list()
                .map_err(Error::Module)?
                .into_iter()
                .filter(|module| module.enabled)
            {
                if cancelled() {
                    return Err(Error::Cancelled);
                }
                match module.authorized_path() {
                    Ok(path) => {
                        let provider = Pkcs11Provider::with_fingerprint(
                            worker.clone(),
                            path.to_owned(),
                            module.fingerprint(),
                        )?;
                        labels.insert(provider.id().clone(), module.name);
                        registry.register(provider)?;
                    }
                    Err(_) => unavailable = true,
                }
            }
        }
    }
    Ok(Sources {
        registry,
        labels,
        unavailable,
    })
}

#[cfg(all(test, target_os = "linux"))]
pub(super) fn register(provider: impl Provider + 'static) -> Result<(Registry, ProviderId), Error> {
    let id = provider.id().clone();
    let mut registry = Registry::default();
    registry.register(provider)?;
    Ok((registry, id))
}

pub struct Discovery {
    pub certificates: Vec<CertificateCandidate>,
    pub labels: HashMap<ProviderId, String>,
    pub unavailable: bool,
}

#[cfg(all(test, any(windows, target_os = "macos")))]
pub fn discover(source: NativeSource) -> Result<Vec<CertificateCandidate>, Error> {
    Ok(discover_if_active(source, &|| false)?.certificates)
}

pub fn discover_if_active(
    source: NativeSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<Discovery, Error> {
    let Sources {
        registry,
        labels,
        mut unavailable,
    } = registry(source, cancelled)?;
    let mut certificates = Vec::new();
    for (id, _) in registry.providers() {
        match registry.discover_if_active(id, cancelled) {
            Ok(entries) => certificates.extend(entries),
            Err(error)
                if source != NativeSource::Pkcs11
                    || cancelled()
                    || matches!(
                        error,
                        firmica_providers::Error::Worker(
                            firmica_providers::pkcs12::WorkerError::CleanupFailed
                        )
                    ) =>
            {
                return Err(error.into())
            }
            Err(_) => unavailable = true,
        }
    }
    Ok(Discovery {
        certificates,
        labels,
        unavailable,
    })
}

impl Prepared {
    #[cfg(all(test, any(windows, target_os = "macos")))]
    pub fn open_native(
        document: &Path,
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        format: Format,
    ) -> Result<Self, Error> {
        Self::open_native_if_active(document, source, candidate, credentials, format, &|| false)
    }

    pub fn open_native_if_active(
        document: &Path,
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        format: Format,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::open_native_from_registry_if_active(
            document,
            source,
            candidate,
            credentials,
            format,
            registry(source, cancelled)?.registry,
            cancelled,
        )
    }

    #[cfg(all(test, target_os = "linux"))]
    pub(super) fn open_native_from_registry(
        document: &Path,
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        format: Format,
        registry: (Registry, ProviderId),
    ) -> Result<Self, Error> {
        Self::open_native_from_registry_if_active(
            document,
            source,
            candidate,
            credentials,
            format,
            registry.0,
            &|| false,
        )
    }

    fn open_native_from_registry_if_active(
        document: &Path,
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        format: Format,
        mut registry: Registry,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let (name, document) = read_document(document)?;
        if !registry
            .providers()
            .any(|(id, _)| id == candidate.reference().provider())
        {
            return Err(Error::Provider(firmica_providers::Error::StaleIdentity));
        }
        let session =
            registry.open_if_active(Selection::Candidate(candidate), credentials, cancelled)?;
        let algorithm = session.capabilities()[0].algorithm;
        let mut prepared = Self::prepare(name, document, session, algorithm, format)?;
        prepared.native_source = Some(source);
        Ok(prepared)
    }

    pub fn native_source(&self) -> Option<NativeSource> {
        self.native_source
    }
}
