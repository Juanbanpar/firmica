use super::{packaged_worker, read_document, Error, Prepared};
use crate::module_config;
use firmica_protocol::signing::CertificateStore;
#[cfg(target_os = "macos")]
use firmica_providers::macos::KeychainProvider;
use firmica_providers::nss::NssProvider;
#[cfg(windows)]
use firmica_providers::windows::{SystemStore, WindowsProvider};
use firmica_providers::{
    pkcs11::Pkcs11Provider, CertificateCandidate, Credentials, Provider, ProviderId, Registry,
    Selection,
};
use firmica_signing::{format::Format, SignatureAlgorithm, SigningKey};
use std::{collections::HashMap, path::Path};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeSource {
    #[cfg(windows)]
    CurrentUser,
    #[cfg(windows)]
    LocalMachine,
    #[cfg(windows)]
    WindowsPersonal,
    #[cfg(target_os = "macos")]
    Keychain,
    #[cfg(target_os = "linux")]
    SharedNss,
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
        Self::Firefox,
        Self::Pkcs11,
    ];

    #[cfg(windows)]
    pub(crate) fn identity_source(self, candidate: &CertificateCandidate) -> Self {
        if self == Self::WindowsPersonal {
            let user = WindowsProvider::new(SystemStore::CurrentUserPersonal);
            if candidate.reference().provider() == user.id() {
                Self::CurrentUser
            } else {
                Self::LocalMachine
            }
        } else {
            self
        }
    }

    #[cfg(not(windows))]
    pub(crate) fn identity_source(self, _: &CertificateCandidate) -> Self {
        self
    }

    /// Options refer only to application-owned local sources. No selectors come from the wire.
    pub(crate) fn for_browser(store: CertificateStore) -> &'static [Self] {
        match store {
            CertificateStore::Default => Self::ALL,
            CertificateStore::Pkcs12
            | CertificateStore::Java
            | CertificateStore::JavaCaseExact
            | CertificateStore::Jceks => &[],
            CertificateStore::Windows => &[
                #[cfg(windows)]
                Self::WindowsPersonal,
            ],
            CertificateStore::Apple => &[
                #[cfg(target_os = "macos")]
                Self::Keychain,
            ],
            CertificateStore::SharedNss => &[
                #[cfg(target_os = "linux")]
                Self::SharedNss,
            ],
            CertificateStore::Mozilla => &[
                #[cfg(target_os = "linux")]
                Self::Firefox,
                #[cfg(windows)]
                Self::WindowsPersonal,
                #[cfg(target_os = "macos")]
                Self::Keychain,
            ],
            CertificateStore::Pkcs11 => &[Self::Pkcs11],
        }
    }
}

pub(crate) fn browser_allows_file(store: CertificateStore) -> bool {
    matches!(
        store,
        CertificateStore::Default
            | CertificateStore::Pkcs12
            | CertificateStore::Java
            | CertificateStore::JavaCaseExact
            | CertificateStore::Jceks
    )
}

struct Sources {
    registry: Registry,
    labels: HashMap<ProviderId, String>,
    unavailable: bool,
}

fn register_nss(
    registry: &mut Registry,
    labels: &mut HashMap<ProviderId, String>,
    path: std::path::PathBuf,
) -> Result<(), Error> {
    let location = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned());
    let provider = NssProvider::new(packaged_worker()?, path)?;
    if let Some(location) = location {
        labels.insert(provider.id().clone(), location);
    }
    registry.register(provider)?;
    Ok(())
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
        #[cfg(windows)]
        NativeSource::WindowsPersonal => {
            for store in [
                SystemStore::CurrentUserPersonal,
                SystemStore::LocalMachinePersonal,
            ] {
                registry.register(WindowsProvider::new(store))?;
            }
        }
        #[cfg(target_os = "macos")]
        NativeSource::Keychain => registry.register(KeychainProvider::default())?,
        #[cfg(target_os = "linux")]
        NativeSource::SharedNss => {
            let path = crate::nss_config::shared_database()
                .ok_or(firmica_providers::Error::Unavailable)?;
            register_nss(&mut registry, &mut labels, path)?;
        }
        NativeSource::Firefox => {
            let path = crate::nss_config::selected_profile()
                .map_err(|_| firmica_providers::Error::Unavailable)?
                .ok_or(firmica_providers::Error::Unavailable)?;
            register_nss(&mut registry, &mut labels, path)?;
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
            unavailable |= labels.is_empty();
        }
    }
    Ok(Sources {
        registry,
        labels,
        unavailable,
    })
}

#[cfg(test)]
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
    let aggregate = source == NativeSource::Pkcs11;
    #[cfg(windows)]
    let aggregate = aggregate || source == NativeSource::WindowsPersonal;
    for (id, _) in registry.providers() {
        match registry.discover_if_active(id, cancelled) {
            Ok(entries) => certificates.extend(entries),
            Err(error)
                if !aggregate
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
            read_document(document)?,
            source,
            candidate,
            credentials,
            (None, format),
            registry(source, cancelled)?.registry,
            cancelled,
        )
    }

    pub(crate) fn open_browser_native(
        document: Vec<u8>,
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        algorithm: SignatureAlgorithm,
        format: Format,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::open_native_from_registry_if_active(
            (
                "Browser document / Documento del navegador".into(),
                document,
            ),
            source,
            candidate,
            credentials,
            (Some(algorithm), format),
            registry(source, cancelled)?.registry,
            cancelled,
        )
    }

    #[cfg(test)]
    pub(super) fn open_native_from_registry(
        document: &Path,
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        format: Format,
        registry: (Registry, ProviderId),
    ) -> Result<Self, Error> {
        Self::open_native_from_registry_if_active(
            read_document(document)?,
            source,
            candidate,
            credentials,
            (None, format),
            registry.0,
            &|| false,
        )
    }

    pub(super) fn open_native_from_registry_if_active(
        document: (String, Vec<u8>),
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        (algorithm, format): (Option<SignatureAlgorithm>, Format),
        mut registry: Registry,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let (name, document) = document;
        if !registry
            .providers()
            .any(|(id, _)| id == candidate.reference().provider())
        {
            return Err(Error::Provider(firmica_providers::Error::StaleIdentity));
        }
        let session =
            registry.open_if_active(Selection::Candidate(candidate), credentials, cancelled)?;
        let algorithm = algorithm.unwrap_or_else(|| session.capabilities()[0].algorithm);
        let mut prepared = Self::prepare(name, document, session, algorithm, format)?;
        prepared.native_source = Some(source.identity_source(candidate));
        Ok(prepared)
    }

    pub fn native_source(&self) -> Option<NativeSource> {
        self.native_source
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browser_store_constraints_only_offer_local_sources() {
        use CertificateStore::*;
        assert!(browser_allows_file(Default));
        assert!(browser_allows_file(Pkcs12));
        assert!(NativeSource::for_browser(Pkcs12).is_empty());
        assert_eq!(NativeSource::for_browser(Default), NativeSource::ALL);
        for store in [Java, JavaCaseExact, Jceks] {
            assert!(browser_allows_file(store));
            assert!(NativeSource::for_browser(store).is_empty());
        }
        for store in [Pkcs11, Windows, Apple, SharedNss, Mozilla] {
            assert!(!browser_allows_file(store));
        }
        assert_eq!(NativeSource::for_browser(Pkcs11), [NativeSource::Pkcs11]);
        #[cfg(target_os = "linux")]
        {
            assert!(NativeSource::for_browser(Windows).is_empty());
            assert!(NativeSource::for_browser(Apple).is_empty());
            assert_eq!(
                NativeSource::for_browser(SharedNss),
                [NativeSource::SharedNss]
            );
            assert_eq!(NativeSource::for_browser(Mozilla), [NativeSource::Firefox]);
        }
        #[cfg(windows)]
        {
            let windows = [NativeSource::WindowsPersonal];
            assert_eq!(NativeSource::for_browser(Windows), windows);
            assert_eq!(NativeSource::for_browser(Mozilla), windows);
            assert!(NativeSource::for_browser(SharedNss).is_empty());
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(NativeSource::for_browser(Apple), [NativeSource::Keychain]);
            assert_eq!(NativeSource::for_browser(Mozilla), [NativeSource::Keychain]);
            assert!(NativeSource::for_browser(SharedNss).is_empty());
        }
    }
}
