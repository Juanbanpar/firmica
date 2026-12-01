use super::{packaged_worker, read_document, Error, Prepared};
use crate::module_config;
use firmica_protocol::signing::CertificateStore;
#[cfg(target_os = "macos")]
use firmica_providers::macos::KeychainProvider;
use firmica_providers::nss::NssProvider;
#[cfg(windows)]
use firmica_providers::windows::{SystemStore, WindowsProvider};
use firmica_providers::{
    pkcs11::Pkcs11Provider, pkcs12::WorkerError, CertificateCandidate, Credentials,
    Error as ProviderError, Provider, ProviderId, Registry, Selection,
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
    MozillaWithOs,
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

    fn sources(&self) -> &[Self] {
        match self {
            #[cfg(windows)]
            Self::WindowsPersonal => &[Self::CurrentUser, Self::LocalMachine],
            Self::MozillaWithOs => &[
                Self::Firefox,
                #[cfg(windows)]
                Self::CurrentUser,
                #[cfg(target_os = "macos")]
                Self::Keychain,
                Self::Pkcs11,
            ],
            _ => std::slice::from_ref(self),
        }
    }

    fn aggregates(&self) -> bool {
        self.sources().len() > 1 || *self == Self::Pkcs11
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
            // The pinned AutoFirma browser entry point promotes MOZ_UNI to MOZ_UNI_WITH_OS.
            CertificateStore::Mozilla | CertificateStore::MozillaWithOs => &[Self::MozillaWithOs],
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

#[derive(Clone)]
pub struct ProviderLocation {
    pub source: NativeSource,
    pub label: Option<String>,
}

#[derive(Default)]
struct Sources {
    registry: Registry,
    locations: HashMap<ProviderId, ProviderLocation>,
    unavailable: Vec<NativeSource>,
}

impl Sources {
    fn register(
        &mut self,
        provider: impl Provider + 'static,
        source: NativeSource,
        label: Option<String>,
    ) -> Result<(), Error> {
        let id = provider.id().clone();
        self.registry.register(provider)?;
        self.locations
            .insert(id, ProviderLocation { source, label });
        Ok(())
    }

    fn register_nss(
        &mut self,
        source: NativeSource,
        path: std::path::PathBuf,
    ) -> Result<(), Error> {
        let label = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned());
        self.register(NssProvider::new(packaged_worker()?, path)?, source, label)
    }

    fn register_store(
        &mut self,
        store: NativeSource,
        require_pkcs11: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), Error> {
        match store {
            #[cfg(windows)]
            NativeSource::CurrentUser => self.register(
                WindowsProvider::new(SystemStore::CurrentUserPersonal),
                store,
                None,
            ),
            #[cfg(windows)]
            NativeSource::LocalMachine => self.register(
                WindowsProvider::new(SystemStore::LocalMachinePersonal),
                store,
                None,
            ),
            #[cfg(target_os = "macos")]
            NativeSource::Keychain => self.register(KeychainProvider::default(), store, None),
            #[cfg(target_os = "linux")]
            NativeSource::SharedNss => {
                let path =
                    crate::nss_config::shared_database().ok_or(ProviderError::Unavailable)?;
                self.register_nss(store, path)
            }
            NativeSource::Firefox => {
                let path = crate::nss_config::selected_profile()
                    .map_err(|_| ProviderError::Unavailable)?
                    .ok_or(ProviderError::Unavailable)?;
                self.register_nss(store, path)
            }
            NativeSource::Pkcs11 => {
                let modules = module_config::list().map_err(Error::Module)?;
                let mut enabled = modules
                    .into_iter()
                    .filter(|module| module.enabled)
                    .peekable();
                if enabled.peek().is_none() {
                    return if require_pkcs11 {
                        Err(ProviderError::Unavailable.into())
                    } else {
                        Ok(())
                    };
                }
                let worker = packaged_worker()?;
                for module in enabled {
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
                            self.register(provider, store, Some(module.name))?;
                        }
                        Err(_) => self.mark_unavailable(store),
                    }
                }
                Ok(())
            }
            #[cfg(windows)]
            NativeSource::WindowsPersonal => {
                unreachable!("aggregate is expanded before registration")
            }
            NativeSource::MozillaWithOs => {
                unreachable!("aggregate is expanded before registration")
            }
        }
    }

    fn mark_unavailable(&mut self, source: NativeSource) {
        if !self.unavailable.contains(&source) {
            self.unavailable.push(source);
        }
    }

    fn select(self, candidate: &CertificateCandidate) -> Result<(NativeSource, Registry), Error> {
        let location = self
            .locations
            .get(candidate.reference().provider())
            .ok_or(ProviderError::StaleIdentity)?;
        Ok((location.source, self.registry))
    }
}

fn can_continue(error: &Error, cancelled: &dyn Fn() -> bool) -> bool {
    !cancelled()
        && !matches!(
            error,
            Error::Cancelled
                | Error::Provider(
                    ProviderError::Cleanup
                        | ProviderError::DuplicateProvider
                        | ProviderError::Worker(WorkerError::CleanupFailed)
                )
        )
}

fn registry(source: NativeSource, cancelled: &dyn Fn() -> bool) -> Result<Sources, Error> {
    let mut sources = Sources::default();
    for &store in source.sources() {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        match sources.register_store(store, source == NativeSource::Pkcs11, cancelled) {
            Ok(()) => {}
            Err(error) if source.aggregates() && can_continue(&error, cancelled) => {
                sources.mark_unavailable(store)
            }
            Err(error) => return Err(error),
        }
    }
    Ok(sources)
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
    pub locations: HashMap<ProviderId, ProviderLocation>,
    pub unavailable: Vec<NativeSource>,
}

pub fn discover_if_active(
    source: NativeSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<Discovery, Error> {
    let sources = registry(source, cancelled)?;
    discover_sources(sources, source.aggregates(), cancelled)
}

fn discover_sources(
    sources: Sources,
    aggregate: bool,
    cancelled: &dyn Fn() -> bool,
) -> Result<Discovery, Error> {
    let Sources {
        registry,
        locations,
        mut unavailable,
    } = sources;
    let mut certificates = Vec::new();
    for id in registry.provider_ids() {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        match registry.discover_if_active(id, cancelled) {
            Ok(entries) => certificates.extend(entries),
            Err(error) => {
                let error = error.into();
                if !aggregate || !can_continue(&error, cancelled) {
                    return Err(error);
                }
                let source = locations[id].source;
                if !unavailable.contains(&source) {
                    unavailable.push(source);
                }
            }
        }
    }
    if cancelled() {
        return Err(Error::Cancelled);
    }
    Ok(Discovery {
        certificates,
        locations,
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
        let document = read_document(document)?;
        let (source, registry) = registry(source, cancelled)?.select(candidate)?;
        Self::open_native_from_registry_if_active(
            document,
            source,
            candidate,
            credentials,
            (None, format),
            registry,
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
        let (source, registry) = registry(source, cancelled)?.select(candidate)?;
        Self::open_native_from_registry_if_active(
            (
                "Browser document / Documento del navegador".into(),
                document,
            ),
            source,
            candidate,
            credentials,
            (Some(algorithm), format),
            registry,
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
            .provider_ids()
            .any(|id| id == candidate.reference().provider())
        {
            return Err(Error::Provider(firmica_providers::Error::StaleIdentity));
        }
        let session =
            registry.open_if_active(Selection::Candidate(candidate), credentials, cancelled)?;
        let algorithm = algorithm.unwrap_or_else(|| session.capabilities()[0].algorithm);
        let mut prepared = Self::prepare(name, document, session, algorithm, format)?;
        prepared.native_source = Some(source);
        Ok(prepared)
    }

    pub fn native_source(&self) -> Option<NativeSource> {
        self.native_source
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestProvider {
        id: ProviderId,
        failure: Option<fn() -> WorkerError>,
        opened: std::rc::Rc<std::cell::Cell<bool>>,
    }

    impl Provider for TestProvider {
        fn id(&self) -> &ProviderId {
            &self.id
        }

        fn is_available(&self) -> bool {
            true
        }

        fn discover(&self) -> Result<Vec<CertificateCandidate>, ProviderError> {
            if let Some(failure) = self.failure {
                return Err(failure().into());
            }
            Ok(vec![CertificateCandidate::new(
                firmica_providers::IdentityReference::new(self.id.clone(), vec![1]),
                firmica_signing::CertificateIdentity {
                    certificate_der: vec![1],
                    additional_certificates: Vec::new(),
                },
                Vec::new(),
                firmica_providers::Authentication::None,
                firmica_providers::Availability::Locked,
            )])
        }

        fn open(
            &mut self,
            _: Selection<'_>,
            _: Credentials,
        ) -> Result<Box<dyn firmica_providers::ProviderKey>, ProviderError> {
            self.opened.set(true);
            Err(ProviderError::AuthenticationRequired)
        }
    }

    #[test]
    fn combined_sources_keep_partial_results_and_distinct_provider_references() {
        let firefox = ProviderId::new("firefox");
        let later_module = ProviderId::new("later-module");
        let first = std::rc::Rc::new(std::cell::Cell::new(false));
        let second = std::rc::Rc::new(std::cell::Cell::new(false));
        let sources = || {
            let mut sources = Sources::default();
            let unavailable: fn() -> WorkerError = || WorkerError::NssRuntime;
            for (id, source, failure, opened) in [
                (
                    firefox.clone(),
                    NativeSource::Firefox,
                    Some(unavailable),
                    Default::default(),
                ),
                (
                    ProviderId::new("module"),
                    NativeSource::Pkcs11,
                    None,
                    first.clone(),
                ),
                (
                    later_module.clone(),
                    NativeSource::Pkcs11,
                    None,
                    second.clone(),
                ),
            ] {
                sources
                    .register(
                        TestProvider {
                            id,
                            failure,
                            opened,
                        },
                        source,
                        None,
                    )
                    .unwrap();
            }
            sources
        };

        let discovery = discover_sources(sources(), true, &|| false).unwrap();
        assert_eq!(discovery.unavailable, [NativeSource::Firefox]);
        let [first_candidate, second_candidate] = discovery.certificates.as_slice() else {
            panic!("both module identities must remain available");
        };
        assert_eq!(
            first_candidate.fingerprint(),
            second_candidate.fingerprint()
        );
        assert_ne!(first_candidate.reference(), second_candidate.reference());
        assert_eq!(second_candidate.reference().provider(), &later_module);
        let (source, mut registry) = sources().select(second_candidate).unwrap();
        assert_eq!(source, NativeSource::Pkcs11);
        assert!(matches!(
            registry.open(Selection::Candidate(second_candidate), Credentials::None),
            Err(ProviderError::AuthenticationRequired)
        ));
        assert!(!first.get());
        assert!(second.get());
    }

    #[test]
    fn combined_discovery_propagates_cleanup_failure_and_cancellation() {
        let make_sources = || {
            let mut sources = Sources::default();
            sources
                .register(
                    TestProvider {
                        id: ProviderId::new("firefox"),
                        failure: Some(|| WorkerError::CleanupFailed),
                        opened: Default::default(),
                    },
                    NativeSource::Firefox,
                    None,
                )
                .unwrap();
            sources
        };
        assert!(matches!(
            discover_sources(make_sources(), true, &|| false),
            Err(Error::Provider(ProviderError::Worker(
                WorkerError::CleanupFailed
            )))
        ));
        assert!(matches!(
            discover_sources(make_sources(), true, &|| true),
            Err(Error::Cancelled)
        ));
    }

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
        for store in [Pkcs11, Windows, Apple, SharedNss, Mozilla, MozillaWithOs] {
            assert!(!browser_allows_file(store));
        }
        assert_eq!(NativeSource::for_browser(Pkcs11), [NativeSource::Pkcs11]);
        for store in [Mozilla, MozillaWithOs] {
            assert_eq!(
                NativeSource::for_browser(store),
                [NativeSource::MozillaWithOs]
            );
        }
        assert_eq!(
            NativeSource::MozillaWithOs.sources(),
            [
                NativeSource::Firefox,
                #[cfg(windows)]
                NativeSource::CurrentUser,
                #[cfg(target_os = "macos")]
                NativeSource::Keychain,
                NativeSource::Pkcs11,
            ]
        );
        #[cfg(target_os = "linux")]
        {
            assert!(NativeSource::for_browser(Windows).is_empty());
            assert!(NativeSource::for_browser(Apple).is_empty());
            assert_eq!(
                NativeSource::for_browser(SharedNss),
                [NativeSource::SharedNss]
            );
        }
        #[cfg(windows)]
        {
            let windows = [NativeSource::WindowsPersonal];
            assert_eq!(NativeSource::for_browser(Windows), windows);
            assert!(NativeSource::for_browser(SharedNss).is_empty());
        }
        #[cfg(target_os = "macos")]
        {
            assert_eq!(NativeSource::for_browser(Apple), [NativeSource::Keychain]);
            assert!(NativeSource::for_browser(SharedNss).is_empty());
        }
    }
}
