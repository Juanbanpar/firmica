use super::{Error, NativeSource};
use crate::module_config;
use crate::signing::packaged_worker;
#[cfg(target_os = "macos")]
use firmica_providers::macos::KeychainProvider;
use firmica_providers::nss::NssProvider;
use firmica_providers::pcsc_dnie::{PcscDnieProvider, PcscPacePrompt};
#[cfg(windows)]
use firmica_providers::windows::{SystemStore, WindowsProvider};
use firmica_providers::{
    pkcs11::Pkcs11Provider, CertificateCandidate, Error as ProviderError, Provider, ProviderId,
    Registry,
};
use secrecy::SecretString;
use std::collections::{HashMap, HashSet};

#[derive(Clone)]
pub struct ProviderLocation {
    pub source: NativeSource,
    pub label: Option<String>,
}

#[derive(Default)]
pub(super) struct Sources {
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
                let path = crate::nss_config::active_profile()
                    .map_err(|_| ProviderError::Unavailable)?
                    .ok_or(ProviderError::Unavailable)?;
                self.register_nss(store, path)
            }
            NativeSource::DniePcsc => {
                let enabled = crate::signing_config::load()
                    .map(|cfg| cfg.keystore.enable_direct_dnie_pcsc)
                    .unwrap_or(true);
                if !enabled {
                    return if require_pkcs11 {
                        Err(ProviderError::Unavailable.into())
                    } else {
                        Ok(())
                    };
                }
                let worker = packaged_worker()?;
                self.register(PcscDnieProvider::new(worker)?, store, None)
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
            NativeSource::AllLocal | NativeSource::MozillaWithOs => {
                unreachable!("aggregate is expanded before registration")
            }
        }
    }

    fn mark_unavailable(&mut self, source: NativeSource) {
        if !self.unavailable.contains(&source) {
            self.unavailable.push(source);
        }
    }

    pub(super) fn select(
        self,
        candidate: &CertificateCandidate,
    ) -> Result<(NativeSource, Registry), Error> {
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
                | Error::Provider(ProviderError::Cleanup | ProviderError::DuplicateProvider)
        )
}

pub(super) fn registry(
    source: NativeSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<Sources, Error> {
    let mut sources = Sources::default();
    for &store in source.sources() {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        match sources.register_store(
            store,
            matches!(source, NativeSource::Pkcs11 | NativeSource::DniePcsc),
            cancelled,
        ) {
            Ok(()) => {}
            Err(error) if source.aggregates() && can_continue(&error, cancelled) => {
                sources.mark_unavailable(store)
            }
            Err(error) => return Err(error),
        }
    }
    Ok(sources)
}

pub struct Discovery {
    pub certificates: Vec<CertificateCandidate>,
    pub locations: HashMap<ProviderId, ProviderLocation>,
    pub unavailable: Vec<NativeSource>,
    pub pace_prompts: Vec<PcscPacePrompt>,
}

pub fn discover_if_active(
    source: NativeSource,
    cancelled: &dyn Fn() -> bool,
) -> Result<Discovery, Error> {
    discover_if_active_with_can(source, None, cancelled)
}

pub fn discover_if_active_with_can(
    source: NativeSource,
    can: Option<&SecretString>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Discovery, Error> {
    let sources = registry(source, cancelled)?;
    discover_sources(sources, source.aggregates(), can, cancelled)
}

fn discover_sources(
    sources: Sources,
    aggregate: bool,
    can: Option<&SecretString>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Discovery, Error> {
    let Sources {
        registry,
        locations,
        mut unavailable,
    } = sources;
    let mut certificates = Vec::new();
    let mut pace_prompts = Vec::new();
    let mut dnie_pcsc_fingerprints: HashSet<[u8; 32]> = HashSet::new();
    for id in registry.provider_ids() {
        if cancelled() {
            return Err(Error::Cancelled);
        }
        let source = locations[id].source;
        if source == NativeSource::DniePcsc
            && id.as_str() == firmica_providers::pcsc_dnie::PROVIDER_ID
        {
            match packaged_worker().and_then(|worker| {
                PcscDnieProvider::new(worker)?
                    .discover_with_can(can, cancelled)
                    .map_err(Error::from)
            }) {
                Ok((entries, prompts)) => {
                    for entry in &entries {
                        dnie_pcsc_fingerprints.insert(*entry.fingerprint());
                    }
                    certificates.extend(entries);
                    pace_prompts.extend(prompts);
                }
                Err(error) => {
                    if !aggregate
                        || matches!(
                            error,
                            Error::Provider(ProviderError::Worker(
                                firmica_providers::WorkerError::TokenCanIncorrect
                            ))
                        )
                        || !can_continue(&error, cancelled)
                    {
                        return Err(error);
                    }
                    if !unavailable.contains(&source) {
                        unavailable.push(source);
                    }
                }
            }
            continue;
        }
        match registry.discover_if_active(id, cancelled) {
            Ok(entries) => {
                if source == NativeSource::DniePcsc {
                    for entry in &entries {
                        dnie_pcsc_fingerprints.insert(*entry.fingerprint());
                    }
                    certificates.extend(entries);
                } else if aggregate && source == NativeSource::Pkcs11 {
                    // Deduplicate cards already exposed via Direct DNIe PC/SC against OpenSC PKCS#11.
                    certificates.extend(
                        entries
                            .into_iter()
                            .filter(|entry| !dnie_pcsc_fingerprints.contains(entry.fingerprint())),
                    );
                } else {
                    certificates.extend(entries);
                }
            }
            Err(error) => {
                let error = error.into();
                if !aggregate || !can_continue(&error, cancelled) {
                    return Err(error);
                }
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
        pace_prompts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signing::native::browser_allows_file;
    use firmica_protocol::signing::CertificateStore;
    use firmica_providers::WorkerError;
    use firmica_providers::{Credentials, Selection};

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

        let discovery = discover_sources(sources(), true, None, &|| false).unwrap();
        assert_eq!(discovery.unavailable, [NativeSource::Firefox]);
        let [first_candidate, second_candidate] = discovery.certificates.as_slice() else {
            panic!("both module identities must remain available");
        };
        assert_eq!(
            first_candidate.fingerprint(),
            second_candidate.fingerprint()
        );
        assert!(first_candidate.reference() != second_candidate.reference());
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
            discover_sources(make_sources(), true, None, &|| false),
            Err(Error::Provider(ProviderError::Cleanup))
        ));
        assert!(matches!(
            discover_sources(make_sources(), true, None, &|| true),
            Err(Error::Cancelled)
        ));
    }

    #[test]
    fn aggregate_discovery_deduplicates_pkcs11_entries_already_seen_via_dnie_pcsc() {
        let mut sources = Sources::default();
        sources
            .register(
                TestProvider {
                    id: ProviderId::new("test-dnie-pcsc"),
                    failure: None,
                    opened: Default::default(),
                },
                NativeSource::DniePcsc,
                None,
            )
            .unwrap();
        sources
            .register(
                TestProvider {
                    id: ProviderId::new("test-opensc-pkcs11"),
                    failure: None,
                    opened: Default::default(),
                },
                NativeSource::Pkcs11,
                None,
            )
            .unwrap();
        let discovery = discover_sources(sources, true, None, &|| false).unwrap();
        assert_eq!(discovery.certificates.len(), 1);
        assert_eq!(
            discovery.certificates[0].reference().provider().as_str(),
            "test-dnie-pcsc"
        );
    }

    #[test]
    fn browser_store_constraints_only_offer_local_sources() {
        use CertificateStore::*;
        assert!(browser_allows_file(Default));
        assert!(browser_allows_file(Pkcs12));
        assert!(NativeSource::for_browser(Pkcs12).is_empty());
        assert_eq!(NativeSource::for_browser(Default), NativeSource::ALL);
        assert_eq!(NativeSource::ALL[0], NativeSource::AllLocal);
        assert_eq!(
            NativeSource::AllLocal.sources(),
            [
                #[cfg(windows)]
                NativeSource::CurrentUser,
                #[cfg(windows)]
                NativeSource::LocalMachine,
                #[cfg(target_os = "macos")]
                NativeSource::Keychain,
                #[cfg(target_os = "linux")]
                NativeSource::SharedNss,
                NativeSource::Firefox,
                NativeSource::DniePcsc,
                NativeSource::Pkcs11,
            ]
        );
        for store in [Java, JavaCaseExact, Jceks] {
            assert!(browser_allows_file(store));
            assert!(NativeSource::for_browser(store).is_empty());
        }
        for store in [
            Pkcs11,
            Dnie,
            Windows,
            Apple,
            SharedNss,
            Mozilla,
            MozillaWithOs,
        ] {
            assert!(!browser_allows_file(store));
        }
        assert_eq!(NativeSource::for_browser(Pkcs11), [NativeSource::Pkcs11]);
        assert_eq!(
            NativeSource::for_browser(Dnie),
            [NativeSource::DniePcsc, NativeSource::Pkcs11]
        );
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
                NativeSource::DniePcsc,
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
