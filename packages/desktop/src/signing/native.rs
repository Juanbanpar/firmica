use super::{packaged_worker, read_document, Error, Prepared};
use firmica_protocol::signing::CertificateStore;
use firmica_providers::{CertificateCandidate, Credentials, Registry, Selection};
#[cfg(test)]
use firmica_providers::{Provider, ProviderId};
use firmica_signing::{format::Format, SignatureAlgorithm, SigningKey};
use std::path::Path;

mod discovery;
use discovery::registry;
pub use discovery::{discover_if_active, ProviderLocation};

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

#[cfg(test)]
pub(super) fn register(provider: impl Provider + 'static) -> Result<(Registry, ProviderId), Error> {
    let id = provider.id().clone();
    let mut registry = Registry::default();
    registry.register(provider)?;
    Ok((registry, id))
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
