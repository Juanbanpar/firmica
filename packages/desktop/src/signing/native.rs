use super::{select_session_algorithm, DocumentInput, Error, Prepared};
use firmica_protocol::signing::CertificateStore;
use firmica_providers::{CertificateCandidate, Credentials, Registry, Selection};
use firmica_signing::{format::Format, SignatureAlgorithm};

mod discovery;
use discovery::registry;
pub use discovery::{discover_if_active, discover_if_active_with_can, ProviderLocation};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeSource {
    AllLocal,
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
    DniePcsc,
    Pkcs11,
}

impl NativeSource {
    pub const ALL: &'static [Self] = &[
        Self::AllLocal,
        #[cfg(windows)]
        Self::CurrentUser,
        #[cfg(windows)]
        Self::LocalMachine,
        #[cfg(target_os = "macos")]
        Self::Keychain,
        #[cfg(target_os = "linux")]
        Self::SharedNss,
        Self::Firefox,
        Self::DniePcsc,
        Self::Pkcs11,
    ];

    fn sources(&self) -> &[Self] {
        match self {
            Self::AllLocal => &[
                #[cfg(windows)]
                Self::CurrentUser,
                #[cfg(windows)]
                Self::LocalMachine,
                #[cfg(target_os = "macos")]
                Self::Keychain,
                #[cfg(target_os = "linux")]
                Self::SharedNss,
                Self::Firefox,
                Self::DniePcsc,
                Self::Pkcs11,
            ],
            #[cfg(windows)]
            Self::WindowsPersonal => &[Self::CurrentUser, Self::LocalMachine],
            Self::MozillaWithOs => &[
                Self::Firefox,
                #[cfg(windows)]
                Self::CurrentUser,
                #[cfg(target_os = "macos")]
                Self::Keychain,
                Self::DniePcsc,
                Self::Pkcs11,
            ],
            _ => std::slice::from_ref(self),
        }
    }

    fn aggregates(&self) -> bool {
        self.sources().len() > 1 || *self == Self::Pkcs11
    }

    /// Resolve the selected identity to one of the configured desktop providers.
    pub fn resolve(
        self,
        candidate: &CertificateCandidate,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Self, Registry), Error> {
        registry(self, cancelled)?.select(candidate)
    }

    /// Options refer only to application-owned local sources. No selectors come from the wire.
    pub fn for_browser(store: CertificateStore) -> &'static [Self] {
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
            CertificateStore::Dnie => &[Self::DniePcsc, Self::Pkcs11],
        }
    }
}

pub fn browser_allows_file(store: CertificateStore) -> bool {
    matches!(
        store,
        CertificateStore::Default
            | CertificateStore::Pkcs12
            | CertificateStore::Java
            | CertificateStore::JavaCaseExact
            | CertificateStore::Jceks
    )
}

impl Prepared {
    /// Open an explicitly selected identity from the resolved desktop provider.
    pub fn open_native(
        document: (String, Vec<u8>),
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        (algorithm, format): (Option<SignatureAlgorithm>, Format),
        registry: Registry,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let (name, bytes) = document;
        Self::open_native_batch(
            vec![DocumentInput {
                name,
                bytes,
                format,
                pdf_password: None,
            }],
            source,
            candidate,
            credentials,
            algorithm,
            registry,
            cancelled,
        )
    }

    /// Open an explicitly selected identity from the resolved desktop provider for a local batch.
    pub fn open_native_batch(
        documents: Vec<DocumentInput>,
        source: NativeSource,
        candidate: &CertificateCandidate,
        credentials: Credentials,
        algorithm: Option<SignatureAlgorithm>,
        mut registry: Registry,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        if !registry
            .provider_ids()
            .any(|id| id == candidate.reference().provider())
        {
            return Err(Error::Provider(firmica_providers::Error::StaleIdentity));
        }
        let session =
            registry.open_if_active(Selection::Candidate(candidate), credentials, cancelled)?;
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
        let mut prepared = Self::prepare_batch(documents, session, algorithm)?;
        prepared.native_source = Some(source);
        Ok(prepared)
    }

    pub fn native_source(&self) -> Option<NativeSource> {
        self.native_source
    }
}
