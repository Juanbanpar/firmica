use super::{packaged_worker, read_bounded, read_document, Error, Prepared};
use firmica_providers::{
    pkcs8::{
        Pkcs8Certificates, Pkcs8Provider, MAX_PKCS8_CHAIN_BYTES, MAX_PKCS8_KEY_BYTES,
        MAX_PKCS8_LEAF_BYTES,
    },
    Credentials, Registry, Selection,
};
use firmica_signing::{format::Format, SigningKey};
use secrecy::{ExposeSecretMut, SecretString};
use std::path::{Path, PathBuf};

pub(crate) struct Pkcs8Paths {
    pub key: PathBuf,
    pub leaf: PathBuf,
    pub additional: Option<PathBuf>,
}

impl Prepared {
    pub(crate) fn open_pkcs8(
        document: &Path,
        paths: Pkcs8Paths,
        password: SecretString,
        format: Format,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::open_pkcs8_from(
            &packaged_worker()?,
            document,
            paths,
            password,
            format,
            cancelled,
        )
    }

    pub(super) fn open_pkcs8_from(
        executable: &Path,
        document: &Path,
        paths: Pkcs8Paths,
        password: SecretString,
        format: Format,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        let (name, document) = read_document(document)?;
        let key = read_bounded(&paths.key, MAX_PKCS8_KEY_BYTES)?;
        let mut leaf = read_bounded(&paths.leaf, MAX_PKCS8_LEAF_BYTES)?;
        let additional = paths
            .additional
            .as_deref()
            .map(|path| read_bounded(path, MAX_PKCS8_CHAIN_BYTES))
            .transpose()?
            .map_or_else(Vec::new, |mut bytes| {
                std::mem::take(bytes.expose_secret_mut())
            });
        let provider = Pkcs8Provider::new(
            executable.to_owned(),
            key,
            Pkcs8Certificates {
                leaf: std::mem::take(leaf.expose_secret_mut()),
                additional,
            },
        )?;
        let reference = provider.reference().clone();
        let mut registry = Registry::default();
        registry.register(provider)?;
        let session = registry.open_if_active(
            Selection::Import(&reference),
            Credentials::Password(password),
            cancelled,
        )?;
        let algorithm = session.capabilities()[0].algorithm;
        Self::prepare(name, document, session, algorithm, format)
    }
}
