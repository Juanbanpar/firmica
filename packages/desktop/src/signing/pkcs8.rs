use super::{
    read_bounded, read_document, select_session_algorithm, DocumentInput, Error, Prepared,
};
use firmica_providers::{
    pkcs8::{
        Pkcs8Certificates, Pkcs8Provider, MAX_PKCS8_CHAIN_BYTES, MAX_PKCS8_KEY_BYTES,
        MAX_PKCS8_LEAF_BYTES,
    },
    Credentials, Registry, Selection,
};
use firmica_signing::format::Format;
use secrecy::{ExposeSecretMut, SecretString};
use std::path::{Path, PathBuf};

pub struct Pkcs8Paths {
    pub key: PathBuf,
    pub leaf: PathBuf,
    pub additional: Option<PathBuf>,
}

impl Prepared {
    pub fn open_pkcs8(
        executable: &Path,
        document: &Path,
        paths: Pkcs8Paths,
        password: SecretString,
        format: Format,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::open_pkcs8_document(
            executable,
            read_document(document)?,
            paths,
            password,
            format,
            cancelled,
        )
    }

    /// Open an encrypted key for a document snapshot already read from the selected file.
    pub fn open_pkcs8_document(
        executable: &Path,
        (name, document): (String, Vec<u8>),
        paths: Pkcs8Paths,
        password: SecretString,
        format: Format,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
        Self::open_pkcs8_documents(
            executable,
            vec![DocumentInput {
                name,
                bytes: document,
                format,
                pdf_password: None,
            }],
            paths,
            password,
            cancelled,
        )
    }

    /// Open an encrypted key for one or more frozen document snapshots.
    pub fn open_pkcs8_documents(
        executable: &Path,
        documents: Vec<DocumentInput>,
        paths: Pkcs8Paths,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, Error> {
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
        let cfg = crate::signing_config::load().unwrap_or_default();
        let agility = cfg.crypto_agility_policy();
        let algorithm = match select_session_algorithm(&session, None, &agility, false) {
            Ok(selected) => selected,
            Err(error) => {
                session.close().map_err(Error::Provider)?;
                return Err(error);
            }
        };
        Self::prepare_batch(documents, session, algorithm)
    }
}
