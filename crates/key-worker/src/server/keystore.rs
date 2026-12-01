use super::serve_import;
use crate::{
    backends::{java::store::Store as JavaSnapshot, pkcs12_bags::Snapshot},
    wire::{self, read_frame, write_frame, Frame, CLOSE, CLOSED, MAX_REQUEST_BYTES},
    KeyStoreFormat, WorkerError,
};
use firmica_certificates::{CertificateError, SoftwareKey};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::io::{Read, Write};

enum Loaded<'a> {
    Pkcs12(Snapshot),
    Java(JavaSnapshot<'a>),
}

impl Loaded<'_> {
    fn metadata(&self) -> Result<Frame, WorkerError> {
        match self {
            Self::Pkcs12(store) => wire::keystore::encode_certificates(
                KeyStoreFormat::Pkcs12,
                store.certificates().cloned(),
            ),
            Self::Java(store) => wire::keystore::encode_certificates(
                KeyStoreFormat::Java(store.format),
                store.certificates(),
            ),
        }
    }

    fn open(self, index: u8, password: &str) -> Result<SoftwareKey, CertificateError> {
        match self {
            Self::Pkcs12(store) => {
                if password.contains('\0') {
                    return Err(CertificateError::InvalidPassword);
                }
                store.open(index, password)
            }
            Self::Java(store) => store.open(index, &SecretString::from(password)),
        }
    }
}

pub(super) fn serve(
    opening: Frame,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), WorkerError> {
    let (pkcs12, container, password) = wire::keystore::decode_load(opening.expose_secret())?;
    let container = SecretBox::new(Box::new(container.to_vec()));
    let password = SecretString::from(password);
    drop(opening);
    let loaded = if pkcs12 {
        Snapshot::parse(container.expose_secret(), password.expose_secret()).map(Loaded::Pkcs12)
    } else {
        JavaSnapshot::parse(container.expose_secret(), &password).map(Loaded::Java)
    };
    drop(password);
    let key = match loaded {
        Ok(store) => {
            match store.metadata() {
                Ok(reply) => write_frame(output, reply.expose_secret())?,
                Err(WorkerError::Import(error)) => {
                    return write_frame(output, &wire::encode_import_error(error))
                }
                Err(error) => return Err(error),
            }
            let Some(reply) = read_frame(input, MAX_REQUEST_BYTES)? else {
                return Ok(());
            };
            if reply.expose_secret().as_slice() == [CLOSE] {
                drop(store);
                drop(container);
                return write_frame(output, &[CLOSED]);
            }
            let (index, password) = wire::keystore::decode_unlock(reply.expose_secret())?;
            store.open(index, password)
        }
        Err(error) => Err(error),
    };
    drop(container);
    serve_import(key.map_err(WorkerError::Import), input, output)
}
