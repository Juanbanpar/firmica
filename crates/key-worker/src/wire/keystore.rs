use super::{
    algorithm_code, decode_algorithm, decode_import_error, frame, import_error, put, read_frame,
    serve_import, write_frame, Decoder, Frame, CLOSE, CLOSED, IMPORT_ERROR, MAX_CERTIFICATES,
    MAX_CERTIFICATE_BYTES, MAX_PASSWORD_BYTES, MAX_PKCS12_BYTES, MAX_REPLY_BYTES,
    MAX_REQUEST_BYTES,
};
use crate::{
    java::store::Store as JavaSnapshot,
    keystore::{MAX_ALIAS_BYTES, MAX_ENTRIES},
    pkcs12_bags::Snapshot,
    JavaFormat, KeyStoreEntry, KeyStoreFormat, WorkerError, MAX_JAVA_STORE_BYTES,
};
use firmica_certificates::{CertificateError, SoftwareKey};
use firmica_signing::CertificateIdentity;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use std::io::{Read, Write};

pub(super) const LOAD: u8 = 16;
pub(super) const LOAD_PFX: u8 = 20;
pub(super) const LOADED: u8 = 17;
pub(super) const UNLOCK: u8 = 18;

pub(crate) fn load(
    format: KeyStoreFormat,
    container: &[u8],
    password: &str,
) -> Result<Frame, WorkerError> {
    let (opcode, maximum) = match format {
        KeyStoreFormat::Pkcs12 => (LOAD_PFX, MAX_PKCS12_BYTES),
        KeyStoreFormat::Java(_) => (LOAD, MAX_JAVA_STORE_BYTES),
    };
    if container.is_empty()
        || container.len() > maximum
        || password.len() > MAX_PASSWORD_BYTES
        || (opcode == LOAD_PFX && password.contains('\0'))
    {
        return Err(WorkerError::InvalidInput);
    }
    let mut request = frame(Vec::with_capacity(9 + container.len() + password.len()));
    let payload = request.expose_secret_mut();
    payload.push(opcode);
    put(payload, container)?;
    put(payload, password.as_bytes())?;
    Ok(request)
}

pub(super) fn decode_load(bytes: &[u8]) -> Result<(bool, &[u8], &str), WorkerError> {
    let mut decoder = Decoder(bytes);
    let (pkcs12, maximum) = match decoder.byte()? {
        LOAD => (false, MAX_JAVA_STORE_BYTES),
        LOAD_PFX => (true, MAX_PKCS12_BYTES),
        _ => return Err(WorkerError::Protocol),
    };
    let container = decoder.blob(maximum)?;
    if container.is_empty() {
        return Err(WorkerError::Protocol);
    }
    let password = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    if pkcs12 && password.contains('\0') {
        return Err(WorkerError::Protocol);
    }
    Ok((pkcs12, container, password))
}

pub(crate) fn unlock(index: u8, password: &str) -> Result<Frame, WorkerError> {
    if usize::from(index) >= MAX_ENTRIES || password.len() > MAX_PASSWORD_BYTES {
        return Err(WorkerError::InvalidInput);
    }
    let mut request = frame(Vec::with_capacity(6 + password.len()));
    let payload = request.expose_secret_mut();
    payload.extend([UNLOCK, index]);
    put(payload, password.as_bytes())?;
    Ok(request)
}

pub(super) fn decode_unlock(bytes: &[u8]) -> Result<(u8, &str), WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != UNLOCK {
        return Err(WorkerError::Protocol);
    }
    let index = decoder.byte()?;
    if usize::from(index) >= MAX_ENTRIES {
        return Err(WorkerError::Protocol);
    }
    let password = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    Ok((index, password))
}

fn certificates(
    format: KeyStoreFormat,
    entries: impl Iterator<Item = KeyStoreEntry>,
) -> Result<Frame, WorkerError> {
    let mut reply = vec![
        LOADED,
        match format {
            KeyStoreFormat::Java(JavaFormat::Jks) => 1,
            KeyStoreFormat::Java(JavaFormat::Jceks) => 2,
            KeyStoreFormat::Pkcs12 => 3,
        },
        0,
    ];
    for entry in entries {
        reply.push(entry.index);
        reply.push(entry.algorithm.map_or(0, algorithm_code));
        reply.push(u8::from(entry.needs_password));
        put(&mut reply, entry.alias.as_bytes())?;
        let identity = &entry.identity;
        reply.push((1 + identity.additional_certificates.len()) as u8);
        for cert in
            std::iter::once(&identity.certificate_der).chain(&identity.additional_certificates)
        {
            put(&mut reply, cert)?;
        }
        reply[2] += 1;
        if reply.len() > MAX_REPLY_BYTES {
            return Err(WorkerError::Import(
                firmica_certificates::CertificateError::InvalidContainer,
            ));
        }
    }
    Ok(frame(reply))
}

pub(crate) fn decode_certificates(
    bytes: &[u8],
) -> Result<(KeyStoreFormat, Vec<KeyStoreEntry>), WorkerError> {
    let mut decoder = Decoder(bytes);
    match decoder.byte()? {
        IMPORT_ERROR => {
            let error = decode_import_error(decoder.byte()?)?;
            decoder.end()?;
            return Err(error.into());
        }
        LOADED => (),
        _ => return Err(WorkerError::Protocol),
    }
    let format = match decoder.byte()? {
        1 => KeyStoreFormat::Java(JavaFormat::Jks),
        2 => KeyStoreFormat::Java(JavaFormat::Jceks),
        3 => KeyStoreFormat::Pkcs12,
        _ => return Err(WorkerError::Protocol),
    };
    let count = usize::from(decoder.byte()?);
    if count > MAX_ENTRIES {
        return Err(WorkerError::Protocol);
    }
    let mut entries: Vec<KeyStoreEntry> = Vec::with_capacity(count);
    for _ in 0..count {
        let index = decoder.byte()?;
        let algorithm = match decoder.byte()? {
            0 => None,
            code => Some(decode_algorithm(code)?),
        };
        let needs_password = match decoder.byte()? {
            0 => false,
            1 if algorithm.is_some() => true,
            _ => return Err(WorkerError::Protocol),
        };
        let alias = std::str::from_utf8(decoder.blob(MAX_ALIAS_BYTES)?)
            .map_err(|_| WorkerError::Protocol)?;
        let count = usize::from(decoder.byte()?);
        if !(1..=MAX_CERTIFICATES).contains(&count) {
            return Err(WorkerError::Protocol);
        }
        let mut chain = Vec::with_capacity(count);
        for _ in 0..count {
            let certificate = decoder.blob(MAX_CERTIFICATE_BYTES)?;
            if certificate.is_empty() {
                return Err(WorkerError::Protocol);
            }
            chain.push(certificate.to_vec());
        }
        if usize::from(index) >= MAX_ENTRIES
            || alias.is_empty()
            || alias.chars().any(char::is_control)
            || entries.iter().any(|entry| {
                entry.index == index || (format != KeyStoreFormat::Pkcs12 && entry.alias == alias)
            })
        {
            return Err(WorkerError::Protocol);
        }
        entries.push(KeyStoreEntry {
            index,
            alias: alias.into(),
            identity: CertificateIdentity {
                certificate_der: chain.remove(0),
                additional_certificates: chain,
            },
            algorithm,
            needs_password,
        });
    }
    decoder.end()?;
    Ok((format, entries))
}

enum Loaded<'a> {
    Pkcs12(Snapshot),
    Java(JavaSnapshot<'a>),
}

impl Loaded<'_> {
    fn metadata(&self) -> Result<Frame, WorkerError> {
        match self {
            Self::Pkcs12(store) => {
                certificates(KeyStoreFormat::Pkcs12, store.certificates().cloned())
            }
            Self::Java(store) => {
                certificates(KeyStoreFormat::Java(store.format), store.certificates())
            }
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
    let (pkcs12, container, password) = decode_load(opening.expose_secret())?;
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
                    return write_frame(output, &[IMPORT_ERROR, import_error(error)])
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
            let (index, password) = decode_unlock(reply.expose_secret())?;
            store.open(index, password)
        }
        Err(error) => Err(error),
    };
    drop(container);
    serve_import(key.map_err(WorkerError::Import), input, output)
}
