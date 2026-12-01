use super::{
    fields::{put, Decoder},
    frame::{frame, Frame, MAX_REPLY_BYTES},
    signing::{
        algorithm_code, decode_algorithm, decode_certificate_identity, decode_import_error,
        IMPORT_ERROR,
    },
};
use crate::{
    keystore::{MAX_ALIAS_BYTES, MAX_ENTRIES},
    JavaFormat, KeyStoreEntry, KeyStoreFormat, WorkerError, MAX_JAVA_STORE_BYTES,
    MAX_PASSWORD_BYTES, MAX_PKCS12_BYTES,
};
use secrecy::ExposeSecretMut;

pub(crate) const LOAD: u8 = 16;
pub(crate) const LOAD_PFX: u8 = 20;
pub(crate) const LOADED: u8 = 17;
pub(crate) const UNLOCK: u8 = 18;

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

pub(crate) fn decode_load(bytes: &[u8]) -> Result<(bool, &[u8], &str), WorkerError> {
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

pub(crate) fn decode_unlock(bytes: &[u8]) -> Result<(u8, &str), WorkerError> {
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

pub(crate) fn encode_certificates(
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
        let identity = decode_certificate_identity(&mut decoder)?;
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
            identity,
            algorithm,
            needs_password,
        });
    }
    decoder.end()?;
    Ok((format, entries))
}
