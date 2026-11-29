use super::{
    algorithm_code, decode_algorithm, decode_import_error, frame, identity_response, import_error,
    put, read_frame, signing_requests, write_frame, Decoder, Frame, CLOSE, CLOSED, IMPORT_ERROR,
    MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_PASSWORD_BYTES, MAX_REPLY_BYTES,
    MAX_REQUEST_BYTES,
};
use crate::{
    java::{store::Store, MAX_ALIAS_BYTES, MAX_ENTRIES},
    JavaCertificate, JavaFormat, WorkerError, MAX_JAVA_STORE_BYTES,
};
use firmica_signing::CertificateIdentity;
use secrecy::{ExposeSecret, ExposeSecretMut, SecretBox, SecretString};
use std::io::{Read, Write};

pub(super) const LOAD: u8 = 16;
pub(super) const LOADED: u8 = 17;
pub(super) const UNLOCK: u8 = 18;

pub(crate) fn load(container: &[u8], password: &str) -> Result<Frame, WorkerError> {
    if container.is_empty()
        || container.len() > MAX_JAVA_STORE_BYTES
        || password.len() > MAX_PASSWORD_BYTES
    {
        return Err(WorkerError::InvalidInput);
    }
    let mut request = frame(Vec::with_capacity(9 + container.len() + password.len()));
    let payload = request.expose_secret_mut();
    payload.push(LOAD);
    put(payload, container)?;
    put(payload, password.as_bytes())?;
    Ok(request)
}

pub(super) fn decode_load(bytes: &[u8]) -> Result<(&[u8], &str), WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != LOAD {
        return Err(WorkerError::Protocol);
    }
    let container = decoder.blob(MAX_JAVA_STORE_BYTES)?;
    if container.is_empty() {
        return Err(WorkerError::Protocol);
    }
    let password = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    Ok((container, password))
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

fn certificates(store: &Store<'_>) -> Result<Frame, WorkerError> {
    let mut reply = vec![
        LOADED,
        match store.format {
            JavaFormat::Jks => 1,
            JavaFormat::Jceks => 2,
        },
        0,
    ];
    for entry in store.certificates() {
        reply.push(entry.index);
        reply.push(entry.algorithm.map_or(0, algorithm_code));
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
) -> Result<(JavaFormat, Vec<JavaCertificate>), WorkerError> {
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
        1 => JavaFormat::Jks,
        2 => JavaFormat::Jceks,
        _ => return Err(WorkerError::Protocol),
    };
    let count = usize::from(decoder.byte()?);
    if count > MAX_ENTRIES {
        return Err(WorkerError::Protocol);
    }
    let mut entries: Vec<JavaCertificate> = Vec::with_capacity(count);
    for _ in 0..count {
        let index = decoder.byte()?;
        let algorithm = match decoder.byte()? {
            0 => None,
            code => Some(decode_algorithm(code)?),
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
            || entries
                .iter()
                .any(|entry| entry.index == index || entry.alias == alias)
        {
            return Err(WorkerError::Protocol);
        }
        entries.push(JavaCertificate {
            index,
            alias: alias.into(),
            identity: CertificateIdentity {
                certificate_der: chain.remove(0),
                additional_certificates: chain,
            },
            algorithm,
        });
    }
    decoder.end()?;
    Ok((format, entries))
}

pub(super) fn serve(
    opening: Frame,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), WorkerError> {
    let (container, password) = decode_load(opening.expose_secret())?;
    let container = SecretBox::new(Box::new(container.to_vec()));
    let password = SecretString::from(password);
    drop(opening);
    let protected = Store::parse(container.expose_secret(), &password);
    drop(password);
    let key = match protected {
        Ok(store) => {
            match certificates(&store) {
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
            store.open(index, &SecretString::from(password))
        }
        Err(error) => Err(error),
    };
    drop(container);
    let mut key = match key {
        Ok(key) => key,
        Err(error) => return write_frame(output, &[IMPORT_ERROR, import_error(error)]),
    };
    write_frame(output, identity_response(&key)?.expose_secret())?;
    let result = signing_requests(&mut key, input, output)?;
    drop(key);
    result.reply(output)
}
