use super::{
    fields::{put, Decoder},
    frame::{frame, Frame, MAX_REPLY_BYTES},
    pkcs11,
    signing::{algorithm_code, decode_algorithm},
};
use crate::{NssCertificate, WorkerError, MAX_CERTIFICATE_BYTES, MAX_PASSWORD_BYTES};
use secrecy::{ExposeSecretMut, SecretString};
use std::path::{Path, PathBuf};

pub(crate) const DISCOVER: u8 = 13;
pub(crate) const OPEN: u8 = 14;
pub(crate) const DISCOVERED: u8 = 15;
pub(crate) const MAX_ENTRIES: usize = 128;

pub(crate) fn discovery(database: &Path) -> Result<Frame, WorkerError> {
    let mut bytes = vec![DISCOVER];
    put(&mut bytes, pkcs11::module_text(database)?.as_bytes())?;
    Ok(frame(bytes))
}

pub(crate) fn decode_discovery(bytes: &[u8]) -> Result<&Path, WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != DISCOVER {
        return Err(WorkerError::Protocol);
    }
    let path = pkcs11::decode_module(&mut decoder)?;
    decoder.end()?;
    Ok(path)
}

pub(crate) fn open(
    database: &Path,
    locator: &[u8; 48],
    password: &str,
) -> Result<Frame, WorkerError> {
    if password.len() > MAX_PASSWORD_BYTES || password.contains('\0') {
        return Err(WorkerError::InvalidInput);
    }
    let path = pkcs11::module_text(database)?;
    let mut bytes = frame(Vec::with_capacity(
        13 + path.len() + locator.len() + password.len(),
    ));
    let payload = bytes.expose_secret_mut();
    payload.push(OPEN);
    put(payload, path.as_bytes())?;
    put(payload, locator)?;
    put(payload, password.as_bytes())?;
    Ok(bytes)
}

pub(crate) struct OpenRequest {
    pub(crate) path: PathBuf,
    pub(crate) locator: [u8; 48],
    pub(crate) password: SecretString,
}

pub(crate) fn decode_open(bytes: &[u8]) -> Result<OpenRequest, WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != OPEN {
        return Err(WorkerError::Protocol);
    }
    let path = pkcs11::decode_module(&mut decoder)?.to_owned();
    let locator = locator(&mut decoder)?;
    let password = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    if password.contains('\0') {
        return Err(WorkerError::Protocol);
    }
    Ok(OpenRequest {
        path,
        locator,
        password: SecretString::from(password),
    })
}

fn locator(decoder: &mut Decoder<'_>) -> Result<[u8; 48], WorkerError> {
    decoder
        .blob(48)?
        .try_into()
        .map_err(|_| WorkerError::Protocol)
}

pub(crate) fn encode_reply(certificates: Vec<NssCertificate>) -> Result<Vec<u8>, WorkerError> {
    let mut bytes = vec![DISCOVERED, certificates.len() as u8];
    for certificate in certificates {
        bytes.push(if certificate.locked {
            2
        } else {
            u8::from(certificate.has_key)
        });
        bytes.push(algorithm_code(certificate.algorithm));
        put(&mut bytes, &certificate.locator)?;
        put(&mut bytes, &certificate.der)?;
        if bytes.len() > MAX_REPLY_BYTES {
            return Err(WorkerError::Protocol);
        }
    }
    Ok(bytes)
}

pub(crate) fn decode_reply(bytes: &[u8]) -> Result<Vec<NssCertificate>, WorkerError> {
    let mut decoder = Decoder(bytes);
    match decoder.byte()? {
        pkcs11::DISCOVERY_ERROR => {
            return Err(pkcs11::decode_error(bytes).unwrap_or(WorkerError::Protocol))
        }
        DISCOVERED => (),
        _ => return Err(WorkerError::Protocol),
    }
    let count = usize::from(decoder.byte()?);
    if count > MAX_ENTRIES {
        return Err(WorkerError::Protocol);
    }
    let mut certificates = Vec::with_capacity(count);
    for _ in 0..count {
        let availability = decoder.byte()?;
        let algorithm = decode_algorithm(decoder.byte()?)?;
        let locator = locator(&mut decoder)?;
        let der = decoder.blob(MAX_CERTIFICATE_BYTES)?;
        if der.is_empty() || availability > 2 {
            return Err(WorkerError::Protocol);
        }
        certificates.push(NssCertificate {
            locator,
            der: der.to_vec(),
            algorithm,
            locked: availability == 2,
            has_key: availability == 1,
        });
    }
    decoder.end()?;
    Ok(certificates)
}
