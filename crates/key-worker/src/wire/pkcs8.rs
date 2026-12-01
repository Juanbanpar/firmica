use super::{
    fields::{put, Decoder},
    frame::{frame, Frame},
};
use crate::MAX_PASSWORD_BYTES;
use crate::{
    Pkcs8Certificates, WorkerError, MAX_PKCS8_CHAIN_BYTES, MAX_PKCS8_KEY_BYTES,
    MAX_PKCS8_LEAF_BYTES,
};
use secrecy::ExposeSecretMut;

pub(crate) const IMPORT: u8 = 19;

pub(crate) fn request(
    key: &[u8],
    certificates: &Pkcs8Certificates,
    password: &str,
) -> Result<Frame, WorkerError> {
    if key.is_empty()
        || key.len() > MAX_PKCS8_KEY_BYTES
        || certificates.leaf.is_empty()
        || certificates.leaf.len() > MAX_PKCS8_LEAF_BYTES
        || certificates.additional.len() > MAX_PKCS8_CHAIN_BYTES
        || password.len() > MAX_PASSWORD_BYTES
        || password.contains('\0')
    {
        return Err(WorkerError::InvalidInput);
    }
    let mut request = frame(Vec::with_capacity(
        17 + key.len() + certificates.leaf.len() + certificates.additional.len() + password.len(),
    ));
    let payload = request.expose_secret_mut();
    payload.push(IMPORT);
    for bytes in [
        key,
        &certificates.leaf,
        &certificates.additional,
        password.as_bytes(),
    ] {
        put(payload, bytes)?;
    }
    Ok(request)
}

pub(crate) struct Import<'a> {
    pub key: &'a [u8],
    pub leaf: &'a [u8],
    pub additional: &'a [u8],
    pub password: &'a str,
}

pub(crate) fn decode(bytes: &[u8]) -> Result<Import<'_>, WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != IMPORT {
        return Err(WorkerError::Protocol);
    }
    let key = decoder.blob(MAX_PKCS8_KEY_BYTES)?;
    let leaf = decoder.blob(MAX_PKCS8_LEAF_BYTES)?;
    let additional = decoder.blob(MAX_PKCS8_CHAIN_BYTES)?;
    let password = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    if key.is_empty() || leaf.is_empty() || password.contains('\0') {
        return Err(WorkerError::Protocol);
    }
    Ok(Import {
        key,
        leaf,
        additional,
        password,
    })
}
