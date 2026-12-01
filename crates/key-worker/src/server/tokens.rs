use super::{signing_requests, SigningEnd};
use crate::{
    backends::{nss::native, pkcs11 as token},
    wire::{encode_identity, nss, pkcs11, write_frame},
    WorkerError,
};
use firmica_signing::SigningKey;
use secrecy::ExposeSecret;
use std::io::{Read, Write};

pub(super) fn discover_pkcs11(bytes: &[u8], output: &mut impl Write) -> Result<(), WorkerError> {
    let (module, fingerprint) = pkcs11::decode_request(bytes)?;
    let outcome = token::verify_module(module, fingerprint)
        .and_then(|_verified_file| token::discover(module, pkcs11::MAX_TOKENS, pkcs11::MAX_OBJECTS))
        .and_then(|tokens| pkcs11::encode_reply(&tokens));
    match outcome {
        Ok(reply) => write_frame(output, reply.expose_secret()),
        Err(error) => write_frame(output, &pkcs11::error_reply(error)),
    }
}

pub(super) fn open_pkcs11(
    request: pkcs11::OpenRequest,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), WorkerError> {
    let outcome =
        token::verify_module(&request.module, request.fingerprint).and_then(|_verified_file| {
            token::signing::with_key(
                &request.module,
                &request.locator,
                request.user,
                request.context,
                |mut key| {
                    write_frame(
                        output,
                        encode_identity(key.identity(), key.capabilities())?.expose_secret(),
                    )?;
                    signing_requests(&mut key, input, output)
                },
            )
        });
    end_session(outcome, output)
}

pub(super) fn discover_nss(bytes: &[u8], output: &mut impl Write) -> Result<(), WorkerError> {
    let database = nss::decode_discovery(bytes)?;
    let outcome =
        native::with_db(database, |db| db.discover(nss::MAX_ENTRIES)).and_then(nss::encode_reply);
    match outcome {
        Ok(reply) => write_frame(output, &reply),
        Err(error) => write_frame(output, &pkcs11::error_reply(error)),
    }
}

pub(super) fn open_nss(
    request: nss::OpenRequest,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), WorkerError> {
    let outcome = native::with_db(&request.path, |db| {
        let mut key = db.open(&request.locator, request.password)?;
        write_frame(
            output,
            encode_identity(key.identity(), key.capabilities())?.expose_secret(),
        )?;
        signing_requests(&mut key, input, output)
    });
    end_session(outcome, output)
}

fn end_session(
    outcome: Result<SigningEnd, WorkerError>,
    output: &mut impl Write,
) -> Result<(), WorkerError> {
    match outcome {
        Ok(end) => end.reply(output),
        Err(error) => write_frame(output, &pkcs11::error_reply(error)),
    }
}
