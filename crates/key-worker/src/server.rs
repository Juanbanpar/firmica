#[cfg(feature = "keystore")]
mod keystore;
#[cfg(any(feature = "pkcs11", feature = "nss", feature = "dnie"))]
mod tokens;

#[cfg(feature = "keystore")]
use crate::wire::encode_identity;
#[cfg(feature = "nss")]
use crate::wire::nss;
#[cfg(feature = "dnie")]
use crate::wire::pcsc_dnie as pcsc_wire;
#[cfg(feature = "pkcs11")]
use crate::wire::pkcs11;
#[cfg(feature = "keystore")]
use crate::wire::{encode_import_error, keystore as keystore_wire, pkcs8};
use crate::{
    wire::{
        decode_sign_request, encode_signature, read_frame, write_frame, CLOSE, CLOSED, HELLO,
        MAX_REQUEST_BYTES, SIGN, SIGNING_ERROR,
    },
    WorkerError,
};
use firmica_signing::SigningKey;
use secrecy::ExposeSecret;
use std::io::{Read, Write};

pub(crate) fn serve() -> Result<(), WorkerError> {
    crate::process::install_controls()?;
    let mut input = std::io::stdin().lock();
    let mut output = std::io::stdout().lock();
    write_frame(&mut output, HELLO)?;
    let opening = read_frame(&mut input, MAX_REQUEST_BYTES)?.ok_or(WorkerError::Protocol)?;
    let bytes = opening.expose_secret();
    match bytes.first().copied() {
        #[cfg(feature = "keystore")]
        Some(keystore_wire::LOAD | keystore_wire::LOAD_PFX) => {
            return keystore::serve(opening, &mut input, &mut output);
        }
        #[cfg(feature = "nss")]
        Some(nss::DISCOVER) => return tokens::discover_nss(bytes, &mut output),
        #[cfg(feature = "nss")]
        Some(nss::OPEN) => {
            let request = nss::decode_open(bytes)?;
            drop(opening);
            return tokens::open_nss(request, &mut input, &mut output);
        }
        #[cfg(feature = "pkcs11")]
        Some(pkcs11::DISCOVER) => return tokens::discover_pkcs11(bytes, &mut output),
        #[cfg(feature = "pkcs11")]
        Some(pkcs11::OPEN) => {
            let request = pkcs11::decode_open(bytes)?;
            drop(opening);
            return tokens::open_pkcs11(request, &mut input, &mut output);
        }
        #[cfg(feature = "dnie")]
        Some(pcsc_wire::DISCOVER) => return tokens::discover_pcsc_dnie(bytes, &mut output),
        #[cfg(feature = "dnie")]
        Some(pcsc_wire::OPEN) => {
            let request = pcsc_wire::decode_open(bytes)?;
            drop(opening);
            return tokens::open_pcsc_dnie(request, &mut input, &mut output);
        }
        #[cfg(feature = "keystore")]
        Some(pkcs8::IMPORT) => {
            let request = pkcs8::decode(bytes)?;
            let imported = crate::backends::pkcs8::import(
                request.key,
                request.leaf,
                request.additional,
                request.password,
            )
            .map_err(WorkerError::Import);
            drop(opening);
            return serve_import(imported, &mut input, &mut output);
        }
        _ => {}
    }
    // The retired single-identity PKCS#12 opcode (1) remains unassigned.
    Err(WorkerError::Protocol)
}

#[cfg(feature = "keystore")]
fn serve_import(
    imported: Result<impl SigningKey, WorkerError>,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), WorkerError> {
    let mut key = match imported {
        Ok(key) => key,
        Err(WorkerError::Import(error)) => {
            write_frame(output, &encode_import_error(error))?;
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    write_frame(
        output,
        encode_identity(key.identity(), key.capabilities())?.expose_secret(),
    )?;
    let end = signing_requests(&mut key, input, output)?;
    drop(key);
    end.reply(output)
}

#[cfg(any(
    feature = "keystore",
    feature = "pkcs11",
    feature = "nss",
    feature = "dnie"
))]
enum SigningEnd {
    Closed,
    Failed,
    Abandoned,
}

#[cfg(any(
    feature = "keystore",
    feature = "pkcs11",
    feature = "nss",
    feature = "dnie"
))]
impl SigningEnd {
    fn reply(self, output: &mut impl Write) -> Result<(), WorkerError> {
        match self {
            Self::Closed => write_frame(output, &[CLOSED]),
            Self::Failed => write_frame(output, &[SIGNING_ERROR]),
            Self::Abandoned => Ok(()),
        }
    }
}

#[cfg(any(
    feature = "keystore",
    feature = "pkcs11",
    feature = "nss",
    feature = "dnie"
))]
fn signing_requests(
    key: &mut impl SigningKey,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<SigningEnd, WorkerError> {
    let mut remaining_signs = crate::limits::MAX_SESSION_SIGNS;
    while let Some(bytes) = read_frame(input, MAX_REQUEST_BYTES)? {
        let payload = bytes.expose_secret();
        match payload.as_slice() {
            [CLOSE] => return Ok(SigningEnd::Closed),
            [SIGN, ..] => {
                if remaining_signs == 0 {
                    return Ok(SigningEnd::Failed);
                }
                remaining_signs -= 1;
                let (algorithm, input) = decode_sign_request(payload)?;
                match key.sign(algorithm, input) {
                    Ok(signature) => {
                        write_frame(output, encode_signature(&signature)?.expose_secret())?
                    }
                    Err(_) => return Ok(SigningEnd::Failed),
                }
            }
            _ => return Err(WorkerError::Protocol),
        }
    }
    Ok(SigningEnd::Abandoned)
}
