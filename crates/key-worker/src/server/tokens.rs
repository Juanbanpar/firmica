use super::{signing_requests, SigningEnd};
#[cfg(feature = "nss")]
use crate::backends::nss::native;
#[cfg(feature = "dnie")]
use crate::backends::pcsc_dnie as pcsc_backend;
#[cfg(feature = "pkcs11")]
use crate::backends::pkcs11 as token;
#[cfg(feature = "nss")]
use crate::wire::nss;
#[cfg(feature = "dnie")]
use crate::wire::pcsc_dnie as pcsc_wire;
use crate::{
    wire::{encode_identity, pkcs11, write_frame},
    WorkerError,
};
#[cfg(feature = "dnie")]
use crate::{
    PcscCardProtocol, PcscDiscoveredCard, PcscDiscoveredCertificate, PcscDiscoveryResult,
    PcscPacePrompt,
};
use firmica_signing::SigningKey;
use secrecy::ExposeSecret;
use std::io::{Read, Write};

#[cfg(feature = "pkcs11")]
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

#[cfg(feature = "pkcs11")]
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

#[cfg(feature = "nss")]
pub(super) fn discover_nss(bytes: &[u8], output: &mut impl Write) -> Result<(), WorkerError> {
    let database = nss::decode_discovery(bytes)?;
    let outcome =
        native::with_db(database, |db| db.discover(nss::MAX_ENTRIES)).and_then(nss::encode_reply);
    match outcome {
        Ok(reply) => write_frame(output, &reply),
        Err(error) => write_frame(output, &pkcs11::error_reply(error)),
    }
}

#[cfg(feature = "nss")]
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

#[cfg(feature = "dnie")]
pub(super) fn discover_pcsc_dnie(bytes: &[u8], output: &mut impl Write) -> Result<(), WorkerError> {
    let can = pcsc_wire::decode_discovery_request(bytes)?;
    let outcome = pcsc_backend::discover(can.as_ref()).and_then(|res| {
        let converted = PcscDiscoveryResult {
            cards: res
                .cards
                .into_iter()
                .map(|card| PcscDiscoveredCard {
                    reader_name: card.reader_name,
                    protocol: match card.protocol {
                        pcsc_backend::CardProtocol::DnieCwa14890 => PcscCardProtocol::DnieCwa14890,
                        pcsc_backend::CardProtocol::DnieNfcPace => PcscCardProtocol::DnieNfcPace,
                        pcsc_backend::CardProtocol::Iso7816Pkcs15 => {
                            PcscCardProtocol::Iso7816Pkcs15
                        }
                        pcsc_backend::CardProtocol::FnmtCeres430 => PcscCardProtocol::FnmtCeres430,
                    },
                    pin_retries_left: card.pin_retries_left,
                    certificates: card
                        .certificates
                        .into_iter()
                        .map(|cert| PcscDiscoveredCertificate {
                            label: cert.label,
                            key_ref: cert.key_ref,
                            requires_consent: cert.requires_consent,
                            der: cert.der,
                        })
                        .collect(),
                })
                .collect(),
            pace_prompts: res
                .pace_prompts
                .into_iter()
                .map(|p| PcscPacePrompt {
                    reader_name: p.reader_name,
                    parameter_id: p.parameter_id,
                })
                .collect(),
        };
        pcsc_wire::encode_reply(&converted)
    });
    match outcome {
        Ok(reply) => write_frame(output, reply.expose_secret()),
        Err(error) => write_frame(output, &pkcs11::error_reply(error)),
    }
}

#[cfg(feature = "dnie")]
pub(super) fn open_pcsc_dnie(
    request: pcsc_wire::OpenRequest,
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(), WorkerError> {
    let outcome = pcsc_backend::open_signing_key(
        &request.reader_name,
        &request.cert_sha256,
        request.key_ref,
        request.pin,
        request.can,
    )
    .and_then(|mut key| {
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
