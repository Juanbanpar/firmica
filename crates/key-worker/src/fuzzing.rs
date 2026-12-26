//! In-memory parser entry points for the repository fuzz targets.

use crate::{
    wire::{
        accepts_signature, decode_identity, decode_sign_request, keystore, nss, pcsc_dnie, pkcs11,
        pkcs8, read_frame, CLOSE, CLOSED, HELLO, IDENTITY, IMPORT_ERROR, SIGN, SIGNATURE,
        SIGNING_ERROR,
    },
    WorkerError,
};
use secrecy::ExposeSecret;

/// Parses a Java keystore body using a synthetic integrity trailer.
pub fn java_keystore(bytes: &[u8]) -> bool {
    crate::backends::java::store::accepts_body(bytes)
}

/// Parses PKCS#12 SafeBags and associates identities without performing KDFs.
pub fn pkcs12_safes(bytes: &[u8]) -> bool {
    crate::backends::pkcs12_bags::accepts_safes(bytes)
}

/// Checks the encrypted PKCS#8 envelope and protection parameters without decrypting.
pub fn encrypted_pkcs8(bytes: &[u8]) -> bool {
    crate::backends::pkcs8::accepts_encrypted(bytes)
}

/// Checks exactly one framed IPC record using the worker decoders without opening keys or
/// spawning a worker.
///
/// Frames larger than 64 KiB are rejected so fuzz inputs stay bounded; production uses the
/// larger request limit in `read_frame`.
pub fn accepts_frame(mut input: &[u8]) -> bool {
    const MAX_FUZZ_FRAME_BYTES: usize = 64 * 1024;
    if input.len() > MAX_FUZZ_FRAME_BYTES {
        return false;
    }
    let Ok(Some(frame)) = read_frame(&mut input, MAX_FUZZ_FRAME_BYTES) else {
        return false;
    };
    if !input.is_empty() {
        return false;
    }
    let payload = frame.expose_secret();
    match payload.first().copied() {
        Some(SIGN) => decode_sign_request(payload).is_ok(),
        Some(CLOSE | CLOSED | SIGNING_ERROR) => payload.len() == 1,
        Some(IDENTITY | IMPORT_ERROR) => matches!(
            decode_identity(payload),
            Ok(_) | Err(WorkerError::Import(_))
        ),
        Some(SIGNATURE) => accepts_signature(payload),
        Some(pkcs8::IMPORT) => pkcs8::decode(payload).is_ok(),
        Some(keystore::LOAD | keystore::LOAD_PFX) => keystore::decode_load(payload).is_ok(),
        Some(keystore::UNLOCK) => keystore::decode_unlock(payload).is_ok(),
        Some(keystore::LOADED) => keystore::decode_certificates(payload).is_ok(),
        Some(pkcs11::DISCOVER) => pkcs11::decode_request(payload).is_ok(),
        Some(pkcs11::OPEN) => pkcs11::decode_open(payload).is_ok_and(|open| {
            crate::backends::pkcs11::signing::certificate_references(&open.locator).is_ok()
        }),
        Some(pkcs11::DISCOVERED) => pkcs11::decode_reply(payload).is_ok(),
        Some(pkcs11::DISCOVERY_ERROR) => pkcs11::decode_error(payload).is_some(),
        Some(nss::DISCOVER) => nss::decode_discovery(payload).is_ok(),
        Some(nss::OPEN) => nss::decode_open(payload).is_ok(),
        Some(nss::DISCOVERED) => nss::decode_reply(payload).is_ok(),
        Some(pcsc_dnie::DISCOVER) => pcsc_dnie::decode_discovery_request(payload).is_ok(),
        Some(pcsc_dnie::OPEN) => pcsc_dnie::decode_open(payload).is_ok(),
        Some(pcsc_dnie::DISCOVERED) => pcsc_dnie::decode_reply(payload).is_ok(),
        _ => payload == HELLO,
    }
}
