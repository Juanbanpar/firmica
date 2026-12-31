#[cfg(any(feature = "pkcs11", feature = "nss"))]
use super::fields::Decoder;
#[cfg(feature = "pkcs11")]
use super::{
    fields::put,
    frame::{frame, Frame, MAX_REPLY_BYTES},
};
use crate::WorkerError;
#[cfg(feature = "pkcs11")]
use crate::{
    Pkcs11Certificate, Pkcs11Pins, Pkcs11Token, MAX_CERTIFICATE_BYTES, MAX_PASSWORD_BYTES,
};
#[cfg(feature = "pkcs11")]
use pkcs11_client::SecretText;
#[cfg(feature = "pkcs11")]
use secrecy::{ExposeSecret, ExposeSecretMut};
#[cfg(any(feature = "pkcs11", feature = "nss"))]
use std::path::Path;
#[cfg(feature = "pkcs11")]
use std::path::PathBuf;

#[cfg(feature = "pkcs11")]
pub(crate) const DISCOVER: u8 = 9;
#[cfg(feature = "pkcs11")]
pub(crate) const DISCOVERED: u8 = 10;
pub(crate) const DISCOVERY_ERROR: u8 = 11;
#[cfg(feature = "pkcs11")]
pub(crate) const OPEN: u8 = 12;
#[cfg(any(feature = "pkcs11", feature = "nss"))]
const MAX_MODULE_PATH_BYTES: usize = 4096;
#[cfg(feature = "pkcs11")]
const MAX_URI_BYTES: usize = 4096;
#[cfg(feature = "pkcs11")]
pub(crate) const MAX_TOKENS: usize = 32;
#[cfg(feature = "pkcs11")]
pub(crate) const MAX_OBJECTS: usize = 128;
const FAILURE: u8 = 1;
const CLEANUP_FAILURE: u8 = 2;
const AUTH_FAILURE: u8 = 3;
const IDENTITY_FAILURE: u8 = 4;
const UNSUPPORTED: u8 = 5;
const MODULE_CHANGED: u8 = 6;
const NSS_AUTH_FAILURE: u8 = 7;
const NSS_IDENTITY_FAILURE: u8 = 8;
const NSS_RUNTIME_FAILURE: u8 = 9;
const PIN_LOCKED: u8 = 10;
const PIN_INCORRECT: u8 = 11;
const CAN_INCORRECT: u8 = 12;
const TOKEN_REMOVED: u8 = 13;

#[cfg(any(feature = "pkcs11", feature = "nss"))]
pub(crate) fn module_text(module: &Path) -> Result<&str, WorkerError> {
    module
        .to_str()
        .filter(|path| module.is_absolute() && path.len() <= MAX_MODULE_PATH_BYTES)
        .filter(|path| !path.contains('\0'))
        .ok_or(WorkerError::InvalidInput)
}

#[cfg(feature = "pkcs11")]
pub(crate) fn request(module: &Path, fingerprint: Option<[u8; 32]>) -> Result<Frame, WorkerError> {
    let mut bytes = vec![DISCOVER];
    put(&mut bytes, module_text(module)?.as_bytes())?;
    put(
        &mut bytes,
        fingerprint.as_ref().map_or(&[], |value| value.as_slice()),
    )?;
    Ok(frame(bytes))
}

#[cfg(any(feature = "pkcs11", feature = "nss"))]
pub(super) fn decode_module<'a>(decoder: &mut Decoder<'a>) -> Result<&'a Path, WorkerError> {
    let path = std::str::from_utf8(decoder.blob(MAX_MODULE_PATH_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    module_text(Path::new(path)).map_err(|_| WorkerError::Protocol)?;
    Ok(Path::new(path))
}

#[cfg(feature = "pkcs11")]
fn decode_fingerprint(decoder: &mut Decoder<'_>) -> Result<Option<[u8; 32]>, WorkerError> {
    match decoder.blob(32)? {
        [] => Ok(None),
        bytes => Ok(Some(bytes.try_into().map_err(|_| WorkerError::Protocol)?)),
    }
}

#[cfg(feature = "pkcs11")]
pub(crate) fn decode_request(bytes: &[u8]) -> Result<(&Path, Option<[u8; 32]>), WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != DISCOVER {
        return Err(WorkerError::Protocol);
    }
    let path = decode_module(&mut decoder)?;
    let fingerprint = decode_fingerprint(&mut decoder)?;
    decoder.end()?;
    Ok((path, fingerprint))
}

#[cfg(feature = "pkcs11")]
pub(crate) fn open_request(
    module: &Path,
    fingerprint: Option<[u8; 32]>,
    locator: &str,
    pins: &Pkcs11Pins,
) -> Result<Frame, WorkerError> {
    let context = pins
        .context
        .as_ref()
        .map_or("", ExposeSecret::expose_secret);
    let user = pins.user.expose_secret();
    if !valid_uri(locator)
        || locator.len() > MAX_URI_BYTES
        || !valid_pin(user)
        || !valid_pin(context)
    {
        return Err(WorkerError::InvalidInput);
    }
    let fields = [
        module_text(module)?.as_bytes(),
        fingerprint.as_ref().map_or(&[], |value| value.as_slice()),
        locator.as_bytes(),
        user.as_bytes(),
        context.as_bytes(),
    ];
    let capacity = 1 + fields.iter().map(|value| 4 + value.len()).sum::<usize>();
    let mut output = frame(Vec::with_capacity(capacity));
    let bytes = output.expose_secret_mut();
    bytes.push(OPEN);
    for field in fields {
        put(bytes, field)?;
    }
    Ok(output)
}

#[cfg(feature = "pkcs11")]
pub(crate) struct OpenRequest {
    pub(crate) module: PathBuf,
    pub(crate) fingerprint: Option<[u8; 32]>,
    pub(crate) locator: String,
    pub(crate) user: SecretText,
    pub(crate) context: Option<SecretText>,
}

#[cfg(feature = "pkcs11")]
pub(crate) fn decode_open(bytes: &[u8]) -> Result<OpenRequest, WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != OPEN {
        return Err(WorkerError::Protocol);
    }
    let module = decode_module(&mut decoder)?.to_owned();
    let fingerprint = decode_fingerprint(&mut decoder)?;
    let locator = decode_uri(&mut decoder)?;
    let user = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    let context = std::str::from_utf8(decoder.blob(MAX_PASSWORD_BYTES)?)
        .map_err(|_| WorkerError::Protocol)?;
    decoder.end()?;
    if !valid_pin(user) || !valid_pin(context) {
        return Err(WorkerError::Protocol);
    }
    Ok(OpenRequest {
        module,
        fingerprint,
        locator,
        user: SecretText::from(user),
        context: (!context.is_empty()).then(|| SecretText::from(context)),
    })
}

#[cfg(feature = "pkcs11")]
fn valid_pin(pin: &str) -> bool {
    pin.len() <= MAX_PASSWORD_BYTES && !pin.contains('\0')
}

#[cfg(any(feature = "pkcs11", feature = "nss", feature = "dnie"))]
pub(crate) fn error_reply(error: WorkerError) -> Vec<u8> {
    match error {
        WorkerError::TokenPinIncorrect { retries_left } => {
            vec![
                DISCOVERY_ERROR,
                PIN_INCORRECT,
                retries_left.filter(|&r| r <= 15).unwrap_or(0xFF),
            ]
        }
        other => {
            let code = match other {
                WorkerError::CleanupFailed => CLEANUP_FAILURE,
                WorkerError::TokenAuthentication => AUTH_FAILURE,
                WorkerError::TokenIdentity => IDENTITY_FAILURE,
                WorkerError::TokenUnsupported => UNSUPPORTED,
                WorkerError::TokenModuleChanged => MODULE_CHANGED,
                WorkerError::TokenPinLocked => PIN_LOCKED,
                WorkerError::TokenCanIncorrect => CAN_INCORRECT,
                WorkerError::TokenRemoved => TOKEN_REMOVED,
                WorkerError::NssAuthentication => NSS_AUTH_FAILURE,
                WorkerError::NssIdentity => NSS_IDENTITY_FAILURE,
                WorkerError::NssRuntime => NSS_RUNTIME_FAILURE,
                _ => FAILURE,
            };
            vec![DISCOVERY_ERROR, code]
        }
    }
}

pub(crate) fn decode_error(bytes: &[u8]) -> Option<WorkerError> {
    match bytes {
        [DISCOVERY_ERROR, FAILURE] => Some(WorkerError::Unavailable),
        [DISCOVERY_ERROR, CLEANUP_FAILURE] => Some(WorkerError::CleanupFailed),
        [DISCOVERY_ERROR, AUTH_FAILURE] => Some(WorkerError::TokenAuthentication),
        [DISCOVERY_ERROR, IDENTITY_FAILURE] => Some(WorkerError::TokenIdentity),
        [DISCOVERY_ERROR, UNSUPPORTED] => Some(WorkerError::TokenUnsupported),
        [DISCOVERY_ERROR, MODULE_CHANGED] => Some(WorkerError::TokenModuleChanged),
        [DISCOVERY_ERROR, PIN_LOCKED] => Some(WorkerError::TokenPinLocked),
        [DISCOVERY_ERROR, PIN_INCORRECT, 0xFF] => {
            Some(WorkerError::TokenPinIncorrect { retries_left: None })
        }
        [DISCOVERY_ERROR, PIN_INCORRECT, retries] if *retries <= 15 => {
            Some(WorkerError::TokenPinIncorrect {
                retries_left: Some(*retries),
            })
        }
        [DISCOVERY_ERROR, CAN_INCORRECT] => Some(WorkerError::TokenCanIncorrect),
        [DISCOVERY_ERROR, TOKEN_REMOVED] => Some(WorkerError::TokenRemoved),
        [DISCOVERY_ERROR, NSS_AUTH_FAILURE] => Some(WorkerError::NssAuthentication),
        [DISCOVERY_ERROR, NSS_IDENTITY_FAILURE] => Some(WorkerError::NssIdentity),
        [DISCOVERY_ERROR, NSS_RUNTIME_FAILURE] => Some(WorkerError::NssRuntime),
        _ => None,
    }
}

#[cfg(feature = "pkcs11")]
pub(crate) fn encode_reply(tokens: &[Pkcs11Token]) -> Result<Frame, WorkerError> {
    let mut bytes = vec![DISCOVERED, tokens.len() as u8];
    for token in tokens {
        put(&mut bytes, token.uri.as_bytes())?;
        bytes.push(token.certificates.len() as u8);
        for certificate in &token.certificates {
            put(&mut bytes, certificate.uri.as_bytes())?;
            put(&mut bytes, &certificate.der)?;
        }
    }
    if bytes.len() > MAX_REPLY_BYTES {
        return Err(WorkerError::Protocol);
    }
    Ok(frame(bytes))
}

#[cfg(feature = "pkcs11")]
pub(crate) fn decode_reply(bytes: &[u8]) -> Result<Vec<Pkcs11Token>, WorkerError> {
    let mut decoder = Decoder(bytes);
    match decoder.byte()? {
        DISCOVERY_ERROR => return Err(decode_error(bytes).unwrap_or(WorkerError::Protocol)),
        DISCOVERED => (),
        _ => return Err(WorkerError::Protocol),
    }
    let count = usize::from(decoder.byte()?);
    if count > MAX_TOKENS {
        return Err(WorkerError::Protocol);
    }
    let mut tokens = Vec::with_capacity(count);
    let mut remaining = MAX_OBJECTS;
    for _ in 0..count {
        let uri = decode_uri(&mut decoder)?;
        let count = usize::from(decoder.byte()?);
        remaining = remaining.checked_sub(count).ok_or(WorkerError::Protocol)?;
        let mut certificates = Vec::with_capacity(count);
        for _ in 0..count {
            let uri = decode_uri(&mut decoder)?;
            let der = decoder.blob(MAX_CERTIFICATE_BYTES)?;
            if der.is_empty() {
                return Err(WorkerError::Protocol);
            }
            certificates.push(Pkcs11Certificate {
                uri,
                der: der.to_vec(),
            });
        }
        tokens.push(Pkcs11Token { uri, certificates });
    }
    decoder.end()?;
    Ok(tokens)
}

#[cfg(feature = "pkcs11")]
fn decode_uri(decoder: &mut Decoder<'_>) -> Result<String, WorkerError> {
    let uri =
        std::str::from_utf8(decoder.blob(MAX_URI_BYTES)?).map_err(|_| WorkerError::Protocol)?;
    if !valid_uri(uri) {
        return Err(WorkerError::Protocol);
    }
    Ok(uri.to_owned())
}

#[cfg(feature = "pkcs11")]
fn valid_uri(uri: &str) -> bool {
    uri.starts_with("pkcs11:")
        && !uri.contains('?')
        && uri.bytes().all(|byte| byte.is_ascii_graphic())
}

#[cfg(all(test, feature = "pkcs11"))]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn discovery_reply_requires_bounded_complete_records_and_public_uris() {
        let mut tokens = [Pkcs11Token {
            uri: "pkcs11:serial=123".into(),
            certificates: vec![Pkcs11Certificate {
                uri: "pkcs11:serial=123;id=%01;type=cert".into(),
                der: vec![1, 2, 3],
            }],
        }];
        let encoded = encode_reply(&tokens).unwrap();
        let encoded = encoded.expose_secret();
        assert!(decode_reply(encoded).unwrap() == tokens);
        assert!(matches!(
            decode_reply(&encoded[..encoded.len() - 1]),
            Err(WorkerError::Protocol)
        ));
        assert!(matches!(
            decode_reply(&[DISCOVERED, (MAX_TOKENS + 1) as u8]),
            Err(WorkerError::Protocol)
        ));
        tokens[0].certificates[0]
            .uri
            .push_str("?pin-value=synthetic");
        let encoded = encode_reply(&tokens).unwrap();
        assert!(matches!(
            decode_reply(encoded.expose_secret()),
            Err(WorkerError::Protocol)
        ));
    }
}
