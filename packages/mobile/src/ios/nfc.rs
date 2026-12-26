//! iOS `CoreNFC` (`NFCTagReaderSession` + `NFCISO7816Tag`) transport adapter for
//! contactless Spanish DNIe 3.0 / 4.0 signing.

use crate::nfc_dnie::{
    discover_dnie_on_transport, with_nfc_signing_key, NfcDnieCertificate, NfcDnieError,
};
use firmica_dnie::{ApduTransport, DnieError};
use firmica_signing::{SigningError, SigningKey};
use secrecy::SecretString;
use std::ffi::{c_char, c_int, c_void, CString};

const NFC_OK: c_int = 0;
const NFC_UNAVAILABLE: c_int = 1;
const NFC_CANCELLED: c_int = 2;
const NFC_TAG_LOST: c_int = 3;

extern "C" {
    fn firmica_ios_nfc_available() -> bool;
    fn firmica_ios_nfc_begin(prompt: *const c_char, out_status: *mut c_int) -> *mut c_void;
    fn firmica_ios_nfc_transceive(
        handle: *mut c_void,
        apdu: *const u8,
        apdu_len: usize,
        resp_buf: *mut u8,
        resp_cap: usize,
        out_len: *mut usize,
    ) -> c_int;
    fn firmica_ios_nfc_set_message(handle: *mut c_void, message: *const c_char);
    fn firmica_ios_nfc_finish(handle: *mut c_void, error_message: *const c_char);
}

/// Returns `true` when this iOS device supports ISO 7816 NFC tag reading (`false` on Simulator).
pub fn available() -> bool {
    unsafe { firmica_ios_nfc_available() }
}

struct IosCoreNfcTransport {
    handle: *mut c_void,
}

impl IosCoreNfcTransport {
    fn begin(prompt: &str) -> Result<Self, NfcDnieError> {
        let prompt_c = CString::new(prompt).map_err(|_| NfcDnieError::SigningFailed)?;
        let mut status: c_int = NFC_UNAVAILABLE;
        let handle = unsafe { firmica_ios_nfc_begin(prompt_c.as_ptr(), &mut status) };
        if handle.is_null() {
            return Err(match status {
                NFC_UNAVAILABLE => NfcDnieError::Unavailable,
                NFC_CANCELLED => NfcDnieError::Cancelled,
                NFC_TAG_LOST => NfcDnieError::TagLost,
                _ => NfcDnieError::SigningFailed,
            });
        }
        Ok(Self { handle })
    }

    fn set_message(&self, message: &str) {
        if let Ok(msg) = CString::new(message) {
            unsafe { firmica_ios_nfc_set_message(self.handle, msg.as_ptr()) };
        }
    }
}

impl Drop for IosCoreNfcTransport {
    fn drop(&mut self) {
        unsafe { firmica_ios_nfc_finish(self.handle, std::ptr::null()) };
    }
}

impl ApduTransport for IosCoreNfcTransport {
    fn atr(&self) -> &[u8] {
        &[]
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        let mut buf = vec![0u8; 65538];
        let mut out_len: usize = 0;
        let rc = unsafe {
            firmica_ios_nfc_transceive(
                self.handle,
                apdu.as_ptr(),
                apdu.len(),
                buf.as_mut_ptr(),
                buf.len(),
                &mut out_len,
            )
        };
        if rc != NFC_OK {
            return Err(match rc {
                NFC_TAG_LOST => DnieError::TokenRemoved,
                NFC_UNAVAILABLE => DnieError::Unavailable,
                _ => DnieError::Protocol,
            });
        }
        buf.truncate(out_len);
        Ok(buf)
    }
}

/// Prompt the user to hold their Spanish DNIe against the iPhone and discover its certificates.
pub fn discover_dnie(
    can: &SecretString,
    spanish: bool,
) -> Result<Vec<NfcDnieCertificate>, NfcDnieError> {
    let prompt = if spanish {
        "Acerca tu DNIe a la parte superior del iPhone para leer los certificados."
    } else {
        "Hold your DNIe near the top of your iPhone to read certificates."
    };
    let transport = IosCoreNfcTransport::begin(prompt)?;
    transport.set_message(if spanish {
        "Leyendo certificados del DNIe…"
    } else {
        "Reading DNIe certificates…"
    });
    discover_dnie_on_transport(transport, can)
}

/// Prompt the user to hold their Spanish DNIe against the iPhone and execute an approved signature.
pub fn sign_with_dnie<R, F>(
    cert: &NfcDnieCertificate,
    can: SecretString,
    pin: SecretString,
    spanish: bool,
    sign_fn: F,
) -> Result<R, NfcDnieError>
where
    F: FnOnce(&mut dyn SigningKey) -> Result<R, SigningError>,
{
    let prompt = if spanish {
        "Acerca tu DNIe para completar la firma revisada."
    } else {
        "Hold your DNIe near your iPhone to sign the reviewed document."
    };
    let transport = IosCoreNfcTransport::begin(prompt)?;
    transport.set_message(if spanish {
        "Firmando con el DNIe…"
    } else {
        "Signing with DNIe…"
    });
    with_nfc_signing_key(transport, cert, can, pin, sign_fn)
}
