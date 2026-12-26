//! PC/SC card transport abstraction (`ApduTransport`) backed by `pcsc::Card`, with
//! automatic ISO/IEC 7816-4 `61 XX` (`GET RESPONSE`) and `6C XX` (`Le` retry) handling.

use crate::WorkerError;
use pcsc::{Card, Context, Disposition, Error as PcscError, Protocols, Scope, ShareMode};
use std::ffi::CString;

/// Maximum response APDU buffer (64 KiB + 2 status bytes).
const MAX_APDU_RESP: usize = 65538;

/// Decoded ISO/IEC 7816-4 Response APDU.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ApduResponse {
    pub(crate) data: Vec<u8>,
    pub(crate) sw1: u8,
    pub(crate) sw2: u8,
}

impl ApduResponse {
    pub(crate) fn is_ok(&self) -> bool {
        self.sw1 == 0x90 && self.sw2 == 0x00
    }
}

/// Abstract APDU transport so CWA-14890, PACE, and PKCS#15 logic can be unit-tested
/// with in-memory cards as well as driven over real PC/SC readers.
pub(crate) trait ApduTransport {
    fn atr(&self) -> &[u8];
    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, WorkerError>;
}

/// Live PC/SC smart-card handle that releases the card cleanly with `LeaveCard` on drop.
pub(crate) struct PcscTransport {
    card: Option<Card>,
    atr: Vec<u8>,
}

impl PcscTransport {
    /// Enumerate all connected PC/SC reader names, returning `Ok(vec![])` gracefully if
    /// `pcscd` / WinSCard is stopped or no readers are attached.
    pub(crate) fn list_readers() -> Result<Vec<String>, WorkerError> {
        let ctx = match Context::establish(Scope::User) {
            Ok(c) => c,
            Err(
                PcscError::NoService | PcscError::ServiceStopped | PcscError::NoReadersAvailable,
            ) => {
                return Ok(Vec::new());
            }
            Err(_) => return Ok(Vec::new()),
        };
        let mut names_buf = [0u8; 4096];
        let readers = match ctx.list_readers(&mut names_buf) {
            Ok(r) => r,
            Err(
                PcscError::NoReadersAvailable | PcscError::NoService | PcscError::ServiceStopped,
            ) => {
                return Ok(Vec::new());
            }
            Err(_) => return Ok(Vec::new()),
        };
        Ok(readers
            .filter_map(|cstr| cstr.to_str().ok().map(ToOwned::to_owned))
            .collect())
    }

    /// Connect to the card currently inserted in `reader_name` using `ShareMode::Shared`.
    /// Returns `Ok(None)` when the reader is empty (`NoSmartcard`).
    pub(crate) fn connect(reader_name: &str) -> Result<Option<Self>, WorkerError> {
        let ctx = match Context::establish(Scope::User) {
            Ok(c) => c,
            Err(PcscError::NoService | PcscError::ServiceStopped) => return Ok(None),
            Err(_) => return Err(WorkerError::Unavailable),
        };
        let c_name = CString::new(reader_name).map_err(|_| WorkerError::InvalidInput)?;
        let card = match ctx.connect(&c_name, ShareMode::Shared, Protocols::ANY) {
            Ok(c) => c,
            Err(PcscError::NoSmartcard | PcscError::RemovedCard) => return Ok(None),
            Err(PcscError::UnknownReader) => return Ok(None),
            Err(_) => return Err(WorkerError::TokenIdentity),
        };
        let mut name_buf = [0u8; 512];
        let mut atr_buf = [0u8; 64];
        let status = card
            .status2(&mut name_buf, &mut atr_buf)
            .map_err(map_pcsc_error)?;
        let atr = status.atr().to_vec();
        Ok(Some(Self {
            card: Some(card),
            atr,
        }))
    }
}

impl Drop for PcscTransport {
    fn drop(&mut self) {
        if let Some(card) = self.card.take() {
            let _ = card.disconnect(Disposition::LeaveCard);
        }
    }
}

impl ApduTransport for PcscTransport {
    fn atr(&self) -> &[u8] {
        &self.atr
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, WorkerError> {
        let card = self.card.as_ref().ok_or(WorkerError::TokenRemoved)?;
        let mut buf = vec![0u8; MAX_APDU_RESP];
        let resp = card.transmit(apdu, &mut buf).map_err(map_pcsc_error)?;
        Ok(resp.to_vec())
    }
}

fn map_pcsc_error(err: PcscError) -> WorkerError {
    match err {
        PcscError::RemovedCard | PcscError::NoSmartcard | PcscError::ResetCard => {
            WorkerError::TokenRemoved
        }
        PcscError::NoService | PcscError::ServiceStopped | PcscError::NoReadersAvailable => {
            WorkerError::Unavailable
        }
        _ => WorkerError::TokenIdentity,
    }
}

/// Transmit one Command APDU without plaintext `61 XX` chaining (used by Secure Messaging
/// channels whose own `61 XX` loop issues SM-protected `GET RESPONSE`). Still retries `6C XX`.
pub(crate) fn transmit_single(
    transport: &mut dyn ApduTransport,
    apdu: &[u8],
) -> Result<ApduResponse, WorkerError> {
    let raw = transport.transmit_raw(apdu)?;
    let (mut data, mut sw1, mut sw2) = split_sw(&raw)?;

    if sw1 == 0x6C && apdu.len() >= 5 {
        let mut retry = apdu.to_vec();
        *retry.last_mut().expect("len >= 5") = sw2;
        let raw2 = transport.transmit_raw(&retry)?;
        let (d2, s1, s2) = split_sw(&raw2)?;
        data = d2;
        sw1 = s1;
        sw2 = s2;
    }

    Ok(ApduResponse { data, sw1, sw2 })
}

/// Transmit one Command APDU, automatically handling ISO 7816-4 `6C XX` (`Le` correction)
/// and `61 XX` (`GET RESPONSE 00 C0 00 00 XX`) response chaining.
pub(crate) fn transmit_apdu(
    transport: &mut dyn ApduTransport,
    apdu: &[u8],
) -> Result<ApduResponse, WorkerError> {
    let ApduResponse {
        mut data,
        mut sw1,
        mut sw2,
    } = transmit_single(transport, apdu)?;

    // 61 XX: more response bytes available -> issue GET RESPONSE loop (bounded to 64 KiB)
    let mut rounds = 0usize;
    while sw1 == 0x61 && rounds < 260 {
        rounds += 1;
        let get_resp = [0x00, 0xC0, 0x00, 0x00, sw2];
        let raw_next = transport.transmit_raw(&get_resp)?;
        let (chunk, s1, s2) = split_sw(&raw_next)?;
        if data.len().saturating_add(chunk.len()) > 65536 {
            return Err(WorkerError::Protocol);
        }
        data.extend_from_slice(&chunk);
        sw1 = s1;
        sw2 = s2;
    }

    Ok(ApduResponse { data, sw1, sw2 })
}

pub(crate) fn split_sw(raw: &[u8]) -> Result<(Vec<u8>, u8, u8), WorkerError> {
    if raw.len() < 2 {
        return Err(WorkerError::Protocol);
    }
    let n = raw.len();
    Ok((raw[..n - 2].to_vec(), raw[n - 2], raw[n - 1]))
}

/// Encode a standard ISO/IEC 7816-4 Command APDU (short or extended Lc/Le).
pub(crate) fn encode_apdu(
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
    le: Option<usize>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 9);
    out.extend_from_slice(&[cla, ins, p1, p2]);
    let extended = data.len() > 255 || le.is_some_and(|l| l > 256);
    if !data.is_empty() {
        if extended {
            out.push(0x00);
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        } else {
            out.push(data.len() as u8);
        }
        out.extend_from_slice(data);
    }
    if let Some(l) = le {
        if extended {
            if data.is_empty() {
                out.push(0x00);
            }
            let enc = if l == 65536 { 0u16 } else { l as u16 };
            out.extend_from_slice(&enc.to_be_bytes());
        } else {
            let enc = if l == 256 { 0u8 } else { l as u8 };
            out.push(enc);
        }
    }
    out
}

/// Probe remaining user PIN retries non-destructively via `VERIFY` with empty data.
pub(crate) fn probe_pin_retries_plain(
    transport: &mut dyn ApduTransport,
    pin_ref: u8,
) -> Option<u8> {
    let resp = transmit_apdu(transport, &[0x00, 0x20, 0x00, pin_ref]).ok()?;
    decode_pin_retry_sw(resp.sw1, resp.sw2)
}

/// Decode remaining retries from ISO 7816-4 `VERIFY` SW1/SW2.
pub(crate) fn decode_pin_retry_sw(sw1: u8, sw2: u8) -> Option<u8> {
    if sw1 == 0x63 && (sw2 & 0xF0) == 0xC0 {
        Some(sw2 & 0x0F)
    } else if sw1 == 0x69 && sw2 == 0x83 {
        Some(0)
    } else {
        None
    }
}
