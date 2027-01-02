//! Abstract ISO/IEC 7816-4 APDU transport (`ApduTransport`) with bounded `61 XX`
//! (`GET RESPONSE`) and `6C XX` (`Le` correction) handling.

use crate::DnieError;

/// Maximum accepted certificate file size read from a smart card (64 KiB).
pub const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

/// Decoded ISO/IEC 7816-4 Response APDU.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApduResponse {
    /// Response body bytes (excluding the trailing 2-byte status word).
    pub data: Vec<u8>,
    /// Status word byte 1 (`SW1`).
    pub sw1: u8,
    /// Status word byte 2 (`SW2`).
    pub sw2: u8,
}

impl ApduResponse {
    /// Returns `true` when `SW1 || SW2 == 90 00`.
    pub const fn is_ok(&self) -> bool {
        self.sw1 == 0x90 && self.sw2 == 0x00
    }
}

/// Abstract APDU transport shared across desktop PC/SC (`pcsc`), Android `IsoDep`,
/// iOS `CoreNFC` (`NFCISO7816Tag`), and TCP/in-memory test harnesses.
pub trait ApduTransport {
    /// Card ATR (or historical bytes when available; may be empty on contactless NFC transports).
    fn atr(&self) -> &[u8];

    /// Transmit one raw ISO/IEC 7816-4 Command APDU and return the raw Response APDU bytes
    /// (including trailing `SW1 || SW2`).
    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError>;
}

impl<T: ApduTransport + ?Sized> ApduTransport for &mut T {
    fn atr(&self) -> &[u8] {
        (**self).atr()
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        (**self).transmit_raw(apdu)
    }
}

/// Transmit one Command APDU without plaintext `61 XX` chaining (used by Secure Messaging
/// channels whose own `61 XX` loop issues SM-protected `GET RESPONSE`). Still retries `6C XX`.
pub fn transmit_single(
    transport: &mut dyn ApduTransport,
    apdu: &[u8],
) -> Result<ApduResponse, DnieError> {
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
/// and bounded `61 XX` (`GET RESPONSE 00 C0 00 00 XX`) response chaining.
pub fn transmit_apdu(
    transport: &mut dyn ApduTransport,
    apdu: &[u8],
) -> Result<ApduResponse, DnieError> {
    let ApduResponse {
        mut data,
        mut sw1,
        mut sw2,
    } = transmit_single(transport, apdu)?;

    let mut rounds = 0usize;
    while sw1 == 0x61 && rounds < 260 {
        rounds += 1;
        let get_resp = [0x00, 0xC0, 0x00, 0x00, sw2];
        let raw_next = transport.transmit_raw(&get_resp)?;
        let (chunk, s1, s2) = split_sw(&raw_next)?;
        if data.len().saturating_add(chunk.len()) > MAX_CERTIFICATE_BYTES {
            return Err(DnieError::Protocol);
        }
        data.extend_from_slice(&chunk);
        sw1 = s1;
        sw2 = s2;
    }

    Ok(ApduResponse { data, sw1, sw2 })
}

/// Split raw Response APDU bytes into `(data, sw1, sw2)`.
pub(crate) fn split_sw(raw: &[u8]) -> Result<(Vec<u8>, u8, u8), DnieError> {
    if raw.len() < 2 {
        return Err(DnieError::Protocol);
    }
    let n = raw.len();
    Ok((raw[..n - 2].to_vec(), raw[n - 2], raw[n - 1]))
}

/// Encode a standard ISO/IEC 7816-4 Command APDU (short or extended `Lc`/`Le`).
pub fn encode_apdu(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<usize>) -> Vec<u8> {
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
pub fn probe_pin_retries_plain(transport: &mut dyn ApduTransport, pin_ref: u8) -> Option<u8> {
    let resp = transmit_apdu(transport, &[0x00, 0x20, 0x00, pin_ref]).ok()?;
    decode_pin_retry_sw(resp.sw1, resp.sw2)
}

/// Decode remaining retries from ISO 7816-4 `VERIFY` `SW1`/`SW2` (`63 CX` or `69 83`).
pub const fn decode_pin_retry_sw(sw1: u8, sw2: u8) -> Option<u8> {
    if sw1 == 0x63 && (sw2 & 0xF0) == 0xC0 {
        Some(sw2 & 0x0F)
    } else if sw1 == 0x69 && sw2 == 0x83 {
        Some(0)
    } else {
        None
    }
}
