//! Pure-Rust USB CCID (Rev 1.1) protocol framing and experimental Chromium WebUSB probe.
//!
//! ## Browser Limitation (`kProtectedClasses`)
//!
//! Stock Chromium-based browsers (Chrome, Edge, Brave) enforce a built-in WebUSB blocklist
//! (`kProtectedClasses`) that rejects `USBDevice.claimInterface()` with `SecurityError` on
//! standard USB Smart Card class `0x0B` interfaces. Because of this browser policy, standard
//! CCID readers (including contact/contactless DNIe readers) cannot be claimed over WebUSB in
//! stock Chromium; only vendor-class (`0xFF`) interfaces or ChromeOS Isolated Web Apps using
//! the Web Smart Card API can access CCID hardware directly from the browser.
//!
//! For real-world browser signing with DNIe and PKCS#11 smart cards across Chrome, Firefox,
//! Edge, and Safari, use the **Firmica Desktop / AutoFirma local bridge** (`afirma://` +
//! `wss://127.0.0.1`) or the **Web eID** browser extension.
//!
//! The pure-Rust CCID v1.1 packet encoder/decoder below (`CcidFramer`) remains host-testable
//! without browser APIs for vendor-class (`0xFF`) interfaces and CCID tooling.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use dioxus::prelude::*;
use serde::Deserialize;

/// Fixed 10-byte CCID bulk message header size (USB CCID Rev 1.1 §6.1 / §6.2).
pub(crate) const CCID_HEADER_LEN: usize = 10;

/// `PC_to_RDR_IccPowerOn` bulk-OUT message type (CCID Rev 1.1 §6.1.1).
pub(crate) const PC_TO_RDR_ICC_POWER_ON: u8 = 0x62;
/// `PC_to_RDR_IccPowerOff` bulk-OUT message type (CCID Rev 1.1 §6.1.2).
pub(crate) const PC_TO_RDR_ICC_POWER_OFF: u8 = 0x63;
/// `PC_to_RDR_GetSlotStatus` bulk-OUT message type (CCID Rev 1.1 §6.1.3).
pub(crate) const PC_TO_RDR_GET_SLOT_STATUS: u8 = 0x65;
/// `PC_to_RDR_XfrBlock` bulk-OUT message type (CCID Rev 1.1 §6.1.4).
pub(crate) const PC_TO_RDR_XFR_BLOCK: u8 = 0x6F;

/// `RDR_to_PC_DataBlock` bulk-IN response type (CCID Rev 1.1 §6.2.1).
pub(crate) const RDR_TO_PC_DATA_BLOCK: u8 = 0x80;
/// `RDR_to_PC_SlotStatus` bulk-IN response type (CCID Rev 1.1 §6.2.2).
pub(crate) const RDR_TO_PC_SLOT_STATUS: u8 = 0x81;

/// Maximum consecutive CCID Waiting Time Extension (`bStatus` bits 7..6 = `0x80`) frames
/// tolerated for a single command before failing closed.
pub(crate) const MAX_CCID_TIME_EXTENSIONS: usize = 32;

/// Maximum APDU payload bytes accepted for `PC_to_RDR_XfrBlock` (extended APDU ceiling).
pub(crate) const MAX_CCID_PAYLOAD_LEN: usize = 65_544;

/// CCID `PC_to_RDR_IccPowerOn` `bPowerSelect` voltage selection (CCID Rev 1.1 §6.1.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
#[allow(dead_code)]
pub(crate) enum CcidVoltage {
    /// Automatic voltage selection by the reader (`0x00`).
    Auto = 0x00,
    /// 5.0 V Class A (`0x01`).
    Volts5 = 0x01,
    /// 3.0 V Class B (`0x02`).
    Volts3 = 0x02,
    /// 1.8 V Class C (`0x03`).
    Volts1_8 = 0x03,
}

/// Reader exchange level advertised in CCID class descriptor `dwFeatures` bits 16..18.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CcidExchangeLevel {
    /// Character-level exchange (`dwFeatures & 0x0007_0000 == 0x0000_0000`).
    Character,
    /// TPDU-level exchange (`0x0001_0000`).
    Tpdu,
    /// Short APDU-level exchange (`0x0002_0000`).
    ShortApdu,
    /// Short and extended APDU-level exchange (`0x0004_0000`).
    ShortAndExtendedApdu,
}

impl CcidExchangeLevel {
    /// Decode exchange level from a 32-bit CCID class descriptor `dwFeatures` bitmask.
    #[allow(dead_code)]
    pub(crate) const fn from_dw_features(dw_features: u32) -> Self {
        match dw_features & 0x0007_0000 {
            0x0004_0000 => Self::ShortAndExtendedApdu,
            0x0002_0000 => Self::ShortApdu,
            0x0001_0000 => Self::Tpdu,
            _ => Self::Character,
        }
    }
}

/// ICC presence and activation status from CCID `bStatus` bits 1..0 (`bmICCStatus`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CcidIccStatus {
    /// An ICC is present and active (`0`).
    PresentActive,
    /// An ICC is present and inactive (`1`).
    PresentInactive,
    /// No ICC is present in the slot (`2`).
    NoIccPresent,
}

/// Command outcome from CCID `bStatus` bits 7..6 (`bmCommandStatus`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CcidCommandStatus {
    /// Command processed without error (`0x00`).
    ProcessedWithoutError,
    /// Command failed; see `bError` (`0x40`).
    Failed,
    /// Reader requests a Waiting Time Extension (`0x80`); host must read another bulk-IN frame.
    TimeExtensionRequested,
}

/// Typed errors from pure-Rust USB CCID message framing and status parsing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[allow(dead_code)]
pub(crate) enum CcidError {
    /// Bulk-IN packet is shorter than the 10-byte CCID header.
    MessageTooShort,
    /// Unexpected `bMessageType` in response header.
    UnexpectedMessageType(u8),
    /// Response `bSeq` does not match the transmitted command sequence number.
    SequenceMismatch { expected: u8, actual: u8 },
    /// Header `dwLength` exceeds the received packet payload bytes.
    LengthMismatch { declared: usize, available: usize },
    /// Reserved/unknown `bmICCStatus` or `bmCommandStatus` bit pattern.
    InvalidStatusBits(u8),
    /// No smart card is present in the reader slot.
    CardAbsent,
    /// Reader reported command failure with CCID `bError` code.
    CommandFailed(u8),
    /// Reader exceeded [`MAX_CCID_TIME_EXTENSIONS`] consecutive time-extension responses.
    TimeExtensionLimit,
    /// APDU exceeds [`MAX_CCID_PAYLOAD_LEN`] or reader's advertised short-APDU capability.
    ApduTooLarge,
}

/// Parsed CCID bulk-IN response (`RDR_to_PC_DataBlock` or `RDR_to_PC_SlotStatus`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CcidResponse {
    pub msg_type: u8,
    pub slot: u8,
    pub seq: u8,
    pub icc_status: CcidIccStatus,
    pub cmd_status: CcidCommandStatus,
    pub error: u8,
    pub chain_or_clock: u8,
    pub data: Vec<u8>,
}

impl CcidResponse {
    /// Returns `true` when the reader requested a Waiting Time Extension (`bStatus & 0xC0 == 0x80`).
    pub(crate) const fn is_time_extension(&self) -> bool {
        matches!(self.cmd_status, CcidCommandStatus::TimeExtensionRequested)
    }

    /// Returns `true` when the command succeeded with an active ICC.
    #[allow(dead_code)]
    pub(crate) const fn is_ok(&self) -> bool {
        matches!(self.cmd_status, CcidCommandStatus::ProcessedWithoutError)
            && matches!(self.icc_status, CcidIccStatus::PresentActive)
    }
}

/// Pure-Rust stateful USB CCID Rev 1.1 command framer and response parser.
#[derive(Clone, Debug)]
pub(crate) struct CcidFramer {
    slot: u8,
    seq: u8,
    exchange_level: CcidExchangeLevel,
}

impl CcidFramer {
    /// Create a CCID framer for `slot` (usually `0`) and reader `exchange_level`.
    pub(crate) const fn new(slot: u8, exchange_level: CcidExchangeLevel) -> Self {
        Self {
            slot,
            seq: 0,
            exchange_level,
        }
    }

    fn next_seq(&mut self) -> u8 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Encode `PC_to_RDR_IccPowerOn` (`0x62`), returning `(bSeq, wire_bytes)`.
    pub(crate) fn encode_power_on(&mut self, voltage: CcidVoltage) -> (u8, Vec<u8>) {
        let seq = self.next_seq();
        let frame = vec![
            PC_TO_RDR_ICC_POWER_ON,
            0x00,
            0x00,
            0x00,
            0x00,
            self.slot,
            seq,
            voltage as u8,
            0x00,
            0x00,
        ];
        (seq, frame)
    }

    /// Encode `PC_to_RDR_IccPowerOff` (`0x63`), returning `(bSeq, wire_bytes)`.
    pub(crate) fn encode_power_off(&mut self) -> (u8, Vec<u8>) {
        let seq = self.next_seq();
        let frame = vec![
            PC_TO_RDR_ICC_POWER_OFF,
            0x00,
            0x00,
            0x00,
            0x00,
            self.slot,
            seq,
            0x00,
            0x00,
            0x00,
        ];
        (seq, frame)
    }

    /// Encode `PC_to_RDR_GetSlotStatus` (`0x65`), returning `(bSeq, wire_bytes)`.
    #[allow(dead_code)]
    pub(crate) fn encode_get_slot_status(&mut self) -> (u8, Vec<u8>) {
        let seq = self.next_seq();
        let frame = vec![
            PC_TO_RDR_GET_SLOT_STATUS,
            0x00,
            0x00,
            0x00,
            0x00,
            self.slot,
            seq,
            0x00,
            0x00,
            0x00,
        ];
        (seq, frame)
    }

    /// Encode one `PC_to_RDR_XfrBlock` (`0x6F`) message with explicit `bBWI` and `wLevelParameter`.
    #[allow(dead_code)]
    pub(crate) fn encode_xfr_block(
        &mut self,
        payload: &[u8],
        bwi: u8,
        level_param: u16,
    ) -> Result<(u8, Vec<u8>), CcidError> {
        if payload.len() > MAX_CCID_PAYLOAD_LEN {
            return Err(CcidError::ApduTooLarge);
        }
        let seq = self.next_seq();
        let len_le = (payload.len() as u32).to_le_bytes();
        let lvl_le = level_param.to_le_bytes();
        let mut frame = Vec::with_capacity(CCID_HEADER_LEN + payload.len());
        frame.push(PC_TO_RDR_XFR_BLOCK);
        frame.extend_from_slice(&len_le);
        frame.push(self.slot);
        frame.push(seq);
        frame.push(bwi);
        frame.extend_from_slice(&lvl_le);
        frame.extend_from_slice(payload);
        Ok((seq, frame))
    }

    /// Encode an ISO/IEC 7816-4 Command APDU into one or more `PC_to_RDR_XfrBlock` frames
    /// respecting the reader's CCID `exchange_level` and bulk chunk limit (`dwMaxCCIDMessageLength - 10`).
    ///
    /// - Single-block exchange uses `wLevelParameter = 0x0000`.
    /// - Extended APDU chaining (`ShortAndExtendedApdu`) uses `0x0001` (first), `0x0003` (middle),
    ///   and `0x0002` (final) per CCID Rev 1.1 §6.1.4.
    /// - Readers limited to `ShortApdu` fail closed with [`CcidError::ApduTooLarge`] if `apdu`
    ///   exceeds 261 bytes (short APDU max) or `max_chunk`.
    #[allow(dead_code)]
    pub(crate) fn encode_apdu_blocks(
        &mut self,
        apdu: &[u8],
        max_chunk: usize,
    ) -> Result<Vec<(u8, Vec<u8>)>, CcidError> {
        if apdu.is_empty() || apdu.len() > MAX_CCID_PAYLOAD_LEN || max_chunk == 0 {
            return Err(CcidError::ApduTooLarge);
        }
        if self.exchange_level == CcidExchangeLevel::ShortApdu
            && (apdu.len() > 261 || apdu.len() > max_chunk)
        {
            return Err(CcidError::ApduTooLarge);
        }
        if apdu.len() <= max_chunk {
            return Ok(vec![self.encode_xfr_block(apdu, 0x00, 0x0000)?]);
        }
        if self.exchange_level != CcidExchangeLevel::ShortAndExtendedApdu {
            return Err(CcidError::ApduTooLarge);
        }
        let chunks: Vec<&[u8]> = apdu.chunks(max_chunk).collect();
        let last_idx = chunks.len() - 1;
        let mut frames = Vec::with_capacity(chunks.len());
        for (idx, chunk) in chunks.into_iter().enumerate() {
            let level_param = if idx == 0 {
                0x0001
            } else if idx == last_idx {
                0x0002
            } else {
                0x0003
            };
            frames.push(self.encode_xfr_block(chunk, 0x00, level_param)?);
        }
        Ok(frames)
    }

    /// Decode a `RDR_to_PC_DataBlock` (`0x80`) or `RDR_to_PC_SlotStatus` (`0x81`) bulk-IN packet.
    pub(crate) fn decode_response(raw: &[u8], expected_seq: u8) -> Result<CcidResponse, CcidError> {
        if raw.len() < CCID_HEADER_LEN {
            return Err(CcidError::MessageTooShort);
        }
        let msg_type = raw[0];
        if msg_type != RDR_TO_PC_DATA_BLOCK && msg_type != RDR_TO_PC_SLOT_STATUS {
            return Err(CcidError::UnexpectedMessageType(msg_type));
        }
        let declared_len = u32::from_le_bytes([raw[1], raw[2], raw[3], raw[4]]) as usize;
        let available = raw.len() - CCID_HEADER_LEN;
        if declared_len > available {
            return Err(CcidError::LengthMismatch {
                declared: declared_len,
                available,
            });
        }
        let slot = raw[5];
        let seq = raw[6];
        if seq != expected_seq {
            return Err(CcidError::SequenceMismatch {
                expected: expected_seq,
                actual: seq,
            });
        }
        let status = raw[7];
        let error = raw[8];
        let chain_or_clock = raw[9];

        let icc_status = match status & 0x03 {
            0 => CcidIccStatus::PresentActive,
            1 => CcidIccStatus::PresentInactive,
            2 => CcidIccStatus::NoIccPresent,
            _ => return Err(CcidError::InvalidStatusBits(status)),
        };
        let cmd_status = match (status >> 6) & 0x03 {
            0 => CcidCommandStatus::ProcessedWithoutError,
            1 => CcidCommandStatus::Failed,
            2 => CcidCommandStatus::TimeExtensionRequested,
            _ => return Err(CcidError::InvalidStatusBits(status)),
        };

        let data = if msg_type == RDR_TO_PC_DATA_BLOCK {
            raw[CCID_HEADER_LEN..CCID_HEADER_LEN + declared_len].to_vec()
        } else {
            Vec::new()
        };

        Ok(CcidResponse {
            msg_type,
            slot,
            seq,
            icc_status,
            cmd_status,
            error,
            chain_or_clock,
            data,
        })
    }

    /// Read bulk-IN packets until a non-WTX response arrives (handling `bStatus` time-extension
    /// wait `0x80` up to [`MAX_CCID_TIME_EXTENSIONS`] rounds).
    #[allow(dead_code)]
    pub(crate) fn receive_with_time_extension<F>(
        expected_seq: u8,
        mut read_packet: F,
    ) -> Result<CcidResponse, CcidError>
    where
        F: FnMut() -> Result<Vec<u8>, CcidError>,
    {
        for _ in 0..=MAX_CCID_TIME_EXTENSIONS {
            let raw = read_packet()?;
            let resp = Self::decode_response(&raw, expected_seq)?;
            if resp.is_time_extension() {
                continue;
            }
            if resp.icc_status == CcidIccStatus::NoIccPresent {
                return Err(CcidError::CardAbsent);
            }
            if resp.cmd_status == CcidCommandStatus::Failed {
                return Err(CcidError::CommandFailed(resp.error));
            }
            return Ok(resp);
        }
        Err(CcidError::TimeExtensionLimit)
    }
}

/// Structured errors from a Chromium WebUSB CCID reader probe.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum WebUsbError {
    /// Browser does not expose `navigator.usb` (Firefox, Safari, or non-secure context).
    UnsupportedBrowser,
    /// Chromium blocked `claimInterface()` on USB Smart Card class `0x0B` (`kProtectedClasses`).
    ProtectedClassBlocked,
    /// User dismissed the USB device chooser dialog.
    Cancelled,
    /// Selected USB device has no CCID or vendor-class bulk interface.
    NoCcidInterface,
    /// OS PC/SC daemon or another application holds exclusive access to the USB interface.
    ReaderBusy(String),
    /// CCID framing or USB transfer error.
    Protocol(String),
}

impl WebUsbError {
    /// Honest user-facing guidance in Spanish or English.
    pub(crate) fn user_message(&self, es: bool) -> String {
        match self {
            Self::UnsupportedBrowser => if es {
                "WebUSB no está disponible en este navegador (Firefox/Safari) o sin HTTPS. Usa el puente Firmica Escritorio / AutoFirma o la extensión Web eID arriba."
            } else {
                "WebUSB is not available in this browser (Firefox/Safari) or outside HTTPS. Use the Firmica Desktop / AutoFirma local bridge or the Web eID extension above."
            }
            .to_owned(),
            Self::ProtectedClassBlocked => if es {
                "Chromium bloquea el acceso WebUSB a lectores estándar de tarjeta inteligente (clase USB 0x0B, política kProtectedClasses). Para usar tu DNIe o tarjeta PKCS#11 en el navegador, utiliza el puente local Firmica Escritorio / AutoFirma o la extensión Web eID arriba."
            } else {
                "Stock Chromium blocks WebUSB access to standard USB Smart Card readers (USB class 0x0B, kProtectedClasses policy). To sign with your DNIe or PKCS#11 smart card in the browser, use the Firmica Desktop / AutoFirma local bridge or the Web eID extension above."
            }
            .to_owned(),
            Self::Cancelled => if es {
                "Selección de lector USB cancelada."
            } else {
                "USB reader selection cancelled."
            }
            .to_owned(),
            Self::NoCcidInterface => if es {
                "El dispositivo USB seleccionado no expone una interfaz CCID (0x0B) o bulk compatible."
            } else {
                "The selected USB device does not expose a compatible CCID (0x0B) or bulk interface."
            }
            .to_owned(),
            Self::ReaderBusy(detail) => if es {
                format!("El lector USB está en uso por el servicio PC/SC del sistema ({detail}). Usa Firmica Escritorio o Web eID arriba.")
            } else {
                format!("The USB reader is held by the OS PC/SC service ({detail}). Use Firmica Desktop or Web eID above.")
            },
            Self::Protocol(detail) => if es {
                format!("No se pudo comunicar con el lector CCID: {detail}")
            } else {
                format!("Could not communicate with the CCID reader: {detail}")
            },
        }
    }
}

/// Classify a raw WebUSB JavaScript error string into a typed [`WebUsbError`].
pub(crate) fn classify_webusb_error(raw: &str) -> WebUsbError {
    let lower = raw.to_ascii_lowercase();
    if lower.contains("protected class")
        || lower.contains("protected interface")
        || (lower.contains("securityerror") && lower.contains("claim"))
        || lower.contains("blocklist")
    {
        return WebUsbError::ProtectedClassBlocked;
    }
    if lower.contains("no device selected") || lower.contains("notfounderror") {
        return WebUsbError::Cancelled;
    }
    if lower.contains("unable to claim")
        || lower.contains("access denied")
        || lower.contains("busy")
        || lower.contains("networkerror")
    {
        return WebUsbError::ReaderBusy(raw.to_owned());
    }
    WebUsbError::Protocol(raw.to_owned())
}

#[derive(Deserialize)]
struct JsCcidProbe {
    ok: bool,
    #[serde(default)]
    code: String,
    #[serde(default)]
    product_name: String,
    #[serde(default)]
    manufacturer_name: String,
    #[serde(default)]
    response_b64: String,
    #[serde(default)]
    error: String,
}

/// Information returned after powering on a USB CCID smart card via WebUSB.
#[derive(Clone, Debug)]
pub(crate) struct WebUsbCcidReader {
    pub reader_name: String,
    pub atr_bytes: Vec<u8>,
    pub is_dnie: bool,
}

/// Attempt to probe a USB CCID reader via WebUSB (vendor-class `0xFF` or unlocked environments).
///
/// Always sends `PC_to_RDR_IccPowerOff`, releases the USB interface, and closes the device
/// before returning. Fails with [`WebUsbError::ProtectedClassBlocked`] when stock Chromium
/// enforces `kProtectedClasses` on standard USB Smart Card class `0x0B`.
pub(crate) async fn probe_usb_ccid_reader() -> Result<WebUsbCcidReader, WebUsbError> {
    let mut framer = CcidFramer::new(0, CcidExchangeLevel::ShortApdu);
    let (power_on_seq, power_on_frame) = framer.encode_power_on(CcidVoltage::Auto);
    let (_power_off_seq, power_off_frame) = framer.encode_power_off();

    let script = r#"
const [powerOnB64, powerOffB64] = await dioxus.recv();
if (!navigator || !navigator.usb) {
  return { ok: false, code: 'unsupported', error: 'navigator.usb unavailable' };
}
const b64ToU8 = (s) => {
  const bin = atob(s);
  const u8 = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
  return u8;
};
const u8ToB64 = (u8) => {
  let s = '';
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
  return btoa(s);
};

let device = null;
let claimedIf = null;
let epOutNum = null;
try {
  device = await navigator.usb.requestDevice({
    filters: [{ classCode: 0x0B }, { classCode: 0xFF }],
  });
  await device.open();
  if (device.configuration === null) {
    await device.selectConfiguration(1);
  }
  let targetIf = null;
  for (const iface of device.configuration.interfaces) {
    const alt = iface.alternates.find((a) => a.interfaceClass === 0x0B || a.interfaceClass === 0xFF);
    if (alt) { targetIf = { num: iface.interfaceNumber, alt }; break; }
  }
  if (!targetIf) {
    return { ok: false, code: 'no_ccid', error: 'No CCID or vendor bulk interface found' };
  }
  try {
    await device.claimInterface(targetIf.num);
    claimedIf = targetIf.num;
  } catch (claimErr) {
    const msg = String(claimErr && claimErr.message ? claimErr.message : claimErr);
    const name = String(claimErr && claimErr.name ? claimErr.name : '');
    return { ok: false, code: name === 'SecurityError' ? 'protected' : 'error', error: `${name}: ${msg}` };
  }
  const epOut = targetIf.alt.endpoints.find((e) => e.direction === 'out' && e.type === 'bulk');
  const epIn = targetIf.alt.endpoints.find((e) => e.direction === 'in' && e.type === 'bulk');
  if (!epOut || !epIn) {
    return { ok: false, code: 'no_ccid', error: 'Bulk IN/OUT endpoints not found' };
  }
  epOutNum = epOut.endpointNumber;
  await device.transferOut(epOut.endpointNumber, b64ToU8(powerOnB64));
  let replyBytes = new Uint8Array(0);
  for (let wtx = 0; wtx <= 32; wtx++) {
    const reply = await device.transferIn(epIn.endpointNumber, 272);
    if (!reply.data || reply.data.byteLength < 10) break;
    replyBytes = new Uint8Array(reply.data.buffer, reply.data.byteOffset, reply.data.byteLength);
    // bStatus bits 7..6 == 0x80 means CCID Waiting Time Extension
    if ((replyBytes[7] & 0xC0) !== 0x80) break;
  }
  return {
    ok: true,
    code: 'ok',
    product_name: device.productName || 'USB CCID Reader',
    manufacturer_name: device.manufacturerName || '',
    response_b64: u8ToB64(replyBytes),
    error: '',
  };
} catch (err) {
  const msg = String(err && err.message ? err.message : err);
  const name = String(err && err.name ? err.name : '');
  return { ok: false, code: name || 'error', error: `${name}: ${msg}` };
} finally {
  if (device && device.opened) {
    if (claimedIf !== null && epOutNum !== null) {
      try { await device.transferOut(epOutNum, b64ToU8(powerOffB64)); } catch {}
    }
    if (claimedIf !== null) {
      try { await device.releaseInterface(claimedIf); } catch {}
    }
    try { await device.close(); } catch {}
  }
}
"#;
    let eval = document::eval(script);
    if eval
        .send((B64.encode(&power_on_frame), B64.encode(&power_off_frame)))
        .is_err()
    {
        return Err(WebUsbError::Protocol(
            "failed to invoke WebUSB bridge".to_owned(),
        ));
    }
    let res = eval
        .join::<JsCcidProbe>()
        .await
        .map_err(|_| WebUsbError::Protocol("WebUSB bridge call failed".to_owned()))?;
    if !res.ok {
        return Err(match res.code.as_str() {
            "unsupported" => WebUsbError::UnsupportedBrowser,
            "protected" => WebUsbError::ProtectedClassBlocked,
            "no_ccid" => WebUsbError::NoCcidInterface,
            _ => classify_webusb_error(&res.error),
        });
    }
    let raw_reply = B64
        .decode(res.response_b64.as_bytes())
        .map_err(|_| WebUsbError::Protocol("invalid base64 CCID reply".to_owned()))?;
    let parsed = CcidFramer::decode_response(&raw_reply, power_on_seq)
        .map_err(|e| WebUsbError::Protocol(format!("CCID decode error: {e:?}")))?;
    if parsed.icc_status == CcidIccStatus::NoIccPresent {
        return Err(WebUsbError::Protocol("no smart card in slot".to_owned()));
    }
    if parsed.cmd_status == CcidCommandStatus::Failed {
        return Err(WebUsbError::Protocol(format!(
            "CCID power-on failed (bError=0x{:02X})",
            parsed.error
        )));
    }
    let is_dnie = firmica_dnie::is_dnie_atr(&parsed.data);
    let reader_name = if res.manufacturer_name.is_empty() {
        res.product_name
    } else {
        format!("{} {}", res.manufacturer_name, res.product_name)
    };
    Ok(WebUsbCcidReader {
        reader_name,
        atr_bytes: parsed.data,
        is_dnie,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_ccid_power_on_power_off_slot_status_and_xfr_block() {
        let mut framer = CcidFramer::new(0, CcidExchangeLevel::ShortApdu);

        let (s1, pwr_on) = framer.encode_power_on(CcidVoltage::Auto);
        assert_eq!(s1, 1);
        assert_eq!(
            pwr_on,
            vec![0x62, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
        );

        let (s2, status) = framer.encode_get_slot_status();
        assert_eq!(s2, 2);
        assert_eq!(
            status,
            vec![0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00]
        );

        let select_mf = [0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00];
        let (s3, xfr) = framer.encode_xfr_block(&select_mf, 0x00, 0x0000).unwrap();
        assert_eq!(s3, 3);
        assert_eq!(xfr[0], 0x6F);
        assert_eq!(&xfr[1..5], &7u32.to_le_bytes());
        assert_eq!(xfr[5], 0x00);
        assert_eq!(xfr[6], 3);
        assert_eq!(&xfr[10..], &select_mf);

        let (s4, pwr_off) = framer.encode_power_off();
        assert_eq!(s4, 4);
        assert_eq!(
            pwr_off,
            vec![0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn sequence_numbers_wrap_cleanly_at_u8_boundary() {
        let mut framer = CcidFramer {
            slot: 1,
            seq: 254,
            exchange_level: CcidExchangeLevel::Tpdu,
        };
        let (s1, _) = framer.encode_get_slot_status();
        let (s2, _) = framer.encode_get_slot_status();
        let (s3, _) = framer.encode_get_slot_status();
        assert_eq!((s1, s2, s3), (255, 0, 1));
    }

    #[test]
    fn decodes_data_block_slot_status_and_handles_time_extension_loop() {
        let dnie_atr = [
            0x3B, 0x7F, 0x96, 0x00, 0x00, 0x00, 0x6A, 0x44, 0x4E, 0x49, 0x65, 0x10, 0x02,
        ];
        let mut wtx1 = vec![0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x80, 0x01, 0x00];
        let wtx2 = vec![0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x80, 0x02, 0x00];
        let mut ok_pkt = vec![0x80];
        ok_pkt.extend_from_slice(&(dnie_atr.len() as u32).to_le_bytes());
        ok_pkt.extend_from_slice(&[0x00, 0x07, 0x00, 0x00, 0x00]);
        ok_pkt.extend_from_slice(&dnie_atr);

        let mut queue = vec![ok_pkt, wtx2, wtx1.clone()];
        let resp = CcidFramer::receive_with_time_extension(7, || Ok(queue.pop().unwrap())).unwrap();
        assert!(resp.is_ok());
        assert_eq!(resp.data, dnie_atr);
        assert!(firmica_dnie::is_dnie_atr(&resp.data));

        // SlotStatus with card absent fails closed
        let absent = [0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x02, 0xFE, 0x00];
        assert_eq!(
            CcidFramer::receive_with_time_extension(9, || Ok(absent.to_vec())),
            Err(CcidError::CardAbsent)
        );

        // Unbounded WTX responses fail closed after MAX_CCID_TIME_EXTENSIONS
        wtx1[6] = 0x0B;
        assert_eq!(
            CcidFramer::receive_with_time_extension(0x0B, || Ok(wtx1.clone())),
            Err(CcidError::TimeExtensionLimit)
        );

        // Sequence mismatch and truncated length rejected
        assert_eq!(
            CcidFramer::decode_response(&absent, 0x0A),
            Err(CcidError::SequenceMismatch {
                expected: 0x0A,
                actual: 0x09
            })
        );
        let bad_len = [0x80, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        assert_eq!(
            CcidFramer::decode_response(&bad_len, 1),
            Err(CcidError::LengthMismatch {
                declared: 16,
                available: 0
            })
        );
    }

    #[test]
    fn dw_features_and_extended_apdu_chaining_work() {
        assert_eq!(
            CcidExchangeLevel::from_dw_features(0x0001_00BA),
            CcidExchangeLevel::Tpdu
        );
        assert_eq!(
            CcidExchangeLevel::from_dw_features(0x0002_00BA),
            CcidExchangeLevel::ShortApdu
        );
        assert_eq!(
            CcidExchangeLevel::from_dw_features(0x0004_00BA),
            CcidExchangeLevel::ShortAndExtendedApdu
        );

        let big_apdu = vec![0xAA; 600];

        // Short-APDU reader rejects oversized APDU
        let mut short_framer = CcidFramer::new(0, CcidExchangeLevel::ShortApdu);
        assert_eq!(
            short_framer.encode_apdu_blocks(&big_apdu, 261),
            Err(CcidError::ApduTooLarge)
        );

        // Extended-APDU reader chains with 0x0001 (start), 0x0003 (middle), 0x0002 (end)
        let mut ext_framer = CcidFramer::new(0, CcidExchangeLevel::ShortAndExtendedApdu);
        let frames = ext_framer.encode_apdu_blocks(&big_apdu, 250).unwrap();
        assert_eq!(frames.len(), 3);
        assert_eq!(u16::from_le_bytes([frames[0].1[8], frames[0].1[9]]), 0x0001);
        assert_eq!(u16::from_le_bytes([frames[1].1[8], frames[1].1[9]]), 0x0003);
        assert_eq!(u16::from_le_bytes([frames[2].1[8], frames[2].1[9]]), 0x0002);
        let reassembled: Vec<u8> = frames.iter().flat_map(|(_, f)| &f[10..]).copied().collect();
        assert_eq!(reassembled, big_apdu);
    }

    #[test]
    fn classifies_chromium_protected_class_error() {
        assert_eq!(
            classify_webusb_error(
                "SecurityError: Failed to execute 'claimInterface' on 'USBDevice': The requested interface implements a protected class."
            ),
            WebUsbError::ProtectedClassBlocked
        );
        assert_eq!(
            classify_webusb_error("NotFoundError: No device selected."),
            WebUsbError::Cancelled
        );
        assert!(matches!(
            classify_webusb_error("NetworkError: Unable to claim interface."),
            WebUsbError::ReaderBusy(_)
        ));
    }
}
