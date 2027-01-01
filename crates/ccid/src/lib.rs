//! Pure-Rust, zero-dependency USB CCID (Rev 1.1) smart card bulk-message framer
//! and response parser.
//!
//! Transport-agnostic and WASM-compatible: pair [`CcidFramer`] with `rusb`, `nusb`,
//! WebUSB, or virtual smart-card transports to drive ISO/IEC 7816-4 readers without
//! OS PC/SC daemons.
//!
//! # Example
//! ```
//! use firmica_ccid::{CcidExchangeLevel, CcidFramer, CcidVoltage};
//!
//! let mut framer = CcidFramer::new(0, CcidExchangeLevel::ShortApdu);
//! let (seq, frame) = framer.encode_power_on(CcidVoltage::Auto);
//! assert_eq!(seq, 1);
//! assert_eq!(frame.len(), 10);
//! assert_eq!(frame[0], 0x62);
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use std::fmt;

/// Fixed 10-byte CCID bulk message header size (USB CCID Rev 1.1 §6.1 / §6.2).
pub const CCID_HEADER_LEN: usize = 10;

/// `PC_to_RDR_IccPowerOn` bulk-OUT message type (CCID Rev 1.1 §6.1.1).
pub const PC_TO_RDR_ICC_POWER_ON: u8 = 0x62;
/// `PC_to_RDR_IccPowerOff` bulk-OUT message type (CCID Rev 1.1 §6.1.2).
pub const PC_TO_RDR_ICC_POWER_OFF: u8 = 0x63;
/// `PC_to_RDR_GetSlotStatus` bulk-OUT message type (CCID Rev 1.1 §6.1.3).
pub const PC_TO_RDR_GET_SLOT_STATUS: u8 = 0x65;
/// `PC_to_RDR_XfrBlock` bulk-OUT message type (CCID Rev 1.1 §6.1.4).
pub const PC_TO_RDR_XFR_BLOCK: u8 = 0x6F;

/// `RDR_to_PC_DataBlock` bulk-IN response type (CCID Rev 1.1 §6.2.1).
pub const RDR_TO_PC_DATA_BLOCK: u8 = 0x80;
/// `RDR_to_PC_SlotStatus` bulk-IN response type (CCID Rev 1.1 §6.2.2).
pub const RDR_TO_PC_SLOT_STATUS: u8 = 0x81;

/// Maximum consecutive CCID Waiting Time Extension (`bStatus` bits 7..6 = `0x80`) frames
/// tolerated for a single command before failing closed.
pub const MAX_CCID_TIME_EXTENSIONS: usize = 32;

/// Maximum APDU payload bytes accepted for `PC_to_RDR_XfrBlock` (extended APDU ceiling).
pub const MAX_CCID_PAYLOAD_LEN: usize = 65_544;

/// CCID `PC_to_RDR_IccPowerOn` `bPowerSelect` voltage selection (CCID Rev 1.1 §6.1.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum CcidVoltage {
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
pub enum CcidExchangeLevel {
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
    pub const fn from_dw_features(dw_features: u32) -> Self {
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
pub enum CcidIccStatus {
    /// An ICC is present and active (`0`).
    PresentActive,
    /// An ICC is present and inactive (`1`).
    PresentInactive,
    /// No ICC is present in the slot (`2`).
    NoIccPresent,
}

/// Command outcome from CCID `bStatus` bits 7..6 (`bmCommandStatus`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CcidCommandStatus {
    /// Command processed without error (`0x00`).
    ProcessedWithoutError,
    /// Command failed; see `bError` (`0x40`).
    Failed,
    /// Reader requests a Waiting Time Extension (`0x80`); host must read another bulk-IN frame.
    TimeExtensionRequested,
}

/// Typed errors from pure-Rust USB CCID message framing and status parsing.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CcidError {
    /// Bulk-IN packet is shorter than the 10-byte CCID header.
    MessageTooShort,
    /// Unexpected `bMessageType` in response header.
    UnexpectedMessageType(u8),
    /// Response `bSeq` does not match the transmitted command sequence number.
    SequenceMismatch {
        /// Expected command `bSeq`.
        expected: u8,
        /// Actual response `bSeq`.
        actual: u8,
    },
    /// Header `dwLength` exceeds the received packet payload bytes.
    LengthMismatch {
        /// Payload length declared in the CCID header.
        declared: usize,
        /// Remaining payload bytes available in the received buffer.
        available: usize,
    },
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

impl fmt::Display for CcidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MessageTooShort => f.write_str("CCID response shorter than 10-byte header"),
            Self::UnexpectedMessageType(t) => write!(f, "unexpected CCID message type 0x{t:02X}"),
            Self::SequenceMismatch { expected, actual } => {
                write!(
                    f,
                    "CCID sequence mismatch (expected {expected}, got {actual})"
                )
            }
            Self::LengthMismatch {
                declared,
                available,
            } => write!(
                f,
                "CCID payload length mismatch (declared {declared}, available {available})"
            ),
            Self::InvalidStatusBits(s) => write!(f, "invalid CCID bStatus bits 0x{s:02X}"),
            Self::CardAbsent => f.write_str("no smart card present in CCID slot"),
            Self::CommandFailed(code) => write!(f, "CCID command failed with bError=0x{code:02X}"),
            Self::TimeExtensionLimit => f.write_str("CCID waiting-time extension limit exceeded"),
            Self::ApduTooLarge => {
                f.write_str("APDU exceeds CCID payload ceiling or reader capability")
            }
        }
    }
}

impl std::error::Error for CcidError {}

/// Parsed CCID bulk-IN response (`RDR_to_PC_DataBlock` or `RDR_to_PC_SlotStatus`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CcidResponse {
    /// Raw CCID `bMessageType` (`0x80` or `0x81`).
    pub msg_type: u8,
    /// Target reader slot index (`bSlot`).
    pub slot: u8,
    /// Sequence number matching the originating command (`bSeq`).
    pub seq: u8,
    /// Decoded ICC presence and activation status (`bmICCStatus`).
    pub icc_status: CcidIccStatus,
    /// Decoded command execution outcome (`bmCommandStatus`).
    pub cmd_status: CcidCommandStatus,
    /// CCID `bError` code (meaningful when `cmd_status == CcidCommandStatus::Failed`).
    pub error: u8,
    /// `bChainParameter` (for `DataBlock`) or `bClockStatus` (for `SlotStatus`).
    pub chain_or_clock: u8,
    /// Payload bytes (`abData`) for `RDR_to_PC_DataBlock`, or empty for `RDR_to_PC_SlotStatus`.
    pub data: Vec<u8>,
}

impl CcidResponse {
    /// Returns `true` when the reader requested a Waiting Time Extension (`bStatus & 0xC0 == 0x80`).
    pub const fn is_time_extension(&self) -> bool {
        matches!(self.cmd_status, CcidCommandStatus::TimeExtensionRequested)
    }

    /// Returns `true` when the command succeeded with an active ICC.
    pub const fn is_ok(&self) -> bool {
        matches!(self.cmd_status, CcidCommandStatus::ProcessedWithoutError)
            && matches!(self.icc_status, CcidIccStatus::PresentActive)
    }
}

/// Pure-Rust stateful USB CCID Rev 1.1 command framer and response parser.
#[derive(Clone, Debug)]
pub struct CcidFramer {
    slot: u8,
    seq: u8,
    exchange_level: CcidExchangeLevel,
}

impl CcidFramer {
    /// Create a CCID framer for `slot` (usually `0`) and reader `exchange_level`.
    pub const fn new(slot: u8, exchange_level: CcidExchangeLevel) -> Self {
        Self {
            slot,
            seq: 0,
            exchange_level,
        }
    }

    /// Create a CCID framer starting from an explicit initial sequence counter `seq`.
    pub const fn with_seq(slot: u8, seq: u8, exchange_level: CcidExchangeLevel) -> Self {
        Self {
            slot,
            seq,
            exchange_level,
        }
    }

    /// Slot index bound to this framer.
    pub const fn slot(&self) -> u8 {
        self.slot
    }

    /// Current sequence counter (last emitted `bSeq`, or `0` before the first frame).
    pub const fn current_seq(&self) -> u8 {
        self.seq
    }

    /// Configured reader exchange level.
    pub const fn exchange_level(&self) -> CcidExchangeLevel {
        self.exchange_level
    }

    fn next_seq(&mut self) -> u8 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// Encode `PC_to_RDR_IccPowerOn` (`0x62`), returning `(bSeq, wire_bytes)`.
    pub fn encode_power_on(&mut self, voltage: CcidVoltage) -> (u8, Vec<u8>) {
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
    pub fn encode_power_off(&mut self) -> (u8, Vec<u8>) {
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
    pub fn encode_get_slot_status(&mut self) -> (u8, Vec<u8>) {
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
    pub fn encode_xfr_block(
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
    pub fn encode_apdu_blocks(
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
    pub fn decode_response(raw: &[u8], expected_seq: u8) -> Result<CcidResponse, CcidError> {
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
    pub fn receive_with_time_extension<F>(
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
        let mut framer = CcidFramer::with_seq(1, 254, CcidExchangeLevel::Tpdu);
        let (s1, _) = framer.encode_get_slot_status();
        let (s2, _) = framer.encode_get_slot_status();
        let (s3, _) = framer.encode_get_slot_status();
        assert_eq!((s1, s2, s3), (255, 0, 1));
    }

    #[test]
    fn decodes_data_block_slot_status_and_handles_time_extension_loop() {
        let atr = [
            0x3B, 0x7F, 0x96, 0x00, 0x00, 0x00, 0x6A, 0x44, 0x4E, 0x49, 0x65, 0x10, 0x02,
        ];
        let mut wtx1 = vec![0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x80, 0x01, 0x00];
        let wtx2 = vec![0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0x80, 0x02, 0x00];
        let mut ok_pkt = vec![0x80];
        ok_pkt.extend_from_slice(&(atr.len() as u32).to_le_bytes());
        ok_pkt.extend_from_slice(&[0x00, 0x07, 0x00, 0x00, 0x00]);
        ok_pkt.extend_from_slice(&atr);

        let mut queue = vec![ok_pkt, wtx2, wtx1.clone()];
        let resp = CcidFramer::receive_with_time_extension(7, || Ok(queue.pop().unwrap())).unwrap();
        assert!(resp.is_ok());
        assert_eq!(resp.data, atr);

        let absent = [0x81, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x02, 0xFE, 0x00];
        assert_eq!(
            CcidFramer::receive_with_time_extension(9, || Ok(absent.to_vec())),
            Err(CcidError::CardAbsent)
        );

        wtx1[6] = 0x0B;
        assert_eq!(
            CcidFramer::receive_with_time_extension(0x0B, || Ok(wtx1.clone())),
            Err(CcidError::TimeExtensionLimit)
        );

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

        let mut short_framer = CcidFramer::new(0, CcidExchangeLevel::ShortApdu);
        assert_eq!(
            short_framer.encode_apdu_blocks(&big_apdu, 261),
            Err(CcidError::ApduTooLarge)
        );

        let mut ext_framer = CcidFramer::new(0, CcidExchangeLevel::ShortAndExtendedApdu);
        let frames = ext_framer.encode_apdu_blocks(&big_apdu, 250).unwrap();
        assert_eq!(frames.len(), 3);
        assert_eq!(u16::from_le_bytes([frames[0].1[8], frames[0].1[9]]), 0x0001);
        assert_eq!(u16::from_le_bytes([frames[1].1[8], frames[1].1[9]]), 0x0003);
        assert_eq!(u16::from_le_bytes([frames[2].1[8], frames[2].1[9]]), 0x0002);
        let reassembled: Vec<u8> = frames.iter().flat_map(|(_, f)| &f[10..]).copied().collect();
        assert_eq!(reassembled, big_apdu);
    }
}
