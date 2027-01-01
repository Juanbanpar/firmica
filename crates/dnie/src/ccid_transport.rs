//! Optional USB CCID Rev 1.1 [`ApduTransport`] adapter bridging `firmica-ccid`
//! directly into `firmica-dnie` (enabled via `features = ["ccid"]`).
//!
//! Transport-agnostic and 100% pure Rust (WASM/WebUSB/`nusb`/`rusb` compatible):
//! supply bulk-OUT write and bulk-IN read callbacks to drive contact Spanish DNIe,
//! FNMT CERES 4.30+, or ISO/IEC 7816-4 PKCS#15 smart cards without `pcscd` or OpenSC.

use crate::{ApduTransport, DnieError};
use firmica_ccid::{
    CcidClassDescriptor, CcidError, CcidExchangeLevel, CcidFramer, CcidVoltage,
    RDR_TO_PC_DATA_BLOCK, RDR_TO_PC_PARAMETERS, RDR_TO_PC_SLOT_STATUS,
};

/// Bridge implementing [`ApduTransport`] over any USB CCID bulk-OUT / bulk-IN pair.
pub struct CcidApduTransport<W, R> {
    framer: CcidFramer,
    max_chunk: usize,
    atr: Vec<u8>,
    write_packet: W,
    read_packet: R,
}

impl<W, R> CcidApduTransport<W, R>
where
    W: FnMut(&[u8]) -> Result<(), CcidError>,
    R: FnMut() -> Result<Vec<u8>, CcidError>,
{
    /// Power on the ICC slot via `PC_to_RDR_IccPowerOn`, capture its ATR, and return
    /// an active [`ApduTransport`] ready for [`crate::discover_on_transport`] or
    /// [`crate::open_signing_key_on_transport`].
    pub fn power_on(
        mut framer: CcidFramer,
        max_chunk: usize,
        voltage: CcidVoltage,
        mut write_packet: W,
        mut read_packet: R,
    ) -> Result<Self, DnieError> {
        if max_chunk == 0 {
            return Err(DnieError::TokenUnsupported);
        }
        let slot = framer.slot();
        let (seq, cmd) = framer.encode_power_on(voltage);
        write_packet(&cmd).map_err(map_ccid_error)?;
        let resp = CcidFramer::receive_for_slot_with_time_extension(
            slot,
            seq,
            Some(RDR_TO_PC_DATA_BLOCK),
            &mut read_packet,
        )
        .map_err(map_ccid_error)?;
        Ok(Self {
            framer,
            max_chunk,
            atr: resp.data,
            write_packet,
            read_packet,
        })
    }

    /// Convenience constructor deriving [`CcidFramer`] exchange level and bulk chunk
    /// size directly from a parsed USB [`CcidClassDescriptor`].
    ///
    /// Fails closed with [`DnieError::TokenUnsupported`] when `slot > descriptor.max_slot_index`
    /// or the reader only supports character-level exchanges (`CcidExchangeLevel::Character`),
    /// which cannot carry ISO 7816-4 APDUs.
    pub fn power_on_from_descriptor(
        slot: u8,
        descriptor: &CcidClassDescriptor,
        voltage: CcidVoltage,
        write_packet: W,
        read_packet: R,
    ) -> Result<Self, DnieError> {
        if slot > descriptor.max_slot_index
            || descriptor.exchange_level() == CcidExchangeLevel::Character
        {
            return Err(DnieError::TokenUnsupported);
        }
        let framer = CcidFramer::new(slot, descriptor.exchange_level());
        Self::power_on(
            framer,
            descriptor.max_xfr_chunk(),
            voltage,
            write_packet,
            read_packet,
        )
    }

    /// Issue `PC_to_RDR_SetParameters` (`0x61`) for readers that do not perform
    /// automatic PPS/parameter negotiation (`dwFeatures & 0x02 == 0`).
    pub fn set_parameters(
        &mut self,
        protocol: u8,
        protocol_data: &[u8],
    ) -> Result<Vec<u8>, DnieError> {
        let slot = self.framer.slot();
        let (seq, cmd) = self
            .framer
            .encode_set_parameters(protocol, protocol_data)
            .map_err(map_ccid_error)?;
        (self.write_packet)(&cmd).map_err(map_ccid_error)?;
        let resp = CcidFramer::receive_for_slot_with_time_extension(
            slot,
            seq,
            Some(RDR_TO_PC_PARAMETERS),
            &mut self.read_packet,
        )
        .map_err(map_ccid_error)?;
        Ok(resp.data)
    }

    /// Power off the ICC slot cleanly (`PC_to_RDR_IccPowerOff`).
    pub fn power_off(mut self) -> Result<(), DnieError> {
        let slot = self.framer.slot();
        let (seq, cmd) = self.framer.encode_power_off();
        (self.write_packet)(&cmd).map_err(map_ccid_error)?;
        let _ = CcidFramer::receive_for_slot_with_time_extension(
            slot,
            seq,
            Some(RDR_TO_PC_SLOT_STATUS),
            &mut self.read_packet,
        )
        .map_err(map_ccid_error)?;
        Ok(())
    }

    /// Borrow the underlying [`CcidFramer`].
    pub fn framer(&self) -> &CcidFramer {
        &self.framer
    }
}

impl<W, R> ApduTransport for CcidApduTransport<W, R>
where
    W: FnMut(&[u8]) -> Result<(), CcidError>,
    R: FnMut() -> Result<Vec<u8>, CcidError>,
{
    fn atr(&self) -> &[u8] {
        &self.atr
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        self.framer
            .exchange_apdu_chained(
                apdu,
                self.max_chunk,
                &mut self.write_packet,
                &mut self.read_packet,
            )
            .map_err(map_ccid_error)
    }
}

fn map_ccid_error(err: CcidError) -> DnieError {
    match err {
        CcidError::CardAbsent => DnieError::TokenRemoved,
        CcidError::ApduTooLarge => DnieError::TokenUnsupported,
        _ => DnieError::Protocol,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_ccid::{CcidExchangeLevel, RDR_TO_PC_DATA_BLOCK};
    use std::collections::VecDeque;

    #[test]
    fn ccid_apdu_transport_powers_on_and_exchanges_chained_apdus() {
        let dnie_atr = vec![
            0x3B, 0x7F, 0x96, 0x00, 0x00, 0x00, 0x6A, 0x44, 0x4E, 0x49, 0x65, 0x10, 0x02,
        ];
        let mk_resp = |seq: u8, chain: u8, data: &[u8]| -> Vec<u8> {
            let mut out = vec![RDR_TO_PC_DATA_BLOCK];
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&[0x00, seq, 0x00, 0x00, chain]);
            out.extend_from_slice(data);
            out
        };

        let mut in_queue = VecDeque::from([
            mk_resp(1, 0x00, &dnie_atr),
            mk_resp(2, 0x01, &[0xDE, 0xAD]),
            mk_resp(3, 0x02, &[0xBE, 0xEF, 0x90, 0x00]),
        ]);
        let framer = CcidFramer::new(0, CcidExchangeLevel::ShortAndExtendedApdu);
        let mut transport = CcidApduTransport::power_on(
            framer,
            261,
            CcidVoltage::Auto,
            |_out| Ok(()),
            move || in_queue.pop_front().ok_or(CcidError::MessageTooShort),
        )
        .expect("power_on succeeds");

        assert!(crate::is_dnie_atr(transport.atr()));
        let resp = transport
            .transmit_raw(&[0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00])
            .expect("chained APDU exchange succeeds");
        assert_eq!(resp, vec![0xDE, 0xAD, 0xBE, 0xEF, 0x90, 0x00]);
    }

    #[test]
    fn ccid_apdu_transport_enforces_descriptor_bounds_and_handles_params_and_power_off() {
        // Reject max_chunk == 0.
        let framer = CcidFramer::new(0, CcidExchangeLevel::ShortAndExtendedApdu);
        assert!(matches!(
            CcidApduTransport::power_on(
                framer,
                0,
                CcidVoltage::Auto,
                |_| Ok(()),
                || Ok(Vec::new())
            ),
            Err(DnieError::TokenUnsupported)
        ));

        // Build a synthetic 54-byte CCID class descriptor: max_slot_index = 0, Character level (dwFeatures = 0).
        let mut char_desc_raw = [0u8; 54];
        char_desc_raw[0] = 54;
        char_desc_raw[1] = 0x21;
        char_desc_raw[4] = 0; // max_slot_index = 0
        char_desc_raw[44..48].copy_from_slice(&271u32.to_le_bytes()); // dwMaxCCIDMessageLength
        let char_desc = CcidClassDescriptor::parse(&char_desc_raw).unwrap();
        assert!(matches!(
            CcidApduTransport::power_on_from_descriptor(
                0,
                &char_desc,
                CcidVoltage::Auto,
                |_| Ok(()),
                || Ok(Vec::new())
            ),
            Err(DnieError::TokenUnsupported)
        ));

        // Extended APDU descriptor (dwFeatures = 0x0004_0000): reject out-of-range slot 1.
        let mut apdu_desc_raw = char_desc_raw;
        apdu_desc_raw[40..44].copy_from_slice(&0x0004_0000u32.to_le_bytes());
        let apdu_desc = CcidClassDescriptor::parse(&apdu_desc_raw).unwrap();
        assert!(matches!(
            CcidApduTransport::power_on_from_descriptor(
                1,
                &apdu_desc,
                CcidVoltage::Auto,
                |_| Ok(()),
                || Ok(Vec::new())
            ),
            Err(DnieError::TokenUnsupported)
        ));

        // Slot 0 succeeds with power_on_from_descriptor -> set_parameters -> power_off.
        let mk_pkt = |msg_type: u8, seq: u8, data: &[u8]| -> Vec<u8> {
            let mut p = vec![msg_type];
            p.extend_from_slice(&(data.len() as u32).to_le_bytes());
            p.extend_from_slice(&[0x00, seq, 0x00, 0x00, 0x00]);
            p.extend_from_slice(data);
            p
        };
        let mut q = VecDeque::from([
            mk_pkt(RDR_TO_PC_DATA_BLOCK, 1, &[0x3B, 0x00]),
            mk_pkt(RDR_TO_PC_PARAMETERS, 2, &[0x11, 0x00, 0x00, 0x0A, 0x00]),
            mk_pkt(RDR_TO_PC_SLOT_STATUS, 3, &[]),
        ]);
        let mut transport = CcidApduTransport::power_on_from_descriptor(
            0,
            &apdu_desc,
            CcidVoltage::Auto,
            |_| Ok(()),
            move || q.pop_front().ok_or(CcidError::MessageTooShort),
        )
        .unwrap();
        let params = transport
            .set_parameters(0x00, &[0x11, 0x00, 0x00, 0x0A, 0x00])
            .unwrap();
        assert_eq!(params, vec![0x11, 0x00, 0x00, 0x0A, 0x00]);
        transport.power_off().unwrap();
    }
}
