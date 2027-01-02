//! Optional PC/SC smart-card [`ApduTransport`] adapter (enabled via `features = ["pcsc"]`).
//!
//! Works directly against system `pcscd` (Linux/macOS) or WinSCard (Windows) without
//! OpenSC or PKCS#11 middleware. Reuses a single internal receive buffer across APDU
//! exchanges and supports exclusive PC/SC card transactions (`begin_transaction`) so
//! concurrent processes cannot reset CWA-14890 or PACE Secure Messaging counters.

use crate::{ApduTransport, DnieError};
use pcsc::{
    Card, Context, Disposition, Error as PcscError, Protocols, Scope, ShareMode, Transaction,
};
use std::ffi::CString;

/// Maximum response APDU buffer (64 KiB + 2 status bytes).
const MAX_APDU_RESP: usize = 65538;

/// Live PC/SC smart-card handle that releases the card cleanly with `LeaveCard` on drop.
pub struct PcscTransport {
    card: Option<Card>,
    atr: Vec<u8>,
    rx_buf: Vec<u8>,
}

/// Exclusive PC/SC card transaction (`SCardBeginTransaction` / `SCardEndTransaction`)
/// implementing [`ApduTransport`] so multi-APDU Secure Messaging sessions run atomically.
pub struct PcscTransaction<'a> {
    tx: Transaction<'a>,
    atr: &'a [u8],
    rx_buf: &'a mut Vec<u8>,
}

impl PcscTransport {
    /// Enumerate all connected PC/SC reader names, returning `Ok(vec![])` gracefully if
    /// `pcscd` / WinSCard is stopped or no readers are attached, and returning `Err` on
    /// unexpected PC/SC subsystem errors.
    pub fn list_readers() -> Result<Vec<String>, DnieError> {
        let ctx = match Context::establish(Scope::User) {
            Ok(c) => c,
            Err(PcscError::NoService | PcscError::ServiceStopped) => return Ok(Vec::new()),
            Err(err) => return Err(map_pcsc_error(err)),
        };
        let len = match ctx.list_readers_len() {
            Ok(0) => return Ok(Vec::new()),
            Ok(n) => n,
            Err(
                PcscError::NoReadersAvailable | PcscError::NoService | PcscError::ServiceStopped,
            ) => {
                return Ok(Vec::new());
            }
            Err(err) => return Err(map_pcsc_error(err)),
        };
        let mut names_buf = vec![0u8; len];
        let readers = match ctx.list_readers(&mut names_buf) {
            Ok(r) => r,
            Err(PcscError::NoReadersAvailable) => return Ok(Vec::new()),
            Err(err) => return Err(map_pcsc_error(err)),
        };
        Ok(readers
            .filter_map(|cstr| cstr.to_str().ok().map(ToOwned::to_owned))
            .collect())
    }

    /// Connect to the card currently inserted in `reader_name` using `ShareMode::Shared`.
    /// Returns `Ok(None)` when the reader is empty (`NoSmartcard` / `RemovedCard`).
    pub fn connect(reader_name: &str) -> Result<Option<Self>, DnieError> {
        let ctx = match Context::establish(Scope::User) {
            Ok(c) => c,
            Err(PcscError::NoService | PcscError::ServiceStopped) => return Ok(None),
            Err(_) => return Err(DnieError::Unavailable),
        };
        let c_name = CString::new(reader_name).map_err(|_| DnieError::Protocol)?;
        let card = match ctx.connect(&c_name, ShareMode::Shared, Protocols::ANY) {
            Ok(c) => c,
            Err(PcscError::NoSmartcard | PcscError::RemovedCard | PcscError::UnknownReader) => {
                return Ok(None);
            }
            Err(_) => return Err(DnieError::TokenIdentity),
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
            rx_buf: vec![0u8; MAX_APDU_RESP],
        }))
    }

    /// Begin an exclusive PC/SC card transaction (`SCardBeginTransaction`) guarding a
    /// multi-APDU CWA-14890 or PACE Secure Messaging sequence against interleaving.
    ///
    /// Dropping the returned [`PcscTransaction`] ends the transaction with `LeaveCard`.
    pub fn begin_transaction(&mut self) -> Result<PcscTransaction<'_>, DnieError> {
        let card = self.card.as_mut().ok_or(DnieError::TokenRemoved)?;
        let tx = card.transaction().map_err(map_pcsc_error)?;
        Ok(PcscTransaction {
            tx,
            atr: &self.atr,
            rx_buf: &mut self.rx_buf,
        })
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

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        let card = self.card.as_ref().ok_or(DnieError::TokenRemoved)?;
        let resp = card
            .transmit(apdu, &mut self.rx_buf)
            .map_err(map_pcsc_error)?;
        Ok(resp.to_vec())
    }
}

impl ApduTransport for PcscTransaction<'_> {
    fn atr(&self) -> &[u8] {
        self.atr
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        let resp = self
            .tx
            .transmit(apdu, self.rx_buf)
            .map_err(map_pcsc_error)?;
        Ok(resp.to_vec())
    }
}

fn map_pcsc_error(err: PcscError) -> DnieError {
    match err {
        PcscError::RemovedCard | PcscError::NoSmartcard | PcscError::ResetCard => {
            DnieError::TokenRemoved
        }
        PcscError::NoService | PcscError::ServiceStopped | PcscError::NoReadersAvailable => {
            DnieError::Unavailable
        }
        _ => DnieError::TokenIdentity,
    }
}
