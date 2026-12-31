//! Optional PC/SC smart-card [`ApduTransport`] adapter (enabled via `features = ["pcsc"]`).
//!
//! Works directly against system `pcscd` (Linux/macOS) or WinSCard (Windows) without
//! OpenSC or PKCS#11 middleware.

use crate::{ApduTransport, DnieError};
use pcsc::{Card, Context, Disposition, Error as PcscError, Protocols, Scope, ShareMode};
use std::ffi::CString;

/// Maximum response APDU buffer (64 KiB + 2 status bytes).
const MAX_APDU_RESP: usize = 65538;

/// Live PC/SC smart-card handle that releases the card cleanly with `LeaveCard` on drop.
pub struct PcscTransport {
    card: Option<Card>,
    atr: Vec<u8>,
}

impl PcscTransport {
    /// Enumerate all connected PC/SC reader names, returning `Ok(vec![])` gracefully if
    /// `pcscd` / WinSCard is stopped or no readers are attached.
    pub fn list_readers() -> Result<Vec<String>, DnieError> {
        let ctx = match Context::establish(Scope::User) {
            Ok(c) => c,
            Err(_) => return Ok(Vec::new()),
        };
        let mut names_buf = [0u8; 4096];
        let readers = match ctx.list_readers(&mut names_buf) {
            Ok(r) => r,
            Err(_) => return Ok(Vec::new()),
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

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        let card = self.card.as_ref().ok_or(DnieError::TokenRemoved)?;
        let mut buf = vec![0u8; MAX_APDU_RESP];
        let resp = card.transmit(apdu, &mut buf).map_err(map_pcsc_error)?;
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
