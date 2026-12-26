//! PC/SC smart-card transport adapter implementing [`firmica_dnie::ApduTransport`].

use crate::WorkerError;
use firmica_dnie::{ApduTransport, DnieError};
use pcsc::{Card, Context, Disposition, Error as PcscError, Protocols, Scope, ShareMode};
use std::ffi::CString;

/// Maximum response APDU buffer (64 KiB + 2 status bytes).
const MAX_APDU_RESP: usize = 65538;

/// Live PC/SC smart-card handle that releases the card cleanly with `LeaveCard` on drop.
pub(crate) struct PcscTransport {
    card: Option<Card>,
    atr: Vec<u8>,
}

impl PcscTransport {
    /// Enumerate all connected PC/SC reader names, returning `Ok(vec![])` gracefully if
    /// `pcscd` / WinSCard is stopped or no readers are attached.
    pub(super) fn list_readers() -> Result<Vec<String>, WorkerError> {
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
    /// Returns `Ok(None)` when the reader is empty (`NoSmartcard`).
    pub(super) fn connect(reader_name: &str) -> Result<Option<Self>, WorkerError> {
        let ctx = match Context::establish(Scope::User) {
            Ok(c) => c,
            Err(PcscError::NoService | PcscError::ServiceStopped) => return Ok(None),
            Err(_) => return Err(WorkerError::Unavailable),
        };
        let c_name = CString::new(reader_name).map_err(|_| WorkerError::InvalidInput)?;
        let card = match ctx.connect(&c_name, ShareMode::Shared, Protocols::ANY) {
            Ok(c) => c,
            Err(PcscError::NoSmartcard | PcscError::RemovedCard | PcscError::UnknownReader) => {
                return Ok(None);
            }
            Err(_) => return Err(WorkerError::TokenIdentity),
        };
        let mut name_buf = [0u8; 512];
        let mut atr_buf = [0u8; 64];
        let status = card
            .status2(&mut name_buf, &mut atr_buf)
            .map_err(|e| map_dnie_error(map_pcsc_error(e)))?;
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

pub(super) fn map_dnie_error(err: DnieError) -> WorkerError {
    match err {
        DnieError::TokenRemoved => WorkerError::TokenRemoved,
        DnieError::TokenCanIncorrect => WorkerError::TokenCanIncorrect,
        DnieError::TokenPinIncorrect { retries_left } => {
            WorkerError::TokenPinIncorrect { retries_left }
        }
        DnieError::TokenPinLocked => WorkerError::TokenPinLocked,
        DnieError::TokenAuthentication => WorkerError::TokenAuthentication,
        DnieError::TokenIdentity => WorkerError::TokenIdentity,
        DnieError::TokenUnsupported => WorkerError::TokenUnsupported,
        DnieError::Protocol => WorkerError::Protocol,
        DnieError::Unavailable => WorkerError::Unavailable,
        _ => WorkerError::TokenIdentity,
    }
}
