//! PC/SC smart-card transport adapter delegating to [`firmica_dnie::PcscTransport`].

use crate::WorkerError;
use firmica_dnie::{ApduTransport, DnieError, PcscTransport as DniePcscTransport};

/// Live PC/SC smart-card handle backed by [`firmica_dnie::PcscTransport`].
pub(crate) struct PcscTransport(DniePcscTransport);

impl PcscTransport {
    /// Enumerate all connected PC/SC reader names, returning `Ok(vec![])` gracefully if
    /// `pcscd` / WinSCard is stopped or no readers are attached.
    pub(super) fn list_readers() -> Result<Vec<String>, WorkerError> {
        DniePcscTransport::list_readers().map_err(map_dnie_error)
    }

    /// Connect to the card currently inserted in `reader_name` using `ShareMode::Shared`.
    /// Returns `Ok(None)` when the reader is empty (`NoSmartcard`).
    pub(super) fn connect(reader_name: &str) -> Result<Option<Self>, WorkerError> {
        DniePcscTransport::connect(reader_name)
            .map(|opt| opt.map(Self))
            .map_err(map_dnie_error)
    }
}

impl ApduTransport for PcscTransport {
    fn atr(&self) -> &[u8] {
        self.0.atr()
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        self.0.transmit_raw(apdu)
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
