//! PC/SC discovery and signing session adapter delegating to [`firmica_dnie`].

use super::transport::{map_dnie_error, PcscTransport};
use crate::WorkerError;
use firmica_dnie::{
    discover_on_transport, open_signing_key_on_transport, DiscoveryResult, DnieError,
    DnieSigningKey,
};
use secrecy::SecretString;

/// Discover all DNIe / ISO 7816-4 cards across connected PC/SC readers.
pub(crate) fn discover(can: Option<&SecretString>) -> Result<DiscoveryResult, WorkerError> {
    let readers = PcscTransport::list_readers()?;
    let mut result = DiscoveryResult::default();
    let mut pace_can_error: Option<DnieError> = None;

    for reader_name in readers {
        let Ok(Some(transport)) = PcscTransport::connect(&reader_name) else {
            continue;
        };
        if let Err(err) = discover_on_transport(&reader_name, transport, can, &mut result) {
            if matches!(err, DnieError::TokenCanIncorrect) {
                pace_can_error = Some(err);
            }
        }
    }
    if result.cards.is_empty() {
        if let Some(err) = pace_can_error {
            return Err(map_dnie_error(err));
        }
    }
    Ok(result)
}

/// Open and authenticate an explicitly selected PC/SC DNIe signing identity inside the worker.
pub(crate) fn open_signing_key(
    reader_name: &str,
    expected_cert_sha256: &[u8; 32],
    key_ref: u8,
    pin: SecretString,
    can: Option<SecretString>,
) -> Result<DnieSigningKey<PcscTransport>, WorkerError> {
    let transport = PcscTransport::connect(reader_name)?.ok_or(WorkerError::TokenRemoved)?;
    open_signing_key_on_transport(transport, expected_cert_sha256, key_ref, pin, can)
        .map_err(map_dnie_error)
}
