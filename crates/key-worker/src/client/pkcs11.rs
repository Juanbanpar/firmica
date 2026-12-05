use crate::WorkerError;
use secrecy::SecretString;
use std::path::Path;

/// Explicit PKCS#11 authentication input. Never used for passive discovery.
pub struct Pkcs11Pins {
    /// Token USER PIN. Empty selects the token's protected authentication path.
    pub user: SecretString,
    /// Separate per-signature PIN for an always-authenticate key using host PINs.
    pub context: Option<SecretString>,
}

impl crate::WorkerKey {
    /// Open metadata and signing capabilities for an explicitly selected token certificate.
    ///
    /// Loads the trusted module inside the worker, verifying `fingerprint` when
    /// provided. `certificate` must include a nonempty binary object ID; the
    /// worker resolves a unique matching private key without performing a
    /// signing probe. Call [`Self::close`] and check its result before
    /// publishing any signature.
    ///
    /// # Errors
    /// Fails for invalid paths or locators, unavailable or ambiguous objects,
    /// authentication or policy failures, module replacement, cancellation, or
    /// worker IPC/cleanup errors.
    pub fn open_pkcs11(
        executable: &Path,
        module: &Path,
        fingerprint: Option<[u8; 32]>,
        certificate: &str,
        pins: Pkcs11Pins,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput);
        }
        let frame = crate::wire::pkcs11::open_request(module, fingerprint, certificate, &pins)?;
        drop(pins);
        Self::connect(
            || crate::process::Process::spawn(executable),
            frame,
            crate::TOKEN_INTERACTION_TIMEOUT,
            cancelled,
        )
    }
}

/// A publicly visible, persistent X.509 certificate reported by a PKCS#11 token.
#[derive(Eq, PartialEq)]
pub struct Pkcs11Certificate {
    /// Object URI scoped to its token, without query attributes or credentials.
    pub uri: String,
    /// Exact bytes reported by the token for this certificate.
    pub der: Vec<u8>,
}

/// An initialized PKCS#11 token and its publicly visible certificates.
#[derive(Eq, PartialEq)]
pub struct Pkcs11Token {
    /// Token URI based on its identity metadata, without a slot ID or credentials.
    pub uri: String,
    /// Persistent public X.509 objects seen without logging in.
    pub certificates: Vec<Pkcs11Certificate>,
}

/// Inspect an explicitly trusted local PKCS#11 module in a controlled worker.
///
/// Both paths must be absolute (`module` must be UTF-8) and must come from
/// local configuration, never from an invocation or object URI. Verifies
/// `fingerprint` before loading when provided. Enumeration uses read-only
/// sessions and public certificates only; returns an empty list when no
/// initialized tokens are present.
///
/// # Errors
/// Fails on unsupported platforms, invalid paths, module or token errors,
/// ambiguous selectors, module replacement, oversized replies, cancellation, or
/// unconfirmed worker shutdown.
pub fn discover_pkcs11(
    executable: &Path,
    module: &Path,
    fingerprint: Option<[u8; 32]>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<Pkcs11Token>, WorkerError> {
    if cancelled() {
        return Err(WorkerError::Cancelled);
    }
    use crate::{process::Process, wire};

    if !executable.is_absolute() {
        return Err(WorkerError::InvalidInput);
    }
    let request = wire::pkcs11::request(module, fingerprint)?;
    super::discover(
        || Process::spawn(executable),
        request,
        cancelled,
        wire::pkcs11::decode_reply,
    )
}
