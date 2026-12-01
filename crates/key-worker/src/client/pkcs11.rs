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
    /// Open metadata and usable capabilities for an explicitly selected token certificate.
    ///
    /// Only the packaged worker loads the explicitly trusted module. The certificate URI
    /// must have a nonempty binary object ID. The worker resolves a unique private key
    /// with that ID and performs no signing probe. Call `close` after signing or
    /// cancellation and check its result before publishing any signature.
    ///
    /// # Errors
    /// Fails for invalid paths or locators, unavailable or ambiguous objects, authentication
    /// or policy failures, or worker IPC and cleanup errors.
    pub fn open_pkcs11(
        executable: &Path,
        module: &Path,
        certificate: &str,
        pins: Pkcs11Pins,
    ) -> Result<Self, WorkerError> {
        Self::open_pkcs11_if_active(executable, module, certificate, pins, &|| false)
    }

    /// Open an authenticated token session while observing cancellation.
    ///
    /// # Errors
    /// Also reports cancellation or failure to reap the cancelled worker.
    pub fn open_pkcs11_if_active(
        executable: &Path,
        module: &Path,
        certificate: &str,
        pins: Pkcs11Pins,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        Self::open_pkcs11_with_fingerprint(executable, module, None, certificate, pins, cancelled)
    }

    /// Open a module, checking its approved fingerprint in the controlled worker.
    ///
    /// # Errors
    /// Includes module replacement, authentication, cancellation and worker failures.
    pub fn open_pkcs11_with_fingerprint(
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
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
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
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (executable, module, fingerprint, certificate, pins);
            Err(WorkerError::UnsupportedPlatform)
        }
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

/// Inspect an explicitly trusted local PKCS#11 module in a controlled child.
///
/// Both paths must be absolute, and the module path must be UTF-8. Use the
/// packaged worker from the same build and a trusted module from local
/// configuration. Never derive the
/// module path from an invocation or an object URI. Enumeration uses read-only
/// sessions, requires no PIN and performs no signing operation. A certificate's
/// presence establishes neither access to a matching key nor certificate trust.
/// Discovery with no initialized tokens succeeds with an empty list.
///
/// # Errors
/// Fails on unsupported platforms, invalid paths, module or token errors,
/// ambiguous selectors, oversized replies, or a worker failure. The child
/// must close its sessions, finalize the module and exit successfully before
/// discovery results are returned.
pub fn discover_pkcs11(executable: &Path, module: &Path) -> Result<Vec<Pkcs11Token>, WorkerError> {
    discover_pkcs11_if_active(executable, module, &|| false)
}

/// Discover public token certificates while observing cancellation.
///
/// # Errors
/// Also reports cancellation or failure to reap the cancelled worker.
pub fn discover_pkcs11_if_active(
    executable: &Path,
    module: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<Pkcs11Token>, WorkerError> {
    discover_pkcs11_with_fingerprint(executable, module, None, cancelled)
}

/// Discover a module, checking its approved fingerprint in the controlled worker.
///
/// # Errors
/// Includes module replacement, cancellation and worker failures.
pub fn discover_pkcs11_with_fingerprint(
    executable: &Path,
    module: &Path,
    fingerprint: Option<[u8; 32]>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<Pkcs11Token>, WorkerError> {
    if cancelled() {
        return Err(WorkerError::Cancelled);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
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
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (executable, module, fingerprint);
        Err(WorkerError::UnsupportedPlatform)
    }
}
