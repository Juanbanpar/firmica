use firmica_certificates::CertificateError;

/// Static failures without credentials, file paths, certificate data or native stacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WorkerError {
    /// No tested native resource-control implementation exists for this platform.
    #[error("controlled key import is unavailable on this platform")]
    UnsupportedPlatform,
    /// The executable path is not absolute or input exceeds the documented limits.
    #[error("invalid key-worker input")]
    InvalidInput,
    /// File inspection or key import rejected the selected input.
    #[error(transparent)]
    Import(#[from] CertificateError),
    /// A deadline expired. The worker is terminated and must not be reused.
    #[error("the key worker exceeded its operation deadline")]
    TimedOut,
    /// The operation was cancelled. Any worker started by it has been reaped.
    #[error("the key-worker operation was cancelled")]
    Cancelled,
    /// Startup, I/O or process termination failed; the reason is not inferred.
    #[error("the key worker is unavailable")]
    Unavailable,
    /// An unexpected, malformed or oversized IPC response was received.
    #[error("invalid key-worker response")]
    Protocol,
    /// Process cleanup could not be confirmed. Do not publish previous results.
    #[error("key-worker cleanup could not be confirmed")]
    CleanupFailed,
    /// The token could not authenticate with the supplied credentials.
    #[error("PKCS#11 authentication failed")]
    TokenAuthentication,
    /// The selected certificate or token object changed or disappeared.
    #[error("the selected PKCS#11 identity is unavailable or ambiguous")]
    TokenIdentity,
    /// The selected token key has no supported signing capability.
    #[error("the selected PKCS#11 identity cannot sign")]
    TokenUnsupported,
    /// The module differs from the locally authorized binary.
    #[error("the configured PKCS#11 module has changed")]
    TokenModuleChanged,
    /// The primary password did not unlock the selected NSS software database.
    #[error("NSS primary password authentication failed")]
    NssAuthentication,
    /// The selected NSS database or certificate changed or has no matching key.
    #[error("the selected NSS identity is unavailable")]
    NssIdentity,
    /// A compatible NSS runtime could not be loaded or initialized.
    #[error("NSS 3.98 or later is unavailable in the supported runtime locations")]
    NssRuntime,
}
