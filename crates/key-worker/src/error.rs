#[cfg(any(feature = "keystore", feature = "pkcs11", feature = "nss"))]
use firmica_certificates::CertificateError;

/// Rejection of an encrypted container or its selected signing identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ImportError {
    /// The container encoding, structure or protection parameters are invalid.
    #[error("invalid key container")]
    InvalidContainer,
    /// The password contains a character the native importer cannot accept.
    #[error("the password contains an unsupported NUL character")]
    InvalidPassword,
    /// The password or protection could not unlock the selected key material.
    #[error("the key container could not be unlocked")]
    UnlockFailed,
    /// The selected entry does not contain a complete signing identity.
    #[error("the container has no complete signing identity")]
    MissingIdentity,
    /// The selected leaf certificate and private key do not match.
    #[error("the certificate and signing key do not match")]
    KeyMismatch,
    /// The key does not support a permitted signing profile.
    #[error("the signing key is unsupported")]
    UnsupportedKey,
    /// The native import backend failed.
    #[error("the key import backend failed")]
    BackendFailure,
}

#[cfg(any(feature = "keystore", feature = "pkcs11", feature = "nss"))]
impl From<CertificateError> for ImportError {
    fn from(error: CertificateError) -> Self {
        match error {
            CertificateError::InvalidEncoding => Self::InvalidContainer,
            CertificateError::EmptyCertificateSet => Self::MissingIdentity,
            CertificateError::KeyMismatch => Self::KeyMismatch,
            CertificateError::UnsupportedKey => Self::UnsupportedKey,
            CertificateError::BackendFailure => Self::BackendFailure,
        }
    }
}

/// Static failures without credentials, file paths, certificate data or native stacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WorkerError {
    /// The executable path is not absolute or input exceeds the documented limits.
    #[error("invalid key-worker input")]
    InvalidInput,
    /// File inspection or key import rejected the selected input.
    #[error(transparent)]
    Import(#[from] ImportError),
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
    /// The smart card or DNIe PIN is blocked (`SW=6983` or `0` retries left).
    #[error("smart card PIN is blocked")]
    TokenPinLocked,
    /// The smart card or DNIe PIN was rejected, with optional remaining retry count.
    #[error("smart card PIN is incorrect")]
    TokenPinIncorrect {
        /// Remaining attempts reported by the card (`63 C<N>`), when available.
        retries_left: Option<u8>,
    },
    /// The contactless DNIe 6-digit CAN failed PACE mutual authentication.
    #[error("contactless DNIe CAN is incorrect")]
    TokenCanIncorrect,
    /// The smart card or reader was disconnected during the operation.
    #[error("the smart card was removed from the reader")]
    TokenRemoved,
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
