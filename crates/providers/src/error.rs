use firmica_certificates::CertificateError;
use firmica_key_worker::WorkerError;

/// Provider failures without credentials, paths, native handles or certificate data.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// The caller invalidated the operation before publication.
    #[error("the certificate operation was cancelled")]
    Cancelled,
    /// No configured provider can currently service the selection.
    #[error("the certificate provider is unavailable")]
    Unavailable,
    /// A provider with the same source identifier is already configured.
    #[error("the certificate provider is already registered")]
    DuplicateProvider,
    /// The selected reference, certificate or capabilities no longer match.
    #[error("the selected certificate identity changed or is no longer available")]
    StaleIdentity,
    /// Discovery could not distinguish two identities in the same provider.
    #[error("the certificate provider returned ambiguous identities")]
    AmbiguousIdentity,
    /// Credentials have not been supplied or the credential type is unsuitable.
    #[error("the certificate provider requires authentication")]
    AuthenticationRequired,
    /// The selection does not have a usable signing key.
    #[error("the selected identity does not support signing")]
    NotSigningIdentity,
    /// The provider could not complete a native operation.
    #[error("the certificate provider operation failed")]
    Backend,
    /// Required cleanup could not be confirmed. Discard any signing output.
    #[error("certificate provider cleanup failed")]
    Cleanup,
    /// A public certificate file could not be decoded.
    #[error(transparent)]
    Certificate(#[from] CertificateError),
    /// The isolated key worker failed.
    #[error(transparent)]
    Worker(WorkerError),
}

impl From<WorkerError> for Error {
    fn from(error: WorkerError) -> Self {
        match error {
            WorkerError::Cancelled => Self::Cancelled,
            WorkerError::CleanupFailed => Self::Cleanup,
            other => Self::Worker(other),
        }
    }
}
