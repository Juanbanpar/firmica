use firmica_cades::CadesError;
use firmica_signing::SigningError;
use firmica_xades::XadesError;
use thiserror::Error;

/// Errors returned while encoding or verifying ASiC-S / ASiC-E containers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum AsicError {
    /// Malformed ZIP structure, invalid `mimetype`, unsafe path/symlink, or invalid XML/manifest.
    #[error("invalid ASiC container")]
    InvalidContainer,
    /// Unsupported ASiC profile, algorithm, compression method, or container feature.
    #[error("unsupported ASiC container")]
    UnsupportedContainer,
    /// Container, entry count, or payload bytes exceed safety limits.
    #[error("ASiC input exceeds size or entry bounds")]
    InputTooLarge,
    /// Invalid or duplicate payload entry name.
    #[error("invalid ASiC entry name")]
    InvalidName,
    /// Underlying CAdES encoding failure.
    #[error("CAdES error: {0}")]
    Cades(#[from] CadesError),
    /// Underlying XAdES encoding failure.
    #[error("XAdES error: {0}")]
    Xades(#[from] XadesError),
    /// Underlying signing-key failure.
    #[error("signing error: {0}")]
    Signing(#[from] SigningError),
}
