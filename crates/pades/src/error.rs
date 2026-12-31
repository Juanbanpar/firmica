/// Static failures with no PDF contents or native diagnostics.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum PadesError {
    /// The PDF, output or a decompressed structural stream exceeds a limit.
    #[error("PDF exceeds a resource limit")]
    InputTooLarge,
    /// Invalid structure, cross references, page tree or unsupported PDF version.
    #[error("invalid PDF")]
    InvalidPdf,
    /// Encryption, certification restrictions, field locks or XFA are present.
    #[error("unsupported PDF restrictions")]
    UnsupportedPdf,
    /// Invalid page, rectangle or appearance text.
    #[error("invalid PDF signature appearance")]
    InvalidAppearance,
    /// Claimed signing time cannot be encoded.
    #[error("unsupported PDF signing time")]
    InvalidTime,
    /// The existing CMS encoder or provider rejected the operation.
    #[error(transparent)]
    Cades(#[from] firmica_cades::CadesError),
    /// Failed to serialize or locate the reserved signature dictionary.
    #[error("PDF signature encoding failed")]
    Encoding,
}

impl From<lopdf::Error> for PadesError {
    fn from(_: lopdf::Error) -> Self {
        Self::InvalidPdf
    }
}
