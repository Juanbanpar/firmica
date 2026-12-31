use firmica_signing::SigningError;

/// Static failures without document bytes, identities or native diagnostics.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CadesError {
    /// Content, certificate count or certificate size exceeds the documented limits.
    #[error("CAdES input exceeds a resource limit")]
    InputTooLarge,
    /// A supplied certificate is malformed or does not round-trip as canonical DER.
    #[error("invalid DER certificate")]
    InvalidCertificate,
    /// Claimed time is outside the encoder's supported range.
    #[error("unsupported signing time")]
    InvalidTime,
    /// A supplied signature policy or claimed role is invalid for CAdES.
    #[error("invalid CAdES signature policy or claimed role")]
    InvalidPolicy,
    /// Existing CMS container for cosign/countersign is malformed, detached, or unsupported.
    #[error("invalid or unsupported existing CMS signature")]
    InvalidExistingSignature,
    /// The provider rejected the operation or returned invalid output.
    #[error(transparent)]
    Signing(#[from] SigningError),
    /// ASN.1 encoding failed; no partial signature is returned.
    #[error("CAdES encoding failed")]
    Encoding,
}

impl From<der::Error> for CadesError {
    fn from(_: der::Error) -> Self {
        Self::Encoding
    }
}
