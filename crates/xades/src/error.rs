use firmica_signing::SigningError;

/// Static failures, without document contents or native diagnostics.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum XadesError {
    /// Input, node count, nesting, certificates or output exceeds a limit.
    #[error("XML signature exceeds a resource limit")]
    InputTooLarge,
    /// Invalid UTF-8/XML, DTD, existing signature, duplicate/reserved ID or xml:base.
    #[error("unsupported or unsafe XML document")]
    InvalidXml,
    /// A supplied certificate is not canonical DER.
    #[error("invalid DER certificate")]
    InvalidCertificate,
    /// Claimed time cannot be encoded.
    #[error("unsupported XML signing time")]
    InvalidTime,
    /// A supplied signature policy, claimed role, or FacturaE combination is invalid.
    #[error("invalid XAdES signature policy or claimed role")]
    InvalidPolicy,
    /// Canonicalization, serialization or signature encoding failed.
    #[error("XML signature encoding failed")]
    Encoding,
    /// The provider rejected the operation or returned invalid output.
    #[error(transparent)]
    Signing(#[from] SigningError),
}
