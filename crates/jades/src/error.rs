//! Error types for JAdES encoding and offline verification.

use firmica_signing::SigningError;

/// Failure to encode or upgrade a JAdES signature.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum JadesError {
    /// Input payload, certificate chain, or produced output exceeds safety limits.
    #[error("JAdES input or output exceeds size limit")]
    InputTooLarge,
    /// Signing certificate is invalid DER or incompatible with the chosen algorithm.
    #[error("invalid signing certificate")]
    InvalidCertificate,
    /// Signing timestamp cannot be represented as ISO-8601 UTC.
    #[error("invalid signing time")]
    InvalidTime,
    /// Configured options (e.g. policy or content type) contain invalid values.
    #[error("invalid JAdES options")]
    InvalidOptions,
    /// Underlying cryptographic signing failed.
    #[error("signing failed: {0}")]
    Signing(#[from] SigningError),
    /// Cryptographic provider returned a signature whose encoding does not match the algorithm.
    #[error("invalid cryptographic signature encoding")]
    InvalidSignatureEncoding,
    /// Existing JAdES JSON document could not be parsed or upgraded.
    #[error("invalid existing JAdES document")]
    InvalidExistingSignature,
    /// RFC 3161 timestamp token failed offline verification or exceeded size bounds.
    #[error("invalid RFC 3161 timestamp token")]
    InvalidTimestamp,
    /// JSON serialization failed.
    #[error("JAdES serialization failed")]
    Encoding,
}

/// Failure to read a JAdES signature document during offline verification.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VerificationError {
    /// Input is structurally malformed JAdES JSON or compact JWS.
    #[error("invalid JAdES signature document")]
    Invalid,
    /// Input is not a recognized JAdES document or exceeds supported bounds.
    #[error("unsupported JAdES signature document")]
    Unsupported,
}
