//! Error types for ETSI TS 119 152-1 CB-AdES encoding and verification.

use firmica_signing::SigningError;

/// Failure creating, upgrading, or verifying a CB-AdES / COSE signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum CbadesError {
    /// Input document or CBOR signature exceeds bounded size limits.
    #[error("CB-AdES input exceeds size limit")]
    InputTooLarge,
    /// Malformed CBOR syntax or excessive nesting depth.
    #[error("malformed CBOR encoding")]
    InvalidCbor,
    /// Missing or malformed `COSE_Sign1` / `COSE_Sign` / CB-AdES header structure.
    #[error("invalid COSE or CB-AdES structure")]
    InvalidStructure,
    /// Leaf or chain certificate is empty, malformed, or exceeds bounds.
    #[error("invalid X.509 certificate in COSE header")]
    InvalidCertificate,
    /// Cryptographic signature value encoding or verification failed.
    #[error("invalid COSE signature encoding or verification failure")]
    InvalidSignature,
    /// Embedded or supplied RFC 3161 timestamp token failed verification.
    #[error("invalid RFC 3161 timestamp token")]
    InvalidTimestamp,
    /// Caller-supplied options, policy, or detached inputs are invalid.
    #[error("invalid CB-AdES options")]
    InvalidOptions,
    /// Claimed signing time is outside the supported range.
    #[error("invalid CB-AdES signing time")]
    InvalidTime,
    /// COSE algorithm or digest identifier is unsupported.
    #[error("unsupported COSE algorithm")]
    UnsupportedAlgorithm,
    /// Underlying signing provider error.
    #[error("signing key error: {0}")]
    Signing(#[from] SigningError),
}
