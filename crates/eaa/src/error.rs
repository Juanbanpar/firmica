//! Error types for eIDAS 2.0 EAA / PID formats (SD-JWT VC, ISO 18013-5 mdoc, Token Status List).

use firmica_signing::SigningError;

/// Failure parsing, verifying, or creating an eIDAS 2.0 credential or Token Status List.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EaaError {
    /// Input exceeds bounded size limits.
    #[error("EAA input exceeds size limit")]
    InputTooLarge,
    /// Malformed JWT, JSON, CBOR, or container framing.
    #[error("malformed EAA credential or status list format")]
    InvalidFormat,
    /// Cryptographic issuer or holder signature verification failed.
    #[error("cryptographic signature verification failed")]
    InvalidSignature,
    /// Selective disclosure array, digest, or claim reconstruction failed (RFC 9901).
    #[error("invalid or inconsistent SD-JWT selective disclosure")]
    InvalidDisclosure,
    /// Holder Key Binding JWT (`kb+jwt`) or `DeviceSigned` verification failed.
    #[error("holder key binding verification failed")]
    InvalidKeyBinding,
    /// ISO/IEC 18013-5 mdoc `MobileSecurityObject`, namespace digest, or `docType` mismatch.
    #[error("invalid ISO/IEC 18013-5 mdoc structure or digest")]
    InvalidMdoc,
    /// Token Status List bitstring, `bits`, or header validation failed.
    #[error("invalid IETF Token Status List")]
    InvalidStatusList,
    /// Zlib-decompressed status list exceeded safe memory limit.
    #[error("compressed Token Status List exceeded decompression limit")]
    ZipBomb,
    /// Invalid caller options, time window, or key/certificate material.
    #[error("invalid EAA creation or verification options")]
    InvalidOptions,
    /// Unsupported cryptographic algorithm or JWK/COSE_Key curve.
    #[error("unsupported cryptographic algorithm")]
    UnsupportedAlgorithm,
    /// Malformed `openid-credential-offer://`, `openid4vp://`, or non-public/non-HTTPS URL.
    #[error("invalid or non-public OpenID4VC URI")]
    InvalidUri,
    /// Malformed OpenID4VCI / OpenID4VP request, metadata, or response object.
    #[error("invalid OpenID4VC protocol message or metadata")]
    InvalidProtocolRequest,
    /// Presented credentials did not satisfy the DCQL query.
    #[error("credentials did not satisfy DCQL query")]
    DcqlMismatch,
    /// Underlying signing key failure.
    #[error("signing key error: {0}")]
    Signing(#[from] SigningError),
}
