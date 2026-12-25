use firmica_validation::{AssessmentError, Restriction};

/// Static failures or local restrictions; never includes names, document bytes or secrets.
#[non_exhaustive]
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ApprovalError {
    /// A display name is empty, all whitespace or longer than 4096 UTF-8 bytes.
    #[error("invalid document display name")]
    InvalidDocumentName,
    /// Document size or certificate count/size exceeds the shared encoder limits.
    #[error("signing review exceeds an input limit")]
    InputTooLarge,
    /// The selected leaf cannot be assessed.
    #[error(transparent)]
    Assessment(#[from] AssessmentError),
    /// Local leaf restrictions block signing; these are not trust findings.
    #[error("certificate constraints block document signing")]
    CertificateRestricted(Vec<Restriction>),
    /// The key no longer advertises a usable operation for the chosen algorithm.
    #[error("selected key does not support the chosen algorithm")]
    UnsupportedAlgorithm,
    /// Requested signature format is not enabled in this build of `firmica-engine`.
    #[error("requested signature format feature is not enabled")]
    UnsupportedFormat,
    /// Leaf or additional certificates differ from the identity reviewed by the user.
    #[error("selected certificate identity changed after review")]
    IdentityChanged,
    /// CAdES validation, encoding or the signing provider failed.
    #[cfg(feature = "cades")]
    #[error(transparent)]
    Cades(#[from] firmica_cades::CadesError),
    /// PDF structure, restrictions, encoding or provider failure.
    #[cfg(feature = "pades")]
    #[error(transparent)]
    Pades(#[from] firmica_pades::PadesError),
    /// XML structure, canonicalization, encoding or provider failure.
    #[cfg(feature = "xades")]
    #[error(transparent)]
    Xades(#[from] firmica_xades::XadesError),
    /// ASiC container encoding or provider failure.
    #[cfg(feature = "asic")]
    #[error(transparent)]
    Asic(#[from] firmica_asic::AsicError),
    /// JAdES encoding, timestamp, or provider failure.
    #[cfg(feature = "jades")]
    #[error(transparent)]
    Jades(#[from] firmica_jades::JadesError),
    /// CB-AdES (COSE/CBOR) encoding, timestamp, or provider failure.
    #[cfg(feature = "cbades")]
    #[error(transparent)]
    Cbades(#[from] firmica_cbades::CbadesError),
    /// RFC 3161 timestamp request, verification, or embedding failed.
    #[error("RFC 3161 timestamp request or verification failed")]
    TimestampFailed,
}
