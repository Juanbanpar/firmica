//! Multi-format document signing: consent-bound one-shot review and programmatic helpers.
//!
//! Interactive applications should use [`SigningReview::prepare`] and display the
//! frozen review details before calling [`SigningReview::approve`]. Non-interactive
//! server and CLI pipelines may call [`sign`] or [`sign_with_timestamp_digest`]
//! directly, which enforce the exact same local certificate restrictions and limits.

mod approval;
mod error;
#[cfg(feature = "validation")]
pub mod external;
mod review;

#[cfg(feature = "asic")]
pub use approval::sign_asic_e_multi_file;
#[cfg(all(feature = "asic", feature = "cades"))]
pub use approval::sign_asic_e_multi_file_with_timestamp;
pub use approval::{
    sign, sign_at_with_pdf_password, sign_bytes, sign_bytes_with_timestamp,
    sign_bytes_with_timestamp_and_password, sign_slice_at_with_pdf_password, sign_with_timestamp,
    sign_with_timestamp_digest, ApprovedSignature,
};
#[cfg(feature = "cades")]
pub use approval::{
    sign_detached_cades_reader, sign_detached_cades_reader_at,
    sign_detached_cades_reader_at_with_timestamp, sign_detached_cades_reader_with_timestamp,
};
#[cfg(feature = "pades")]
pub use approval::{
    timestamp_pdf, timestamp_pdf_with_digest, timestamp_pdf_with_digest_and_password,
};
pub use error::ApprovalError;
#[cfg(feature = "validation")]
pub use external::{ExternalSignError, PreparedExternalSignature};
pub use review::{
    template_fields_from_assessment, template_fields_from_der, template_fields_from_der_at,
    SigningReview,
};
