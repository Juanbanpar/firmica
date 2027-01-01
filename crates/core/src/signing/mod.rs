//! One-shot approval bound to an owned document and selected certificate identity.
//!
//! Re-exports the multi-format signing review and approval primitives from
//! [`firmica_engine::signing`] and adds AutoFirma certificate-filter matching.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod filters;

pub use filters::matches_certificate_filters;
pub use firmica_engine::signing::{
    sign, sign_asic_e_multi_file, sign_asic_e_multi_file_with_timestamp, sign_at_with_pdf_password,
    sign_bytes, sign_with_timestamp, sign_with_timestamp_digest, template_fields_from_assessment,
    template_fields_from_der, template_fields_from_der_at, timestamp_pdf,
    timestamp_pdf_with_digest, timestamp_pdf_with_digest_and_password, ApprovalError,
    ApprovedSignature, ExternalSignError, PreparedExternalSignature, SigningReview,
};
