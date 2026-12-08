//! One-shot approval bound to an owned document and selected certificate identity.
//!
//! The same review binds CAdES, PAdES or XAdES choices. Preparing does not sign;
//! applications must display its details and obtain explicit consent before calling
//! [`SigningReview::approve`]. The type transition records the caller's decision, not
//! proof of human presence. Low-level signing APIs remain available independently.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod approval;
mod error;
mod filters;
mod review;

pub use approval::{timestamp_pdf, timestamp_pdf_with_digest, ApprovedSignature};
pub use error::ApprovalError;
pub use filters::matches_certificate_filters;
pub use review::{template_fields_from_assessment, template_fields_from_der, SigningReview};
