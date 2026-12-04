//! Incremental PDF approval signatures using an opaque signing provider.
//!
//! Uses the PAdES B-B building blocks of ETSI EN 319 142-1 §6.3: detached DER
//! CMS, SHA-256, SigningCertificateV2, `/M`, and `/ETSI.CAdES.detached`. This is
//! not a conformance assessment, trust decision or timestamp service. Existing
//! revisions remain byte-for-byte intact; existing signatures are not validated.
//! Encrypted PDFs, certification permissions, field locks and XFA are rejected.
//! No JavaScript, actions, embedded files or page content are executed or rendered.
//! Run parsing and signing outside the UI loop; close the provider before publication.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod appearance;
mod byte_range;
mod error;
mod preflight;
mod revision;
mod verification;
pub use appearance::{
    page_transforms, preview, supports_appearance_text, MAX_DRAWING_POINTS, MAX_PLACEMENTS,
};

pub use error::PadesError;
pub use firmica_signing::format::{
    Appearance, AppearanceStyle, DrawingPosition, PdfOptions, SignaturePlacement,
};
use firmica_signing::limits::MAX_CONTENT_BYTES;
pub use preflight::preflight;
pub use revision::sign;
pub use verification::{verify, PdfSignatureCheck, VerificationError};

/// Maximum output size, including certificate space and the incremental revision.
pub const MAX_SIGNATURE_BYTES: usize = MAX_CONTENT_BYTES + 5 * 1024 * 1024;
