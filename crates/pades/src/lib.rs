//! Incremental PAdES B-B/B-T/B-LT/B-LTA signing, visible appearance preview, and offline verification.
//!
//! Uses detached DER CMS (`ETSI.CAdES.detached`), SHA-256/384/512, `SigningCertificateV2`,
//! and `/M` per ETSI EN 319 142-1 §6.3, plus optional multi-page visible
//! appearance stamps, DocMDP certification (`/P 1..3`), FieldMDP (`/SigFieldLock`),
//! standalone RFC 3161 `/DocTimeStamp` revisions, `/DSS`+`/VRI` embedding, unsigned PDF
//! preview generation ([`preview`]), and page geometry inspection ([`page_transforms`]).
//!
//! Scope limits: existing revisions remain byte-for-byte intact; user-password encrypted
//! PDFs and XFA are rejected. No JavaScript, actions, or embedded files are executed.
//! Does not establish certificate trust, revocation, or trusted timestamps.
//!
//! Parsing and signing may block; run them off the main thread and confirm
//! provider cleanup succeeds before publishing output.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod appearance;
mod byte_range;
mod dss;
mod error;
mod preflight;
mod revision;
mod verification;
pub use appearance::{
    page_transforms, preview, supports_appearance_text, MAX_DRAWING_POINTS, MAX_PLACEMENTS,
};

pub use dss::{
    add_dss, add_dss_for_vri_keys, extract_dss, inspect_dss, DssSummary, ValidationData,
};
pub use error::PadesError;
pub use firmica_signing::format::{
    Appearance, AppearanceFont, AppearanceFontStyle, AppearanceStyle, DocMdpPermission,
    DrawingPosition, PageTarget, PdfFieldLock, PdfOptions, SignaturePlacement,
};
use firmica_signing::limits::MAX_CONTENT_BYTES;
pub use preflight::{preflight, resolve_pages};
pub use revision::{sign, sign_with_timestamp, timestamp_pdf, timestamp_pdf_with_digest};
pub use verification::{verify, LaterRevisionKind, PdfSignatureCheck, VerificationError};

/// Maximum output size, including certificate space and the incremental revision.
pub const MAX_SIGNATURE_BYTES: usize = MAX_CONTENT_BYTES + 5 * 1024 * 1024;
