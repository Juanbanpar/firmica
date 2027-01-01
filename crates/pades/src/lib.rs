//! Incremental PAdES B-B/B-T/B-LT/B-LTA signing, embedded TrueType Unicode visible
//! appearances, PDF/A awareness, field management, two-step external signing, `/DSS`+`/VRI`
//! LTV, fine-grained modification detection, and offline verification.
//!
//! Uses detached DER CMS (`ETSI.CAdES.detached`, plus opt-in legacy `adbe.pkcs7.detached`),
//! SHA-256/384/512, `SigningCertificateV2`, and `/M` per ETSI EN 319 142-1 §6.3, plus
//! optional multi-page visible appearance stamps with embedded TrueType Unicode font
//! subsetting, DocMDP certification (`/P 1..3`), FieldMDP (`/SigFieldLock`), standalone
//! RFC 3161 `/DocTimeStamp` revisions, `/DSS`+`/VRI` embedding, user/owner password
//! support, unsigned PDF preview generation ([`preview`]), page geometry inspection
//! ([`page_transforms`]), and structural (plus optional `visual-diff`) modification analysis.
//!
//! Scope limits: existing revisions remain byte-for-byte intact; XFA is rejected. No
//! JavaScript, actions, or embedded files are executed. Does not establish certificate
//! trust, revocation, or trusted timestamps.
//!
//! Parsing and signing may block; run them off the main thread and confirm
//! provider cleanup succeeds before publishing output.
//!
//! # Example
//! ```
//! use firmica_pades::{verify, VerificationError};
//!
//! assert_eq!(verify(b"not a pdf"), Err(VerificationError::Invalid));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod appearance;
mod byte_range;
mod dss;
mod error;
mod external;
mod fields;
mod font;
mod modification;
mod pdfa;
mod pdfa_audit;
pub mod placement;
mod preflight;
mod revision;
mod verification;

pub use appearance::{
    detect_placement_overlaps, detect_placement_overlaps_with_password, page_transforms,
    page_transforms_with_password, preview, preview_with_password, supports_appearance_text,
    PlacementOverlap, MAX_DRAWING_POINTS, MAX_PLACEMENTS,
};
pub use dss::{
    add_dss, add_dss_for_vri_keys, add_dss_for_vri_keys_with_password, add_dss_with_password,
    extract_dss, extract_dss_with_password, inspect_dss, inspect_dss_with_password, DssSummary,
    ValidationData,
};
pub use error::PadesError;
pub use external::{
    complete_external_sign, prepare_external_sign, prepare_external_sign_with_password,
    PreparedPdfSignature, DEFAULT_EXTERNAL_RESERVE_BYTES, MAX_RESERVED_CONTENTS_BYTES,
    MIN_RESERVED_CONTENTS_BYTES,
};
pub use fields::{
    create_signature_field, create_signature_field_with_password, list_signature_fields,
    list_signature_fields_with_password, NewSignatureFieldSpec, PdfSignatureFieldInfo,
};
pub use firmica_signing::format::{
    Appearance, AppearanceFont, AppearanceFontStyle, AppearanceStyle, DocMdpPermission,
    DrawingPosition, EmbeddedFontData, ImageScaling, ImageTextLayout, PageTarget, PdfFieldLock,
    PdfOptions, PdfPolicyStore, SignaturePlacement, TextHorizontalAlign, TextVerticalAlign,
};
use firmica_signing::limits::MAX_CONTENT_BYTES;
#[cfg(feature = "visual-diff")]
pub use modification::analyze_visual_modifications;
pub use modification::{
    analyze_modifications, analyze_modifications_with_password, PdfModificationEntry,
    PdfModificationKind, PdfModificationReport, PdfVisualPageDiff,
};
pub use pdfa::{inspect_pdfa, inspect_pdfa_with_password, PdfAConformance, PdfAProfile};
pub use pdfa_audit::{
    audit_pdfa, audit_pdfa_against, audit_pdfa_with_password, pdfa_audit_summary_fields,
    PdfAAuditReport, PdfACategory, PdfAFinding, PdfAFlavor, PdfASeverity,
};
pub use placement::{NormalizedBox, PdfPlacementBlueprint, PlacementBuild};
pub use preflight::{
    preflight, preflight_with_password, resolve_pages, resolve_pages_with_password,
};
pub use revision::{
    sign, sign_with_password, sign_with_timestamp, sign_with_timestamp_and_password, timestamp_pdf,
    timestamp_pdf_with_digest, timestamp_pdf_with_digest_and_password, timestamp_pdf_with_password,
};
pub use verification::{
    verify, verify_with_password, LaterRevisionKind, PdfSignatureCheck, VerificationError,
};

/// Maximum output size, including certificate space and the incremental revision.
pub const MAX_SIGNATURE_BYTES: usize = MAX_CONTENT_BYTES + 5 * 1024 * 1024;
