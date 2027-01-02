//! Normalized `[0, 1]` PDF signature placement geometry and page-range parsing.
//!
//! Re-exports the canonical [`firmica_signing::placement`] types and projection
//! functions so boxes created in `firmica-pdf-preview` pass directly into
//! `firmica-pades::PdfPlacementBlueprint` without conversion.

pub use firmica_signing::placement::{
    normalized_to_pdf_rectangle, parse_page_spec, pdf_rectangle_to_normalized, NormalizedBox,
};
