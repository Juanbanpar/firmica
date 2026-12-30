//! Interactive PDF visible-signature placement, reusable placement blueprints,
//! accessible multi-page document viewer, and read-only external-viewer opener.

#[cfg(feature = "local-signing")]
mod editor;
mod external_viewer;
mod geometry;
mod preview;

#[cfg(feature = "local-signing")]
pub(crate) use editor::PdfPlacement;
pub use external_viewer::{register_external_pdf_opener, ExternalPdfOpener};
#[cfg(feature = "local-signing")]
pub use geometry::PdfPlacementBlueprint;
#[cfg(feature = "local-signing")]
pub use preview::ReviewAppearance;
pub use preview::{PdfDocumentViewer, PdfOverlayBox, PdfOverlayTone};
