//! Interactive PDF visible-signature placement, reusable placement blueprints, and review preview.

mod editor;
mod geometry;
mod preview;

pub(crate) use editor::PdfPlacement;
pub use geometry::PdfPlacementBlueprint;
pub use preview::ReviewAppearance;
