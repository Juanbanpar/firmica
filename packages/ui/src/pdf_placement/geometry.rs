#[cfg(feature = "local-signing")]
pub use firmica_pades::placement::{PdfPlacementBlueprint, PlacementBuild};
#[cfg(feature = "local-signing")]
use firmica_pades::MAX_PLACEMENTS;
#[cfg(feature = "local-signing")]
use std::collections::BTreeMap;

pub(super) type BoxPosition = firmica_pades::placement::NormalizedBox;

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Page {
    pub(super) page: u32,
    pub(super) pages: u32,
    pub(super) transform: [f64; 6],
}

#[cfg(feature = "local-signing")]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum PageScope {
    Selected,
    All,
}

pub(super) fn transform_to_position(transform: [f64; 6], rect: [f32; 4]) -> BoxPosition {
    firmica_pades::placement::pdf_rectangle_to_normalized(transform, rect).unwrap_or_default()
}

/// Parse a user-entered page list such as `"1, 3-5, 8"` into sorted deduplicated one-based pages.
#[cfg(feature = "local-signing")]
pub(super) fn parse_page_selection(input: &str, total_pages: u32) -> Result<Vec<u32>, ()> {
    firmica_pades::placement::parse_page_spec(input, total_pages, MAX_PLACEMENTS).ok_or(())
}

#[cfg(feature = "local-signing")]
pub(super) fn detect_all_pages(
    map: &BTreeMap<u32, Vec<BoxPosition>>,
    total_pages: usize,
) -> Option<Vec<BoxPosition>> {
    firmica_pades::placement::detect_all_pages(map, total_pages)
}

#[cfg(all(test, feature = "local-signing"))]
mod tests {
    use super::*;
    use firmica_signing::format::{AppearanceStyle, DrawingPosition, SignatureTemplate};

    #[test]
    fn parses_page_selections_and_rejects_invalid_ranges() {
        assert_eq!(parse_page_selection("1, 3-5, 3", 6), Ok(vec![1, 3, 4, 5]));
        assert_eq!(parse_page_selection("2", 2), Ok(vec![2]));
        assert!(parse_page_selection("", 5).is_err());
        assert!(parse_page_selection("0", 5).is_err());
        assert!(parse_page_selection("4-2", 5).is_err());
        assert!(parse_page_selection("1-6", 5).is_err());
    }

    #[test]
    fn blueprint_maps_all_pages_and_selected_pages_onto_target_pdfs() {
        let pdf = include_bytes!("../../../../tests/fixtures/documents/document.pdf");
        let style = AppearanceStyle {
            drawing_position: DrawingPosition::BesideText,
            border: true,
            ..AppearanceStyle::default()
        };
        let template = Some(SignatureTemplate {
            body: "Firmado por $$SUBJECTCN$$".into(),
            spanish: true,
        });
        let all_blueprint = PdfPlacementBlueprint {
            all_pages: true,
            all_boxes: vec![BoxPosition::default()],
            boxes_by_page: BTreeMap::new(),
            template: template.clone(),
            drawing: vec![vec![[100, 200], [500, 600]]],
            embedded_font: None,
            style,
        };
        let applied = all_blueprint.apply_to_pdf(pdf).unwrap();
        assert_eq!(applied.placements.len(), 1);
        assert_eq!(applied.placements[0].page, 1);
        assert_eq!(applied.style, style);
        assert_eq!(applied.template, template);
        assert_eq!(applied.drawing.len(), 1);

        let mut missing_pages = BTreeMap::new();
        missing_pages.insert(3, vec![BoxPosition::default()]);
        let selected_blueprint = PdfPlacementBlueprint {
            all_pages: false,
            all_boxes: Vec::new(),
            boxes_by_page: missing_pages,
            template,
            drawing: Vec::new(),
            embedded_font: None,
            style,
        };
        assert!(selected_blueprint.apply_to_pdf(pdf).is_none());

        let mut mixed_pages = BTreeMap::new();
        mixed_pages.insert(1, vec![BoxPosition::default(), BoxPosition::cascaded(1)]);
        mixed_pages.insert(4, vec![BoxPosition::default()]);
        let mixed_blueprint = PdfPlacementBlueprint {
            all_pages: false,
            all_boxes: Vec::new(),
            boxes_by_page: mixed_pages,
            template: None,
            drawing: Vec::new(),
            embedded_font: None,
            style,
        };
        let mapped = mixed_blueprint.apply_to_pdf(pdf).unwrap();
        assert_eq!(mapped.placements.len(), 2);
        assert!(mapped.placements.iter().all(|p| p.page == 1));
    }
}
