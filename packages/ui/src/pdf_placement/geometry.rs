#[cfg(feature = "local-signing")]
use crate::signature_drawing::Strokes;
#[cfg(feature = "local-signing")]
use firmica_pades::MAX_PLACEMENTS;
#[cfg(feature = "local-signing")]
use firmica_signing::format::{
    Appearance, AppearanceStyle, EmbeddedFontData, SignaturePlacement, SignatureTemplate,
};
#[cfg(feature = "local-signing")]
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct BoxPosition {
    pub(super) x: f64,
    pub(super) y: f64,
    pub(super) width: f64,
    pub(super) height: f64,
}

impl Default for BoxPosition {
    fn default() -> Self {
        Self {
            x: 0.58,
            y: 0.83,
            width: 0.36,
            height: 0.11,
        }
    }
}

impl BoxPosition {
    pub(super) fn fitted(mut self) -> Self {
        self.width = self.width.clamp(0.06, 1.0);
        self.height = self.height.clamp(0.04, 1.0);
        self.x = self.x.clamp(0.0, 1.0 - self.width);
        self.y = self.y.clamp(0.0, 1.0 - self.height);
        self
    }

    #[cfg(feature = "local-signing")]
    pub(super) fn cascaded(index: usize) -> Self {
        let step = ((index % 5) as f64) * 0.04;
        Self {
            x: (0.58 - step).max(0.06),
            y: (0.83 - step * 1.4).max(0.06),
            ..Self::default()
        }
        .fitted()
    }
}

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

/// Result of projecting a [`PdfPlacementBlueprint`] onto concrete PDF pages.
#[cfg(feature = "local-signing")]
#[allow(clippy::large_enum_variant)]
pub(super) enum PlacementBuild {
    Ready(Appearance),
    TooManyPlacements,
    Empty,
}

/// Reusable normalized PDF visible-signature layout that maps cleanly onto other
/// PDFs with different page sizes, rotations, or page counts.
#[cfg(feature = "local-signing")]
#[derive(Clone, PartialEq)]
pub struct PdfPlacementBlueprint {
    pub(super) all_pages: bool,
    pub(super) all_boxes: Vec<BoxPosition>,
    pub(super) boxes_by_page: BTreeMap<u32, Vec<BoxPosition>>,
    pub(super) template: Option<SignatureTemplate>,
    pub(super) drawing: Strokes,
    pub(super) embedded_font: Option<EmbeddedFontData>,
    pub(super) style: AppearanceStyle,
}

#[cfg(feature = "local-signing")]
impl PdfPlacementBlueprint {
    /// Map this normalized layout onto `target_pdf`, using each page's own
    /// CropBox and rotation. Returns `None` if `target_pdf` cannot be parsed,
    /// exceeds placement limits, or lacks every page in a selected-page layout.
    pub fn apply_to_pdf(&self, target_pdf: &[u8]) -> Option<Appearance> {
        let transforms = firmica_pades::page_transforms(target_pdf).ok()?;
        let page_count = u32::try_from(transforms.len()).ok()?;
        if page_count == 0 {
            return None;
        }
        match self.build_appearance(page_count, |page| {
            transforms.get(page.saturating_sub(1) as usize).copied()
        }) {
            PlacementBuild::Ready(appearance) => Some(appearance),
            PlacementBuild::TooManyPlacements | PlacementBuild::Empty => None,
        }
    }

    pub(super) fn build_appearance(
        &self,
        page_count: u32,
        transform_for: impl Fn(u32) -> Option<[f64; 6]>,
    ) -> PlacementBuild {
        let mut placements = Vec::new();
        if self.all_pages {
            if (page_count as usize).saturating_mul(self.all_boxes.len()) > MAX_PLACEMENTS {
                return PlacementBuild::TooManyPlacements;
            }
            for page in 1..=page_count {
                let Some(matrix) = transform_for(page) else {
                    return PlacementBuild::Empty;
                };
                for pos in &self.all_boxes {
                    let Some(rectangle) = transform_to_rectangle(matrix, *pos) else {
                        return PlacementBuild::Empty;
                    };
                    placements.push(SignaturePlacement { page, rectangle });
                }
            }
        } else {
            let expected: usize = self.boxes_by_page.values().map(Vec::len).sum();
            if expected > MAX_PLACEMENTS {
                return PlacementBuild::TooManyPlacements;
            }
            for (&page, boxes) in &self.boxes_by_page {
                if page == 0 || page > page_count {
                    continue;
                }
                let Some(matrix) = transform_for(page) else {
                    return PlacementBuild::Empty;
                };
                for pos in boxes {
                    let Some(rectangle) = transform_to_rectangle(matrix, *pos) else {
                        return PlacementBuild::Empty;
                    };
                    placements.push(SignaturePlacement { page, rectangle });
                }
            }
        }
        if placements.is_empty() {
            return PlacementBuild::Empty;
        }
        PlacementBuild::Ready(Appearance {
            placements,
            text: String::new(),
            template: self.template.clone(),
            drawing: self.drawing.clone(),
            rubric_image: None,
            embedded_font: self.embedded_font.clone(),
            style: self.style,
        })
    }
}

#[cfg(feature = "local-signing")]
pub(super) fn transform_to_rectangle(
    transform: [f64; 6],
    position: BoxPosition,
) -> Option<[f32; 4]> {
    let [a, b, c, d, x, y] = transform;
    let determinant = a * d - b * c;
    if !determinant.is_finite() || determinant == 0.0 {
        return None;
    }
    let mut rectangle = [
        f32::INFINITY,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NEG_INFINITY,
    ];
    for u in [position.x, position.x + position.width] {
        for v in [position.y, position.y + position.height] {
            let px = ((d * (u - x) - c * (v - y)) / determinant) as f32;
            let py = ((a * (v - y) - b * (u - x)) / determinant) as f32;
            if !px.is_finite() || !py.is_finite() {
                return None;
            }
            rectangle[0] = rectangle[0].min(px);
            rectangle[1] = rectangle[1].min(py);
            rectangle[2] = rectangle[2].max(px);
            rectangle[3] = rectangle[3].max(py);
        }
    }
    (rectangle[0] < rectangle[2] && rectangle[1] < rectangle[3]).then_some(rectangle)
}

pub(super) fn transform_to_position(
    transform: [f64; 6],
    [left, bottom, right, top]: [f32; 4],
) -> BoxPosition {
    let [a, b, c, d, x, y] = transform;
    let (left, bottom, right, top) = (
        f64::from(left),
        f64::from(bottom),
        f64::from(right),
        f64::from(top),
    );
    let points = [(left, bottom), (left, top), (right, bottom), (right, top)];
    let horizontal = points.map(|(u, v)| a * u + c * v + x);
    let vertical = points.map(|(u, v)| b * u + d * v + y);
    let x = horizontal.into_iter().fold(f64::INFINITY, f64::min);
    let y = vertical.into_iter().fold(f64::INFINITY, f64::min);
    BoxPosition {
        x,
        y,
        width: horizontal.into_iter().fold(f64::NEG_INFINITY, f64::max) - x,
        height: vertical.into_iter().fold(f64::NEG_INFINITY, f64::max) - y,
    }
    .fitted()
}

/// Parse a user-entered page list such as `"1, 3-5, 8"` into sorted deduplicated one-based pages.
#[cfg(feature = "local-signing")]
pub(super) fn parse_page_selection(input: &str, total_pages: u32) -> Result<Vec<u32>, ()> {
    let trimmed = input.trim();
    if trimmed.is_empty() || total_pages == 0 {
        return Err(());
    }
    let mut pages = Vec::new();
    for segment in trimmed.split(',') {
        let part = segment.trim();
        if part.is_empty() {
            return Err(());
        }
        if let Some((start, end)) = part.split_once('-') {
            let from: u32 = start.trim().parse().map_err(|_| ())?;
            let to: u32 = end.trim().parse().map_err(|_| ())?;
            if from == 0 || to == 0 || from > to || to > total_pages {
                return Err(());
            }
            for page in from..=to {
                pages.push(page);
                if pages.len() > MAX_PLACEMENTS {
                    return Err(());
                }
            }
        } else {
            let page: u32 = part.parse().map_err(|_| ())?;
            if page == 0 || page > total_pages {
                return Err(());
            }
            pages.push(page);
        }
    }
    pages.sort_unstable();
    pages.dedup();
    Ok(pages)
}

#[cfg(feature = "local-signing")]
fn same_box(a: BoxPosition, b: BoxPosition) -> bool {
    (a.x - b.x).abs() < 1e-3
        && (a.y - b.y).abs() < 1e-3
        && (a.width - b.width).abs() < 1e-3
        && (a.height - b.height).abs() < 1e-3
}

#[cfg(feature = "local-signing")]
pub(super) fn detect_all_pages(
    map: &BTreeMap<u32, Vec<BoxPosition>>,
    total_pages: usize,
) -> Option<Vec<BoxPosition>> {
    if total_pages <= 1 || map.len() != total_pages {
        return None;
    }
    let first = map.get(&1)?;
    if first.is_empty() {
        return None;
    }
    for page in 2..=(total_pages as u32) {
        let boxes = map.get(&page)?;
        if boxes.len() != first.len()
            || !boxes
                .iter()
                .zip(first.iter())
                .all(|(a, b)| same_box(*a, *b))
        {
            return None;
        }
    }
    Some(first.clone())
}

#[cfg(all(test, feature = "local-signing"))]
mod tests {
    use super::*;
    use firmica_signing::format::DrawingPosition;

    #[test]
    fn page_coordinates_respect_crop_offset_and_top_left_origin() {
        let transform = [0.01, 0.0, 0.0, -0.005, -0.2, 1.15];
        let rectangle = transform_to_rectangle(
            transform,
            BoxPosition {
                x: 0.5,
                y: 0.25,
                width: 0.25,
                height: 0.25,
            },
        )
        .unwrap();
        assert_eq!(rectangle, [70.0, 130.0, 95.0, 180.0]);
    }

    #[test]
    fn rotated_and_cropped_page_round_trips() {
        let transform = [0.0, 0.01, 0.005, 0.0, -0.15, -0.2];
        let rectangle = [40.0, 60.0, 80.0, 120.0];
        let result =
            transform_to_rectangle(transform, transform_to_position(transform, rectangle)).unwrap();
        for (actual, expected) in result.into_iter().zip(rectangle) {
            assert!((actual - expected).abs() < 0.001);
        }
    }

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

    #[test]
    fn detects_uniform_all_page_placements() {
        let mut uniform = BTreeMap::new();
        uniform.insert(1, vec![BoxPosition::default()]);
        uniform.insert(2, vec![BoxPosition::default()]);
        assert_eq!(
            detect_all_pages(&uniform, 2),
            Some(vec![BoxPosition::default()])
        );
        assert_eq!(detect_all_pages(&uniform, 3), None);
        assert_eq!(detect_all_pages(&uniform, 1), None);
        uniform.insert(2, vec![BoxPosition::cascaded(2)]);
        assert_eq!(detect_all_pages(&uniform, 2), None);
    }
}
