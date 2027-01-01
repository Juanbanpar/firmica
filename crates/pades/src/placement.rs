//! Reusable normalized `[0, 1]` PDF visible-signature placement geometry, page-range
//! parsing, and multi-document [`PdfPlacementBlueprint`] projection.
//!
//! Independent of any UI framework so batch servers, CLIs, and desktop/mobile/web
//! frontends can apply one normalized signature layout cleanly across PDFs with
//! differing page dimensions, CropBoxes, rotations, or page counts.

use crate::{page_transforms, page_transforms_with_password, MAX_PLACEMENTS};
use firmica_signing::format::{
    Appearance, AppearanceStyle, EmbeddedFontData, SignaturePlacement, SignatureTemplate,
};
use std::collections::BTreeMap;

/// Normalized top-left signature box in `[0.0, 1.0]` page coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct NormalizedBox {
    /// Horizontal offset from the left edge (`0.0..=1.0`).
    pub x: f64,
    /// Vertical offset from the top edge (`0.0..=1.0`).
    pub y: f64,
    /// Width fraction of the page (`0.06..=1.0`).
    pub width: f64,
    /// Height fraction of the page (`0.04..=1.0`).
    pub height: f64,
}

impl Default for NormalizedBox {
    fn default() -> Self {
        Self {
            x: 0.58,
            y: 0.83,
            width: 0.36,
            height: 0.11,
        }
    }
}

impl NormalizedBox {
    /// Clamp dimensions and position so the box always stays inside `[0.0, 1.0]`.
    pub fn fitted(mut self) -> Self {
        self.width = self.width.clamp(0.06, 1.0);
        self.height = self.height.clamp(0.04, 1.0);
        self.x = self.x.clamp(0.0, 1.0 - self.width);
        self.y = self.y.clamp(0.0, 1.0 - self.height);
        self
    }

    /// Return a cascaded default placement offset for the `index`-th signature box.
    pub fn cascaded(index: usize) -> Self {
        let step = ((index % 5) as f64) * 0.04;
        Self {
            x: (0.58 - step).max(0.06),
            y: (0.83 - step * 1.4).max(0.06),
            ..Self::default()
        }
        .fitted()
    }
}

/// Result of projecting a [`PdfPlacementBlueprint`] onto concrete PDF pages.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum PlacementBuild {
    /// Concrete PDF [`Appearance`] ready to pass into [`crate::PdfOptions`].
    Ready(Appearance),
    /// Expanded placements exceed [`MAX_PLACEMENTS`].
    TooManyPlacements,
    /// No valid placements could be projected onto the target page set.
    Empty,
}

/// Reusable normalized PDF visible-signature layout that maps cleanly onto other
/// PDFs with different page sizes, rotations, or page counts.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfPlacementBlueprint {
    /// When `true`, place [`Self::all_boxes`] on every page of the target PDF.
    pub all_pages: bool,
    /// Normalized boxes placed on every page when `all_pages == true`.
    pub all_boxes: Vec<NormalizedBox>,
    /// Per-page (1-based) normalized boxes used when `all_pages == false`.
    pub boxes_by_page: BTreeMap<u32, Vec<NormalizedBox>>,
    /// Optional AutoFirma-compatible signature text template.
    pub template: Option<SignatureTemplate>,
    /// Optional handwritten vector drawing strokes (`0..=1000` normalized coordinates).
    pub drawing: Vec<Vec<[u16; 2]>>,
    /// Optional embedded TrueType font bytes for Unicode appearance rendering.
    pub embedded_font: Option<EmbeddedFontData>,
    /// Visual appearance styling (border, alignment, rotation, font, opacity).
    pub style: AppearanceStyle,
}

impl PdfPlacementBlueprint {
    /// Map this normalized layout onto `target_pdf`, using each page's own
    /// CropBox and rotation. Returns `None` if `target_pdf` cannot be parsed,
    /// exceeds [`MAX_PLACEMENTS`], or lacks every page in a selected-page layout.
    pub fn apply_to_pdf(&self, target_pdf: &[u8]) -> Option<Appearance> {
        self.apply_to_pdf_with_password(target_pdf, None)
    }

    /// Password-aware variant of [`Self::apply_to_pdf`] supporting encrypted PDFs.
    pub fn apply_to_pdf_with_password(
        &self,
        target_pdf: &[u8],
        password: Option<&secrecy::SecretString>,
    ) -> Option<Appearance> {
        let transforms = page_transforms_with_password(target_pdf, password).ok()?;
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

    /// Project this blueprint onto `page_count` pages using caller-supplied
    /// `PDF -> normalized` affine transforms (from [`page_transforms`]).
    pub fn build_appearance(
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
                    let Some(rectangle) = normalized_to_pdf_rectangle(matrix, *pos) else {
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
                    let Some(rectangle) = normalized_to_pdf_rectangle(matrix, *pos) else {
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

/// Project a normalized `[0, 1]` top-left box onto a PDF user-space rectangle
/// `[llx, lly, urx, ury]` using the page's affine `transform` (`PDF -> normalized`).
pub fn normalized_to_pdf_rectangle(
    transform: [f64; 6],
    position: NormalizedBox,
) -> Option<[f32; 4]> {
    let fitted = position.fitted();
    let [a, b, c, d, e, f] = transform;
    let det = a * d - b * c;
    if det.abs() <= 1e-12 || !det.is_finite() {
        return None;
    }
    let invert = |nx: f64, ny: f64| -> (f64, f64) {
        let rx = nx - e;
        let ry = ny - f;
        ((d * rx - c * ry) / det, (-b * rx + a * ry) / det)
    };
    let corners = [
        invert(fitted.x, fitted.y),
        invert(fitted.x + fitted.width, fitted.y),
        invert(fitted.x, fitted.y + fitted.height),
        invert(fitted.x + fitted.width, fitted.y + fitted.height),
    ];
    let min_x = corners.iter().map(|c| c.0).fold(f64::INFINITY, f64::min);
    let max_x = corners
        .iter()
        .map(|c| c.0)
        .fold(f64::NEG_INFINITY, f64::max);
    let min_y = corners.iter().map(|c| c.1).fold(f64::INFINITY, f64::min);
    let max_y = corners
        .iter()
        .map(|c| c.1)
        .fold(f64::NEG_INFINITY, f64::max);
    if ![min_x, min_y, max_x, max_y].into_iter().all(f64::is_finite) {
        return None;
    }
    Some([min_x as f32, min_y as f32, max_x as f32, max_y as f32])
}

/// Project a PDF user-space rectangle `[llx, lly, urx, ury]` into normalized `[0, 1]`
/// top-left page coordinates using `transform` (`PDF -> normalized`).
pub fn pdf_rectangle_to_normalized(transform: [f64; 6], rect: [f32; 4]) -> Option<NormalizedBox> {
    let [a, b, c, d, e, f] = transform;
    let map = |px: f64, py: f64| -> (f64, f64) { (a * px + c * py + e, b * px + d * py + f) };
    let (x0, y0, x1, y1) = (
        f64::from(rect[0]),
        f64::from(rect[1]),
        f64::from(rect[2]),
        f64::from(rect[3]),
    );
    let corners = [map(x0, y0), map(x1, y0), map(x0, y1), map(x1, y1)];
    let min_x = corners.iter().map(|p| p.0).fold(f64::INFINITY, f64::min);
    let max_x = corners
        .iter()
        .map(|p| p.0)
        .fold(f64::NEG_INFINITY, f64::max);
    let min_y = corners.iter().map(|p| p.1).fold(f64::INFINITY, f64::min);
    let max_y = corners
        .iter()
        .map(|p| p.1)
        .fold(f64::NEG_INFINITY, f64::max);
    if ![min_x, min_y, max_x, max_y].into_iter().all(f64::is_finite) {
        return None;
    }
    Some(
        NormalizedBox {
            x: min_x,
            y: min_y,
            width: (max_x - min_x).max(0.0),
            height: (max_y - min_y).max(0.0),
        }
        .fitted(),
    )
}

/// Parse a human-friendly 1-based page specification such as `"1, 3-5, last"` or `"all"`
/// against `total_pages`, deduplicating and preserving ascending order.
pub fn parse_page_spec(spec: &str, total_pages: u32, max_pages: usize) -> Option<Vec<u32>> {
    if total_pages == 0 {
        return None;
    }
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("all") {
        let count = (total_pages as usize).min(max_pages);
        return Some((1..=(count as u32)).collect());
    }
    let mut pages = Vec::new();
    for part in trimmed.split(',') {
        let token = part.trim();
        if token.is_empty() {
            return None;
        }
        if token.eq_ignore_ascii_case("last") || token == "-1" {
            if !pages.contains(&total_pages) {
                if pages.len() >= max_pages {
                    return None;
                }
                pages.push(total_pages);
            }
            continue;
        }
        if let Some((start_s, end_s)) = token.split_once('-') {
            let start: u32 = start_s.trim().parse().ok()?;
            let end: u32 = if end_s.trim().eq_ignore_ascii_case("last") {
                total_pages
            } else {
                end_s.trim().parse().ok()?
            };
            if start == 0 || end == 0 || start > end || end > total_pages {
                return None;
            }
            for p in start..=end {
                if !pages.contains(&p) {
                    if pages.len() >= max_pages {
                        return None;
                    }
                    pages.push(p);
                }
            }
        } else {
            let p: u32 = token.parse().ok()?;
            if p == 0 || p > total_pages {
                return None;
            }
            if !pages.contains(&p) {
                if pages.len() >= max_pages {
                    return None;
                }
                pages.push(p);
            }
        }
    }
    if pages.is_empty() {
        None
    } else {
        pages.sort_unstable();
        Some(pages)
    }
}

fn same_box(a: NormalizedBox, b: NormalizedBox) -> bool {
    (a.x - b.x).abs() < 1e-3
        && (a.y - b.y).abs() < 1e-3
        && (a.width - b.width).abs() < 1e-3
        && (a.height - b.height).abs() < 1e-3
}

/// Detect whether every page `1..=total_pages` in `map` shares identical normalized
/// placements (within `1e-3` tolerance), returning the common box list when uniform.
pub fn detect_all_pages(
    map: &BTreeMap<u32, Vec<NormalizedBox>>,
    total_pages: usize,
) -> Option<Vec<NormalizedBox>> {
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

/// Convenience helper: inspect page transforms directly from `pdf` bytes.
pub fn inspect_page_transforms(pdf: &[u8]) -> Result<Vec<[f64; 6]>, crate::PadesError> {
    page_transforms(pdf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use firmica_signing::format::DrawingPosition;

    #[test]
    fn page_coordinates_respect_crop_offset_and_top_left_origin() {
        let transform = [0.01, 0.0, 0.0, -0.005, -0.2, 1.15];
        let rectangle = normalized_to_pdf_rectangle(
            transform,
            NormalizedBox {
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
        let norm = pdf_rectangle_to_normalized(transform, rectangle).unwrap();
        let result = normalized_to_pdf_rectangle(transform, norm).unwrap();
        for (actual, expected) in result.into_iter().zip(rectangle) {
            assert!((actual - expected).abs() < 0.001);
        }
    }

    #[test]
    fn blueprint_projects_onto_synthetic_pdf_and_detects_uniform_pages() {
        let pdf = include_bytes!("../../../tests/fixtures/documents/document.pdf");
        let style = AppearanceStyle {
            drawing_position: DrawingPosition::BesideText,
            border: true,
            ..AppearanceStyle::default()
        };
        let bp = PdfPlacementBlueprint {
            all_pages: true,
            all_boxes: vec![NormalizedBox::default()],
            boxes_by_page: BTreeMap::new(),
            template: Some(SignatureTemplate {
                body: "Signed by $$SUBJECTCN$$".into(),
                spanish: false,
            }),
            drawing: vec![vec![[100, 200], [500, 600]]],
            embedded_font: None,
            style,
        };
        let appearance = bp.apply_to_pdf(pdf).expect("apply_to_pdf");
        assert_eq!(appearance.placements.len(), 1);
        assert_eq!(appearance.placements[0].page, 1);
        assert_eq!(appearance.style, style);

        let mut uniform = BTreeMap::new();
        uniform.insert(1, vec![NormalizedBox::default()]);
        uniform.insert(2, vec![NormalizedBox::default()]);
        assert_eq!(
            detect_all_pages(&uniform, 2),
            Some(vec![NormalizedBox::default()])
        );
    }
}
