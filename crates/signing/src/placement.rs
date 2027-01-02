//! Normalized `[0, 1]` PDF signature placement geometry and page-range parsing.
//!
//! Shared across `firmica-signing`, `firmica-pades`, `firmica-pdf-preview`, and
//! `firmica-engine` so interactive PDF previews and server-side PAdES placement
//! blueprints pass the exact same [`NormalizedBox`] type with zero glue conversions.

/// Normalized top-left signature box in `[0.0, 1.0]` page coordinates.
#[derive(Clone, Copy, Debug, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    ///
    /// Non-finite (`NaN` / `±∞`) coordinates fall back to [`Self::default`] values
    /// so deserialized or user-supplied boxes never panic.
    pub fn fitted(mut self) -> Self {
        let d = Self::default();
        self.width = if self.width.is_finite() {
            self.width
        } else {
            d.width
        }
        .clamp(0.06, 1.0);
        self.height = if self.height.is_finite() {
            self.height
        } else {
            d.height
        }
        .clamp(0.04, 1.0);
        self.x = if self.x.is_finite() { self.x } else { d.x }.clamp(0.0, 1.0 - self.width);
        self.y = if self.y.is_finite() { self.y } else { d.y }.clamp(0.0, 1.0 - self.height);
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

/// Project a normalized `[0, 1]` top-left box onto a PDF user-space rectangle
/// `[llx, lly, urx, ury]` using the page's affine `transform` (`PDF -> normalized`).
///
/// Returns `None` if `transform` is singular (determinant near zero).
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
    if total_pages == 0 || max_pages == 0 {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_normalized_and_pdf_rectangles_and_parses_page_specs() {
        let transform = [1.0 / 595.0, 0.0, 0.0, -1.0 / 842.0, 0.0, 1.0];
        let orig = NormalizedBox::default();
        let rect = normalized_to_pdf_rectangle(transform, orig).unwrap();
        let back = pdf_rectangle_to_normalized(transform, rect).unwrap();
        assert!((back.x - orig.x).abs() < 1e-4);
        assert!((back.y - orig.y).abs() < 1e-4);
        assert!((back.width - orig.width).abs() < 1e-4);
        assert!((back.height - orig.height).abs() < 1e-4);
        assert_eq!(
            parse_page_spec("1, 3-4, last", 6, 16),
            Some(vec![1, 3, 4, 6])
        );

        let nan_box = NormalizedBox {
            x: f64::NAN,
            y: f64::INFINITY,
            width: f64::NAN,
            height: f64::NEG_INFINITY,
        }
        .fitted();
        assert!(nan_box.x.is_finite() && nan_box.y.is_finite());
        assert!(nan_box.width >= 0.06 && nan_box.height >= 0.04);
    }
}
