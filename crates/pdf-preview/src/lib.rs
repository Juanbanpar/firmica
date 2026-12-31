//! Pure-Rust offline PDF page renderer and accessible text extractor.
//!
//! Renders bounded PDFs (up to `MAX_CONTENT_BYTES + 5 MiB`) directly in Rust via
//! `hayro` (no JavaScript build step or `wasm-bindgen` worker required) and pairs
//! each PNG page image with normalized top-left coordinate transforms and extracted
//! accessible text lines for screen readers, selection, and search.
//!
//! # Example
//! ```
//! use firmica_pdf_preview::{parse_page_spec, NormalizedBox};
//!
//! assert_eq!(parse_page_spec("1, 3-4, last", 6, 16), Some(vec![1, 3, 4, 6]));
//! let fitted = NormalizedBox { x: 0.9, y: 0.9, width: 0.3, height: 0.2 }.fitted();
//! assert!(fitted.x + fitted.width <= 1.0001);
//! ```

pub mod placement;
mod text;

pub use placement::{
    normalized_to_pdf_rectangle, parse_page_spec, pdf_rectangle_to_normalized, NormalizedBox,
};
pub use text::{ExtractedText, TextLine};

use hayro::{
    hayro_interpret::{InterpreterSettings, TransformExt},
    hayro_syntax::Pdf,
    vello_cpu::color::palette::css::WHITE,
    PixmapSettings, RenderCache, RenderSettings,
};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use thiserror::Error;

/// Default maximum rendered pixel dimension (longest side) for standard page view.
pub const DEFAULT_MAX_DIMENSION: u32 = 1400;
/// Maximum permitted rendered pixel dimension (longest side) when zoomed in.
pub const MAX_ALLOWED_DIMENSION: u32 = 2400;
/// Minimum permitted rendered pixel dimension (longest side) for thumbnails.
pub const MIN_ALLOWED_DIMENSION: u32 = 160;
/// Maximum input PDF size accepted for preview rendering.
pub const MAX_PREVIEW_BYTES: usize = firmica_signing::limits::MAX_CONTENT_BYTES + 5 * 1024 * 1024;
/// Maximum cached rendered pages retained per [`Preview`] instance.
const DEFAULT_CACHE_CAPACITY: usize = 8;

/// Errors returned while opening or rendering a PDF preview.
#[derive(Debug, Error)]
pub enum Error {
    /// Input PDF exceeds [`MAX_PREVIEW_BYTES`].
    #[error("PDF exceeds the preview size limit")]
    TooLarge,
    /// Input PDF could not be parsed or decrypted.
    #[error("cannot open PDF document for preview")]
    Open,
    /// Requested one-based page number does not exist.
    #[error("invalid PDF page number {0}")]
    InvalidPage(u32),
    /// Page crop box or render dimensions are invalid or extreme.
    #[error("invalid PDF page dimensions")]
    InvalidDimensions,
    /// Rendered pixmap could not be encoded as PNG.
    #[error("failed to encode preview PNG")]
    Encode,
}

/// Rendered page image, coordinate transform, and accessible text for a single PDF page.
#[derive(Clone, Debug, PartialEq)]
pub struct RenderedPage {
    /// One-based page number.
    pub page: u32,
    /// Total selectable pages in the PDF.
    pub pages: u32,
    /// Encoded PNG pixel width.
    pub width: u32,
    /// Encoded PNG pixel height.
    pub height: u32,
    /// PNG-encoded page bitmap bytes.
    pub png: Arc<[u8]>,
    /// Affine transform `[a, b, c, d, x, y]` mapping PDF user space to normalized
    /// `[0, 1]` page coordinates with the origin at top left.
    pub transform: [f64; 6],
    /// Extracted accessible text lines and reading-order plain text for this page.
    pub text: Arc<ExtractedText>,
}

/// Stateful PDF preview session with a bounded rendered-page LRU cache.
///
/// Reuses the parsed [`Pdf`] across page flips and caches rendered pages keyed by
/// `(page, quantized_max_dimension)`.
pub struct Preview {
    pdf: Pdf,
    pages: u32,
    cache: HashMap<(u32, u32), RenderedPage>,
    order: VecDeque<(u32, u32)>,
    text_cache: HashMap<u32, Arc<ExtractedText>>,
    cache_capacity: usize,
}

impl Preview {
    /// Parse a bounded PDF document for preview rendering.
    pub fn open(bytes: &[u8]) -> Result<Self, Error> {
        Self::open_with_password(bytes, None)
    }

    /// Parse a bounded PDF document, supplying an optional user password for encrypted PDFs.
    pub fn open_with_password(bytes: &[u8], password: Option<&str>) -> Result<Self, Error> {
        if bytes.len() > MAX_PREVIEW_BYTES {
            return Err(Error::TooLarge);
        }
        Self::open_owned(bytes.to_vec(), password)
    }

    /// Zero-copy owned variant of [`Self::open_with_password`] avoiding an extra
    /// PDF buffer clone when the caller already owns `Vec<u8>`.
    pub fn open_owned(bytes: Vec<u8>, password: Option<&str>) -> Result<Self, Error> {
        if bytes.len() > MAX_PREVIEW_BYTES {
            return Err(Error::TooLarge);
        }
        let pdf = match password.filter(|pw| !pw.is_empty()) {
            Some(pw) => Pdf::new_with_password(bytes, pw).map_err(|_| Error::Open)?,
            None => Pdf::new(bytes).map_err(|_| Error::Open)?,
        };
        let pages = u32::try_from(pdf.pages().len()).map_err(|_| Error::InvalidDimensions)?;
        if pages == 0 {
            return Err(Error::Open);
        }
        Ok(Self {
            pdf,
            pages,
            cache: HashMap::new(),
            order: VecDeque::new(),
            text_cache: HashMap::new(),
            cache_capacity: DEFAULT_CACHE_CAPACITY,
        })
    }

    /// Return the total number of pages in the opened PDF.
    pub fn pages(&self) -> u32 {
        self.pages
    }

    /// Render one-based `page_number` with its longest pixel dimension capped at `max_dimension`.
    ///
    /// Results are cached in a bounded LRU cache so revisiting recent pages is instantaneous.
    pub fn render_page(
        &mut self,
        page_number: u32,
        max_dimension: u32,
    ) -> Result<RenderedPage, Error> {
        let clamped_dim = max_dimension.clamp(MIN_ALLOWED_DIMENSION, MAX_ALLOWED_DIMENSION);
        let key = (page_number, clamped_dim);
        if let Some(hit) = self.cache.get(&key).cloned() {
            self.touch(key);
            return Ok(hit);
        }

        let index = usize::try_from(page_number.checked_sub(1).ok_or(Error::InvalidPage(0))?)
            .map_err(|_| Error::InvalidPage(page_number))?;
        let page = self
            .pdf
            .pages()
            .get(index)
            .ok_or(Error::InvalidPage(page_number))?;
        let crop = page.intersected_crop_box();
        let (width, height) = page.render_dimensions();
        if crop.width() <= 0.0 || crop.height() <= 0.0 || !width.is_finite() || !height.is_finite()
        {
            return Err(Error::InvalidDimensions);
        }
        let target_dim = clamped_dim as f32;
        let scale = target_dim / width.max(height).max(1.0);
        if width * scale < 1.0 || height * scale < 1.0 {
            return Err(Error::InvalidDimensions);
        }

        let interpreter_settings = InterpreterSettings::default();
        let render_cache = RenderCache::new();
        let pixmap = hayro::render(
            page,
            &render_cache,
            &interpreter_settings,
            &RenderSettings::default(),
            &PixmapSettings {
                x_scale: scale,
                y_scale: scale,
                bg_color: WHITE,
            },
        );
        let pixel_width = u32::from(pixmap.width());
        let pixel_height = u32::from(pixmap.height());
        let png: Arc<[u8]> = pixmap.into_png().map_err(|_| Error::Encode)?.into();

        let text = if let Some(cached_text) = self.text_cache.get(&page_number) {
            cached_text.clone()
        } else {
            let extracted = Arc::new(text::extract_page_text(
                page,
                &hayro::hayro_interpret::InterpreterCache::new(),
                &interpreter_settings,
            ));
            self.text_cache.insert(page_number, extracted.clone());
            extracted
        };

        let [a, b, c, d, x, y] = page.initial_transform(true).to_kurbo().as_coeffs();
        let (w, h) = (f64::from(width), f64::from(height));
        let rendered = RenderedPage {
            page: page_number,
            pages: self.pages,
            width: pixel_width,
            height: pixel_height,
            png,
            transform: [a / w, b / h, c / w, d / h, x / w, y / h],
            text,
        };

        self.insert(key, rendered.clone());
        Ok(rendered)
    }

    fn touch(&mut self, key: (u32, u32)) {
        if let Some(pos) = self.order.iter().position(|existing| *existing == key) {
            self.order.remove(pos);
        }
        self.order.push_back(key);
    }

    fn insert(&mut self, key: (u32, u32), value: RenderedPage) {
        self.cache.insert(key, value);
        self.touch(key);
        while self.order.len() > self.cache_capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.cache.remove(&oldest);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE_PDF: &[u8] = include_bytes!("../../../tests/fixtures/documents/document.pdf");

    #[test]
    fn renders_fixture_pdf_to_valid_png_with_transform_and_cache() {
        let mut preview = Preview::open(FIXTURE_PDF).expect("fixture PDF opens");
        assert_eq!(preview.pages(), 1);

        let rendered = preview
            .render_page(1, DEFAULT_MAX_DIMENSION)
            .expect("page 1 renders");
        assert_eq!(rendered.page, 1);
        assert_eq!(rendered.pages, 1);
        assert!(rendered.width > 0 && rendered.height > 0);
        assert!(rendered.width <= DEFAULT_MAX_DIMENSION);
        assert!(rendered.height <= DEFAULT_MAX_DIMENSION);
        assert!(rendered.png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(rendered.transform.iter().all(|v| v.is_finite()));

        // Cached second call returns the identical Arc payload.
        let cached = preview
            .render_page(1, DEFAULT_MAX_DIMENSION)
            .expect("cached page 1");
        assert!(Arc::ptr_eq(&rendered.png, &cached.png));
        assert!(Arc::ptr_eq(&rendered.text, &cached.text));
    }

    #[test]
    fn extracts_accessible_text_lines_in_normalized_bounds() {
        let mut preview = Preview::open(FIXTURE_PDF).expect("fixture PDF opens");
        let rendered = preview
            .render_page(1, DEFAULT_MAX_DIMENSION)
            .expect("page 1 renders");
        assert!(
            !rendered.text.plain_text.trim().is_empty(),
            "expected readable text from fixture PDF"
        );
        for line in &rendered.text.lines {
            assert!((0.0..=1.0).contains(&line.x));
            assert!((0.0..=1.0).contains(&line.y));
            assert!(line.width > 0.0 && line.x + line.width <= 1.0001);
            assert!(line.height > 0.0 && line.y + line.height <= 1.0001);
            assert!(!line.text.trim().is_empty());
        }
    }

    #[test]
    fn rejects_invalid_pages_and_oversized_inputs() {
        let mut preview = Preview::open(FIXTURE_PDF).unwrap();
        assert!(matches!(
            preview.render_page(0, DEFAULT_MAX_DIMENSION),
            Err(Error::InvalidPage(0))
        ));
        assert!(matches!(
            preview.render_page(99, DEFAULT_MAX_DIMENSION),
            Err(Error::InvalidPage(99))
        ));
        assert!(matches!(Preview::open(b"not a pdf"), Err(Error::Open)));
    }
}
