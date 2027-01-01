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
    hayro_interpret::{InterpreterCache, InterpreterSettings, TransformExt},
    hayro_syntax::{DecryptionError, LoadPdfError, Pdf},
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
/// Maximum cached extracted-text pages retained per [`Preview`] instance.
const DEFAULT_TEXT_CACHE_CAPACITY: usize = 32;

/// Errors returned while opening or rendering a PDF preview.
#[derive(Debug, Error)]
pub enum Error {
    /// Input PDF exceeds [`MAX_PREVIEW_BYTES`].
    #[error("PDF exceeds the preview size limit")]
    TooLarge,
    /// Input PDF is encrypted and requires a password.
    #[error("PDF is encrypted and requires a password")]
    PasswordRequired,
    /// Provided password did not decrypt the PDF.
    #[error("incorrect PDF password")]
    InvalidPassword,
    /// Input PDF is malformed, empty, or uses an unsupported PDF feature.
    #[error("invalid or unsupported PDF document")]
    InvalidPdf,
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

/// Raw unencoded RGBA8 rendered PDF page (4 bytes per pixel, premultiplied sRGB)
/// avoiding PNG compression overhead for native GPU/canvas consumers.
#[derive(Clone, Debug, PartialEq)]
pub struct RenderedRgbaPage {
    /// One-based page number.
    pub page: u32,
    /// Total selectable pages in the PDF.
    pub pages: u32,
    /// Pixel width.
    pub width: u32,
    /// Pixel height.
    pub height: u32,
    /// Raw RGBA8 pixel buffer (`width * height * 4` bytes).
    pub rgba: Arc<[u8]>,
    /// Affine transform `[a, b, c, d, x, y]` mapping PDF user space to normalized `[0, 1]`.
    pub transform: [f64; 6],
    /// Extracted accessible text lines and reading-order plain text for this page.
    pub text: Arc<ExtractedText>,
}

/// Stateful PDF preview session with bounded rendered-page and text LRU caches.
pub struct Preview {
    pdf: Pdf,
    pages: u32,
    cache: HashMap<(u32, u32), RenderedPage>,
    order: VecDeque<(u32, u32)>,
    text_cache: HashMap<u32, Arc<ExtractedText>>,
    text_order: VecDeque<u32>,
    cache_capacity: usize,
    text_cache_capacity: usize,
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
        let supplied_pw = password.filter(|pw| !pw.is_empty());
        let pdf = match supplied_pw {
            Some(pw) => Pdf::new_with_password(bytes, pw).map_err(|err| match err {
                LoadPdfError::Decryption(DecryptionError::PasswordProtected) => {
                    Error::InvalidPassword
                }
                _ => Error::InvalidPdf,
            })?,
            None => Pdf::new(bytes).map_err(|err| match err {
                LoadPdfError::Decryption(DecryptionError::PasswordProtected) => {
                    Error::PasswordRequired
                }
                _ => Error::InvalidPdf,
            })?,
        };
        let pages = u32::try_from(pdf.pages().len()).map_err(|_| Error::InvalidDimensions)?;
        if pages == 0 {
            return Err(Error::InvalidPdf);
        }
        Ok(Self {
            pdf,
            pages,
            cache: HashMap::new(),
            order: VecDeque::new(),
            text_cache: HashMap::new(),
            text_order: VecDeque::new(),
            cache_capacity: DEFAULT_CACHE_CAPACITY,
            text_cache_capacity: DEFAULT_TEXT_CACHE_CAPACITY,
        })
    }

    /// Return the total number of pages in the opened PDF.
    pub fn pages(&self) -> u32 {
        self.pages
    }

    /// Render one-based `page_number` to a PNG-encoded [`RenderedPage`] with its longest
    /// pixel dimension capped at `max_dimension`.
    ///
    /// Rendered PNGs and extracted text are cached in bounded LRU caches. For multi-page
    /// batch rendering sharing `hayro` font/glyph caches across pages, use [`Self::render_pages`]
    /// or [`Self::render_pages_rgba`].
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

        let (pixmap, transform, text) = self.rasterize_page(page_number, clamped_dim)?;
        let pixel_width = u32::from(pixmap.width());
        let pixel_height = u32::from(pixmap.height());
        let png: Arc<[u8]> = pixmap.into_png().map_err(|_| Error::Encode)?.into();
        let rendered = RenderedPage {
            page: page_number,
            pages: self.pages,
            width: pixel_width,
            height: pixel_height,
            png,
            transform,
            text,
        };

        self.insert(key, rendered.clone());
        Ok(rendered)
    }

    /// Render one-based `page_number` directly to raw RGBA8 pixels without PNG compression,
    /// reusing the bounded extracted-text cache across zoom levels.
    pub fn render_page_rgba(
        &mut self,
        page_number: u32,
        max_dimension: u32,
    ) -> Result<RenderedRgbaPage, Error> {
        let clamped_dim = max_dimension.clamp(MIN_ALLOWED_DIMENSION, MAX_ALLOWED_DIMENSION);
        let (pixmap, transform, text) = self.rasterize_page(page_number, clamped_dim)?;
        Ok(pixmap_to_rgba_page(
            page_number,
            self.pages,
            &pixmap,
            transform,
            text,
        ))
    }

    /// Extract accessible text lines and reading-order plain text for one-based `page_number`
    /// without rasterizing the page bitmap, reusing the bounded text LRU cache.
    pub fn extract_text(&mut self, page_number: u32) -> Result<Arc<ExtractedText>, Error> {
        if let Some(hit) = self.text_cache.get(&page_number).cloned() {
            self.touch_text(page_number);
            return Ok(hit);
        }
        let index = usize::try_from(page_number.checked_sub(1).ok_or(Error::InvalidPage(0))?)
            .map_err(|_| Error::InvalidPage(page_number))?;
        let extracted = {
            let page = self
                .pdf
                .pages()
                .get(index)
                .ok_or(Error::InvalidPage(page_number))?;
            let interpreter_cache = InterpreterCache::new();
            let interpreter_settings = InterpreterSettings::default();
            Arc::new(text::extract_page_text(
                page,
                &interpreter_cache,
                &interpreter_settings,
            ))
        };
        self.insert_text(page_number, extracted.clone());
        Ok(extracted)
    }

    /// Batch-render multiple one-based pages to PNG-encoded [`RenderedPage`]s while sharing
    /// a single `hayro` [`RenderCache`] and [`InterpreterCache`] across every page in the batch.
    pub fn render_pages(
        &mut self,
        pages: &[u32],
        max_dimension: u32,
    ) -> Result<Vec<RenderedPage>, Error> {
        let clamped_dim = max_dimension.clamp(MIN_ALLOWED_DIMENSION, MAX_ALLOWED_DIMENSION);
        let mut results = Vec::with_capacity(pages.len());
        let mut cache_hits: Vec<(u32, u32)> = Vec::new();
        let mut text_cache_hits: Vec<u32> = Vec::new();
        let mut batch_text: HashMap<u32, Arc<ExtractedText>> = HashMap::new();
        let mut batch_text_order: Vec<u32> = Vec::new();
        let mut batch_rendered: HashMap<(u32, u32), RenderedPage> = HashMap::new();
        let mut newly_rendered_order: Vec<(u32, u32)> = Vec::new();
        {
            let all_pages = self.pdf.pages();
            let render_cache = RenderCache::new();
            let interpreter_cache = InterpreterCache::new();
            let interpreter_settings = InterpreterSettings::default();
            for &page_number in pages {
                let key = (page_number, clamped_dim);
                if let Some(hit) = self.cache.get(&key).cloned() {
                    cache_hits.push(key);
                    results.push(hit);
                    continue;
                }
                if let Some(hit) = batch_rendered.get(&key).cloned() {
                    results.push(hit);
                    continue;
                }
                let index =
                    usize::try_from(page_number.checked_sub(1).ok_or(Error::InvalidPage(0))?)
                        .map_err(|_| Error::InvalidPage(page_number))?;
                let page = all_pages
                    .get(index)
                    .ok_or(Error::InvalidPage(page_number))?;
                let cached = if let Some(t) = batch_text.get(&page_number) {
                    Some(t.clone())
                } else if let Some(t) = self.text_cache.get(&page_number) {
                    text_cache_hits.push(page_number);
                    Some(t.clone())
                } else {
                    None
                };
                let (pixmap, transform, text, was_new) = render_one_page(
                    page,
                    clamped_dim,
                    &render_cache,
                    &interpreter_cache,
                    &interpreter_settings,
                    cached,
                )?;
                if was_new && batch_text.insert(page_number, text.clone()).is_none() {
                    batch_text_order.push(page_number);
                }
                let rendered = RenderedPage {
                    page: page_number,
                    pages: self.pages,
                    width: u32::from(pixmap.width()),
                    height: u32::from(pixmap.height()),
                    png: pixmap.into_png().map_err(|_| Error::Encode)?.into(),
                    transform,
                    text,
                };
                batch_rendered.insert(key, rendered.clone());
                newly_rendered_order.push(key);
                results.push(rendered);
            }
        }
        for key in cache_hits {
            self.touch(key);
        }
        for page_number in text_cache_hits {
            self.touch_text(page_number);
        }
        for page_number in batch_text_order {
            if let Some(extracted) = batch_text.remove(&page_number) {
                self.insert_text(page_number, extracted);
            }
        }
        for key in newly_rendered_order {
            if let Some(rendered) = batch_rendered.remove(&key) {
                self.insert(key, rendered);
            }
        }
        Ok(results)
    }

    /// Batch-render multiple one-based pages directly to raw RGBA8 pixels while sharing
    /// a single `hayro` [`RenderCache`] and [`InterpreterCache`] across every page in
    /// the batch (reusing decoded fonts, glyphs, and images across pages).
    pub fn render_pages_rgba(
        &mut self,
        pages: &[u32],
        max_dimension: u32,
    ) -> Result<Vec<RenderedRgbaPage>, Error> {
        let clamped_dim = max_dimension.clamp(MIN_ALLOWED_DIMENSION, MAX_ALLOWED_DIMENSION);
        let mut results = Vec::with_capacity(pages.len());
        let mut text_cache_hits: Vec<u32> = Vec::new();
        let mut batch_text: HashMap<u32, Arc<ExtractedText>> = HashMap::new();
        let mut batch_text_order: Vec<u32> = Vec::new();
        let mut batch_rendered: HashMap<u32, RenderedRgbaPage> = HashMap::new();
        {
            let all_pages = self.pdf.pages();
            let render_cache = RenderCache::new();
            let interpreter_cache = InterpreterCache::new();
            let interpreter_settings = InterpreterSettings::default();
            for &page_number in pages {
                if let Some(hit) = batch_rendered.get(&page_number).cloned() {
                    results.push(hit);
                    continue;
                }
                let index =
                    usize::try_from(page_number.checked_sub(1).ok_or(Error::InvalidPage(0))?)
                        .map_err(|_| Error::InvalidPage(page_number))?;
                let page = all_pages
                    .get(index)
                    .ok_or(Error::InvalidPage(page_number))?;
                let cached = if let Some(t) = batch_text.get(&page_number) {
                    Some(t.clone())
                } else if let Some(t) = self.text_cache.get(&page_number) {
                    text_cache_hits.push(page_number);
                    Some(t.clone())
                } else {
                    None
                };
                let (pixmap, transform, text, was_new) = render_one_page(
                    page,
                    clamped_dim,
                    &render_cache,
                    &interpreter_cache,
                    &interpreter_settings,
                    cached,
                )?;
                if was_new && batch_text.insert(page_number, text.clone()).is_none() {
                    batch_text_order.push(page_number);
                }
                let rendered =
                    pixmap_to_rgba_page(page_number, self.pages, &pixmap, transform, text);
                batch_rendered.insert(page_number, rendered.clone());
                results.push(rendered);
            }
        }
        for page_number in text_cache_hits {
            self.touch_text(page_number);
        }
        for page_number in batch_text_order {
            if let Some(extracted) = batch_text.remove(&page_number) {
                self.insert_text(page_number, extracted);
            }
        }
        Ok(results)
    }

    fn rasterize_page(
        &mut self,
        page_number: u32,
        clamped_dim: u32,
    ) -> Result<(hayro::vello_cpu::Pixmap, [f64; 6], Arc<ExtractedText>), Error> {
        let index = usize::try_from(page_number.checked_sub(1).ok_or(Error::InvalidPage(0))?)
            .map_err(|_| Error::InvalidPage(page_number))?;
        let cached_text = self.text_cache.get(&page_number).cloned();
        let (pixmap, transform, text, was_new) = {
            let page = self
                .pdf
                .pages()
                .get(index)
                .ok_or(Error::InvalidPage(page_number))?;
            let render_cache = RenderCache::new();
            let interpreter_cache = InterpreterCache::new();
            let interpreter_settings = InterpreterSettings::default();
            render_one_page(
                page,
                clamped_dim,
                &render_cache,
                &interpreter_cache,
                &interpreter_settings,
                cached_text,
            )?
        };
        if was_new {
            self.insert_text(page_number, text.clone());
        } else {
            self.touch_text(page_number);
        }
        Ok((pixmap, transform, text))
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

    fn touch_text(&mut self, page: u32) {
        if let Some(pos) = self
            .text_order
            .iter()
            .position(|existing| *existing == page)
        {
            self.text_order.remove(pos);
        }
        self.text_order.push_back(page);
    }

    fn insert_text(&mut self, page: u32, value: Arc<ExtractedText>) {
        self.text_cache.insert(page, value);
        self.touch_text(page);
        while self.text_order.len() > self.text_cache_capacity {
            if let Some(oldest) = self.text_order.pop_front() {
                self.text_cache.remove(&oldest);
            }
        }
    }
}

fn pixmap_to_rgba_page(
    page: u32,
    pages: u32,
    pixmap: &hayro::vello_cpu::Pixmap,
    transform: [f64; 6],
    text: Arc<ExtractedText>,
) -> RenderedRgbaPage {
    RenderedRgbaPage {
        page,
        pages,
        width: u32::from(pixmap.width()),
        height: u32::from(pixmap.height()),
        rgba: Arc::<[u8]>::from(pixmap.data_as_u8_slice()),
        transform,
        text,
    }
}

fn render_one_page<'a>(
    page: &'a hayro::hayro_syntax::page::Page<'a>,
    clamped_dim: u32,
    render_cache: &RenderCache<'a>,
    interpreter_cache: &InterpreterCache<'a>,
    interpreter_settings: &InterpreterSettings,
    cached_text: Option<Arc<ExtractedText>>,
) -> Result<(hayro::vello_cpu::Pixmap, [f64; 6], Arc<ExtractedText>, bool), Error> {
    let crop = page.intersected_crop_box();
    let (width, height) = page.render_dimensions();
    if crop.width() <= 0.0 || crop.height() <= 0.0 || !width.is_finite() || !height.is_finite() {
        return Err(Error::InvalidDimensions);
    }
    let target_dim = clamped_dim as f32;
    let scale = target_dim / width.max(height).max(1.0);
    if width * scale < 1.0 || height * scale < 1.0 {
        return Err(Error::InvalidDimensions);
    }

    let pixmap = hayro::render(
        page,
        render_cache,
        interpreter_settings,
        &RenderSettings::default(),
        &PixmapSettings {
            x_scale: scale,
            y_scale: scale,
            bg_color: WHITE,
        },
    );

    let (text, was_new) = match cached_text {
        Some(existing) => (existing, false),
        None => (
            Arc::new(text::extract_page_text(
                page,
                interpreter_cache,
                interpreter_settings,
            )),
            true,
        ),
    };

    let [a, b, c, d, x, y] = page.initial_transform(true).to_kurbo().as_coeffs();
    let (w, h) = (f64::from(width), f64::from(height));
    Ok((
        pixmap,
        [a / w, b / h, c / w, d / h, x / w, y / h],
        text,
        was_new,
    ))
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
        assert!(matches!(
            Preview::open(b"not a pdf"),
            Err(Error::InvalidPdf)
        ));
    }

    #[test]
    fn renders_rgba_pixmap_and_shares_normalized_box_type() {
        let mut preview = Preview::open(FIXTURE_PDF).expect("fixture PDF opens");
        let rgba = preview
            .render_page_rgba(1, 512)
            .expect("page 1 renders to RGBA");
        assert_eq!(rgba.page, 1);
        assert_eq!(rgba.pages, 1);
        assert!(rgba.width > 0 && rgba.height > 0);
        assert_eq!(
            rgba.rgba.len(),
            (rgba.width as usize) * (rgba.height as usize) * 4
        );
        assert!(rgba.transform.iter().all(|v| v.is_finite()));

        // Verify NormalizedBox is unified across firmica-signing and firmica-pdf-preview.
        let b: NormalizedBox = firmica_signing::placement::NormalizedBox::default();
        assert_eq!(b.fitted(), b);

        // Standalone extract_text + batch render_pages (with duplicate page deduplication) + render_pages_rgba.
        let text = preview.extract_text(1).expect("extract_text succeeds");
        assert!(!text.plain_text.trim().is_empty());

        let batch_png = preview
            .render_pages(&[1, 1], 512)
            .expect("batch PNG render succeeds");
        assert_eq!(batch_png.len(), 2);
        assert!(Arc::ptr_eq(&batch_png[0].png, &batch_png[1].png));

        let batch_rgba = preview
            .render_pages_rgba(&[1, 1], 512)
            .expect("batch RGBA render succeeds");
        assert_eq!(batch_rgba.len(), 2);
        assert!(Arc::ptr_eq(&batch_rgba[0].rgba, &batch_rgba[1].rgba));
    }
}
