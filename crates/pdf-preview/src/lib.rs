//! Read-only PDF page renderer compiled to `wasm32` for a dedicated WebView worker.
//!
//! Renders bounded PDFs (up to 21 MiB) via `hayro` and returns RGBA pixel data
//! alongside normalized top-left page coordinate transforms for visible
//! signature placement.

#![cfg(target_arch = "wasm32")]

use hayro::{
    hayro_interpret::{InterpreterSettings, TransformExt},
    hayro_syntax::Pdf,
    vello_cpu::color::palette::css::WHITE,
    PixmapSettings, RenderCache, RenderSettings,
};
use js_sys::{Array, Uint8Array};
use wasm_bindgen::prelude::*;

const MAX_DIMENSION: f32 = 1600.0;

#[wasm_bindgen]
pub struct Preview {
    pdf: Pdf,
}

#[wasm_bindgen]
impl Preview {
    /// Parse the bounded document in the worker.
    #[wasm_bindgen(constructor)]
    pub fn new(bytes: &[u8]) -> Result<Preview, JsValue> {
        if bytes.len() > firmica_signing::limits::MAX_CONTENT_BYTES + 5 * 1024 * 1024 {
            return Err("PDF exceeds the preview limit".into());
        }
        let pdf = Pdf::new(bytes.to_vec()).map_err(|_| "Cannot open the PDF")?;
        Ok(Self { pdf })
    }

    /// Parse a user-password encrypted PDF in the worker.
    pub fn new_with_password(bytes: &[u8], password: &str) -> Result<Preview, JsValue> {
        if bytes.len() > firmica_signing::limits::MAX_CONTENT_BYTES + 5 * 1024 * 1024 {
            return Err("PDF exceeds the preview limit".into());
        }
        let pdf = Pdf::new_with_password(bytes.to_vec(), password)
            .map_err(|_| "Cannot open the PDF with the provided password")?;
        Ok(Self { pdf })
    }

    /// The number of selectable pages.
    pub fn pages(&self) -> usize {
        self.pdf.pages().len()
    }

    /// Return pixel dimensions, RGBA bytes, and the PDF-to-page coordinate transform.
    /// The transform uses normalized page coordinates with the origin at top left.
    pub fn render_page(&self, number: usize) -> Result<Array, JsValue> {
        let index = number.checked_sub(1).ok_or("Invalid page")?;
        let page = self.pdf.pages().get(index).ok_or("Invalid page")?;
        let crop = page.intersected_crop_box();
        let (width, height) = page.render_dimensions();
        if crop.width() <= 0.0 || crop.height() <= 0.0 || !width.is_finite() || !height.is_finite()
        {
            return Err("Invalid PDF page bounds".into());
        }
        let scale = MAX_DIMENSION / width.max(height).max(MAX_DIMENSION);
        if width * scale < 1.0 || height * scale < 1.0 {
            return Err("PDF page proportions are too large to preview".into());
        }

        let image = hayro::render(
            page,
            &RenderCache::new(),
            &InterpreterSettings::default(),
            &RenderSettings::default(),
            &PixmapSettings {
                x_scale: scale,
                y_scale: scale,
                bg_color: WHITE,
            },
        );
        let result = Array::new();
        result.push(&JsValue::from(image.width()));
        result.push(&JsValue::from(image.height()));
        result.push(&Uint8Array::from(image.data_as_u8_slice()));
        let [a, b, c, d, x, y] = page.initial_transform(true).to_kurbo().as_coeffs();
        let (w, h) = (f64::from(width), f64::from(height));
        for value in [a / w, b / h, c / w, d / h, x / w, y / h] {
            result.push(&JsValue::from(value));
        }
        Ok(result)
    }
}
