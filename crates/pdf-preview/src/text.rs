//! Accessible PDF text extraction backed by `hayro-interpret`.
//!
//! Extracts positioned text lines in normalized top-left page coordinates alongside
//! reading-order plain text so UI layers can provide screen-reader access, text
//! selection, and in-page search over rasterized PDF previews without JavaScript.

use hayro::hayro_interpret::{
    font::GlyphRun, hayro_cmap::BfString, hayro_syntax::page::Page, interpret_page, BlendMode,
    ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps, InterpreterCache,
    InterpreterSettings, SoftMask, TransformExt,
};
use hayro::kurbo::{BezPath, Rect};

/// Maximum number of extracted text lines retained per page.
const MAX_TEXT_LINES: usize = 2048;
/// Maximum total UTF-8 byte length of extracted text per page.
const MAX_TEXT_BYTES: usize = 256 * 1024;

/// A single extracted line of text positioned in normalized `[0, 1]` top-left page coordinates.
#[derive(Clone, Debug, PartialEq)]
pub struct TextLine {
    /// Left edge as a fraction of page width (`0.0..=1.0`).
    pub x: f64,
    /// Top edge as a fraction of page height (`0.0..=1.0`).
    pub y: f64,
    /// Line width as a fraction of page width (`0.0..=1.0`).
    pub width: f64,
    /// Line height as a fraction of page height (`0.0..=1.0`).
    pub height: f64,
    /// Extracted Unicode text for this line.
    pub text: String,
}

/// Extracted accessible text for a single PDF page.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExtractedText {
    /// Positioned text lines for transparent selectable overlay rendering.
    pub lines: Vec<TextLine>,
    /// Reading-order plain text suitable for screen readers and Reader View.
    pub plain_text: String,
}

struct GlyphEntry {
    x: f64,
    baseline_y: f64,
    font_size: f64,
    advance: f64,
    text: String,
}

struct TextDevice {
    glyphs: Vec<GlyphEntry>,
    total_bytes: usize,
}

impl TextDevice {
    fn new() -> Self {
        Self {
            glyphs: Vec::new(),
            total_bytes: 0,
        }
    }
}

impl<'a> Device<'a> for TextDevice {
    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_transparency_group(
        &mut self,
        _: f32,
        _: Option<SoftMask<'a>>,
        _: BlendMode,
        _: bool,
        _: bool,
    ) {
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}

    fn draw_glyph_run(&mut self, glyph_run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, _: &DrawMode) {
        if self.total_bytes >= MAX_TEXT_BYTES {
            return;
        }
        for glyph in glyph_run.glyphs() {
            let Some(unicode) = glyph.as_unicode() else {
                continue;
            };
            let text = match unicode {
                BfString::Char(ch) => {
                    if ch == '\0' || ch == '\u{FFFD}' {
                        continue;
                    }
                    ch.to_string()
                }
                BfString::String(s) => {
                    let cleaned: String = s
                        .chars()
                        .filter(|&ch| ch != '\0' && ch != '\u{FFFD}')
                        .collect();
                    if cleaned.is_empty() {
                        continue;
                    }
                    cleaned
                }
            };
            let [a, b, c, d, e, f] = (props.transform * glyph.transform()).as_coeffs();
            if !e.is_finite() || !f.is_finite() {
                continue;
            }
            let font_size = (c.hypot(d).max(a.hypot(b)) * 1000.0).clamp(4.0, 200.0);
            let advance = (font_size * 0.55) * (text.chars().count().max(1) as f64);
            self.total_bytes = self.total_bytes.saturating_add(text.len());
            self.glyphs.push(GlyphEntry {
                x: e,
                baseline_y: f,
                font_size,
                advance,
                text,
            });
            if self.total_bytes >= MAX_TEXT_BYTES {
                break;
            }
        }
    }
}

/// Extract positioned text lines and reading-order plain text from `page`.
pub(crate) fn extract_page_text<'a>(
    page: &'a Page<'a>,
    cache: &InterpreterCache<'a>,
    settings: &InterpreterSettings,
) -> ExtractedText {
    let (width, height) = page.render_dimensions();
    let (page_w, page_h) = (f64::from(width), f64::from(height));
    if page_w <= 0.0 || page_h <= 0.0 || !page_w.is_finite() || !page_h.is_finite() {
        return ExtractedText::default();
    }

    let transform = page.initial_transform(true).to_kurbo();
    let target = Rect::new(0.0, 0.0, page_w, page_h);
    let mut context = Context::new(transform, target, cache, page.xref(), settings.clone());
    let mut device = TextDevice::new();
    interpret_page(page, &mut context, &mut device);

    group_glyphs(device.glyphs, page_w, page_h)
}

fn group_glyphs(mut glyphs: Vec<GlyphEntry>, page_w: f64, page_h: f64) -> ExtractedText {
    if glyphs.is_empty() {
        return ExtractedText::default();
    }

    // Group glyphs whose baselines lie within ~45% of their font size into visual lines.
    // First sort roughly top-to-bottom so line buckets form in reading order.
    glyphs.sort_by(|a, b| a.baseline_y.total_cmp(&b.baseline_y));

    let mut raw_lines: Vec<Vec<GlyphEntry>> = Vec::new();
    for glyph in glyphs {
        if let Some(last_line) = raw_lines.last_mut() {
            let ref_y = last_line[0].baseline_y;
            let ref_size = last_line[0].font_size.max(glyph.font_size);
            if (glyph.baseline_y - ref_y).abs() <= ref_size * 0.45 {
                last_line.push(glyph);
                continue;
            }
        }
        if raw_lines.len() >= MAX_TEXT_LINES {
            break;
        }
        raw_lines.push(vec![glyph]);
    }

    let mut lines = Vec::with_capacity(raw_lines.len());
    let mut plain_lines = Vec::with_capacity(raw_lines.len());

    for mut bucket in raw_lines {
        bucket.sort_by(|a, b| a.x.total_cmp(&b.x));
        let mut text = String::new();
        let mut min_x = f64::INFINITY;
        let mut max_x = f64::NEG_INFINITY;
        let mut sum_baseline = 0.0;
        let mut max_font = 0.0_f64;
        let mut prev_right: Option<f64> = None;

        for entry in &bucket {
            let right = entry.x + entry.advance;
            if let Some(prev) = prev_right {
                let gap = entry.x - prev;
                if gap > entry.font_size * 0.22
                    && !text.ends_with(char::is_whitespace)
                    && !entry.text.starts_with(char::is_whitespace)
                {
                    text.push(' ');
                }
            }
            text.push_str(&entry.text);
            min_x = min_x.min(entry.x);
            max_x = max_x.max(right);
            sum_baseline += entry.baseline_y;
            max_font = max_font.max(entry.font_size);
            prev_right = Some(right);
        }

        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let avg_baseline = sum_baseline / (bucket.len() as f64);
        let top = (avg_baseline - max_font * 0.85).clamp(0.0, page_h);
        let left = min_x.clamp(0.0, page_w);
        let right = max_x.clamp(left, page_w);
        let line_height = (max_font * 1.15).clamp(4.0, page_h);

        let x = (left / page_w).clamp(0.0, 1.0);
        let y = (top / page_h).clamp(0.0, 1.0);
        let width = ((right - left) / page_w).clamp(0.01, 1.0 - x);
        let height = (line_height / page_h).clamp(0.01, 1.0 - y);

        plain_lines.push(trimmed.to_owned());
        lines.push(TextLine {
            x,
            y,
            width,
            height,
            text: trimmed.to_owned(),
        });
    }

    ExtractedText {
        lines,
        plain_text: plain_lines.join("\n"),
    }
}
