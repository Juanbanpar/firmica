//! PDF/A conformance detection (ISO 19005-1/2/3/4) and preservation helpers.

use crate::{preflight::load_pdf_document, PadesError};
use lopdf::{Document, Object};
use secrecy::SecretString;

const MAX_XMP_METADATA_BYTES: usize = 1024 * 1024;

/// PDF/A conformance level declared in XMP `pdfaid:conformance`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PdfAConformance {
    /// Level A (accessible).
    A,
    /// Level B (basic visual).
    B,
    /// Level U (Unicode mapping, PDF/A-2/3).
    U,
    /// Level F (embedded files, PDF/A-4f).
    F,
    /// Level E (engineering, PDF/A-4e).
    E,
    /// Unrecognized conformance token.
    Other(String),
}

/// Detected PDF/A profile from a PDF catalog's XMP `/Metadata` and `/OutputIntents`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PdfAProfile {
    /// ISO 19005 part (`1`, `2`, `3`, or `4`).
    pub part: u8,
    /// Optional conformance level (`A`, `B`, `U`, `F`, `E`; optional in PDF/A-4).
    pub conformance: Option<PdfAConformance>,
    /// True when `/OutputIntents` includes a `/S /GTS_PDFA1` intent dictionary.
    pub has_output_intent: bool,
}

impl PdfAProfile {
    /// PDF/A-1 (ISO 19005-1, based on PDF 1.4) forbids transparency (`/SMask`, `/ExtGState /ca < 1`).
    pub const fn forbids_transparency(&self) -> bool {
        self.part == 1
    }

    /// PDF/A-1 is locked to PDF 1.4 and must not have its catalog `/Version` bumped to 1.7.
    pub const fn forbids_version_bump(&self) -> bool {
        self.part == 1
    }
}

/// Inspect a PDF's catalog XMP `/Metadata` and `/OutputIntents` for PDF/A conformance.
pub fn inspect_pdfa(pdf: &[u8]) -> Result<Option<PdfAProfile>, PadesError> {
    inspect_pdfa_with_password(pdf, None)
}

/// Password-aware variant of [`inspect_pdfa`].
pub fn inspect_pdfa_with_password(
    pdf: &[u8],
    password: Option<&SecretString>,
) -> Result<Option<PdfAProfile>, PadesError> {
    let doc = load_pdf_document(pdf, password)?;
    Ok(inspect_pdfa_document(&doc))
}

/// Inspect an already-parsed `lopdf::Document` for PDF/A conformance.
pub(crate) fn inspect_pdfa_document(doc: &Document) -> Option<PdfAProfile> {
    let catalog = doc.catalog().ok()?;
    let metadata_obj = catalog.get(b"Metadata").ok()?;
    let (_, resolved) = doc.dereference(metadata_obj).ok()?;
    let stream = resolved.as_stream().ok()?;
    let raw = stream
        .decompressed_content()
        .unwrap_or_else(|_| stream.content.clone());
    if raw.len() > MAX_XMP_METADATA_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&raw).ok()?;
    let part = extract_xmp_value(text, "pdfaid:part")?
        .trim()
        .parse::<u8>()
        .ok()
        .filter(|&p| (1..=4).contains(&p))?;
    let conformance = extract_xmp_value(text, "pdfaid:conformance").map(|v| {
        match v.trim().to_ascii_uppercase().as_str() {
            "A" => PdfAConformance::A,
            "B" => PdfAConformance::B,
            "U" => PdfAConformance::U,
            "F" => PdfAConformance::F,
            "E" => PdfAConformance::E,
            other => PdfAConformance::Other(other.to_owned()),
        }
    });
    let has_output_intent = catalog_has_pdfa_output_intent(doc, catalog);
    Some(PdfAProfile {
        part,
        conformance,
        has_output_intent,
    })
}

/// Flatten an 8-bit RGB image with an 8-bit alpha channel onto an opaque white background
/// for PDF/A-1 compliance (which forbids `/SMask` soft-mask transparency).
pub(crate) fn flatten_rgba_on_white(rgb: &[u8], alpha: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rgb.len());
    for (pixel, &a) in rgb.as_chunks::<3>().0.iter().zip(alpha.iter()) {
        let alpha_u16 = u16::from(a);
        let inv = 255 - alpha_u16;
        for &c in pixel {
            let blended = (u16::from(c) * alpha_u16 + 255 * inv + 127) / 255;
            out.push(blended as u8);
        }
    }
    out
}

fn catalog_has_pdfa_output_intent(doc: &Document, catalog: &lopdf::Dictionary) -> bool {
    let Ok(oi_obj) = catalog.get(b"OutputIntents") else {
        return false;
    };
    let Ok((_, Object::Array(arr))) = doc.dereference(oi_obj) else {
        return false;
    };
    for item in arr {
        if let Ok((_, Object::Dictionary(dict))) = doc.dereference(item) {
            if dict.get(b"S").and_then(Object::as_name).ok() == Some(b"GTS_PDFA1") {
                return true;
            }
        }
    }
    false
}

/// Extract an XMP property value from either element syntax (`<tag>value</tag>`)
/// or RDF attribute syntax (`tag="value"` / `tag='value'`).
fn extract_xmp_value<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    // 1. Element form: `<pdfaid:part>1</pdfaid:part>`
    let open = format!("<{tag}");
    if let Some(pos) = xml.find(&open) {
        let after = &xml[pos + open.len()..];
        if let Some(gt) = after.find('>') {
            let content = &after[gt + 1..];
            let close = format!("</{tag}>");
            if let Some(end) = content.find(&close) {
                let value = content[..end].trim();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    // 2. Attribute form: `pdfaid:part="1"` or `pdfaid:part='1'`
    for quote in ['"', '\''] {
        let needle = format!("{tag}={quote}");
        if let Some(pos) = xml.find(&needle) {
            let rest = &xml[pos + needle.len()..];
            if let Some(end) = rest.find(quote) {
                let value = rest[..end].trim();
                if !value.is_empty() {
                    return Some(value);
                }
            }
        }
    }
    None
}
