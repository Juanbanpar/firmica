//! Content-based default signature format detection.

#[cfg(feature = "cades")]
use firmica_signing::format::ContentMode;
use firmica_signing::format::Format;
#[cfg(all(not(feature = "cades"), feature = "jades"))]
use firmica_signing::format::JadesSerialization;
#[cfg(feature = "pades")]
use firmica_signing::format::PdfOptions;
#[cfg(feature = "xades")]
use firmica_signing::format::{XadesOptions, XmlMode};

/// Inspect document bytes and select a sensible default [`Format`] among the
/// format features enabled in this build.
///
/// Detection order:
/// 1. `%PDF-` header → PAdES (when the `pades` feature is enabled).
/// 2. UTF-8 XML starting with `<` → Spanish FacturaE 3.1 when a FacturaE namespace
///    is present, otherwise XAdES Enveloped (when the `xades` feature is enabled).
/// 3. Any other bytes → CAdES Attached (when `cades` is enabled), or JAdES Flattened
///    JSON (when only `jades` is enabled).
///
/// Returns `None` only if no compatible format feature is enabled for `bytes`.
pub fn detect_format(bytes: &[u8]) -> Option<Format> {
    #[cfg(feature = "pades")]
    if bytes.starts_with(b"%PDF-") {
        return Some(Format::Pades(PdfOptions::default()));
    }
    #[cfg(feature = "xades")]
    {
        let trimmed = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        if let Ok(text) = std::str::from_utf8(trimmed) {
            let start = text.trim_start();
            if start.starts_with('<') {
                if is_facturae_xml(start) {
                    return Some(Format::Xades(XadesOptions::facturae()));
                }
                return Some(Format::xades(XmlMode::Enveloped));
            }
        }
    }
    #[cfg(feature = "cades")]
    {
        let _ = bytes;
        Some(Format::cades(ContentMode::Attached))
    }
    #[cfg(all(not(feature = "cades"), feature = "jades"))]
    {
        let _ = bytes;
        Some(Format::jades(JadesSerialization::FlattenedJson))
    }
    #[cfg(all(not(feature = "cades"), not(feature = "jades")))]
    {
        let _ = bytes;
        None
    }
}

#[cfg(feature = "xades")]
fn is_facturae_xml(xml: &str) -> bool {
    let mut end = xml.len().min(4096);
    while end > 0 && !xml.is_char_boundary(end) {
        end -= 1;
    }
    let prefix = &xml[..end];
    prefix.contains("http://www.facturae.es/Facturae/")
        || prefix.contains("http://www.facturae.gob.es/formato/Versiones/Facturae")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_pdf_facturae_xml_and_binary_defaults() {
        #[cfg(feature = "pades")]
        assert!(matches!(
            detect_format(b"%PDF-1.7\n"),
            Some(Format::Pades(_))
        ));

        #[cfg(feature = "xades")]
        {
            assert!(matches!(
                detect_format(
                    br#"<?xml version="1.0"?><fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"/>"#
                ),
                Some(Format::Xades(opts)) if opts.facturae
            ));
            assert!(matches!(
                detect_format(b"<document/>"),
                Some(Format::Xades(opts)) if !opts.facturae && opts.mode == XmlMode::Enveloped
            ));
            // Multi-byte UTF-8 character straddling byte offset 4096 must never panic.
            let mut multibyte_xml = String::from("<doc>");
            multibyte_xml.push_str(&"a".repeat(4090));
            multibyte_xml.push_str("óñ€</doc>");
            assert!(matches!(
                detect_format(multibyte_xml.as_bytes()),
                Some(Format::Xades(_))
            ));
        }

        #[cfg(feature = "cades")]
        assert_eq!(
            detect_format(b"opaque binary payload"),
            Some(Format::cades(ContentMode::Attached))
        );
    }
}
