use super::{decode, RequestError};
use firmica_signing::format::{
    is_valid_pdf_metadata, supports_appearance_text, Appearance, AppearanceFont,
    AppearanceFontStyle, AppearanceStyle, ContentMode, Format, PageTarget, PdfOptions,
    SignaturePlacement, SignatureTemplate, XmlMode, MAX_APPEARANCE_FONT_SIZE,
    MAX_APPEARANCE_PLACEMENTS, MIN_APPEARANCE_FONT_SIZE,
};
use std::collections::BTreeMap;

const PROPERTY_WHITESPACE: [char; 3] = [' ', '\t', '\x0c'];

pub(super) fn properties(encoded: Option<&str>) -> Result<BTreeMap<String, String>, RequestError> {
    let mut properties = BTreeMap::new();
    let Some(encoded) = encoded else {
        return Ok(properties);
    };
    if encoded.len() > 4096 {
        return Err(RequestError::Invalid);
    }
    let bytes = decode(encoded)?;
    let text = std::str::from_utf8(&bytes).map_err(|_| RequestError::Invalid)?;
    let mut raw_lines = split_physical_lines(text).into_iter();
    while let Some(first) = raw_lines.next() {
        let trimmed = first.trim_start_matches(PROPERTY_WHITESPACE);
        if trimmed.is_empty() || trimmed.starts_with(['#', '!']) {
            continue;
        }
        let mut logical = String::from(trimmed);
        while ends_with_continuation(&logical) {
            logical.pop();
            let Some(next) = raw_lines.next() else {
                return Err(RequestError::Invalid);
            };
            logical.push_str(next.trim_start_matches(PROPERTY_WHITESPACE));
        }
        let (raw_key, raw_value) = split_key_value(&logical);
        let key = unescape_property(raw_key)?;
        let value = unescape_property(raw_value)?;
        if key.is_empty()
            || key.chars().any(char::is_control)
            || value
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            return Err(RequestError::Invalid);
        }
        if properties.insert(key, value).is_some() {
            return Err(RequestError::Invalid);
        }
    }
    Ok(properties)
}

fn split_physical_lines(text: &str) -> Vec<&str> {
    let mut lines = Vec::new();
    let bytes = text.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&text[start..i]);
            i += if bytes.get(i + 1) == Some(&b'\n') {
                2
            } else {
                1
            };
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&text[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < bytes.len() {
        lines.push(&text[start..]);
    }
    lines
}

fn ends_with_continuation(line: &str) -> bool {
    let trailing_backslashes = line.bytes().rev().take_while(|&b| b == b'\\').count();
    trailing_backslashes % 2 == 1
}

fn split_key_value(line: &str) -> (&str, &str) {
    let mut escaped = false;
    let mut separator = line.len();
    for (index, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if matches!(ch, '=' | ':') || PROPERTY_WHITESPACE.contains(&ch) {
            separator = index;
            break;
        }
    }
    let (key, rest) = line.split_at(separator);
    let rest = rest.trim_start_matches(PROPERTY_WHITESPACE);
    let value = rest
        .strip_prefix(['=', ':'])
        .unwrap_or(rest)
        .trim_start_matches(PROPERTY_WHITESPACE);
    (key, value)
}

fn unescape_property(raw: &str) -> Result<String, RequestError> {
    if !raw.contains('\\') {
        return Ok(raw.to_owned());
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let Some(escaped) = chars.next() else {
            return Err(RequestError::Invalid);
        };
        match escaped {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'f' => out.push('\x0c'),
            '\\' => out.push('\\'),
            '=' => out.push('='),
            ':' => out.push(':'),
            ' ' => out.push(' '),
            '#' => out.push('#'),
            '!' => out.push('!'),
            ',' => out.push(','),
            ';' => out.push(';'),
            '"' => out.push('"'),
            '\'' => out.push('\''),
            '/' => out.push('/'),
            'u' => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    let Some(digit) = chars.next() else {
                        return Err(RequestError::Invalid);
                    };
                    if !digit.is_ascii_hexdigit() {
                        return Err(RequestError::Invalid);
                    }
                    hex.push(digit);
                }
                let code = u32::from_str_radix(&hex, 16).map_err(|_| RequestError::Invalid)?;
                let decoded = char::from_u32(code).ok_or(RequestError::Invalid)?;
                out.push(decoded);
            }
            _ => return Err(RequestError::Unsupported),
        }
    }
    Ok(out)
}

fn take_pdf_metadata(
    properties: &mut BTreeMap<String, String>,
    key: &str,
) -> Result<Option<String>, RequestError> {
    let Some(value) = properties.remove(key) else {
        return Ok(None);
    };
    if !is_valid_pdf_metadata(&value) {
        return Err(RequestError::Unsupported);
    }
    Ok(Some(value))
}

pub(super) fn consume_select_cert_advisory(
    properties: &mut BTreeMap<String, String>,
) -> Result<(), RequestError> {
    consume_common_advisory(properties)
}

fn consume_common_advisory(properties: &mut BTreeMap<String, String>) -> Result<(), RequestError> {
    for key in [
        "headless",
        "showExpiredCertificates",
        "disableOpeningExternalStores",
    ] {
        if let Some(value) = properties.remove(key) {
            if !is_bool_str(&value) {
                return Err(RequestError::Invalid);
            }
        }
    }
    if let Some(value) = properties.remove("expPolicy") {
        let trimmed = value.trim();
        if trimmed.is_empty()
            || trimmed.len() > 64
            || !trimmed.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(RequestError::Invalid);
        }
    }
    Ok(())
}

fn consume_sign_advisory(
    properties: &mut BTreeMap<String, String>,
    is_pades: bool,
) -> Result<(), RequestError> {
    consume_common_advisory(properties)?;
    for key in [
        "checkSignatures",
        "includeOnlySignningCertificate",
        "includeOnlySigningCertificate",
    ] {
        if let Some(value) = properties.remove(key) {
            if !is_bool_str(&value) {
                return Err(RequestError::Invalid);
            }
        }
    }
    if let Some(value) = properties.remove("signingCertificateV2") {
        if value.eq_ignore_ascii_case("true") {
            // Firmica always emits SigningCertificateV2.
        } else if value.eq_ignore_ascii_case("false") {
            return Err(RequestError::Unsupported);
        } else {
            return Err(RequestError::Invalid);
        }
    }
    if let Some(value) = properties.remove("profile") {
        let normalized = value.trim().to_ascii_lowercase();
        if !matches!(normalized.as_str(), "b-b" | "baseline-b" | "6.2.1") {
            return Err(RequestError::Unsupported);
        }
    }
    if is_pades {
        if let Some(value) = properties.remove("signatureSubFilter") {
            if !value.trim().eq_ignore_ascii_case("ETSI.CAdES.detached") {
                return Err(RequestError::Unsupported);
            }
        }
    }
    Ok(())
}

fn is_bool_str(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed.eq_ignore_ascii_case("true") || trimmed.eq_ignore_ascii_case("false")
}

/// Deterministic `format=AUTO` resolution matching AutoFirma's `SIGN_FORMAT_AUTO`
/// mapping: PDF -> PAdES, UTF-8 XML -> XAdES Enveloped, everything else -> CAdES.
fn detect_auto_format(document: &[u8]) -> &'static str {
    if document.starts_with(b"%PDF-") {
        return "pades";
    }
    let body = document
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(document);
    let trimmed = body.trim_ascii_start();
    if trimmed.starts_with(b"<") && std::str::from_utf8(body).is_ok() {
        return "xades enveloped";
    }
    "cades"
}

pub(super) fn decode_format(
    name: &str,
    mut properties: BTreeMap<String, String>,
    document: &[u8],
) -> Result<Format, RequestError> {
    let normalized = name.trim().to_ascii_lowercase();
    let effective = if normalized == "auto" {
        detect_auto_format(document)
    } else {
        normalized.as_str()
    };
    let is_pades = matches!(effective, "pades" | "adobe pdf" | "adobe pdf signed");
    consume_sign_advisory(&mut properties, is_pades)?;
    let format = match effective {
        "cades" => {
            let mode = match properties.remove("mode") {
                None => ContentMode::Detached,
                Some(mode) if mode.eq_ignore_ascii_case("explicit") => ContentMode::Detached,
                Some(mode) if mode.eq_ignore_ascii_case("implicit") => ContentMode::Attached,
                _ => return Err(RequestError::Unsupported),
            };
            Format::Cades(mode)
        }
        "cades detached" | "cades explicit" => {
            if properties
                .remove("mode")
                .is_some_and(|mode| !mode.eq_ignore_ascii_case("explicit"))
            {
                return Err(RequestError::Unsupported);
            }
            Format::Cades(ContentMode::Detached)
        }
        "cades attached" | "cades implicit" => {
            if properties
                .remove("mode")
                .is_some_and(|mode| !mode.eq_ignore_ascii_case("implicit"))
            {
                return Err(RequestError::Unsupported);
            }
            Format::Cades(ContentMode::Attached)
        }
        "pades" | "adobe pdf" | "adobe pdf signed" => {
            let reason = take_pdf_metadata(&mut properties, "signatureReason")?;
            let location = take_pdf_metadata(&mut properties, "signatureProductionCity")?;
            let contact_info = take_pdf_metadata(&mut properties, "contactInfo")?;
            let raw_page = properties.remove("signaturePage");
            let raw_pages = properties.remove("signaturePages");
            if raw_page.is_some() && raw_pages.is_some() {
                return Err(RequestError::Invalid);
            }
            let (appearance, deferred_pages) = if raw_page.is_some() || raw_pages.is_some() {
                let (page, deferred_pages) = if let Some(raw) = raw_page {
                    parse_signature_page(&raw)?
                } else {
                    (1, parse_signature_pages(raw_pages.as_deref().unwrap())?)
                };
                let mut rectangle = [0.; 4];
                for (coordinate, name) in rectangle.iter_mut().zip([
                    "signaturePositionOnPageLowerLeftX",
                    "signaturePositionOnPageLowerLeftY",
                    "signaturePositionOnPageUpperRightX",
                    "signaturePositionOnPageUpperRightY",
                ]) {
                    *coordinate = properties
                        .remove(name)
                        .ok_or(RequestError::Unsupported)?
                        .parse::<f32>()
                        .map_err(|_| RequestError::Invalid)?;
                    if !coordinate.is_finite() {
                        return Err(RequestError::Invalid);
                    }
                }
                let font_family = match properties.remove("layer2FontFamily") {
                    Some(raw) => parse_font_family(&raw)?,
                    None => AppearanceFont::default(),
                };
                let font_style = match properties.remove("layer2FontStyle") {
                    Some(raw) => parse_font_style(&raw)?,
                    None => AppearanceFontStyle::default(),
                };
                let font_size = match properties.remove("layer2FontSize") {
                    Some(raw) => Some(parse_font_size(&raw)?),
                    None => None,
                };
                let style = AppearanceStyle {
                    font_family,
                    font_style,
                    font_size,
                    ..AppearanceStyle::default()
                };
                let raw_text = properties
                    .remove("layer2Text")
                    .ok_or(RequestError::Unsupported)?;
                let text = raw_text.replace("\r\n", "\n");
                if text.trim().is_empty()
                    || !supports_appearance_text(&text)
                    || rectangle[0] >= rectangle[2]
                    || rectangle[1] >= rectangle[3]
                {
                    return Err(RequestError::Unsupported);
                }
                let appearance = if text.contains("$$") {
                    Appearance {
                        placements: vec![SignaturePlacement { page, rectangle }],
                        text: String::new(),
                        template: Some(SignatureTemplate {
                            body: text,
                            spanish: true,
                        }),
                        drawing: Vec::new(),
                        style,
                    }
                } else {
                    Appearance {
                        placements: vec![SignaturePlacement { page, rectangle }],
                        text,
                        template: None,
                        drawing: Vec::new(),
                        style,
                    }
                };
                (Some(appearance), deferred_pages)
            } else {
                (None, Vec::new())
            };
            Format::Pades(PdfOptions {
                appearance,
                deferred_pages,
                reason,
                location,
                contact_info,
            })
        }
        "xades"
        | "xades enveloped"
        | "xades enveloping"
        | "xades detached"
        | "xades internally detached" => {
            let explicit_mode = match effective {
                "xades enveloped" => Some(XmlMode::Enveloped),
                "xades enveloping" => Some(XmlMode::Enveloping),
                "xades detached" | "xades internally detached" => Some(XmlMode::Detached),
                _ => None,
            };
            let property_mode = match properties.remove("format") {
                None => None,
                Some(raw) => match raw.trim().to_ascii_lowercase().as_str() {
                    "xades enveloped" => Some(XmlMode::Enveloped),
                    "xades enveloping" => Some(XmlMode::Enveloping),
                    "xades detached" | "xades internally detached" => Some(XmlMode::Detached),
                    _ => return Err(RequestError::Unsupported),
                },
            };
            let mode = match (explicit_mode, property_mode) {
                (Some(a), Some(b)) if a != b && normalized != "auto" => {
                    return Err(RequestError::Unsupported);
                }
                (_, Some(prop)) => prop,
                (Some(explicit), None) => explicit,
                (None, None) => XmlMode::Enveloping,
            };
            // Explicit XML mode can request caller-provided digests upstream.
            if properties
                .remove("mode")
                .is_some_and(|m| !m.eq_ignore_ascii_case("implicit"))
            {
                return Err(RequestError::Unsupported);
            }
            Format::Xades(mode)
        }
        _ => return Err(RequestError::Unsupported),
    };
    if !properties.is_empty() {
        return Err(RequestError::Unsupported);
    }
    Ok(format)
}

fn parse_signature_page(raw: &str) -> Result<(u32, Vec<PageTarget>), RequestError> {
    let parsed = raw
        .trim()
        .parse::<i64>()
        .map_err(|_| RequestError::Invalid)?;
    if parsed == -1 || parsed == -666 {
        Ok((1, vec![PageTarget::FromEnd(1)]))
    } else if parsed >= 1 && parsed <= i64::from(u32::MAX) {
        Ok((parsed as u32, Vec::new()))
    } else {
        Err(RequestError::Unsupported)
    }
}

fn parse_signature_pages(raw: &str) -> Result<Vec<PageTarget>, RequestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RequestError::Invalid);
    }
    if trimmed.eq_ignore_ascii_case("all") {
        return Ok(vec![PageTarget::All]);
    }
    if trimmed.eq_ignore_ascii_case("append") {
        return Err(RequestError::Unsupported);
    }
    let mut targets = Vec::new();
    for token in trimmed.split(',') {
        let token = token.trim();
        if token.is_empty() || targets.len() >= 64 {
            return Err(RequestError::Invalid);
        }
        if token.starts_with('-') {
            let offset = token.parse::<i64>().map_err(|_| RequestError::Invalid)?;
            if offset == -666 {
                targets.push(PageTarget::FromEnd(1));
            } else if offset <= -1 && offset >= -i64::from(u32::MAX) {
                targets.push(PageTarget::FromEnd((-offset) as u32));
            } else {
                return Err(RequestError::Unsupported);
            }
        } else if let Some((left, right)) = token.split_once('-') {
            let start = left
                .trim()
                .parse::<u32>()
                .map_err(|_| RequestError::Invalid)?;
            let end = right
                .trim()
                .parse::<u32>()
                .map_err(|_| RequestError::Invalid)?;
            if start == 0 || start > end {
                return Err(RequestError::Invalid);
            }
            if end - start >= MAX_APPEARANCE_PLACEMENTS as u32 {
                return Err(RequestError::Unsupported);
            }
            targets.push(PageTarget::Range(start, end));
        } else {
            let page = token.parse::<u32>().map_err(|_| RequestError::Invalid)?;
            if page == 0 {
                return Err(RequestError::Unsupported);
            }
            targets.push(PageTarget::Page(page));
        }
    }
    if targets.is_empty() {
        return Err(RequestError::Invalid);
    }
    Ok(targets)
}

fn parse_font_family(raw: &str) -> Result<AppearanceFont, RequestError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "courier" => Ok(AppearanceFont::Courier),
        "1" | "helvetica" => Ok(AppearanceFont::Helvetica),
        "2" | "times" | "times-roman" => Ok(AppearanceFont::Times),
        _ => Err(RequestError::Unsupported),
    }
}

fn parse_font_style(raw: &str) -> Result<AppearanceFontStyle, RequestError> {
    match raw.trim() {
        "0" => Ok(AppearanceFontStyle::Normal),
        "1" => Ok(AppearanceFontStyle::Bold),
        "2" => Ok(AppearanceFontStyle::Italic),
        "3" => Ok(AppearanceFontStyle::BoldItalic),
        _ => Err(RequestError::Unsupported),
    }
}

fn parse_font_size(raw: &str) -> Result<u8, RequestError> {
    let parsed = raw
        .trim()
        .parse::<i64>()
        .map_err(|_| RequestError::Invalid)?;
    if parsed >= i64::from(MIN_APPEARANCE_FONT_SIZE)
        && parsed <= i64::from(MAX_APPEARANCE_FONT_SIZE)
    {
        Ok(parsed as u8)
    } else {
        Err(RequestError::Unsupported)
    }
}
