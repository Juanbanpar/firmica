use super::{decode, RequestError};
use firmica_signing::format::{
    is_valid_pdf_metadata, supports_appearance_text, Appearance, AppearanceStyle, ContentMode,
    Format, PdfOptions, SignaturePlacement, SignatureTemplate, XmlMode,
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

pub(super) fn decode_format(
    name: &str,
    mut properties: BTreeMap<String, String>,
) -> Result<Format, RequestError> {
    let format = match name {
        "CAdES" => {
            let mode = match properties.remove("mode") {
                None => ContentMode::Detached,
                Some(mode) if mode.eq_ignore_ascii_case("explicit") => ContentMode::Detached,
                Some(mode) if mode.eq_ignore_ascii_case("implicit") => ContentMode::Attached,
                _ => return Err(RequestError::Unsupported),
            };
            Format::Cades(mode)
        }
        "PAdES" => {
            let reason = take_pdf_metadata(&mut properties, "signatureReason")?;
            let location = take_pdf_metadata(&mut properties, "signatureProductionCity")?;
            let contact_info = take_pdf_metadata(&mut properties, "contactInfo")?;
            let (appearance, last_page) = if let Some(raw_page) = properties.remove("signaturePage")
            {
                let parsed_page = raw_page.parse::<i64>().map_err(|_| RequestError::Invalid)?;
                let (page, last_page) = if parsed_page == -1 {
                    (1, true)
                } else if parsed_page >= 1 && parsed_page <= i64::from(u32::MAX) {
                    (parsed_page as u32, false)
                } else {
                    return Err(RequestError::Unsupported);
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
                        style: AppearanceStyle::default(),
                    }
                } else {
                    Appearance::single(page, rectangle, text)
                };
                (Some(appearance), last_page)
            } else {
                (None, false)
            };
            Format::Pades(PdfOptions {
                appearance,
                last_page,
                reason,
                location,
                contact_info,
            })
        }
        "XAdES" | "XAdES Enveloped" | "XAdES Enveloping" | "XAdES Detached" => {
            let placement = properties.remove("format");
            if name != "XAdES" && placement.as_ref().is_some_and(|value| value != name) {
                return Err(RequestError::Unsupported);
            }
            let placement = placement.as_deref().unwrap_or(if name == "XAdES" {
                "XAdES Enveloping"
            } else {
                name
            });
            let mode = match placement {
                "XAdES Enveloped" => XmlMode::Enveloped,
                "XAdES Enveloping" => XmlMode::Enveloping,
                "XAdES Detached" => XmlMode::Detached,
                _ => return Err(RequestError::Unsupported),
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
