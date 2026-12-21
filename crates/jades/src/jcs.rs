//! Pure-Rust RFC 8785 JSON Canonicalization Scheme (JCS) serializer for clear-JSON
//! JAdES `etsiU` components (`canonAlg` in `arcTst`, ETSI TS 119 182-1 §5.3.6.3.1).

use crate::error::JadesError;
use serde_json::Value;

/// ETSI TS 119 182-1 §5.3.6.3.1 JCS canonicalization URI (`canonAlg`).
pub const CANON_ALG_JCS: &str = "http://uri.etsi.org/19182/jsonCanonicalization";

/// Alternate RFC 8785 URI occasionally emitted in JAdES `arcTst.canonAlg`.
pub const CANON_ALG_RFC8785: &str = "https://www.rfc-editor.org/info/rfc8785";

/// Check whether a `canonAlg` URI selects RFC 8785 JSON Canonicalization Scheme.
pub(crate) fn is_jcs_canon_alg(uri: Option<&str>) -> bool {
    matches!(
        uri,
        None | Some(CANON_ALG_JCS)
            | Some(CANON_ALG_RFC8785)
            | Some("http://www.w3.org/2021/04/jcs")
    )
}

/// Serialize a `serde_json::Value` canonically per RFC 8785 (JCS):
/// - Object keys sorted lexicographically by UTF-16 code units (§3.2.3).
/// - No insignificant whitespace (§3.2.1).
/// - Standard JSON string escaping for control chars, `"` and `\` (§3.2.2.2).
/// - Integer and IEEE 754 finite number serialization (§3.2.2.3).
pub fn jcs_canonicalize(value: &Value) -> Result<String, JadesError> {
    let mut out = String::new();
    write_canonical(value, &mut out, 0)?;
    Ok(out)
}

const MAX_JCS_DEPTH: usize = 64;

fn write_canonical(value: &Value, out: &mut String, depth: usize) -> Result<(), JadesError> {
    if depth > MAX_JCS_DEPTH {
        return Err(JadesError::InputTooLarge);
    }
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                out.push_str(&i.to_string());
            } else if let Some(u) = n.as_u64() {
                out.push_str(&u.to_string());
            } else if let Some(f) = n.as_f64() {
                if !f.is_finite() {
                    return Err(JadesError::Encoding);
                }
                if f == 0.0 {
                    out.push('0');
                } else {
                    out.push_str(&f.to_string());
                }
            } else {
                return Err(JadesError::Encoding);
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out, depth + 1)?;
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            // RFC 8785 §3.2.3: sort property names by UTF-16 code units.
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
            out.push('{');
            for (i, (k, v)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_jcs_string(k, out);
                out.push(':');
                write_canonical(v, out, depth + 1)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
