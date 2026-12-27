//! Pure-Rust, sans-IO URI, public-HTTPS URL, and query-string helpers for OpenID4VCI & OpenID4VP.

use crate::EaaError;
use std::net::IpAddr;

/// Returns `true` only for globally routable unicast IP addresses, rejecting loopback,
/// RFC 1918 private, link-local, CGNAT, documentation, ULA, and multicast ranges.
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !matches!(
            ip.octets(),
            [0 | 10 | 127 | 224..=255, ..]
                | [100, 64..=127, ..]
                | [169, 254, ..]
                | [172, 16..=31, ..]
                | [192, 0, 0 | 2, _]
                | [192, 88, 99, _]
                | [192, 168, ..]
                | [198, 18 | 19, ..]
                | [198, 51, 100, _]
                | [203, 0, 113, _]
        ),
        IpAddr::V6(ip) => {
            matches!(ip.segments()[0], 0x2000..=0x3fff)
                && !matches!(
                    ip.segments(),
                    [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x2002, ..] | [0x3fff, 0..=0x0fff, ..]
                )
        }
    }
}

/// Validate a DNS hostname suitable for a public HTTPS endpoint or `x509_san_dns:` client ID.
///
/// Rejects `localhost`, `.localhost`, `.local`, `.internal`, IP literals, and numeric-looking
/// legacy IPv4 shorthand forms (`127.1`, `0x7f.1`, `0177.0.0.1`, `2130706433`) that URL parsers
/// may normalize to private/loopback IPv4 addresses.
pub(crate) fn is_valid_public_dns_name(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
    {
        return false;
    }
    // Reject bare IPv4/IPv6 literals disguised as domains (parsed separately in URL validation).
    if trimmed.parse::<IpAddr>().is_ok() {
        return false;
    }
    let labels: Vec<&str> = trimmed.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    // RFC 3986 / WHATWG URL / RFC 1123: reject all-numeric or `0x`-hex final labels and
    // hosts composed solely of legacy numeric IPv4 octets (`127.1`, `0x7f.1`, `0177.0.0.1`).
    let last = labels[labels.len() - 1];
    !(is_numeric_ipv4_label(last) || labels.iter().all(|l| is_numeric_ipv4_label(l)))
}

fn is_numeric_ipv4_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    label.len() >= 2
        && label[..2].eq_ignore_ascii_case("0x")
        && (label.len() == 2 || label[2..].bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Validate a public `https://` URL syntactically without performing DNS or network I/O.
///
/// Rejects non-HTTPS schemes, userinfo (`user:pass@`), fragments (`#...`), control/whitespace
/// characters, private/loopback/link-local IP literals, and `.localhost`/`.local`/`.internal`
/// domains.
pub(crate) fn validate_public_https_url(
    raw: &str,
    max_len: usize,
    allow_query: bool,
) -> Result<(), EaaError> {
    if raw.is_empty()
        || raw.len() > max_len
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(EaaError::InvalidUri);
    }
    let rest = raw.strip_prefix("https://").ok_or(EaaError::InvalidUri)?;
    if rest.contains('#') {
        return Err(EaaError::InvalidUri);
    }
    let (before_query, query_opt) = match rest.split_once('?') {
        Some((a, b)) => (a, Some(b)),
        None => (rest, None),
    };
    if !allow_query && query_opt.is_some() {
        return Err(EaaError::InvalidUri);
    }
    let authority = match before_query.split_once('/') {
        Some((auth, _path)) => auth,
        None => before_query,
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(EaaError::InvalidUri);
    }

    let (host, port_opt) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (v6, tail) = bracketed.split_once(']').ok_or(EaaError::InvalidUri)?;
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':').ok_or(EaaError::InvalidUri)?)
        };
        let ip: IpAddr = v6.parse().map_err(|_| EaaError::InvalidUri)?;
        if !ip.is_ipv6() || !is_public_ip(ip) {
            return Err(EaaError::InvalidUri);
        }
        (v6, port)
    } else {
        let (h, p) = match authority.rsplit_once(':') {
            Some((h, p)) if !h.contains(':') => (h, Some(p)),
            _ => (authority, None),
        };
        if let Ok(ip) = h.parse::<IpAddr>() {
            if !ip.is_ipv4() || !is_public_ip(ip) {
                return Err(EaaError::InvalidUri);
            }
        } else if !is_valid_public_dns_name(h) {
            return Err(EaaError::InvalidUri);
        }
        (h, p)
    };

    if host.is_empty() {
        return Err(EaaError::InvalidUri);
    }
    if let Some(port_str) = port_opt {
        let port: u16 = port_str.parse().map_err(|_| EaaError::InvalidUri)?;
        if port == 0 {
            return Err(EaaError::InvalidUri);
        }
    }
    Ok(())
}

/// Insert an RFC 8414 / OpenID4VCI `/.well-known/...` suffix into a validated issuer URL.
///
/// - `https://issuer.example.eu` -> `https://issuer.example.eu/.well-known/openid-credential-issuer`
/// - `https://issuer.example.eu/tenant/1` -> `https://issuer.example.eu/.well-known/openid-credential-issuer/tenant/1`
pub(crate) fn insert_well_known_path(
    issuer_url: &str,
    well_known_suffix: &str,
    max_len: usize,
) -> Result<String, EaaError> {
    validate_public_https_url(issuer_url, max_len, false)?;
    let rest = issuer_url
        .strip_prefix("https://")
        .ok_or(EaaError::InvalidUri)?;
    let (authority, path) = match rest.split_once('/') {
        Some((auth, p)) => (auth, p.trim_matches('/')),
        None => (rest, ""),
    };
    let well_known = well_known_suffix.trim_start_matches('/');
    let out = if path.is_empty() {
        format!("https://{authority}/{well_known}")
    } else {
        format!("https://{authority}/{well_known}/{path}")
    };
    if out.len() > max_len {
        return Err(EaaError::InputTooLarge);
    }
    Ok(out)
}

/// Percent-encode a URI query component according to RFC 3986 unreserved characters.
pub(crate) fn percent_encode_query_component(input: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Percent-decode an `application/x-www-form-urlencoded` query component (`+` -> space, `%XX`).
pub(crate) fn percent_decode_query_component(input: &str) -> Result<String, EaaError> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err(EaaError::InvalidUri);
                }
                let hi = hex_nibble(bytes[i + 1]).ok_or(EaaError::InvalidUri)?;
                let lo = hex_nibble(bytes[i + 2]).ok_or(EaaError::InvalidUri)?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| EaaError::InvalidUri)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Extract query string from a custom-scheme URI such as `scheme://?k=v` or `scheme:?k=v`.
pub(crate) fn extract_custom_scheme_query<'a>(
    raw: &'a str,
    scheme: &str,
    max_len: usize,
) -> Result<&'a str, EaaError> {
    if raw.is_empty()
        || raw.len() > max_len
        || raw.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(EaaError::InvalidUri);
    }
    if raw.contains('#') {
        return Err(EaaError::InvalidUri);
    }
    let (raw_scheme, rest) = raw.split_once(':').ok_or(EaaError::InvalidUri)?;
    if !raw_scheme.eq_ignore_ascii_case(scheme) {
        return Err(EaaError::InvalidUri);
    }
    let after_authority = rest.strip_prefix("//").unwrap_or(rest);
    let (prefix, query) = after_authority
        .split_once('?')
        .ok_or(EaaError::InvalidUri)?;
    if !prefix.is_empty() && prefix != "/" {
        return Err(EaaError::InvalidUri);
    }
    if query.is_empty() {
        return Err(EaaError::InvalidUri);
    }
    Ok(query)
}

/// Parse a URI query string into `(key, value)` pairs, rejecting empty or malformed pairs.
pub(crate) fn parse_query_pairs(query: &str) -> Result<Vec<(String, String)>, EaaError> {
    let mut pairs = Vec::new();
    for segment in query.split('&') {
        if segment.is_empty() {
            return Err(EaaError::InvalidUri);
        }
        let (k_raw, v_raw) = segment.split_once('=').ok_or(EaaError::InvalidUri)?;
        if k_raw.is_empty() {
            return Err(EaaError::InvalidUri);
        }
        let k = percent_decode_query_component(k_raw)?;
        let v = percent_decode_query_component(v_raw)?;
        pairs.push((k, v));
    }
    Ok(pairs)
}
