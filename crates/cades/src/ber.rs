//! Bounded ASN.1 BER / indefinite-length to DER normalizer for externally produced CMS containers.
//!
//! OpenSSL (`cms -stream`), BouncyCastle, and EU DSS occasionally emit BER indefinite-length
//! encodings (`0x80 ... 0x00 0x00`), non-minimal definite lengths, or constructed `OCTET STRING`
//! (`0x24`) chunks for `SignedData` / `EncapsulatedContentInfo`. This module normalizes them into
//! definite-length DER while strictly bounding recursion depth and output byte size.

const MAX_BER_DEPTH: usize = 32;

/// Normalize a single BER/DER ASN.1 element into definite-length DER.
///
/// When `allow_trailing_zeros` is true (e.g. PDF `/Contents` hexadecimal slots),
/// trailing `0x00` bytes after the root element are permitted and stripped.
pub(crate) fn normalize_ber_to_der(
    input: &[u8],
    max_output: usize,
    allow_trailing_zeros: bool,
) -> Option<Vec<u8>> {
    if input.is_empty() || input.len() > max_output {
        return None;
    }
    let mut pos = 0usize;
    let out = normalize_tlv(input, &mut pos, 0, max_output)?;
    let trailing = &input[pos..];
    if !trailing.is_empty() && !(allow_trailing_zeros && trailing.iter().all(|&b| b == 0)) {
        return None;
    }
    Some(out)
}

fn normalize_tlv(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    max_output: usize,
) -> Option<Vec<u8>> {
    if depth > MAX_BER_DEPTH || *pos >= input.len() {
        return None;
    }
    let tag_start = *pos;
    let first_tag = *input.get(*pos)?;
    *pos += 1;
    let is_constructed = (first_tag & 0x20) != 0;

    // Multi-byte tag (high-tag-number form)
    if (first_tag & 0x1F) == 0x1F {
        let mut extra = 0usize;
        loop {
            let b = *input.get(*pos)?;
            *pos += 1;
            extra += 1;
            if extra > 4 {
                return None;
            }
            if (b & 0x80) == 0 {
                break;
            }
        }
    }
    let tag_bytes = &input[tag_start..*pos];

    let len_byte = *input.get(*pos)?;
    *pos += 1;

    // Constructed OCTET STRING (tag 0x24) -> flatten into primitive DER OCTET STRING (0x04).
    if tag_bytes == [0x24] {
        let content = flatten_constructed_octet_string(input, pos, len_byte, depth, max_output)?;
        return encode_tlv(&[0x04], &content, max_output);
    }

    if len_byte == 0x80 {
        // Indefinite length: only valid for constructed encodings.
        if !is_constructed {
            return None;
        }
        let mut body = Vec::new();
        loop {
            if *pos + 1 >= input.len() {
                return None;
            }
            if input[*pos] == 0x00 && input[*pos + 1] == 0x00 {
                *pos += 2;
                break;
            }
            let child = normalize_tlv(input, pos, depth + 1, max_output)?;
            if body.len().saturating_add(child.len()) > max_output {
                return None;
            }
            body.extend_from_slice(&child);
        }
        encode_tlv(tag_bytes, &body, max_output)
    } else {
        let length = parse_definite_length(input, pos, len_byte)?;
        let end = pos.checked_add(length)?;
        if end > input.len() {
            return None;
        }
        if !is_constructed {
            let value = &input[*pos..end];
            *pos = end;
            encode_tlv(tag_bytes, value, max_output)
        } else {
            let mut body = Vec::with_capacity(length);
            while *pos < end {
                let child = normalize_tlv(input, pos, depth + 1, max_output)?;
                if body.len().saturating_add(child.len()) > max_output {
                    return None;
                }
                body.extend_from_slice(&child);
            }
            if *pos != end {
                return None;
            }
            encode_tlv(tag_bytes, &body, max_output)
        }
    }
}

fn flatten_constructed_octet_string(
    input: &[u8],
    pos: &mut usize,
    len_byte: u8,
    depth: usize,
    max_output: usize,
) -> Option<Vec<u8>> {
    if depth > MAX_BER_DEPTH {
        return None;
    }
    let mut out = Vec::new();
    if len_byte == 0x80 {
        loop {
            if *pos + 1 >= input.len() {
                return None;
            }
            if input[*pos] == 0x00 && input[*pos + 1] == 0x00 {
                *pos += 2;
                break;
            }
            append_octet_chunk(input, pos, depth + 1, max_output, &mut out)?;
        }
    } else {
        let length = parse_definite_length(input, pos, len_byte)?;
        let end = pos.checked_add(length)?;
        if end > input.len() {
            return None;
        }
        while *pos < end {
            append_octet_chunk(input, pos, depth + 1, max_output, &mut out)?;
        }
        if *pos != end {
            return None;
        }
    }
    Some(out)
}

fn append_octet_chunk(
    input: &[u8],
    pos: &mut usize,
    depth: usize,
    max_output: usize,
    out: &mut Vec<u8>,
) -> Option<()> {
    let tag = *input.get(*pos)?;
    *pos += 1;
    let lb = *input.get(*pos)?;
    *pos += 1;
    match tag {
        0x04 => {
            if lb == 0x80 {
                return None;
            }
            let len = parse_definite_length(input, pos, lb)?;
            let end = pos.checked_add(len)?;
            if end > input.len() || out.len().saturating_add(len) > max_output {
                return None;
            }
            out.extend_from_slice(&input[*pos..end]);
            *pos = end;
            Some(())
        }
        0x24 => {
            let nested = flatten_constructed_octet_string(input, pos, lb, depth, max_output)?;
            if out.len().saturating_add(nested.len()) > max_output {
                return None;
            }
            out.extend_from_slice(&nested);
            Some(())
        }
        _ => None,
    }
}

fn parse_definite_length(input: &[u8], pos: &mut usize, first: u8) -> Option<usize> {
    if (first & 0x80) == 0 {
        return Some(usize::from(first));
    }
    let count = usize::from(first & 0x7F);
    if count == 0 || count > 4 {
        return None;
    }
    let mut len = 0usize;
    for _ in 0..count {
        let b = *input.get(*pos)?;
        *pos += 1;
        len = (len << 8) | usize::from(b);
    }
    Some(len)
}

fn encode_tlv(tag: &[u8], body: &[u8], max_output: usize) -> Option<Vec<u8>> {
    let len = body.len();
    let len_bytes_count = if len < 128 {
        1
    } else if len < 256 {
        2
    } else if len < 65_536 {
        3
    } else if len < 16_777_216 {
        4
    } else {
        5
    };
    let total = tag.len().checked_add(len_bytes_count)?.checked_add(len)?;
    if total > max_output {
        return None;
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 65_536 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else if len < 16_777_216 {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x84);
        out.push(((len >> 24) & 0xFF) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(body);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_indefinite_length_sequence_and_constructed_octet_string() {
        // SEQUENCE (indefinite) { OCTET STRING (constructed, indefinite) { "hel", "lo" }, EOC } EOC
        let ber = [
            0x30, 0x80, // SEQUENCE indefinite
            0x24, 0x80, // constructed OCTET STRING indefinite
            0x04, 0x03, b'h', b'e', b'l', // chunk 1
            0x04, 0x02, b'l', b'o', // chunk 2
            0x00, 0x00, // EOC octet string
            0x00, 0x00, // EOC sequence
        ];
        let der = normalize_ber_to_der(&ber, 1024, false).unwrap();
        assert_eq!(
            der,
            vec![0x30, 0x07, 0x04, 0x05, b'h', b'e', b'l', b'l', b'o']
        );
    }
}
