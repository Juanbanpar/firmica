//! Pure-Rust ECDSA signature encoding conversions between fixed-width IEEE P1363
//! (`r || s`, `2 * coord_len` bytes) and ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
//!
//! Shared across PKCS#11, smart cards (DNIe/CERES), remote CSC API v2, Web eID,
//! JAdES, and CB-AdES without requiring OpenSSL.

use crate::{SignatureAlgorithm, SigningError};

/// Convert a raw fixed-width ECDSA `r || s` signature (`2 * coord_len` bytes) to
/// canonical ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] if `coord_len == 0` or `raw.len() != 2 * coord_len`.
pub fn ecdsa_fixed_to_der(raw: &[u8], coord_len: usize) -> Result<Vec<u8>, SigningError> {
    if coord_len == 0 || raw.len() != coord_len * 2 {
        return Err(SigningError::InvalidSignature);
    }
    let (r, s) = raw.split_at(coord_len);
    let r_der = encode_der_uint(r);
    let s_der = encode_der_uint(s);
    let mut body = Vec::with_capacity(r_der.len() + s_der.len());
    body.extend_from_slice(&r_der);
    body.extend_from_slice(&s_der);
    Ok(encode_der_tlv(0x30, &body))
}

/// Convert an ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }` ECDSA signature into
/// fixed-width big-endian `r || s` (`2 * coord_len` bytes).
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] if `coord_len == 0`, the DER structure
/// is malformed, or either integer exceeds `coord_len` bytes.
pub fn ecdsa_der_to_fixed(der: &[u8], coord_len: usize) -> Result<Vec<u8>, SigningError> {
    if coord_len == 0 {
        return Err(SigningError::InvalidSignature);
    }
    let (tag, len, hdr) = parse_der_header(der).ok_or(SigningError::InvalidSignature)?;
    if tag != 0x30 || hdr + len != der.len() {
        return Err(SigningError::InvalidSignature);
    }
    let body = &der[hdr..];
    let (t1, l1, h1) = parse_der_header(body).ok_or(SigningError::InvalidSignature)?;
    if t1 != 0x02 || l1 == 0 || h1 + l1 > body.len() {
        return Err(SigningError::InvalidSignature);
    }
    let r_raw = &body[h1..h1 + l1];
    let rest = &body[h1 + l1..];
    let (t2, l2, h2) = parse_der_header(rest).ok_or(SigningError::InvalidSignature)?;
    if t2 != 0x02 || l2 == 0 || h2 + l2 != rest.len() {
        return Err(SigningError::InvalidSignature);
    }
    let s_raw = &rest[h2..h2 + l2];

    let mut out = vec![0u8; coord_len * 2];
    copy_der_uint_into(r_raw, &mut out[..coord_len])?;
    copy_der_uint_into(s_raw, &mut out[coord_len..])?;
    Ok(out)
}

/// Return `true` when `bytes` is a structurally valid ASN.1 DER
/// `SEQUENCE { INTEGER r, INTEGER s }`.
pub fn is_ecdsa_der_sequence(bytes: &[u8]) -> bool {
    let Some((tag, len, hdr)) = parse_der_header(bytes) else {
        return false;
    };
    if tag != 0x30 || hdr + len != bytes.len() {
        return false;
    }
    let body = &bytes[hdr..];
    let Some((t1, l1, h1)) = parse_der_header(body) else {
        return false;
    };
    if t1 != 0x02 || l1 == 0 || h1 + l1 > body.len() {
        return false;
    }
    let rest = &body[h1 + l1..];
    let Some((t2, l2, h2)) = parse_der_header(rest) else {
        return false;
    };
    t2 == 0x02 && l2 > 0 && h2 + l2 == rest.len()
}

/// Normalize a provider's signature output for `algorithm` into Firmica's canonical
/// [`Signature`](crate::Signature) wire encoding (ASN.1 DER for ECDSA; unchanged for
/// non-ECDSA algorithms).
///
/// Accepts either fixed-width `r || s` (`2 * coord_len`) or already-DER-encoded ECDSA
/// signatures.
///
/// # Errors
/// Returns [`SigningError::InvalidSignature`] if `raw` is empty or does not match
/// either valid encoding for an ECDSA algorithm.
pub fn normalize_ecdsa_signature_to_der(
    algorithm: SignatureAlgorithm,
    raw: &[u8],
) -> Result<Vec<u8>, SigningError> {
    if raw.is_empty() {
        return Err(SigningError::InvalidSignature);
    }
    let Some(coord_len) = algorithm.ecdsa_coord_len() else {
        return Ok(raw.to_vec());
    };
    if raw.len() == coord_len * 2 && !is_ecdsa_der_sequence(raw) {
        return ecdsa_fixed_to_der(raw, coord_len);
    }
    if is_ecdsa_der_sequence(raw) {
        return Ok(raw.to_vec());
    }
    Err(SigningError::InvalidSignature)
}

fn encode_der_uint(be: &[u8]) -> Vec<u8> {
    let trimmed = match be.iter().position(|&b| b != 0) {
        Some(pos) => &be[pos..],
        None => &[0x00],
    };
    let mut val = Vec::with_capacity(trimmed.len() + 1);
    if (trimmed[0] & 0x80) != 0 {
        val.push(0x00);
    }
    val.extend_from_slice(trimmed);
    encode_der_tlv(0x02, &val)
}

fn encode_der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(len + 4);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn parse_der_header(bytes: &[u8]) -> Option<(u8, usize, usize)> {
    let tag = *bytes.first()?;
    let b1 = *bytes.get(1)?;
    if b1 < 0x80 {
        let len = usize::from(b1);
        if 2 + len <= bytes.len() {
            Some((tag, len, 2))
        } else {
            None
        }
    } else {
        let count = usize::from(b1 & 0x7F);
        if count == 0 || count > 2 || bytes.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for &b in &bytes[2..2 + count] {
            len = (len << 8) | usize::from(b);
        }
        if 2 + count + len <= bytes.len() {
            Some((tag, len, 2 + count))
        } else {
            None
        }
    }
}

fn copy_der_uint_into(int_bytes: &[u8], dst: &mut [u8]) -> Result<(), SigningError> {
    if int_bytes.is_empty() || (int_bytes[0] & 0x80) != 0 {
        return Err(SigningError::InvalidSignature);
    }
    let trimmed = int_bytes.strip_prefix(&[0x00]).unwrap_or(int_bytes);
    if trimmed.len() > dst.len() {
        return Err(SigningError::InvalidSignature);
    }
    let offset = dst.len() - trimmed.len();
    dst[offset..].copy_from_slice(trimmed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_p256_and_p521_fixed_and_der() {
        for coord_len in [32usize, 48, 66] {
            let mut raw = vec![0u8; coord_len * 2];
            raw[0] = 0x80; // forces leading 0x00 pad in DER INTEGER
            raw[coord_len - 1] = 0x42;
            raw[coord_len + 1] = 0x7F; // leading zero byte stripped in DER INTEGER
            raw[coord_len * 2 - 1] = 0x99;

            let der = ecdsa_fixed_to_der(&raw, coord_len).expect("encode DER");
            assert!(is_ecdsa_der_sequence(&der));
            let back = ecdsa_der_to_fixed(&der, coord_len).expect("decode fixed");
            assert_eq!(back, raw);
        }
    }

    #[test]
    fn rejects_invalid_lengths_and_negative_integers() {
        assert_eq!(
            ecdsa_fixed_to_der(&[1u8; 63], 32),
            Err(SigningError::InvalidSignature)
        );
        assert_eq!(
            ecdsa_fixed_to_der(&[], 0),
            Err(SigningError::InvalidSignature)
        );
        assert!(!is_ecdsa_der_sequence(&[0x30, 0x02, 0x02, 0x00]));
        // Negative ASN.1 INTEGER (high bit set without leading 0x00) rejected:
        assert_eq!(
            ecdsa_der_to_fixed(&[0x30, 0x06, 0x02, 0x01, 0x80, 0x02, 0x01, 0x01], 32),
            Err(SigningError::InvalidSignature)
        );
    }

    #[test]
    fn normalizes_both_fixed_and_der_ecdsa() {
        let raw = [0x11u8; 64];
        let der = normalize_ecdsa_signature_to_der(SignatureAlgorithm::EcdsaP256Sha256, &raw)
            .expect("normalize raw");
        assert!(is_ecdsa_der_sequence(&der));
        let der_again = normalize_ecdsa_signature_to_der(SignatureAlgorithm::EcdsaP256Sha256, &der)
            .expect("accept DER");
        assert_eq!(der_again, der);
    }
}
