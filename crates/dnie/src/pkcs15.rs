//! Bounded ISO/IEC 7816-15 (PKCS#15) directory parser and Spanish DNIe 8-byte-header
//! zlib certificate decompressor (`flate2` `zlib-rs`).

use crate::{
    transport::{ApduResponse, MAX_CERTIFICATE_BYTES},
    DnieError,
};
use flate2::read::ZlibDecoder;
use std::io::Read;

/// Parsed certificate + private key binding discovered from `EF.CDF` & `EF.PrKDF`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pkcs15CertEntry {
    /// Human-readable PKCS#15 certificate label (e.g., `CertAutenticacion`, `CertFirma`).
    pub label: String,
    /// Card private-key reference (`PrKDF.keyReference`).
    pub key_ref: u8,
    /// Whether the card requires per-signature PIN consent (`userConsent > 0`).
    pub requires_consent: bool,
    /// Uncompressed X.509 DER certificate bytes.
    pub der: Vec<u8>,
}

/// Parsed `EF.ODF` directory paths (`PrKDF` and `CDF`).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct OdfPaths {
    /// Path to `EF.PrKDF` (Private Key Directory File).
    pub prkdf: Option<Vec<u8>>,
    /// Path to `EF.CDF` (Certificate Directory File).
    pub cdf: Option<Vec<u8>>,
}

/// Abstract APDU executor passed to PKCS#15 readers (Plain, PACE SM, or CWA-14890 SM).
pub trait ChannelOps {
    /// Execute one ISO/IEC 7816-4 Command APDU on this channel.
    fn apdu(
        &mut self,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
        le: Option<usize>,
    ) -> Result<ApduResponse, DnieError>;
}

/// Select and read an entire Elementary File by absolute or relative path (bounded to `max_bytes`).
pub fn read_ef(
    ch: &mut dyn ChannelOps,
    path: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, DnieError> {
    let rel = path.strip_prefix(&[0x3F, 0x00]).unwrap_or(path);
    // Try SELECT by path from MF (P1=0x08) first, falling back to step-by-step FID selection.
    let sel = ch.apdu(0x00, 0xA4, 0x08, 0x00, rel, Some(0))?;
    if !sel.is_ok() {
        let _ = ch.apdu(0x00, 0xA4, 0x00, 0x0C, &[0x3F, 0x00], None)?;
        for chunk in rel.as_chunks::<2>().0 {
            let r = ch.apdu(0x00, 0xA4, 0x00, 0x00, chunk, Some(0))?;
            if !r.is_ok() {
                let r2 = ch.apdu(0x00, 0xA4, 0x02, 0x00, chunk, Some(0))?;
                if !r2.is_ok() {
                    return Err(DnieError::TokenIdentity);
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < max_bytes {
        let want = (max_bytes - offset).min(224);
        let p1 = ((offset >> 8) & 0x7F) as u8;
        let p2 = (offset & 0xFF) as u8;
        let resp = ch.apdu(0x00, 0xB0, p1, p2, &[], Some(want))?;
        if !resp.is_ok() {
            if out.is_empty() {
                return Err(DnieError::TokenIdentity);
            }
            break;
        }
        if resp.data.is_empty() {
            break;
        }
        let n = resp.data.len();
        out.extend_from_slice(&resp.data);
        offset += n;
        if n < want {
            break;
        }
    }
    Ok(out)
}

/// Discover certificates and private-key references from the card's PKCS#15 (`3F00/5015`) tree.
pub fn discover_pkcs15_certificates(
    ch: &mut dyn ChannelOps,
) -> Result<Vec<Pkcs15CertEntry>, DnieError> {
    let odf_bytes = read_ef(ch, &[0x3F, 0x00, 0x50, 0x15, 0x50, 0x31], 2048)?;
    let odf = parse_odf(&odf_bytes);

    let cdf_path = odf
        .cdf
        .unwrap_or_else(|| vec![0x3F, 0x00, 0x50, 0x15, 0x44, 0x04]);
    let prkdf_path = odf
        .prkdf
        .unwrap_or_else(|| vec![0x3F, 0x00, 0x50, 0x15, 0x44, 0x02]);

    let cdf_bytes = read_ef(ch, &cdf_path, 8192)?;
    let prkdf_bytes = read_ef(ch, &prkdf_path, 8192).unwrap_or_default();

    let priv_keys = parse_prkdf(&prkdf_bytes);
    let certs = parse_cdf(&cdf_bytes);

    let mut entries = Vec::new();
    for cert in certs {
        let Some((key_ref, requires_consent)) = priv_keys
            .iter()
            .find(|pk| pk.id == cert.id)
            .map(|pk| (pk.key_ref, pk.requires_consent))
        else {
            continue;
        };
        let raw_file = read_ef(ch, &cert.path, MAX_CERTIFICATE_BYTES)?;
        let der = maybe_decompress_dnie_cert(&raw_file)?;
        entries.push(Pkcs15CertEntry {
            label: cert.label,
            key_ref,
            requires_consent,
            der,
        });
    }
    Ok(entries)
}

/// Decompress a Spanish DNIe 8-byte-header zlib certificate file if compressed, otherwise
/// return the raw DER bytes untouched. Output is strictly bounded to [`MAX_CERTIFICATE_BYTES`].
pub fn maybe_decompress_dnie_cert(raw: &[u8]) -> Result<Vec<u8>, DnieError> {
    if raw.first() == Some(&0x30) && raw.len() >= 64 {
        return Ok(raw.to_vec());
    }
    // Spanish DNIe compressed EF format: [u32 LE uncompressed_len][u32 LE compressed_len][zlib stream]
    if raw.len() > 10 {
        let uncompressed_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        let compressed_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        if uncompressed_len > compressed_len
            && uncompressed_len <= MAX_CERTIFICATE_BYTES
            && compressed_len
                .checked_add(8)
                .is_some_and(|end| end <= raw.len())
        {
            let slice = &raw[8..8 + compressed_len];
            let mut decoder = ZlibDecoder::new(slice);
            let mut out = Vec::with_capacity(uncompressed_len.min(MAX_CERTIFICATE_BYTES));
            let mut limited = decoder.by_ref().take((MAX_CERTIFICATE_BYTES + 1) as u64);
            if limited.read_to_end(&mut out).is_ok()
                && out.len() <= MAX_CERTIFICATE_BYTES
                && out.first() == Some(&0x30)
            {
                return Ok(out);
            }
        }
    }
    Ok(raw.to_vec())
}

/// Parse `EF.ODF` (`3F00/5015/5031`) to locate `PrKDF` and `CDF` file paths.
pub fn parse_odf(bytes: &[u8]) -> OdfPaths {
    let mut paths = OdfPaths::default();
    for (tag, val) in iter_der_tlvs(bytes) {
        if let Some(p) = extract_first_octet_string_in_seq(val, 0) {
            match tag {
                0xA0 => paths.prkdf = Some(p),
                0xA4 => paths.cdf = Some(p),
                _ => {}
            }
        }
    }
    paths
}

/// Parsed private-key entry from `EF.PrKDF`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedPrk {
    /// PKCS#15 object identifier (`CommonKeyAttributes.iD`).
    pub id: Vec<u8>,
    /// Card private-key reference (`keyReference`).
    pub key_ref: u8,
    /// Whether `CommonObjectAttributes.userConsent > 0`.
    pub requires_consent: bool,
}

/// Parse `EF.PrKDF` into private-key directory records.
pub fn parse_prkdf(bytes: &[u8]) -> Vec<ParsedPrk> {
    let mut out = Vec::new();
    for (tag, val) in iter_der_tlvs(bytes) {
        if tag != 0x30 && tag != 0xA0 {
            continue;
        }
        let items: Vec<(u8, &[u8])> = iter_der_tlvs(val).collect();
        if items.len() < 2 {
            continue;
        }
        let coa_items: Vec<(u8, &[u8])> = iter_der_tlvs(items[0].1).collect();
        let requires_consent = coa_items
            .iter()
            .any(|(t, v)| *t == 0x02 && v.iter().any(|&b| b != 0));

        let cka_items: Vec<(u8, &[u8])> = iter_der_tlvs(items[1].1).collect();
        let Some(id) = cka_items
            .iter()
            .find(|(t, _)| *t == 0x04)
            .map(|(_, v)| v.to_vec())
        else {
            continue;
        };
        let key_ref = cka_items
            .iter()
            .rev()
            .find(|(t, _)| *t == 0x02)
            .and_then(|(_, v)| v.last().copied())
            .unwrap_or_else(|| id.last().copied().unwrap_or(1));

        out.push(ParsedPrk {
            id,
            key_ref,
            requires_consent,
        });
    }
    out
}

/// Parsed certificate reference from `EF.CDF`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ParsedCertRef {
    /// Certificate label (`CommonObjectAttributes.label`).
    pub label: String,
    /// PKCS#15 object identifier matching `EF.PrKDF`.
    pub id: Vec<u8>,
    /// File path on the smart card.
    pub path: Vec<u8>,
}

/// Parse `EF.CDF` into certificate directory records.
pub fn parse_cdf(bytes: &[u8]) -> Vec<ParsedCertRef> {
    let mut out = Vec::new();
    for (tag, val) in iter_der_tlvs(bytes) {
        if tag != 0x30 {
            continue;
        }
        let items: Vec<(u8, &[u8])> = iter_der_tlvs(val).collect();
        if items.len() < 3 {
            continue;
        }
        let label = iter_der_tlvs(items[0].1)
            .find(|(t, _)| *t == 0x0C)
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
            .unwrap_or("DNIe")
            .to_owned();
        let Some(id) = iter_der_tlvs(items[1].1)
            .find(|(t, _)| *t == 0x04)
            .map(|(_, v)| v.to_vec())
        else {
            continue;
        };
        let Some(path) = items
            .iter()
            .find(|(t, _)| *t == 0xA1)
            .and_then(|(_, v)| extract_first_octet_string_in_seq(v, 0))
        else {
            continue;
        };
        out.push(ParsedCertRef { label, id, path });
    }
    out
}

const MAX_TLV_DEPTH: usize = 8;

fn extract_first_octet_string_in_seq(val: &[u8], depth: usize) -> Option<Vec<u8>> {
    if depth >= MAX_TLV_DEPTH {
        return None;
    }
    for (t, v) in iter_der_tlvs(val) {
        if t == 0x04 {
            return Some(v.to_vec());
        }
        if t == 0x30 {
            if let Some(p) = extract_first_octet_string_in_seq(v, depth + 1) {
                return Some(p);
            }
        }
    }
    None
}

fn iter_der_tlvs(mut input: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        while let Some(&first) = input.first() {
            if first == 0x00 || first == 0xFF {
                input = &input[1..];
                continue;
            }
            let tag = first;
            let rest = &input[1..];
            let &lb = rest.first()?;
            let (len, hdr) = if lb < 0x80 {
                (lb as usize, 1)
            } else if lb == 0x81 {
                (*rest.get(1)? as usize, 2)
            } else if lb == 0x82 {
                (
                    u16::from_be_bytes([*rest.get(1)?, *rest.get(2)?]) as usize,
                    3,
                )
            } else {
                return None;
            };
            let val_start: usize = 1 + hdr;
            if val_start
                .checked_add(len)
                .is_none_or(|end| end > input.len())
            {
                return None;
            }
            let val = &input[val_start..val_start + len];
            input = &input[val_start + len..];
            return Some((tag, val));
        }
        None
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::ZlibEncoder, Compression};
    use std::io::Write;

    #[test]
    fn decompresses_dnie_8_byte_header_zlib_certificate() {
        let mut fake_der = vec![0x30, 0x82, 0x01, 0x00];
        fake_der.extend_from_slice(&[0xAA; 256]);
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&fake_der).unwrap();
        let compressed = enc.finish().unwrap();

        let mut dnie_file = Vec::new();
        dnie_file.extend_from_slice(&(fake_der.len() as u32).to_le_bytes());
        dnie_file.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
        dnie_file.extend_from_slice(&compressed);

        let recovered = maybe_decompress_dnie_cert(&dnie_file).unwrap();
        assert_eq!(recovered, fake_der);
    }
}
