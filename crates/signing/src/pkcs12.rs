//! Pure-Rust RFC 7292 PKCS#12 (`.p12` / `.pfx`) container reader with zero OpenSSL
//! dependencies, designed for client-side WASM and cross-platform software-key workflows.
//!
//! Supports:
//! - BER/DER indefinite-length and definite-length `PFX` / `SafeContents` structures
//! - HMAC-SHA1, HMAC-SHA256, HMAC-SHA384, and HMAC-SHA512 `MacData` verification
//! - PBES2 (`AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC` with PBKDF2-HMAC-SHA1/256/384/512)
//! - Legacy PBES1 (`pbeWithSHAAnd3-KeyTripleDES-CBC` and `pbeWithSHAAnd40BitRC2-CBC`)
//!   widely produced by Spanish FNMT-RCM, Java, and OpenSSL `-legacy` exports.

use crate::{
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES},
    software_key::{SoftwareKey, SoftwareKeyError},
    CertificateIdentity,
};
use aes::{
    cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit},
    Aes128, Aes192, Aes256,
};
use hmac::{Hmac, KeyInit, Mac};
use sha1::{Digest, Sha1};
use sha2::{Sha256, Sha384, Sha512};
use std::borrow::Cow;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

/// Maximum accepted `.p12` / `.pfx` container size (8 MiB).
pub const MAX_PKCS12_BYTES: usize = 8 * 1024 * 1024;
const MAX_BAGS: usize = 128;
const MAX_DEPTH: usize = 16;
const MAX_ITERATIONS: u32 = 1_000_000;

// Standard PKCS#7 / PKCS#12 / PKCS#5 OIDs (DER value bytes).
const OID_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
const OID_ENCRYPTED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x06];
const OID_KEY_BAG: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x01,
];
const OID_SHROUDED_KEY_BAG: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x02,
];
const OID_CERT_BAG: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x03,
];
const OID_SAFE_CONTENTS_BAG: &[u8] = &[
    0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x0A, 0x01, 0x06,
];
const OID_X509_CERT: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x16, 0x01];
const OID_FRIENDLY_NAME: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x14];
const OID_LOCAL_KEY_ID: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x15];

const OID_PBES2: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D];
const OID_PBKDF2: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0C];
const OID_PBE_SHA1_3DES_CBC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x03];
const OID_PBE_SHA1_RC2_40_CBC: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x0C, 0x01, 0x06];

const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A];
const OID_DES_EDE3_CBC: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x03, 0x07];

const OID_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

const OID_HMAC_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x09];
const OID_HMAC_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0A];
const OID_HMAC_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x0B];

/// Failure unlocking or parsing a PKCS#12 container.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Pkcs12Error {
    /// Input is empty, exceeds [`MAX_PKCS12_BYTES`], or is not valid BER/DER PKCS#12.
    #[error("invalid or malformed PKCS#12 container")]
    InvalidContainer,
    /// Password failed MAC verification or private-key decryption.
    #[error("incorrect PKCS#12 password")]
    IncorrectPassword,
    /// Container uses an unsupported cipher, KDF, or key algorithm.
    #[error("unsupported PKCS#12 encryption algorithm or key type")]
    UnsupportedAlgorithm,
    /// A matched private key uses an unsupported or disabled legacy algorithm/key size
    /// (for example RSA < 2048 bits or DSA without [`parse_pkcs12_with_legacy`]).
    #[error("matched private key uses an unsupported or disabled legacy algorithm")]
    UnsupportedKey,
    /// No supported private key paired with a matching X.509 certificate was found.
    #[error("no usable signing certificate and private key found in PKCS#12 container")]
    NoSigningIdentity,
}

/// One unlocked signing entry extracted from a PKCS#12 container.
pub struct Pkcs12Entry {
    /// Optional `friendlyName` bag attribute.
    pub alias: Option<String>,
    /// Unlocked pure-Rust [`SoftwareKey`] with its matched leaf and CA chain.
    pub key: SoftwareKey,
}

/// Unlock a PKCS#12 (`.p12` / `.pfx`) container strictly in memory and return all
/// usable signing entries paired with their certificates and CA chain.
///
/// Rejects legacy keys (RSA `< 2048` bits, DSA); use [`parse_pkcs12_with_legacy`]
/// when explicit legacy opt-in is required.
pub fn parse_pkcs12(bytes: &[u8], password: &str) -> Result<Vec<Pkcs12Entry>, Pkcs12Error> {
    parse_pkcs12_inner(bytes, password, false)
}

/// Explicit opt-in variant of [`parse_pkcs12`] enabling legacy key sizes
/// (`RSA >= 1024` bits), FIPS 186-4 `DSA`, and legacy `SHA-1` capabilities.
pub fn parse_pkcs12_with_legacy(
    bytes: &[u8],
    password: &str,
) -> Result<Vec<Pkcs12Entry>, Pkcs12Error> {
    parse_pkcs12_inner(bytes, password, true)
}

fn parse_pkcs12_inner(
    bytes: &[u8],
    password: &str,
    allow_legacy: bool,
) -> Result<Vec<Pkcs12Entry>, Pkcs12Error> {
    if bytes.is_empty() || bytes.len() > MAX_PKCS12_BYTES {
        return Err(Pkcs12Error::InvalidContainer);
    }

    let (pfx, rest) = read_ber_tlv(bytes, 0)?;
    if !rest.is_empty() || pfx.tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let pfx_items = read_ber_children(pfx.value, 1)?;
    if pfx_items.len() < 2 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    // version INTEGER (3)
    if pfx_items[0].tag != 0x02 || pfx_items[0].value != [3] {
        return Err(Pkcs12Error::InvalidContainer);
    }
    // authSafe ContentInfo (must be OID_DATA)
    let auth_safe_bytes = extract_content_info_data(&pfx_items[1])?;

    // Optional macData [2]
    let mut empty_password_mode = EmptyPasswordMode::BmpZero;
    if let Some(mac_tlv) = pfx_items.get(2) {
        if mac_tlv.tag != 0x30 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        empty_password_mode = verify_mac_data(mac_tlv, &auth_safe_bytes, password)?;
    }

    // AuthenticatedSafe ::= SEQUENCE OF ContentInfo
    let (auth_seq, _) = read_ber_tlv(&auth_safe_bytes, 0)?;
    if auth_seq.tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let content_infos = read_ber_children(auth_seq.value, 1)?;
    if content_infos.len() > MAX_BAGS {
        return Err(Pkcs12Error::InvalidContainer);
    }

    let mut raw_keys: Vec<RawKeyBag> = Vec::new();
    let mut raw_certs: Vec<RawCertBag> = Vec::new();
    let mut bag_count = 0usize;

    for ci in &content_infos {
        let safe_bytes = extract_safe_contents_bytes(ci, password, empty_password_mode)?;
        let (safe_seq, _) = read_ber_tlv(&safe_bytes, 0)?;
        if safe_seq.tag != 0x30 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        collect_safe_bags(
            safe_seq.value,
            password,
            empty_password_mode,
            0,
            &mut bag_count,
            &mut raw_keys,
            &mut raw_certs,
        )?;
    }

    if raw_keys.is_empty() || raw_certs.is_empty() {
        return Err(Pkcs12Error::NoSigningIdentity);
    }

    let mut entries = Vec::new();
    let mut saw_unsupported_key = false;
    for key_bag in raw_keys {
        // Prefer certificates sharing localKeyId, then try all certificates until public key matches.
        let mut ordered_indices: Vec<usize> = (0..raw_certs.len()).collect();
        if let Some(ref kid) = key_bag.local_key_id {
            ordered_indices
                .sort_by_key(|&i| usize::from(raw_certs[i].local_key_id.as_ref() != Some(kid)));
        }

        let mut matched: Option<Pkcs12Entry> = None;
        for &idx in &ordered_indices {
            let leaf_der = raw_certs[idx].cert_der.clone();
            let mut chain = Vec::new();
            for (j, c) in raw_certs.iter().enumerate() {
                if j != idx && c.cert_der != leaf_der && chain.len() + 1 < MAX_CERTIFICATES {
                    chain.push(c.cert_der.clone());
                }
            }
            let identity = CertificateIdentity {
                certificate_der: leaf_der,
                additional_certificates: chain,
            };
            let loaded = if allow_legacy {
                SoftwareKey::from_pkcs8_der_with_legacy(&key_bag.pkcs8_der, identity)
            } else {
                SoftwareKey::from_pkcs8_der(&key_bag.pkcs8_der, identity)
            };
            match loaded {
                Ok(key) => {
                    let alias = key_bag
                        .alias
                        .clone()
                        .or_else(|| raw_certs[idx].alias.clone());
                    matched = Some(Pkcs12Entry { alias, key });
                    break;
                }
                Err(SoftwareKeyError::UnsupportedKey) => {
                    saw_unsupported_key = true;
                }
                Err(_) => {}
            }
        }
        if let Some(entry) = matched {
            entries.push(entry);
        }
    }

    if entries.is_empty() {
        return Err(if saw_unsupported_key {
            Pkcs12Error::UnsupportedKey
        } else {
            Pkcs12Error::NoSigningIdentity
        });
    }
    Ok(entries)
}

#[derive(Clone, Copy)]
enum EmptyPasswordMode {
    BmpZero,
    EmptyBytes,
}

struct RawKeyBag {
    pkcs8_der: Zeroizing<Vec<u8>>,
    alias: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

struct RawCertBag {
    cert_der: Vec<u8>,
    alias: Option<String>,
    local_key_id: Option<Vec<u8>>,
}

struct BerTlv<'a> {
    tag: u8,
    value: &'a [u8],
}

fn skip_ber_tlv(input: &[u8], depth: usize) -> Result<&[u8], Pkcs12Error> {
    let (_, rest) = read_ber_tlv(input, depth)?;
    Ok(rest)
}

fn read_ber_tlv<'a>(input: &'a [u8], depth: usize) -> Result<(BerTlv<'a>, &'a [u8]), Pkcs12Error> {
    if depth > MAX_DEPTH || input.len() < 2 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let tag = input[0];
    // High-tag-number form is unused in PKCS#12
    if (tag & 0x1F) == 0x1F {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let constructed = (tag & 0x20) != 0;
    let len_byte = input[1];
    if len_byte == 0x80 {
        if !constructed {
            return Err(Pkcs12Error::InvalidContainer);
        }
        // Indefinite length: scan child TLVs in O(N) without cloning until EOC (0x00, 0x00).
        let body_start = &input[2..];
        let mut cursor = body_start;
        while !(cursor.len() >= 2 && cursor[0] == 0x00 && cursor[1] == 0x00) {
            if cursor.is_empty() {
                return Err(Pkcs12Error::InvalidContainer);
            }
            cursor = skip_ber_tlv(cursor, depth + 1)?;
        }
        let body_len = body_start.len() - cursor.len();
        return Ok((
            BerTlv {
                tag,
                value: &body_start[..body_len],
            },
            &cursor[2..],
        ));
    }
    let (len, header_len) = if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7F);
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err(Pkcs12Error::InvalidContainer);
        }
        let mut n = 0usize;
        for &b in &input[2..2 + count] {
            n = (n << 8) | usize::from(b);
        }
        (n, 2 + count)
    };
    let end = header_len
        .checked_add(len)
        .ok_or(Pkcs12Error::InvalidContainer)?;
    if end > input.len() {
        return Err(Pkcs12Error::InvalidContainer);
    }
    Ok((
        BerTlv {
            tag,
            value: &input[header_len..end],
        },
        &input[end..],
    ))
}

fn read_ber_children<'a>(
    mut input: &'a [u8],
    depth: usize,
) -> Result<Vec<BerTlv<'a>>, Pkcs12Error> {
    let mut items = Vec::new();
    while !input.is_empty() {
        let (tlv, rest) = read_ber_tlv(input, depth)?;
        items.push(tlv);
        input = rest;
    }
    Ok(items)
}

/// Flatten primitive or BER-constructed OCTET STRING into contiguous bytes,
/// borrowing directly without allocation in the common primitive DER case.
fn flatten_octet_string<'a>(tlv: &BerTlv<'a>, depth: usize) -> Result<Cow<'a, [u8]>, Pkcs12Error> {
    if depth > MAX_DEPTH {
        return Err(Pkcs12Error::InvalidContainer);
    }
    match tlv.tag {
        0x04 => Ok(Cow::Borrowed(tlv.value)),
        0x24 => {
            let mut out = Vec::new();
            flatten_constructed_octets_into(tlv.value, depth + 1, &mut out)?;
            Ok(Cow::Owned(out))
        }
        _ => Err(Pkcs12Error::InvalidContainer),
    }
}

fn flatten_constructed_octets_into(
    mut input: &[u8],
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), Pkcs12Error> {
    if depth > MAX_DEPTH {
        return Err(Pkcs12Error::InvalidContainer);
    }
    while !input.is_empty() {
        let (child, rest) = read_ber_tlv(input, depth)?;
        match child.tag {
            0x04 => out.extend_from_slice(child.value),
            0x24 => flatten_constructed_octets_into(child.value, depth + 1, out)?,
            _ => return Err(Pkcs12Error::InvalidContainer),
        }
        input = rest;
    }
    Ok(())
}

fn parse_uint_be(bytes: &[u8]) -> Result<u32, Pkcs12Error> {
    if bytes.is_empty() || bytes.len() > 5 || (bytes[0] & 0x80) != 0 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | u64::from(b);
    }
    u32::try_from(val).map_err(|_| Pkcs12Error::InvalidContainer)
}

fn extract_content_info_data<'a>(ci: &BerTlv<'a>) -> Result<Cow<'a, [u8]>, Pkcs12Error> {
    if ci.tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let items = read_ber_children(ci.value, 1)?;
    if items.len() < 2 || items[0].tag != 0x06 || items[0].value != OID_DATA || items[1].tag != 0xA0
    {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let (inner, _) = read_ber_tlv(items[1].value, 1)?;
    flatten_octet_string(&inner, 1)
}

fn extract_safe_contents_bytes(
    ci: &BerTlv<'_>,
    password: &str,
    empty_mode: EmptyPasswordMode,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if ci.tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let items = read_ber_children(ci.value, 1)?;
    if items.len() < 2 || items[0].tag != 0x06 || items[1].tag != 0xA0 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    if items[0].value == OID_DATA {
        let (inner, _) = read_ber_tlv(items[1].value, 1)?;
        return Ok(Zeroizing::new(
            flatten_octet_string(&inner, 1)?.into_owned(),
        ));
    }
    if items[0].value == OID_ENCRYPTED_DATA {
        let (enc_data, _) = read_ber_tlv(items[1].value, 1)?;
        if enc_data.tag != 0x30 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        let ed_items = read_ber_children(enc_data.value, 2)?;
        if ed_items.len() < 2 || ed_items[1].tag != 0x30 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        // EncryptedContentInfo ::= SEQUENCE { contentType, contentEncryptionAlgorithm, [0] encryptedContent }
        let eci = read_ber_children(ed_items[1].value, 3)?;
        if eci.len() < 3 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        let ciphertext: Cow<'_, [u8]> = match eci[2].tag {
            0x80 => Cow::Borrowed(eci[2].value),
            0xA0 => {
                let mut out = Vec::new();
                flatten_constructed_octets_into(eci[2].value, 4, &mut out)?;
                Cow::Owned(out)
            }
            _ => return Err(Pkcs12Error::InvalidContainer),
        };
        return decrypt_with_alg_id(&eci[1], &ciphertext, password, empty_mode);
    }
    Err(Pkcs12Error::UnsupportedAlgorithm)
}

fn collect_safe_bags(
    safe_seq_value: &[u8],
    password: &str,
    empty_mode: EmptyPasswordMode,
    depth: usize,
    bag_count: &mut usize,
    raw_keys: &mut Vec<RawKeyBag>,
    raw_certs: &mut Vec<RawCertBag>,
) -> Result<(), Pkcs12Error> {
    if depth > 6 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let bags = read_ber_children(safe_seq_value, 1)?;
    for bag in &bags {
        *bag_count += 1;
        if *bag_count > MAX_BAGS || bag.tag != 0x30 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        let fields = read_ber_children(bag.value, 2)?;
        if fields.len() < 2 || fields[0].tag != 0x06 || fields[1].tag != 0xA0 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        let (alias, local_key_id) = if let Some(attrs) = fields.get(2) {
            parse_bag_attributes(attrs)?
        } else {
            (None, None)
        };
        let oid = fields[0].value;
        if oid == OID_KEY_BAG {
            raw_keys.push(RawKeyBag {
                pkcs8_der: Zeroizing::new(fields[1].value.to_vec()),
                alias,
                local_key_id,
            });
        } else if oid == OID_SHROUDED_KEY_BAG {
            let (epki, _) = read_ber_tlv(fields[1].value, 2)?;
            if epki.tag != 0x30 {
                return Err(Pkcs12Error::InvalidContainer);
            }
            let epki_items = read_ber_children(epki.value, 3)?;
            if epki_items.len() < 2 {
                return Err(Pkcs12Error::InvalidContainer);
            }
            let ciphertext = flatten_octet_string(&epki_items[1], 3)?;
            let plain = decrypt_with_alg_id(&epki_items[0], &ciphertext, password, empty_mode)?;
            raw_keys.push(RawKeyBag {
                pkcs8_der: plain,
                alias,
                local_key_id,
            });
        } else if oid == OID_CERT_BAG {
            let (cbag, _) = read_ber_tlv(fields[1].value, 2)?;
            if cbag.tag != 0x30 {
                return Err(Pkcs12Error::InvalidContainer);
            }
            let cfields = read_ber_children(cbag.value, 3)?;
            if cfields.len() >= 2
                && cfields[0].tag == 0x06
                && cfields[0].value == OID_X509_CERT
                && cfields[1].tag == 0xA0
            {
                let (oct, _) = read_ber_tlv(cfields[1].value, 4)?;
                let cert_der = flatten_octet_string(&oct, 4)?.into_owned();
                if !cert_der.is_empty() && cert_der.len() <= MAX_CERTIFICATE_BYTES {
                    raw_certs.push(RawCertBag {
                        cert_der,
                        alias,
                        local_key_id,
                    });
                }
            }
        } else if oid == OID_SAFE_CONTENTS_BAG {
            let (nested, _) = read_ber_tlv(fields[1].value, 2)?;
            if nested.tag == 0x30 {
                collect_safe_bags(
                    nested.value,
                    password,
                    empty_mode,
                    depth + 1,
                    bag_count,
                    raw_keys,
                    raw_certs,
                )?;
            }
        }
    }
    Ok(())
}

fn parse_bag_attributes(
    attrs_set: &BerTlv<'_>,
) -> Result<(Option<String>, Option<Vec<u8>>), Pkcs12Error> {
    if attrs_set.tag != 0x31 {
        return Ok((None, None));
    }
    let mut alias = None;
    let mut local_key_id = None;
    for attr in &read_ber_children(attrs_set.value, 2)? {
        if attr.tag != 0x30 {
            continue;
        }
        let parts = read_ber_children(attr.value, 3)?;
        if parts.len() < 2 || parts[0].tag != 0x06 || parts[1].tag != 0x31 {
            continue;
        }
        let values = read_ber_children(parts[1].value, 4)?;
        let Some(first) = values.first() else {
            continue;
        };
        if parts[0].value == OID_LOCAL_KEY_ID && first.tag == 0x04 && !first.value.is_empty() {
            local_key_id = Some(first.value.to_vec());
        } else if parts[0].value == OID_FRIENDLY_NAME {
            let text = match first.tag {
                0x1E if first.value.len().is_multiple_of(2) => {
                    let units: Vec<u16> = first
                        .value
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|p| u16::from_be_bytes(*p))
                        .collect();
                    String::from_utf16(&units).ok()
                }
                0x0C => std::str::from_utf8(first.value).ok().map(str::to_owned),
                _ => None,
            };
            if let Some(s) = text.filter(|s| !s.trim().is_empty()) {
                alias = Some(s);
            }
        }
    }
    Ok((alias, local_key_id))
}

#[derive(Clone, Copy)]
enum HashKind {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

macro_rules! run_hash_iter {
    ($hash:ty, $d:expr, $i_buf:expr, $iterations:expr, $out:expr) => {{
        let mut h = <$hash>::new();
        h.update($d);
        h.update($i_buf);
        let first = h.finalize();
        let len = first.len();
        $out[..len].copy_from_slice(&first);
        for _ in 1..$iterations {
            let next = <$hash>::digest(&$out[..len]);
            $out[..len].copy_from_slice(&next);
        }
        len
    }};
}

macro_rules! run_pbkdf2_block {
    ($hash:ty, $password:expr, $salt:expr, $block_idx:expr, $iterations:expr, $out:expr) => {{
        // Pre-hash key pads once; cloning the small HMAC state avoids key setup & heap allocs per iteration.
        let base = <Hmac<$hash> as KeyInit>::new_from_slice($password).expect("hmac key");
        let mut mac = base.clone();
        mac.update($salt);
        mac.update(&$block_idx.to_be_bytes());
        let first = mac.finalize().into_bytes();
        let len = first.len();
        let mut u = [0u8; 64];
        u[..len].copy_from_slice(&first);
        $out[..len].copy_from_slice(&first);
        for _ in 1..$iterations {
            let mut iter_mac = base.clone();
            iter_mac.update(&u[..len]);
            let next = iter_mac.finalize().into_bytes();
            u[..len].copy_from_slice(&next);
            for i in 0..len {
                $out[i] ^= u[i];
            }
        }
        u.zeroize();
        len
    }};
}

impl HashKind {
    fn from_oid(oid: &[u8]) -> Option<Self> {
        if oid == OID_SHA1 || oid == OID_HMAC_SHA1 {
            Some(Self::Sha1)
        } else if oid == OID_SHA256 || oid == OID_HMAC_SHA256 {
            Some(Self::Sha256)
        } else if oid == OID_SHA384 || oid == OID_HMAC_SHA384 {
            Some(Self::Sha384)
        } else if oid == OID_SHA512 || oid == OID_HMAC_SHA512 {
            Some(Self::Sha512)
        } else {
            None
        }
    }

    const fn block_len(self) -> usize {
        match self {
            Self::Sha1 | Self::Sha256 => 64,
            Self::Sha384 | Self::Sha512 => 128,
        }
    }

    const fn out_len(self) -> usize {
        match self {
            Self::Sha1 => 20,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn hash_iter_into(self, d: &[u8], i_buf: &[u8], iterations: u32, out: &mut [u8; 64]) -> usize {
        match self {
            Self::Sha1 => run_hash_iter!(Sha1, d, i_buf, iterations, out),
            Self::Sha256 => run_hash_iter!(Sha256, d, i_buf, iterations, out),
            Self::Sha384 => run_hash_iter!(Sha384, d, i_buf, iterations, out),
            Self::Sha512 => run_hash_iter!(Sha512, d, i_buf, iterations, out),
        }
    }

    fn pbkdf2_block_into(
        self,
        password: &[u8],
        salt: &[u8],
        block_idx: u32,
        iterations: u32,
        out: &mut [u8; 64],
    ) -> usize {
        match self {
            Self::Sha1 => run_pbkdf2_block!(Sha1, password, salt, block_idx, iterations, out),
            Self::Sha256 => run_pbkdf2_block!(Sha256, password, salt, block_idx, iterations, out),
            Self::Sha384 => run_pbkdf2_block!(Sha384, password, salt, block_idx, iterations, out),
            Self::Sha512 => run_pbkdf2_block!(Sha512, password, salt, block_idx, iterations, out),
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => {
                let mut m = <Hmac<Sha1> as KeyInit>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha256 => {
                let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha384 => {
                let mut m = <Hmac<Sha384> as KeyInit>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
            Self::Sha512 => {
                let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(key).expect("hmac key");
                m.update(data);
                m.finalize().into_bytes().to_vec()
            }
        }
    }
}

fn verify_mac_data(
    mac_tlv: &BerTlv<'_>,
    auth_safe_bytes: &[u8],
    password: &str,
) -> Result<EmptyPasswordMode, Pkcs12Error> {
    let items = read_ber_children(mac_tlv.value, 2)?;
    if items.len() < 2 || items[0].tag != 0x30 || items[1].tag != 0x04 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    // DigestInfo ::= SEQUENCE { digestAlgorithm, digest }
    let di = read_ber_children(items[0].value, 3)?;
    if di.len() < 2 || di[0].tag != 0x30 || di[1].tag != 0x04 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let alg = read_ber_children(di[0].value, 4)?;
    if alg.is_empty() || alg[0].tag != 0x06 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let hash_kind = HashKind::from_oid(alg[0].value).ok_or(Pkcs12Error::UnsupportedAlgorithm)?;
    let expected_mac = di[1].value;
    let salt = items[1].value;
    let iterations = if let Some(it) = items.get(2) {
        if it.tag != 0x02 {
            return Err(Pkcs12Error::InvalidContainer);
        }
        parse_uint_be(it.value)?
    } else {
        1
    };
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(Pkcs12Error::InvalidContainer);
    }

    let check = |mode: EmptyPasswordMode| -> bool {
        let key = pkcs12_kdf(
            hash_kind,
            3,
            password,
            mode,
            salt,
            iterations,
            hash_kind.out_len(),
        );
        let computed = hash_kind.hmac(&key, auth_safe_bytes);
        computed.len() == expected_mac.len() && bool::from(computed.ct_eq(expected_mac))
    };

    if check(EmptyPasswordMode::BmpZero) {
        return Ok(EmptyPasswordMode::BmpZero);
    }
    if password.is_empty() && check(EmptyPasswordMode::EmptyBytes) {
        return Ok(EmptyPasswordMode::EmptyBytes);
    }
    Err(Pkcs12Error::IncorrectPassword)
}

/// RFC 7292 Appendix B PKCS#12 key/IV/MAC derivation function (zero heap allocations per iteration).
fn pkcs12_kdf(
    hash: HashKind,
    id: u8,
    password: &str,
    empty_mode: EmptyPasswordMode,
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Zeroizing<Vec<u8>> {
    let v = hash.block_len();
    let u = hash.out_len();

    let bmp_pass: Zeroizing<Vec<u8>> =
        if password.is_empty() && matches!(empty_mode, EmptyPasswordMode::EmptyBytes) {
            Zeroizing::new(Vec::new())
        } else {
            let mut buf = Vec::with_capacity(password.len() * 2 + 2);
            for unit in password.encode_utf16() {
                buf.extend_from_slice(&unit.to_be_bytes());
            }
            buf.extend_from_slice(&[0x00, 0x00]);
            Zeroizing::new(buf)
        };

    let d_arr = [id; 128];
    let d = &d_arr[..v];
    let s_len = if salt.is_empty() {
        0
    } else {
        salt.len().div_ceil(v) * v
    };
    let p_len = if bmp_pass.is_empty() {
        0
    } else {
        bmp_pass.len().div_ceil(v) * v
    };
    let mut i_buf = Zeroizing::new(Vec::with_capacity(s_len + p_len));
    for i in 0..s_len {
        i_buf.push(salt[i % salt.len()]);
    }
    for i in 0..p_len {
        i_buf.push(bmp_pass[i % bmp_pass.len()]);
    }

    let c = out_len.div_ceil(u);
    let mut derived = Zeroizing::new(Vec::with_capacity(c * u));
    let mut a = [0u8; 64];
    let mut b_arr = [0u8; 128];

    for block_idx in 0..c {
        let len = hash.hash_iter_into(d, &i_buf, iterations, &mut a);
        derived.extend_from_slice(&a[..len]);

        if block_idx + 1 < c && !i_buf.is_empty() {
            for (j, slot) in b_arr[..v].iter_mut().enumerate() {
                *slot = a[j % u];
            }
            for chunk in i_buf.chunks_exact_mut(v) {
                add_be_plus_one(chunk, &b_arr[..v]);
            }
        }
    }
    a.zeroize();
    b_arr.zeroize();
    derived.truncate(out_len);
    derived
}

fn add_be_plus_one(dst: &mut [u8], rhs: &[u8]) {
    let mut carry = 1u16;
    for (d, &r) in dst.iter_mut().rev().zip(rhs.iter().rev()) {
        let sum = u16::from(*d) + u16::from(r) + carry;
        *d = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
}

/// RFC 8018 §5.2 PBKDF2-HMAC (pre-initialized HMAC state, zero heap allocations per iteration).
fn pbkdf2(
    hash: HashKind,
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out_len: usize,
) -> Zeroizing<Vec<u8>> {
    let hlen = hash.out_len();
    let blocks = out_len.div_ceil(hlen);
    let mut out = Zeroizing::new(Vec::with_capacity(blocks * hlen));
    let mut block_out = [0u8; 64];
    for block in 1..=blocks {
        let len = hash.pbkdf2_block_into(password, salt, block as u32, iterations, &mut block_out);
        out.extend_from_slice(&block_out[..len]);
    }
    block_out.zeroize();
    out.truncate(out_len);
    out
}

fn decrypt_with_alg_id(
    alg_id: &BerTlv<'_>,
    ciphertext: &[u8],
    password: &str,
    empty_mode: EmptyPasswordMode,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if alg_id.tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let items = read_ber_children(alg_id.value, 3)?;
    if items.len() < 2 || items[0].tag != 0x06 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let oid = items[0].value;
    if oid == OID_PBES2 {
        decrypt_pbes2(&items[1], ciphertext, password)
    } else if oid == OID_PBE_SHA1_3DES_CBC {
        let (salt, iter) = parse_pbe_params(&items[1])?;
        let key = pkcs12_kdf(HashKind::Sha1, 1, password, empty_mode, salt, iter, 24);
        let iv = pkcs12_kdf(HashKind::Sha1, 2, password, empty_mode, salt, iter, 8);
        let plain = decrypt_3des_cbc(&key, &iv, ciphertext)?;
        unpad_pkcs7(plain)
    } else if oid == OID_PBE_SHA1_RC2_40_CBC {
        let (salt, iter) = parse_pbe_params(&items[1])?;
        let key = pkcs12_kdf(HashKind::Sha1, 1, password, empty_mode, salt, iter, 5);
        let iv = pkcs12_kdf(HashKind::Sha1, 2, password, empty_mode, salt, iter, 8);
        let plain = decrypt_rc2_cbc(&key, 40, &iv, ciphertext)?;
        unpad_pkcs7(plain)
    } else {
        Err(Pkcs12Error::UnsupportedAlgorithm)
    }
}

fn parse_pbe_params<'a>(params: &BerTlv<'a>) -> Result<(&'a [u8], u32), Pkcs12Error> {
    if params.tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let items = read_ber_children(params.value, 4)?;
    if items.len() < 2 || items[0].tag != 0x04 || items[1].tag != 0x02 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let iter = parse_uint_be(items[1].value)?;
    if iter == 0 || iter > MAX_ITERATIONS {
        return Err(Pkcs12Error::InvalidContainer);
    }
    Ok((items[0].value, iter))
}

fn decrypt_pbes2(
    params: &BerTlv<'_>,
    ciphertext: &[u8],
    password: &str,
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if params.tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let seq = read_ber_children(params.value, 4)?;
    if seq.len() < 2 || seq[0].tag != 0x30 || seq[1].tag != 0x30 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    // keyDerivationFunc (PBKDF2)
    let kdf = read_ber_children(seq[0].value, 5)?;
    if kdf.len() < 2 || kdf[0].tag != 0x06 || kdf[0].value != OID_PBKDF2 || kdf[1].tag != 0x30 {
        return Err(Pkcs12Error::UnsupportedAlgorithm);
    }
    let kdf_params = read_ber_children(kdf[1].value, 6)?;
    if kdf_params.len() < 2 || kdf_params[0].tag != 0x04 || kdf_params[1].tag != 0x02 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let salt = kdf_params[0].value;
    let iter = parse_uint_be(kdf_params[1].value)?;
    if iter == 0 || iter > MAX_ITERATIONS {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let mut prf = HashKind::Sha1;
    let mut explicit_key_len: Option<usize> = None;
    for extra in &kdf_params[2..] {
        if extra.tag == 0x02 {
            explicit_key_len = Some(parse_uint_be(extra.value)? as usize);
        } else if extra.tag == 0x30 {
            let prf_items = read_ber_children(extra.value, 7)?;
            if let Some(oid) = prf_items.first().filter(|t| t.tag == 0x06) {
                prf = HashKind::from_oid(oid.value).ok_or(Pkcs12Error::UnsupportedAlgorithm)?;
            }
        }
    }

    // encryptionScheme
    let enc = read_ber_children(seq[1].value, 5)?;
    if enc.len() < 2 || enc[0].tag != 0x06 || enc[1].tag != 0x04 {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let enc_oid = enc[0].value;
    let iv = enc[1].value;

    let key_len = match enc_oid {
        o if o == OID_AES128_CBC => 16,
        o if o == OID_AES192_CBC => 24,
        o if o == OID_AES256_CBC => 32,
        o if o == OID_DES_EDE3_CBC => 24,
        _ => return Err(Pkcs12Error::UnsupportedAlgorithm),
    };
    if let Some(klen) = explicit_key_len {
        if klen != key_len {
            return Err(Pkcs12Error::InvalidContainer);
        }
    }
    let key = pbkdf2(prf, password.as_bytes(), salt, iter, key_len);

    if enc_oid == OID_DES_EDE3_CBC {
        let plain = decrypt_3des_cbc(&key, iv, ciphertext)?;
        return unpad_pkcs7(plain);
    }
    if iv.len() != 16 || ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let decrypted = match enc_oid {
        o if o == OID_AES128_CBC => cbc::Decryptor::<Aes128>::new_from_slices(&key, iv)
            .map_err(|_| Pkcs12Error::InvalidContainer)?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|_| Pkcs12Error::IncorrectPassword)?,
        o if o == OID_AES192_CBC => cbc::Decryptor::<Aes192>::new_from_slices(&key, iv)
            .map_err(|_| Pkcs12Error::InvalidContainer)?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|_| Pkcs12Error::IncorrectPassword)?,
        o if o == OID_AES256_CBC => cbc::Decryptor::<Aes256>::new_from_slices(&key, iv)
            .map_err(|_| Pkcs12Error::InvalidContainer)?
            .decrypt_padded::<Pkcs7>(&mut buf)
            .map_err(|_| Pkcs12Error::IncorrectPassword)?,
        _ => return Err(Pkcs12Error::UnsupportedAlgorithm),
    };
    Ok(Zeroizing::new(decrypted.to_vec()))
}

fn unpad_pkcs7(mut plain: Zeroizing<Vec<u8>>) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    let Some(&pad) = plain.last() else {
        return Err(Pkcs12Error::IncorrectPassword);
    };
    let pad_len = usize::from(pad);
    if pad_len == 0 || pad_len > 8 || pad_len > plain.len() {
        return Err(Pkcs12Error::IncorrectPassword);
    }
    if !plain[plain.len() - pad_len..].iter().all(|&b| b == pad) {
        return Err(Pkcs12Error::IncorrectPassword);
    }
    let new_len = plain.len() - pad_len;
    plain.truncate(new_len);
    Ok(plain)
}

// ============================================================================
// Pure-Rust FIPS 46-3 3DES-EDE-CBC (for legacy PBES1/PBES2 PKCS#12 containers)
// ============================================================================

const DES_PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const DES_PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const DES_SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const DES_IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const DES_FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const DES_P: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const DES_S: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn permute(val: u64, in_bits: usize, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let bit = (val >> (in_bits - usize::from(pos))) & 1;
        out = (out << 1) | bit;
    }
    out
}

fn des_subkeys(key8: &[u8]) -> [u64; 16] {
    let k = u64::from_be_bytes(key8.try_into().expect("8-byte DES key"));
    let k56 = permute(k, 64, &DES_PC1);
    let mut c = ((k56 >> 28) & 0x0FFF_FFFF) as u32;
    let mut d = (k56 & 0x0FFF_FFFF) as u32;
    let mut subkeys = [0u64; 16];
    for (i, &shift) in DES_SHIFTS.iter().enumerate() {
        c = ((c << shift) | (c >> (28 - shift))) & 0x0FFF_FFFF;
        d = ((d << shift) | (d >> (28 - shift))) & 0x0FFF_FFFF;
        let cd = (u64::from(c) << 28) | u64::from(d);
        subkeys[i] = permute(cd, 56, &DES_PC2);
    }
    subkeys
}

fn des_block(block: u64, subkeys: &[u64; 16], decrypt: bool) -> u64 {
    let ip = permute(block, 64, &DES_IP);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for round in 0..16 {
        let sk = if decrypt {
            subkeys[15 - round]
        } else {
            subkeys[round]
        };
        let er = permute(u64::from(r), 32, &DES_E) ^ sk;
        let mut s_out = 0u32;
        for (i, sbox) in DES_S.iter().enumerate() {
            let chunk = ((er >> (42 - 6 * i)) & 0x3F) as usize;
            let row = ((chunk & 0x20) >> 4) | (chunk & 0x01);
            let col = (chunk >> 1) & 0x0F;
            s_out = (s_out << 4) | u32::from(sbox[row * 16 + col]);
        }
        let f = permute(u64::from(s_out), 32, &DES_P) as u32;
        let next_r = l ^ f;
        l = r;
        r = next_r;
    }
    let rl = (u64::from(r) << 32) | u64::from(l);
    permute(rl, 64, &DES_FP)
}

fn decrypt_3des_cbc(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if key.len() != 24
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let sk1 = des_subkeys(&key[0..8]);
    let sk2 = des_subkeys(&key[8..16]);
    let sk3 = des_subkeys(&key[16..24]);
    let mut prev = u64::from_be_bytes(iv.try_into().expect("8-byte IV"));
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    for chunk in ciphertext.as_chunks::<8>().0 {
        let ct = u64::from_be_bytes(*chunk);
        let b = des_block(ct, &sk3, true);
        let b = des_block(b, &sk2, false);
        let b = des_block(b, &sk1, true);
        out.extend_from_slice(&(b ^ prev).to_be_bytes());
        prev = ct;
    }
    Ok(out)
}

// ============================================================================
// Pure-Rust RFC 2268 RC2-CBC (for legacy FNMT-RCM PBES1 RC2-40-CBC cert bags)
// ============================================================================

const RC2_PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

fn rc2_expand_key(key: &[u8], effective_bits: usize) -> [u16; 64] {
    let mut l = [0u8; 128];
    let t = key.len();
    l[..t].copy_from_slice(key);
    for i in t..128 {
        l[i] = RC2_PITABLE[usize::from(l[i - 1].wrapping_add(l[i - t]))];
    }
    let t8 = effective_bits.div_ceil(8);
    let tm = 255u8 >> (8 * t8 - effective_bits);
    l[128 - t8] = RC2_PITABLE[usize::from(l[128 - t8] & tm)];
    for i in (0..(128 - t8)).rev() {
        l[i] = RC2_PITABLE[usize::from(l[i + 1] ^ l[i + t8])];
    }
    let mut k = [0u16; 64];
    for (i, pair) in l.as_chunks::<2>().0.iter().enumerate() {
        k[i] = u16::from_le_bytes(*pair);
    }
    k
}

fn rc2_decrypt_block(block: [u8; 8], k: &[u16; 64]) -> [u8; 8] {
    let mut r = [
        u16::from_le_bytes([block[0], block[1]]),
        u16::from_le_bytes([block[2], block[3]]),
        u16::from_le_bytes([block[4], block[5]]),
        u16::from_le_bytes([block[6], block[7]]),
    ];
    let rmix = |r: &mut [u16; 4], j: &mut usize| {
        for &(i, rot) in &[(3usize, 5u32), (2, 3), (1, 2), (0, 1)] {
            r[i] = r[i]
                .rotate_right(rot)
                .wrapping_sub(k[*j])
                .wrapping_sub(r[(i + 3) & 3] & r[(i + 2) & 3])
                .wrapping_sub((!r[(i + 3) & 3]) & r[(i + 1) & 3]);
            *j = j.wrapping_sub(1);
        }
    };
    let rmash = |r: &mut [u16; 4]| {
        for i in (0..4).rev() {
            r[i] = r[i].wrapping_sub(k[usize::from(r[(i + 3) & 3] & 63)]);
        }
    };
    let mut j = 63usize;
    for _ in 0..5 {
        rmix(&mut r, &mut j);
    }
    rmash(&mut r);
    for _ in 0..6 {
        rmix(&mut r, &mut j);
    }
    rmash(&mut r);
    for _ in 0..5 {
        rmix(&mut r, &mut j);
    }
    let mut out = [0u8; 8];
    for i in 0..4 {
        let le = r[i].to_le_bytes();
        out[2 * i] = le[0];
        out[2 * i + 1] = le[1];
    }
    out
}

fn decrypt_rc2_cbc(
    key: &[u8],
    effective_bits: usize,
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Pkcs12Error> {
    if key.is_empty()
        || key.len() > 128
        || iv.len() != 8
        || ciphertext.is_empty()
        || !ciphertext.len().is_multiple_of(8)
    {
        return Err(Pkcs12Error::InvalidContainer);
    }
    let k = rc2_expand_key(key, effective_bits);
    let mut prev: [u8; 8] = iv.try_into().expect("8-byte IV");
    let mut out = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    for chunk in ciphertext.as_chunks::<8>().0 {
        let dec = rc2_decrypt_block(*chunk, &k);
        for i in 0..8 {
            out.push(dec[i] ^ prev[i]);
        }
        prev = *chunk;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SignatureAlgorithm, SigningInput, SigningKey};
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        hash::MessageDigest,
        nid::Nid,
        pkcs12::Pkcs12,
        pkey::PKey,
        rsa::Rsa,
        x509::{X509Builder, X509NameBuilder},
    };

    fn make_cert_and_key() -> (PKey<openssl::pkey::Private>, openssl::x509::X509) {
        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let sn = BigNum::from_u32(7).unwrap().to_asn1_integer().unwrap();
        b.set_serial_number(&sn).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "WASM PKCS12 Test").unwrap();
        let subj = name.build();
        b.set_subject_name(&subj).unwrap();
        b.set_issuer_name(&subj).unwrap();
        b.set_pubkey(&pkey).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        b.sign(&pkey, MessageDigest::sha256()).unwrap();
        (pkey, b.build())
    }

    fn ensure_openssl_providers() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            if let Ok(default) = openssl::provider::Provider::load(None, "default") {
                std::mem::forget(default);
            }
            if let Ok(legacy) = openssl::provider::Provider::load(None, "legacy") {
                std::mem::forget(legacy);
            }
        });
    }

    #[test]
    fn unlocks_modern_aes256_pbes2_pkcs12_and_signs() {
        ensure_openssl_providers();
        let (pkey, cert) = make_cert_and_key();
        let p12 = Pkcs12::builder()
            .name("Modern Test")
            .pkey(&pkey)
            .cert(&cert)
            .build2("s3cr3t-pass")
            .unwrap()
            .to_der()
            .unwrap();

        assert_eq!(
            parse_pkcs12(&p12, "wrong-pass").err(),
            Some(Pkcs12Error::IncorrectPassword)
        );
        let mut entries = parse_pkcs12(&p12, "s3cr3t-pass").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].alias.as_deref(), Some("Modern Test"));
        let sig = entries[0]
            .key
            .sign(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                SigningInput::Message(b"hello wasm pkcs12"),
            )
            .unwrap();
        assert_eq!(sig.value.len(), 256);
    }

    #[test]
    fn unlocks_legacy_3des_and_rc2_40_fnmt_style_pkcs12() {
        ensure_openssl_providers();
        let (pkey, cert) = make_cert_and_key();
        let p12 = Pkcs12::builder()
            .name("FNMT Legacy")
            .pkey(&pkey)
            .cert(&cert)
            .key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
            .cert_algorithm(Nid::PBE_WITHSHA1AND40BITRC2_CBC)
            .mac_md(MessageDigest::sha1())
            .build2("fnmt-1234")
            .unwrap()
            .to_der()
            .unwrap();

        let mut entries = parse_pkcs12(&p12, "fnmt-1234").unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].alias.as_deref(), Some("FNMT Legacy"));
        let sig = entries[0]
            .key
            .sign(
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                SigningInput::Message(b"hello fnmt legacy"),
            )
            .unwrap();
        assert_eq!(sig.value.len(), 256);
    }

    #[test]
    fn high_iteration_pbkdf2_and_legacy_rsa1024_return_unsupported_key_unless_opted_in() {
        ensure_openssl_providers();
        // Verify RFC 6070 PBKDF2-HMAC-SHA1 test vector (4096 iterations) with zero-alloc loop.
        let dk = pbkdf2(HashKind::Sha1, b"password", b"salt", 4096, 20);
        assert_eq!(
            dk.as_slice(),
            &[
                0x4b, 0x00, 0x79, 0x01, 0xb7, 0x65, 0x48, 0x9a, 0xbe, 0xad, 0x49, 0xd9, 0x26, 0xf7,
                0x21, 0xd0, 0x65, 0xa4, 0x29, 0xc1
            ]
        );

        // RSA-1024 PKCS#12 yields UnsupportedKey by default and succeeds via parse_pkcs12_with_legacy.
        let rsa = Rsa::generate(1024).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let sn = BigNum::from_u32(9).unwrap().to_asn1_integer().unwrap();
        b.set_serial_number(&sn).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "Legacy 1024").unwrap();
        let subj = name.build();
        b.set_subject_name(&subj).unwrap();
        b.set_issuer_name(&subj).unwrap();
        b.set_pubkey(&pkey).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap())
            .unwrap();
        b.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = b.build();

        let p12 = Pkcs12::builder()
            .name("Legacy1024")
            .pkey(&pkey)
            .cert(&cert)
            .key_iter(2048)
            .mac_iter(2048)
            .build2("pass")
            .unwrap()
            .to_der()
            .unwrap();

        assert_eq!(
            parse_pkcs12(&p12, "pass").err(),
            Some(Pkcs12Error::UnsupportedKey)
        );
        let entries = parse_pkcs12_with_legacy(&p12, "pass").unwrap();
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn reads_nested_indefinite_length_ber_tlv_without_quadratic_rescan() {
        // SEQUENCE (indefinite) { OCTET STRING (constructed, indefinite) { OCTET STRING "ab", OCTET STRING "cd" EOC } EOC }
        let ber = [
            0x30, 0x80, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x02, b'c', b'd', 0x00, 0x00,
            0x00, 0x00,
        ];
        let (seq, rest) = read_ber_tlv(&ber, 0).unwrap();
        assert!(rest.is_empty());
        assert_eq!(seq.tag, 0x30);
        let children = read_ber_children(seq.value, 1).unwrap();
        assert_eq!(children.len(), 1);
        let flat = flatten_octet_string(&children[0], 1).unwrap();
        assert_eq!(flat.as_ref(), b"abcd");
    }
}
