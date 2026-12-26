//! Synthetic ICAO Doc 9303 eMRTD / Spanish DNIe 3.0 & 4.0 contactless data groups:
//! - `EF.CardAccess` (`01 1C`): BSI TR-03110 PACE `SecurityInfos`
//! - `EF.COM` (`01 1E`): LDS version `0107` + Data Group tag list
//! - `EF.DG1` (`01 01`): Check-digit-valid 90-character Spanish TD1 MRZ
//! - `EF.DG2` (`01 02`): ISO/IEC 19794-5 facial biometric header + minimal synthetic JPEG
//! - `EF.DG7` (`01 07`): Minimal synthetic displayed signature JPEG
//! - `EF.DG11` (`01 0B`): Citizen full name & NIF/IDCES
//! - `EF.DG13` (`01 0D`): Spanish DNI optional details
//! - `EF.DG15` (`01 0F`): Active Authentication RSA-2048 `SubjectPublicKeyInfo`
//! - `EF.SOD` (`01 1D`): Real RFC 5652 CMS `SignedData` `LDSSecurityObject` (`2.23.136.1.1.1`)
//!   signed by the synthetic Document Signer (`DS DNIE TEST` ← `CSCA ESPANA TEST`)

use crate::pace::build_ef_card_access;
use dnie_sim_core::{CardConfig, VirtualCard};
use openssl::{
    hash::MessageDigest,
    pkey::PKey,
    rsa::Padding,
    sha::{sha1, sha256},
    sign::Verifier,
    x509::X509,
};

/// Standard ICAO 9303 eMRTD LDS Application Identifier (`A0000002471001`).
pub const EMRTD_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];

/// Minimal valid 1x1 baseline JPEG image (used for synthetic `EF.DG2` portrait & `EF.DG7` rubric).
const MINIMAL_SYNTHETIC_JPEG: &[u8] = &[
    0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01,
    0x00, 0x01, 0x00, 0x00, 0xFF, 0xDB, 0x00, 0x43, 0x00, 0x08, 0x06, 0x06, 0x07, 0x06, 0x05, 0x08,
    0x07, 0x07, 0x07, 0x09, 0x09, 0x08, 0x0A, 0x0C, 0x14, 0x0D, 0x0C, 0x0B, 0x0B, 0x0C, 0x19, 0x12,
    0x13, 0x0F, 0x14, 0x1D, 0x1A, 0x1F, 0x1E, 0x1D, 0x1A, 0x1C, 0x1C, 0x20, 0x24, 0x2E, 0x27, 0x20,
    0x22, 0x2C, 0x23, 0x1C, 0x1C, 0x28, 0x37, 0x29, 0x2C, 0x30, 0x31, 0x34, 0x34, 0x34, 0x1F, 0x27,
    0x39, 0x3D, 0x38, 0x32, 0x3C, 0x2E, 0x33, 0x34, 0x32, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
    0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xC4, 0x00, 0x1F, 0x00, 0x00, 0x01, 0x05, 0x01, 0x01,
    0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04,
    0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0xFF, 0xC4, 0x00, 0xB5, 0x10, 0x00, 0x02, 0x01, 0x03,
    0x03, 0x02, 0x04, 0x03, 0x05, 0x05, 0x04, 0x04, 0x00, 0x00, 0x01, 0x7D, 0x01, 0x02, 0x03, 0x00,
    0x04, 0x11, 0x05, 0x12, 0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07, 0x22, 0x71, 0x14, 0x32,
    0x81, 0x91, 0xA1, 0x08, 0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0, 0x24, 0x33, 0x62, 0x72,
    0x82, 0x09, 0x0A, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x34, 0x35,
    0x36, 0x37, 0x38, 0x39, 0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x53, 0x54, 0x55,
    0x56, 0x57, 0x58, 0x59, 0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0x6A, 0x73, 0x74, 0x75,
    0x76, 0x77, 0x78, 0x79, 0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x92, 0x93, 0x94,
    0x95, 0x96, 0x97, 0x98, 0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2,
    0xB3, 0xB4, 0xB5, 0xB6, 0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9,
    0xCA, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6,
    0xE7, 0xE8, 0xE9, 0xEA, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0xFA, 0xFF, 0xDA,
    0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, 0xFB, 0xD5, 0xDB, 0x20, 0xA8, 0xF1, 0xFF, 0xD9,
];

/// Parsed TD1 MRZ fields used for both `EF.DG1` generation and MRZ-based PACE (`pwd_ref = 0x01`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MrzInfo {
    /// 9-character Spanish IDESP support number (`BAA000000`).
    pub doc_number: String,
    /// ICAO 9303 check digit over `doc_number`.
    pub doc_check: char,
    /// Date of birth (`YYMMDD`).
    pub dob: String,
    /// ICAO 9303 check digit over `dob`.
    pub dob_check: char,
    /// Date of expiry (`YYMMDD`).
    pub doe: String,
    /// ICAO 9303 check digit over `doe`.
    pub doe_check: char,
}

impl MrzInfo {
    /// Compute the 20-byte BSI TR-03110 Part 3 §4.4 MRZ password seed:
    /// `SHA-1(doc_number || doc_check || dob || dob_check || doe || doe_check)`.
    pub fn pace_key_seed(&self) -> [u8; 20] {
        let info = format!(
            "{}{}{}{}{}{}",
            self.doc_number, self.doc_check, self.dob, self.dob_check, self.doe, self.doe_check
        );
        sha1(info.as_bytes())
    }
}

/// Compute the ICAO Doc 9303 Part 3 §4.9 mod-10 (`7-3-1` weights) check digit.
pub fn icao_check_digit(input: &str) -> char {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    let sum: u32 = input
        .bytes()
        .enumerate()
        .map(|(i, b)| {
            let val = match b {
                b'0'..=b'9' => (b - b'0') as u32,
                b'A'..=b'Z' => (b - b'A' + 10) as u32,
                b'a'..=b'z' => (b - b'a' + 10) as u32,
                _ => 0,
            };
            val * WEIGHTS[i % 3]
        })
        .sum();
    char::from(b'0' + (sum % 10) as u8)
}

/// Derive deterministic synthetic TD1 MRZ fields from `cfg`.
pub fn td1_mrz_info(_cfg: &CardConfig) -> MrzInfo {
    let doc_number = "BAA000000".to_owned();
    let dob = "800101".to_owned();
    let doe = "350101".to_owned();
    MrzInfo {
        doc_check: icao_check_digit(&doc_number),
        doc_number,
        dob_check: icao_check_digit(&dob),
        dob,
        doe_check: icao_check_digit(&doe),
        doe,
    }
}

/// Synthetic eMRTD contactless files generated for a simulated DNIe 3.0 / 4.0 card.
#[derive(Clone, Debug)]
pub struct EmrtdFiles {
    /// `EF.CardAccess` (`FID 01 1C`): readable prior to PACE.
    pub ef_card_access: Vec<u8>,
    /// `EF.COM` (`FID 01 1E`): LDS version + present Data Group tag list.
    pub ef_com: Vec<u8>,
    /// `EF.DG1` (`FID 01 01`): check-digit-valid Spanish TD1 3-line MRZ.
    pub ef_dg1: Vec<u8>,
    /// `EF.DG2` (`FID 01 02`): ISO 19794-5 facial biometric template + minimal synthetic JPEG.
    pub ef_dg2: Vec<u8>,
    /// `EF.DG7` (`FID 01 07`): minimal synthetic displayed signature image JPEG.
    pub ef_dg7: Vec<u8>,
    /// `EF.DG11` (`FID 01 0B`): synthetic full citizen name & NIF/IDCES.
    pub ef_dg11: Vec<u8>,
    /// `EF.DG13` (`FID 01 0D`): synthetic Spanish DNI optional details.
    pub ef_dg13: Vec<u8>,
    /// `EF.DG15` (`FID 01 0F`): Active Authentication RSA-2048 `SubjectPublicKeyInfo`.
    pub ef_dg15: Vec<u8>,
    /// `EF.SOD` (`FID 01 1D`): CMS `SignedData` `LDSSecurityObject` signed by `DS DNIE TEST`.
    pub ef_sod: Vec<u8>,
}

impl EmrtdFiles {
    /// Build complete ICAO 9303 eMRTD files (including CMS-signed `EF.SOD` and `EF.DG15`)
    /// from `card`.
    pub fn from_card(card: &VirtualCard) -> Option<Self> {
        let cfg = card.config();
        let ef_card_access = build_ef_card_access(cfg.pace_curve);
        let ef_com = build_ef_com();
        let ef_dg1 = build_ef_dg1(&cfg);
        let ef_dg2 = build_ef_dg2();
        let ef_dg7 = build_ef_dg7();
        let ef_dg11 = build_ef_dg11(&cfg);
        let ef_dg13 = build_ef_dg13(&cfg);
        let aa_spki = card.aa_spki_der().ok()?;
        let ef_dg15 = tlv(&[0x6F], &aa_spki);
        let ef_sod = build_cms_ef_sod(
            card,
            &[
                (1, &ef_dg1),
                (2, &ef_dg2),
                (7, &ef_dg7),
                (11, &ef_dg11),
                (13, &ef_dg13),
                (15, &ef_dg15),
            ],
        )?;
        Some(Self {
            ef_card_access,
            ef_com,
            ef_dg1,
            ef_dg2,
            ef_dg7,
            ef_dg11,
            ef_dg13,
            ef_dg15,
            ef_sod,
        })
    }
}

/// Extract the inner CMS `ContentInfo` DER bytes from an `EF.SOD` (`0x77` tag wrapper).
pub fn unwrap_ef_sod_cms(ef_sod: &[u8]) -> Result<&[u8], &'static str> {
    if ef_sod.first() != Some(&0x77) {
        return Err("EF.SOD missing outer Application tag 0x77");
    }
    let (val, rest) = read_tlv_value(&ef_sod[1..])?;
    if !rest.is_empty() {
        return Err("EF.SOD has trailing bytes");
    }
    Ok(val)
}

/// Verify ICAO Doc 9303 Passive Authentication offline:
/// 1. Unwrap `EF.SOD` CMS `SignedData`, verify Document Signer cert against `csca_der`.
/// 2. Verify CMS `SignerInfo` signature over `signedAttrs` and `messageDigest` over `LDSSecurityObject`.
/// 3. Verify every supplied `(dg_number, dg_bytes)` matches its SHA-256 hash in `LDSSecurityObject`.
pub fn verify_passive_auth(
    ef_sod: &[u8],
    csca_der: &[u8],
    data_groups: &[(u8, &[u8])],
) -> Result<(), String> {
    let cms_der = unwrap_ef_sod_cms(ef_sod)?;
    // Parse ContentInfo ::= SEQUENCE { contentType OID, [0] EXPLICIT SignedData }
    let (ci_body, _) = expect_tag(cms_der, 0x30)?;
    let (_oid_val, rest) = expect_tag(ci_body, 0x06)?;
    let (sd_wrap, _) = expect_tag(rest, 0xA0)?;
    let (sd_body, _) = expect_tag(sd_wrap, 0x30)?;

    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, [0] certs, signerInfos }
    let (_ver, r) = expect_tag(sd_body, 0x02)?;
    let (_dig_algs, r) = expect_tag(r, 0x31)?;
    let (encap_body, r) = expect_tag(r, 0x30)?;
    let (certs_body, r) = expect_tag(r, 0xA0)?;
    let (signer_infos_body, _) = expect_tag(r, 0x31)?;

    // Extract LDSSecurityObject bytes from encapContentInfo
    let (_ec_oid, ec_r) = expect_tag(encap_body, 0x06)?;
    let (ec_wrap, _) = expect_tag(ec_r, 0xA0)?;
    let (lds_bytes, _) = expect_tag(ec_wrap, 0x04)?;

    // Verify DS cert against CSCA
    let csca = X509::from_der(csca_der).map_err(|e| format!("invalid CSCA: {e}"))?;
    let csca_pub = csca
        .public_key()
        .map_err(|e| format!("invalid CSCA key: {e}"))?;
    let ds = X509::from_der(certs_body).map_err(|e| format!("invalid DS cert: {e}"))?;
    if !ds
        .verify(&csca_pub)
        .map_err(|e| format!("DS verify error: {e}"))?
    {
        return Err("Document Signer certificate is not signed by CSCA".to_owned());
    }
    let ds_pub = ds
        .public_key()
        .map_err(|e| format!("invalid DS pubkey: {e}"))?;

    // Parse SignerInfo and verify signature over DER SET(signedAttrs)
    let (si_body, _) = expect_tag(signer_infos_body, 0x30)?;
    let (_si_ver, r) = expect_tag(si_body, 0x02)?;
    let (_sid, r) = expect_tag(r, 0x30)?;
    let (_dig_alg, r) = expect_tag(r, 0x30)?;
    let (signed_attrs_inner, r) = expect_tag(r, 0xA0)?;
    let (_sig_alg, r) = expect_tag(r, 0x30)?;
    let (sig_bytes, _) = expect_tag(r, 0x04)?;

    // Verify messageDigest inside signedAttrs matches SHA-256(lds_bytes)
    let expected_lds_hash = sha256(lds_bytes);
    if !signed_attrs_inner
        .windows(32)
        .any(|w| w == expected_lds_hash)
    {
        return Err("EF.SOD signedAttrs messageDigest does not match LDSSecurityObject".to_owned());
    }

    let signed_attrs_set = tlv(&[0x31], signed_attrs_inner);
    let mut verifier =
        Verifier::new(MessageDigest::sha256(), &ds_pub).map_err(|e| format!("verifier: {e}"))?;
    verifier
        .update(&signed_attrs_set)
        .map_err(|e| format!("update: {e}"))?;
    if !verifier
        .verify(sig_bytes)
        .map_err(|e| format!("verify: {e}"))?
    {
        return Err("EF.SOD CMS SignerInfo signature verification failed".to_owned());
    }

    // Verify every requested DG hash appears in LDSSecurityObject
    for &(dg_num, dg_bytes) in data_groups {
        let digest = sha256(dg_bytes);
        let mut expected_entry = Vec::new();
        expected_entry.extend_from_slice(&tlv(&[0x02], &[dg_num]));
        expected_entry.extend_from_slice(&tlv(&[0x04], &digest));
        let expected_seq = tlv(&[0x30], &expected_entry);
        if !lds_bytes
            .windows(expected_seq.len())
            .any(|w| w == expected_seq.as_slice())
        {
            return Err(format!(
                "DG{dg_num} SHA-256 hash missing or mismatched in LDSSecurityObject"
            ));
        }
    }
    Ok(())
}

/// Verify ICAO Doc 9303 Part 11 Active Authentication (`INTERNAL AUTHENTICATE` `00 88`)
/// signature against `EF.DG15` (`0x6F` wrapper around `SubjectPublicKeyInfo`) and `challenge`.
pub fn verify_active_auth(
    ef_dg15: &[u8],
    challenge: &[u8; 8],
    signature: &[u8],
) -> Result<(), String> {
    let (spki_der, _) = expect_tag(ef_dg15, 0x6F)?;
    let pkey =
        PKey::public_key_from_der(spki_der).map_err(|e| format!("invalid DG15 SPKI: {e}"))?;
    let rsa = pkey.rsa().map_err(|e| format!("expected RSA DG15: {e}"))?;
    let k = rsa.size() as usize;
    if signature.len() != k {
        return Err("AA signature length mismatch".to_owned());
    }
    let mut recovered = vec![0u8; k];
    let n = rsa
        .public_decrypt(signature, &mut recovered, Padding::NONE)
        .map_err(|e| format!("RSA public op failed: {e}"))?;
    recovered.truncate(n);
    if recovered.len() != k
        || recovered[0] != 0x6A
        || recovered[k - 2] != 0x34
        || recovered[k - 1] != 0xCC
    {
        return Err("AA recovered block fails ISO/IEC 9796-2 SHA-256 header/trailer".to_owned());
    }
    let m1 = &recovered[1..k - 34];
    let embedded_hash = &recovered[k - 34..k - 2];
    let mut hash_input = Vec::with_capacity(m1.len() + challenge.len());
    hash_input.extend_from_slice(m1);
    hash_input.extend_from_slice(challenge);
    let expected = sha256(&hash_input);
    if !openssl::memcmp::eq(embedded_hash, &expected) {
        return Err("AA recovered SHA-256 digest mismatch".to_owned());
    }
    Ok(())
}

// --- Builders ---

fn tlv(tag: &[u8], val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(tag.len() + val.len() + 4);
    out.extend_from_slice(tag);
    if val.len() < 0x80 {
        out.push(val.len() as u8);
    } else if val.len() <= 0xFF {
        out.push(0x81);
        out.push(val.len() as u8);
    } else {
        out.push(0x82);
        out.push((val.len() >> 8) as u8);
        out.push((val.len() & 0xFF) as u8);
    }
    out.extend_from_slice(val);
    out
}

fn read_tlv_value(bytes: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    let (&first, rest) = bytes.split_first().ok_or("truncated TLV length")?;
    let (len, tail) = if first < 0x80 {
        (first as usize, rest)
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 2 || rest.len() < count {
            return Err("invalid DER length");
        }
        let mut l = 0usize;
        for &b in &rest[..count] {
            l = (l << 8) | (b as usize);
        }
        (l, &rest[count..])
    };
    if tail.len() < len {
        return Err("truncated TLV value");
    }
    Ok((&tail[..len], &tail[len..]))
}

fn expect_tag(bytes: &[u8], tag: u8) -> Result<(&[u8], &[u8]), String> {
    let (&t, rest) = bytes.split_first().ok_or("unexpected EOF")?;
    if t != tag {
        return Err(format!("expected tag 0x{tag:02X}, got 0x{t:02X}"));
    }
    read_tlv_value(rest).map_err(|e| e.to_owned())
}

fn build_ef_com() -> Vec<u8> {
    let mut body = Vec::new();
    // 5F 01: LDS version "0107"
    body.extend_from_slice(&tlv(&[0x5F, 0x01], b"0107"));
    // 5F 36: Unicode version "040000"
    body.extend_from_slice(&tlv(&[0x5F, 0x36], b"040000"));
    // 5C: Tag list (DG1=61, DG2=75, DG7=67, DG11=6B, DG13=6D, DG15=6F)
    body.extend_from_slice(&tlv(&[0x5C], &[0x61, 0x75, 0x67, 0x6B, 0x6D, 0x6F]));
    tlv(&[0x60], &body)
}

fn build_ef_dg1(cfg: &CardConfig) -> Vec<u8> {
    let mrz_info = td1_mrz_info(cfg);
    let nif = cfg
        .citizen
        .serial_number
        .strip_prefix("IDCES-")
        .unwrap_or("99999999R");
    let opt1 = format!("{:<15}", nif).replace(' ', "<");
    let opt1_15: String = opt1.chars().take(15).collect();
    // Line 1 (30 chars): IDESP + doc_number(9) + doc_check(1) + opt1(15)
    let line1 = format!(
        "IDESP{}{}{}",
        mrz_info.doc_number, mrz_info.doc_check, opt1_15
    );
    // Line 2 (30 chars): dob(6) + dob_check(1) + sex(1) + doe(6) + doe_check(1) + nat(3) + opt2(11) + comp_check(1)
    let opt2 = "<<<<<<<<<<<";
    let composite_input = format!(
        "{}{}{}{}{}{}{}{}",
        mrz_info.doc_number,
        mrz_info.doc_check,
        opt1_15,
        mrz_info.dob,
        mrz_info.dob_check,
        mrz_info.doe,
        mrz_info.doe_check,
        opt2
    );
    let comp_check = icao_check_digit(&composite_input);
    let line2 = format!(
        "{}{}F{}{}ESP{}{}",
        mrz_info.dob, mrz_info.dob_check, mrz_info.doe, mrz_info.doe_check, opt2, comp_check
    );
    // Line 3 (30 chars): SURNAME<<GIVENNAME padded with '<'
    let name_mrz = format!(
        "{}<<{}",
        cfg.citizen.surname.replace(' ', "<"),
        cfg.citizen.given_name.replace(' ', "<")
    );
    let line3: String = format!("{name_mrz:<30}")
        .replace(' ', "<")
        .chars()
        .take(30)
        .collect();
    let mrz = format!("{line1}{line2}{line3}");
    debug_assert_eq!(mrz.len(), 90);
    tlv(&[0x61], &tlv(&[0x5F, 0x1F], mrz.as_bytes()))
}

fn build_ef_dg2() -> Vec<u8> {
    // ISO/IEC 19794-5 Facial Record Header (14 bytes) + Facial Info (20 bytes) + Image Info (12 bytes) + JPEG
    let total_len = (14 + 20 + 12 + MINIMAL_SYNTHETIC_JPEG.len()) as u32;
    let face_block_len = (20 + 12 + MINIMAL_SYNTHETIC_JPEG.len()) as u32;
    let mut bdb = Vec::with_capacity(total_len as usize);
    // Facial record header: "FAC\0", "010\0", total_len(4), num_faces(2)
    bdb.extend_from_slice(b"FAC\x00010\x00");
    bdb.extend_from_slice(&total_len.to_be_bytes());
    bdb.extend_from_slice(&1u16.to_be_bytes());
    // Facial information block (20 bytes)
    bdb.extend_from_slice(&face_block_len.to_be_bytes());
    bdb.extend_from_slice(&[0u8; 16]);
    // Image information block (12 bytes): type=1 (full frontal), JPEG=0, 1x1 px, color=1
    bdb.extend_from_slice(&[
        0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    bdb.extend_from_slice(MINIMAL_SYNTHETIC_JPEG);

    // Biometric Header Template (Tag A1): ICAO facial photo
    let mut bht = Vec::new();
    bht.extend_from_slice(&tlv(&[0x81], &[0x02])); // Biometric type: facial
    bht.extend_from_slice(&tlv(&[0x87], &[0x01, 0x01])); // Format owner: ICAO
    bht.extend_from_slice(&tlv(&[0x88], &[0x00, 0x08])); // Format type: ISO 19794-5

    let mut bit = Vec::new();
    bit.extend_from_slice(&tlv(&[0xA1], &bht));
    bit.extend_from_slice(&tlv(&[0x5F, 0x2E], &bdb));

    let mut bigt = Vec::new();
    bigt.extend_from_slice(&tlv(&[0x02], &[0x01])); // 1 biometric instance
    bigt.extend_from_slice(&tlv(&[0x7F, 0x60], &bit));
    tlv(&[0x75], &tlv(&[0x7F, 0x61], &bigt))
}

fn build_ef_dg7() -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(&[0x02], &[0x01])); // 1 displayed signature
    body.extend_from_slice(&tlv(&[0x5F, 0x43], MINIMAL_SYNTHETIC_JPEG));
    tlv(&[0x67], &body)
}

fn build_ef_dg11(cfg: &CardConfig) -> Vec<u8> {
    let full_name = format!("{}<<{}", cfg.citizen.surname, cfg.citizen.given_name);
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(&[0x5C], &[0x5F, 0x0E, 0x5F, 0x10]));
    body.extend_from_slice(&tlv(&[0x5F, 0x0E], full_name.as_bytes()));
    body.extend_from_slice(&tlv(&[0x5F, 0x10], cfg.citizen.serial_number.as_bytes()));
    tlv(&[0x6B], &body)
}

fn build_ef_dg13(cfg: &CardConfig) -> Vec<u8> {
    let text = format!(
        "NIF={};COUNTRY={};SERIAL={};TEST=1",
        cfg.citizen.serial_number, cfg.citizen.country, cfg.serial
    );
    tlv(&[0x6D], &tlv(&[0x5F, 0x55], text.as_bytes()))
}

fn build_cms_ef_sod(card: &VirtualCard, data_groups: &[(u8, &[u8])]) -> Option<Vec<u8>> {
    // 1. Build DER LDSSecurityObject (ICAO Doc 9303 Part 10)
    let mut hashes = Vec::new();
    for &(num, bytes) in data_groups {
        let h = sha256(bytes);
        let mut entry = Vec::new();
        entry.extend_from_slice(&tlv(&[0x02], &[num]));
        entry.extend_from_slice(&tlv(&[0x04], &h));
        hashes.extend_from_slice(&tlv(&[0x30], &entry));
    }
    let sha256_alg = alg_id_sha256();
    let mut lds_body = Vec::new();
    lds_body.extend_from_slice(&tlv(&[0x02], &[0x00])); // version v0
    lds_body.extend_from_slice(&sha256_alg);
    lds_body.extend_from_slice(&tlv(&[0x30], &hashes));
    let lds_der = tlv(&[0x30], &lds_body);

    // 2. Extract IssuerAndSerialNumber from Document Signer cert DER
    let ds_der = card.ds_cert_der();
    let (issuer_tlv, serial_tlv) = extract_cert_issuer_and_serial(&ds_der)?;
    let mut sid_body = Vec::new();
    sid_body.extend_from_slice(issuer_tlv);
    sid_body.extend_from_slice(serial_tlv);
    let sid = tlv(&[0x30], &sid_body);

    // 3. Build canonical DER-sorted signedAttrs: contentType(2.23.136.1.1.1) + messageDigest(SHA-256(lds_der))
    let lds_oid = tlv(&[0x06], &[0x67, 0x81, 0x08, 0x01, 0x01, 0x01]); // 2.23.136.1.1.1
    let attr_ct = {
        let mut b = tlv(
            &[0x06],
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03],
        );
        b.extend_from_slice(&tlv(&[0x31], &lds_oid));
        tlv(&[0x30], &b)
    };
    let lds_hash = sha256(&lds_der);
    let attr_md = {
        let mut b = tlv(
            &[0x06],
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04],
        );
        b.extend_from_slice(&tlv(&[0x31], &tlv(&[0x04], &lds_hash)));
        tlv(&[0x30], &b)
    };
    let mut attrs = [attr_ct, attr_md];
    attrs.sort();
    let mut attrs_concat = Vec::new();
    for a in &attrs {
        attrs_concat.extend_from_slice(a);
    }
    let signed_attrs_for_sig = tlv(&[0x31], &attrs_concat);
    let signature = card.sign_ds_pkcs1_sha256(&signed_attrs_for_sig).ok()?;

    // 4. Assemble SignerInfo (version = 1)
    let rsa_enc_alg = {
        let mut b = tlv(
            &[0x06],
            &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01],
        );
        b.extend_from_slice(&[0x05, 0x00]);
        tlv(&[0x30], &b)
    };
    let mut si_body = Vec::new();
    si_body.extend_from_slice(&tlv(&[0x02], &[0x01])); // version 1
    si_body.extend_from_slice(&sid);
    si_body.extend_from_slice(&sha256_alg);
    si_body.extend_from_slice(&tlv(&[0xA0], &attrs_concat));
    si_body.extend_from_slice(&rsa_enc_alg);
    si_body.extend_from_slice(&tlv(&[0x04], &signature));
    let signer_info = tlv(&[0x30], &si_body);

    // 5. Assemble SignedData (version = 3) wrapped in ContentInfo(id-signedData) and tag 0x77
    let mut eci_body = Vec::new();
    eci_body.extend_from_slice(&lds_oid);
    eci_body.extend_from_slice(&tlv(&[0xA0], &tlv(&[0x04], &lds_der)));
    let encap_content_info = tlv(&[0x30], &eci_body);

    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&tlv(&[0x02], &[0x03])); // version 3
    sd_body.extend_from_slice(&tlv(&[0x31], &sha256_alg));
    sd_body.extend_from_slice(&encap_content_info);
    sd_body.extend_from_slice(&tlv(&[0xA0], &ds_der));
    sd_body.extend_from_slice(&tlv(&[0x31], &signer_info));
    let signed_data = tlv(&[0x30], &sd_body);

    let mut ci_body = Vec::new();
    ci_body.extend_from_slice(&tlv(
        &[0x06],
        &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02],
    )); // id-signedData
    ci_body.extend_from_slice(&tlv(&[0xA0], &signed_data));
    let content_info = tlv(&[0x30], &ci_body);

    Some(tlv(&[0x77], &content_info))
}

fn alg_id_sha256() -> Vec<u8> {
    let mut b = tlv(
        &[0x06],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
    );
    b.extend_from_slice(&[0x05, 0x00]);
    tlv(&[0x30], &b)
}

fn extract_cert_issuer_and_serial(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (cert_body, _) = expect_tag(cert_der, 0x30).ok()?;
    let (tbs_body, _) = expect_tag(cert_body, 0x30).ok()?;
    // Skip optional [0] version
    let r = if tbs_body.first() == Some(&0xA0) {
        let (_, tail) = read_tlv_value(&tbs_body[1..]).ok()?;
        tail
    } else {
        tbs_body
    };
    // serialNumber INTEGER (keep full TLV slice)
    let serial_len = full_tlv_len(r)?;
    let serial_tlv = &r[..serial_len];
    let r = &r[serial_len..];
    // signature AlgorithmIdentifier (skip)
    let sig_len = full_tlv_len(r)?;
    let r = &r[sig_len..];
    // issuer Name SEQUENCE (keep full TLV slice)
    let issuer_len = full_tlv_len(r)?;
    let issuer_tlv = &r[..issuer_len];
    Some((issuer_tlv, serial_tlv))
}

fn full_tlv_len(bytes: &[u8]) -> Option<usize> {
    if bytes.len() < 2 {
        return None;
    }
    let (_val, rest) = read_tlv_value(&bytes[1..]).ok()?;
    Some(bytes.len() - rest.len())
}
