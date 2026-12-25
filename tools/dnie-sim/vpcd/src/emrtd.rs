//! Synthetic ICAO 9303 eMRTD / Spanish DNIe contactless data groups (`EF.CardAccess`,
//! `EF.COM`, `EF.DG1`, `EF.DG11`, `EF.DG13`, `EF.SOD`).

use crate::pace::build_ef_card_access;
use dnie_sim_core::CardConfig;
use openssl::sha::sha256;

/// Standard ICAO 9303 eMRTD LDS Application Identifier (`A0000002471001`).
pub const EMRTD_AID: &[u8] = &[0xA0, 0x00, 0x00, 0x02, 0x47, 0x10, 0x01];

/// Synthetic eMRTD contactless files generated for a simulated DNIe 3.0 / 4.0 card.
#[derive(Clone, Debug)]
pub struct EmrtdFiles {
    /// `EF.CardAccess` (`FID 01 1C`): readable prior to PACE.
    pub ef_card_access: Vec<u8>,
    /// `EF.COM` (`FID 01 1E`): LDS version + present Data Group tag list.
    pub ef_com: Vec<u8>,
    /// `EF.DG1` (`FID 01 01`): synthetic Spanish TD1 3-line MRZ (`IDESPA...`).
    pub ef_dg1: Vec<u8>,
    /// `EF.DG11` (`FID 01 0B`): synthetic full citizen name & NIF/IDESP.
    pub ef_dg11: Vec<u8>,
    /// `EF.DG13` (`FID 01 0D`): synthetic Spanish DNI optional details.
    pub ef_dg13: Vec<u8>,
    /// `EF.SOD` (`FID 01 1D`): DER `LDSSecurityObject` hash list over DG1/DG11/DG13.
    pub ef_sod: Vec<u8>,
}

impl EmrtdFiles {
    /// Build synthetic contactless eMRTD files derived from `cfg`.
    pub fn from_config(cfg: &CardConfig) -> Self {
        let ef_card_access = build_ef_card_access(cfg.pace_curve);
        let ef_com = build_ef_com();
        let ef_dg1 = build_ef_dg1(cfg);
        let ef_dg11 = build_ef_dg11(cfg);
        let ef_dg13 = build_ef_dg13(cfg);
        let ef_sod = build_ef_sod(&ef_dg1, &ef_dg11, &ef_dg13);
        Self {
            ef_card_access,
            ef_com,
            ef_dg1,
            ef_dg11,
            ef_dg13,
            ef_sod,
        }
    }
}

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

fn build_ef_com() -> Vec<u8> {
    let mut body = Vec::new();
    // 5F 01: LDS version "0107"
    body.extend_from_slice(&tlv(&[0x5F, 0x01], b"0107"));
    // 5F 36: Unicode version "040000"
    body.extend_from_slice(&tlv(&[0x5F, 0x36], b"040000"));
    // 5C: Tag list (DG1=61, DG11=6B, DG13=6D)
    body.extend_from_slice(&tlv(&[0x5C], &[0x61, 0x6B, 0x6D]));
    tlv(&[0x60], &body)
}

fn build_ef_dg1(cfg: &CardConfig) -> Vec<u8> {
    // 90-character ICAO 9303 TD1 synthetic Spanish DNI MRZ
    let nif = cfg
        .citizen
        .serial_number
        .strip_prefix("IDCES-")
        .unwrap_or("99999999R");
    let line1 = format!("IDESPBAA0000000{:<15}", nif)
        .chars()
        .take(30)
        .collect::<String>();
    let line2 = "8001015F3501014ESP<<<<<<<<<<<4".to_owned();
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
    let inner = tlv(&[0x5F, 0x1F], mrz.as_bytes());
    tlv(&[0x61], &inner)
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

fn build_ef_sod(dg1: &[u8], dg11: &[u8], dg13: &[u8]) -> Vec<u8> {
    // Simplified DER LDSSecurityObject wrapped in Application tag 0x77 (EF.SOD)
    let dg_hash_entry = |num: u8, bytes: &[u8]| -> Vec<u8> {
        let h = sha256(bytes);
        let mut entry = Vec::new();
        entry.extend_from_slice(&tlv(&[0x02], &[num]));
        entry.extend_from_slice(&tlv(&[0x04], &h));
        tlv(&[0x30], &entry)
    };
    let mut hashes = Vec::new();
    hashes.extend_from_slice(&dg_hash_entry(1, dg1));
    hashes.extend_from_slice(&dg_hash_entry(11, dg11));
    hashes.extend_from_slice(&dg_hash_entry(13, dg13));

    // SHA-256 AlgorithmIdentifier (2.16.840.1.101.3.4.2.1)
    let sha256_alg = tlv(
        &[0x30],
        &tlv(
            &[0x06],
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
        ),
    );
    let mut lds_body = Vec::new();
    lds_body.extend_from_slice(&tlv(&[0x02], &[0x00])); // version v0
    lds_body.extend_from_slice(&sha256_alg);
    lds_body.extend_from_slice(&tlv(&[0x30], &hashes));
    let lds_obj = tlv(&[0x30], &lds_body);
    tlv(&[0x77], &lds_obj)
}
