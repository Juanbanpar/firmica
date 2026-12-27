//! Pure-Rust BSI TR-03110 / ICAO Doc 9303 Part 11 **PACE-ECDH-GM-AES-CBC-CMAC**
//! (128 / 192 / 256-bit) client and ISO/IEC 7816-4 AES-CBC + AES-CMAC Secure Messaging
//! (`CLA = 0x0C`) for contactless Spanish DNIe 3.0 / 4.0 over PC/SC NFC, Android `IsoDep`,
//! and iOS `CoreNFC`.
//!
//! Supports `brainpoolP256r1` (ID 13), `secp256r1` (ID 12), `brainpoolP384r1` (ID 16),
//! and `secp384r1` (ID 15), with both 6-digit `CAN` (`0x02`) and `MRZ` (`0x01`) password
//! derivation. Uses only pure-Rust cryptography (`bp256`, `bp384`, `p256`, `p384`, `aes`,
//! `cbc`, `sha1_11`, `sha2_11`, `getrandom`, `subtle`) with zero C/OpenSSL dependencies.

use crate::{
    transport::{encode_apdu, transmit_apdu, transmit_single, ApduResponse, ApduTransport},
    DnieError,
};
use aes::{
    cipher::{
        block_padding::NoPadding, BlockCipherEncrypt, BlockModeDecrypt, BlockModeEncrypt, KeyInit,
        KeyIvInit,
    },
    Aes128, Aes192, Aes256,
};
use elliptic_curve::{
    ff::Field,
    ops::Reduce,
    sec1::{FromSec1Point, Sec1Point, ToSec1Point},
};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use sha1_11::{Digest as _, Sha1};
use sha2_11::Sha256;
use subtle::ConstantTimeEq;

type Aes128CbcEnc = cbc::Encryptor<Aes128>;
type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes192CbcEnc = cbc::Encryptor<Aes192>;
type Aes192CbcDec = cbc::Decryptor<Aes192>;
type Aes256CbcEnc = cbc::Encryptor<Aes256>;
type Aes256CbcDec = cbc::Decryptor<Aes256>;

/// DER OID value bytes for `id-PACE-ECDH-GM-AES-CBC-CMAC-128` (`0.4.0.127.0.7.2.2.4.2.2`).
const OID_PACE_ECDH_GM_AES_CBC_CMAC_128: &[u8] =
    &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02];
/// DER OID value bytes for `id-PACE-ECDH-GM-AES-CBC-CMAC-192` (`0.4.0.127.0.7.2.2.4.2.3`).
const OID_PACE_ECDH_GM_AES_CBC_CMAC_192: &[u8] =
    &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x03];
/// DER OID value bytes for `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (`0.4.0.127.0.7.2.2.4.2.4`).
const OID_PACE_ECDH_GM_AES_CBC_CMAC_256: &[u8] =
    &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x04];

const PACE_PWD_REF_MRZ: u8 = 0x01;
const PACE_PWD_REF_CAN: u8 = 0x02;

/// Symmetric cipher and MAC suite negotiated in `EF.CardAccess` for PACE-ECDH-GM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaceCipher {
    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-128` (`0.4.0.127.0.7.2.2.4.2.2`, SHA-1 KDF, 16-byte keys).
    Aes128,
    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-192` (`0.4.0.127.0.7.2.2.4.2.3`, SHA-256 KDF, 24-byte keys).
    Aes192,
    /// `id-PACE-ECDH-GM-AES-CBC-CMAC-256` (`0.4.0.127.0.7.2.2.4.2.4`, SHA-256 KDF, 32-byte keys).
    Aes256,
}

impl PaceCipher {
    /// DER OID value bytes for this PACE-ECDH-GM cipher suite.
    pub const fn oid_bytes(self) -> &'static [u8] {
        match self {
            Self::Aes128 => OID_PACE_ECDH_GM_AES_CBC_CMAC_128,
            Self::Aes192 => OID_PACE_ECDH_GM_AES_CBC_CMAC_192,
            Self::Aes256 => OID_PACE_ECDH_GM_AES_CBC_CMAC_256,
        }
    }

    /// AES key length in bytes (`16`, `24`, or `32`).
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 => 24,
            Self::Aes256 => 32,
        }
    }

    fn from_oid_bytes(oid: &[u8]) -> Option<Self> {
        if oid == OID_PACE_ECDH_GM_AES_CBC_CMAC_128 {
            Some(Self::Aes128)
        } else if oid == OID_PACE_ECDH_GM_AES_CBC_CMAC_192 {
            Some(Self::Aes192)
        } else if oid == OID_PACE_ECDH_GM_AES_CBC_CMAC_256 {
            Some(Self::Aes256)
        } else {
            None
        }
    }

    const fn strength_rank(self) -> u8 {
        match self {
            Self::Aes128 => 1,
            Self::Aes192 => 2,
            Self::Aes256 => 3,
        }
    }
}

/// Standardized BSI TR-03110 PACE domain parameter curve detected in `EF.CardAccess`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PaceCurve {
    /// BSI TR-03110 parameter ID `13` (`brainpoolP256r1`, Spanish DNIe 3.0 / 4.0).
    BrainpoolP256r1,
    /// BSI TR-03110 parameter ID `12` (`secp256r1` / NIST P-256).
    NistP256,
    /// BSI TR-03110 parameter ID `15` (`secp384r1` / NIST P-384).
    NistP384,
    /// BSI TR-03110 parameter ID `16` (`brainpoolP384r1`, DNIe 4.0 / high-security eID).
    BrainpoolP384r1,
}

impl PaceCurve {
    /// BSI TR-03110 standardized domain parameter identifier.
    pub const fn parameter_id(self) -> u8 {
        match self {
            Self::NistP256 => 12,
            Self::BrainpoolP256r1 => 13,
            Self::NistP384 => 15,
            Self::BrainpoolP384r1 => 16,
        }
    }

    /// Parse a standardized BSI TR-03110 domain parameter ID.
    pub const fn from_parameter_id(id: u8) -> Option<Self> {
        match id {
            12 => Some(Self::NistP256),
            13 => Some(Self::BrainpoolP256r1),
            15 => Some(Self::NistP384),
            16 => Some(Self::BrainpoolP384r1),
            _ => None,
        }
    }

    const fn strength_rank(self) -> u8 {
        match self {
            Self::NistP256 | Self::BrainpoolP256r1 => 1,
            Self::NistP384 | Self::BrainpoolP384r1 => 2,
        }
    }
}

/// Complete PACE-ECDH-GM protocol parameters parsed from one `PACEInfo` entry in `EF.CardAccess`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PaceInfo {
    /// Symmetric AES-CBC / AES-CMAC key size and KDF family.
    pub cipher: PaceCipher,
    /// Standardized elliptic-curve domain parameter set.
    pub curve: PaceCurve,
}

/// Password credential for BSI TR-03110 / ICAO Doc 9303 PACE (`MSE:Set AT` Tag `0x83`).
///
/// Deliberately omits `Debug` to prevent accidental logging of CAN or MRZ key material.
pub enum PacePassword {
    /// 6-digit Card Access Number (`passwordRef = 0x02`).
    Can(SecretString),
    /// Machine Readable Zone key seed (`passwordRef = 0x01`), 20-byte `SHA-1(MRZ_information)`.
    Mrz(SecretBox<[u8; 20]>),
}

impl PacePassword {
    /// Construct a CAN-based PACE password (`0x02`).
    pub fn can(can: impl Into<SecretString>) -> Self {
        Self::Can(can.into())
    }

    /// Construct an MRZ-based PACE password (`0x01`) from document number, date of birth
    /// (`YYMMDD`), and date of expiry (`YYMMDD`) per ICAO Doc 9303 Part 11 §4.4.1.
    pub fn from_mrz(
        document_number: &str,
        date_of_birth: &str,
        date_of_expiry: &str,
    ) -> Result<Self, DnieError> {
        let seed = derive_mrz_key_seed(document_number, date_of_birth, date_of_expiry)?;
        Ok(Self::Mrz(SecretBox::new(Box::new(seed))))
    }

    /// Parse a TD1 (3-line × 30-char, e.g. Spanish DNIe 3.0 / 4.0) MRZ lines 1 and 2,
    /// validating check digits and deriving the 20-byte PACE MRZ key seed (`0x01`).
    pub fn from_td1_mrz_lines(line1: &str, line2: &str) -> Result<Self, DnieError> {
        let l1 = line1.trim().as_bytes();
        let l2 = line2.trim().as_bytes();
        if l1.len() != 30 || l2.len() != 30 {
            return Err(DnieError::TokenCanIncorrect);
        }
        // TD1 line 1: [5..14] = 9-char document number, [14] = check digit (or '<' if extended in [15..30]).
        let (doc_no, expected_doc_cd) = if l1[14] == b'<' {
            let ext = std::str::from_utf8(&l1[15..30]).map_err(|_| DnieError::TokenCanIncorrect)?;
            let trimmed = ext.trim_end_matches('<');
            if trimmed.len() < 2 {
                return Err(DnieError::TokenCanIncorrect);
            }
            let (extra_chars, cd_char) = trimmed.split_at(trimmed.len() - 1);
            let mut full_doc = String::with_capacity(9 + extra_chars.len());
            full_doc.push_str(
                std::str::from_utf8(&l1[5..14]).map_err(|_| DnieError::TokenCanIncorrect)?,
            );
            full_doc.push_str(extra_chars);
            let cd = cd_char
                .as_bytes()
                .first()
                .copied()
                .and_then(|b| (b.is_ascii_digit()).then_some(b - b'0'))
                .ok_or(DnieError::TokenCanIncorrect)?;
            (full_doc, cd)
        } else {
            let doc = std::str::from_utf8(&l1[5..14])
                .map_err(|_| DnieError::TokenCanIncorrect)?
                .to_owned();
            let cd = if l1[14].is_ascii_digit() {
                l1[14] - b'0'
            } else {
                return Err(DnieError::TokenCanIncorrect);
            };
            (doc, cd)
        };
        let dob = std::str::from_utf8(&l2[0..6]).map_err(|_| DnieError::TokenCanIncorrect)?;
        let expected_dob_cd = if l2[6].is_ascii_digit() {
            l2[6] - b'0'
        } else {
            return Err(DnieError::TokenCanIncorrect);
        };
        let doe = std::str::from_utf8(&l2[8..14]).map_err(|_| DnieError::TokenCanIncorrect)?;
        let expected_doe_cd = if l2[14].is_ascii_digit() {
            l2[14] - b'0'
        } else {
            return Err(DnieError::TokenCanIncorrect);
        };
        if icao_check_digit(&doc_no)? != expected_doc_cd
            || icao_check_digit(dob)? != expected_dob_cd
            || icao_check_digit(doe)? != expected_doe_cd
        {
            return Err(DnieError::TokenCanIncorrect);
        }
        Self::from_mrz(&doc_no, dob, doe)
    }

    const fn password_ref(&self) -> u8 {
        match self {
            Self::Can(_) => PACE_PWD_REF_CAN,
            Self::Mrz(_) => PACE_PWD_REF_MRZ,
        }
    }

    fn secret_bytes(&self) -> &[u8] {
        match self {
            Self::Can(s) => s.expose_secret().as_bytes(),
            Self::Mrz(seed) => seed.expose_secret().as_slice(),
        }
    }
}

/// Compute the ICAO Doc 9303 Part 3 check digit (`0..=9`, weights `7, 3, 1`) over an MRZ field.
///
/// Accepts ASCII uppercase letters (`A-Z` -> `10..=35`), digits (`0-9` -> `0..=9`),
/// and filler `<` (`0`). Rejects invalid characters.
pub fn icao_check_digit(field: &str) -> Result<u8, DnieError> {
    const WEIGHTS: [u32; 3] = [7, 3, 1];
    let mut sum: u32 = 0;
    for (idx, b) in field.bytes().enumerate() {
        let val: u32 = match b {
            b'0'..=b'9' => u32::from(b - b'0'),
            b'A'..=b'Z' => u32::from(b - b'A' + 10),
            b'<' => 0,
            _ => return Err(DnieError::TokenCanIncorrect),
        };
        sum += val * WEIGHTS[idx % 3];
    }
    Ok((sum % 10) as u8)
}

/// Derive the 20-byte ICAO Doc 9303 Part 11 §4.4.1 MRZ key seed (`pi = SHA-1(MRZ_information)`).
///
/// `document_number` is uppercased and right-padded with `<` to at least 9 characters if shorter.
/// `date_of_birth` and `date_of_expiry` must each be 6 ASCII digits (`YYMMDD`).
pub fn derive_mrz_key_seed(
    document_number: &str,
    date_of_birth: &str,
    date_of_expiry: &str,
) -> Result<[u8; 20], DnieError> {
    let mut doc = document_number.trim().to_ascii_uppercase();
    if doc.is_empty() || doc.len() > 30 {
        return Err(DnieError::TokenCanIncorrect);
    }
    while doc.len() < 9 {
        doc.push('<');
    }
    let dob = date_of_birth.trim();
    let doe = date_of_expiry.trim();
    if dob.len() != 6
        || doe.len() != 6
        || !dob.bytes().all(|b| b.is_ascii_digit())
        || !doe.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(DnieError::TokenCanIncorrect);
    }
    let doc_cd = icao_check_digit(&doc)?;
    let dob_cd = icao_check_digit(dob)?;
    let doe_cd = icao_check_digit(doe)?;

    let mut mrz_info = String::with_capacity(doc.len() + 1 + 7 + 7);
    mrz_info.push_str(&doc);
    mrz_info.push(char::from(b'0' + doc_cd));
    mrz_info.push_str(dob);
    mrz_info.push(char::from(b'0' + dob_cd));
    mrz_info.push_str(doe);
    mrz_info.push(char::from(b'0' + doe_cd));

    let digest = Sha1::digest(mrz_info.as_bytes());
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Probe `EF.CardAccess` (`FID 01 1C`) pre-PACE and detect if the card advertises a
/// supported PACE-ECDH-GM suite, returning the selected curve.
pub fn probe_card_access(transport: &mut dyn ApduTransport) -> Option<PaceCurve> {
    probe_card_access_info(transport).map(|info| info.curve)
}

/// Probe `EF.CardAccess` (`FID 01 1C`) pre-PACE and return the preferred supported
/// PACE-ECDH-GM cipher and domain parameter curve.
pub fn probe_card_access_info(transport: &mut dyn ApduTransport) -> Option<PaceInfo> {
    // Reset current DF to MF (3F 00) first so a prior session that left the card
    // inside DF 5015 still resolves 3F00/011C cleanly.
    let _ = transmit_apdu(transport, &[0x00, 0xA4, 0x00, 0x0C, 0x02, 0x3F, 0x00]);
    let sel = transmit_apdu(transport, &[0x00, 0xA4, 0x02, 0x0C, 0x02, 0x01, 0x1C]).ok()?;
    if !sel.is_ok() {
        let sel_path =
            transmit_apdu(transport, &[0x00, 0xA4, 0x08, 0x0C, 0x02, 0x01, 0x1C]).ok()?;
        if !sel_path.is_ok() {
            return None;
        }
    }
    let read = transmit_apdu(transport, &[0x00, 0xB0, 0x00, 0x00, 0x00]).ok()?;
    if !read.is_ok() || read.data.is_empty() {
        return None;
    }
    parse_ef_card_access_info(&read.data)
}

/// Parse all supported `PACEInfo` entries from `EF.CardAccess` DER `SecurityInfos`.
pub fn parse_ef_card_access_all(der: &[u8]) -> Vec<PaceInfo> {
    let mut out = Vec::new();
    let Ok(outer) = parse_ber_tlvs(der) else {
        return out;
    };
    let Some((_, set_body, _)) = outer.into_iter().find(|(tag, _, _)| *tag == 0x31) else {
        return out;
    };
    let Ok(entries) = parse_ber_tlvs(set_body) else {
        return out;
    };
    for (tag, seq_body, _) in entries {
        if tag != 0x30 {
            continue;
        }
        let Ok(fields) = parse_ber_tlvs(seq_body) else {
            continue;
        };
        let Some((_, oid_val, _)) = fields.first().filter(|(t, _, _)| *t == 0x06) else {
            continue;
        };
        let Some(cipher) = PaceCipher::from_oid_bytes(oid_val) else {
            continue;
        };
        // PACEInfo ::= SEQUENCE { protocol OID, version INTEGER, parameterId INTEGER OPTIONAL }
        let param_id = fields
            .get(2)
            .filter(|(t, v, _)| *t == 0x02 && v.len() == 1)
            .map(|(_, v, _)| v[0]);
        let Some(curve) = param_id.and_then(PaceCurve::from_parameter_id) else {
            continue;
        };
        out.push(PaceInfo { cipher, curve });
    }
    out
}

/// Parse `EF.CardAccess` DER `SecurityInfos` and pick the strongest supported
/// PACE-ECDH-GM cipher (`AES-256` > `AES-192` > `AES-128`) and curve.
pub fn parse_ef_card_access_info(der: &[u8]) -> Option<PaceInfo> {
    let parsed = parse_ef_card_access_all(der);
    if !parsed.is_empty() {
        return parsed
            .into_iter()
            .max_by_key(|info| (info.cipher.strength_rank(), info.curve.strength_rank()));
    }

    // Fallback for minimal non-SET test snippets containing an OID + parameterId.
    let cipher = [PaceCipher::Aes256, PaceCipher::Aes192, PaceCipher::Aes128]
        .into_iter()
        .find(|c| {
            let oid = c.oid_bytes();
            der.windows(oid.len()).any(|w| w == oid)
        })?;
    let curve = [
        PaceCurve::BrainpoolP384r1,
        PaceCurve::NistP384,
        PaceCurve::BrainpoolP256r1,
        PaceCurve::NistP256,
    ]
    .into_iter()
    .find(|c| der.windows(3).any(|w| w == [0x02, 0x01, c.parameter_id()]))
    .unwrap_or(PaceCurve::BrainpoolP256r1);
    Some(PaceInfo { cipher, curve })
}

/// Parse `EF.CardAccess` DER `SecurityInfos` for supported PACE-ECDH-GM curves.
pub fn parse_ef_card_access(der: &[u8]) -> Option<PaceCurve> {
    parse_ef_card_access_info(der).map(|info| info.curve)
}

#[derive(Clone)]
enum AesKey {
    Aes128([u8; 16]),
    Aes192([u8; 24]),
    Aes256([u8; 32]),
}

impl AesKey {
    const fn cipher(&self) -> PaceCipher {
        match self {
            Self::Aes128(_) => PaceCipher::Aes128,
            Self::Aes192(_) => PaceCipher::Aes192,
            Self::Aes256(_) => PaceCipher::Aes256,
        }
    }
}

impl Drop for AesKey {
    fn drop(&mut self) {
        match self {
            Self::Aes128(k) => k.fill(0),
            Self::Aes192(k) => k.fill(0),
            Self::Aes256(k) => k.fill(0),
        }
    }
}

/// Active ISO/IEC 7816-4 AES-CBC + AES-CMAC Secure Messaging session established by PACE
/// (`AES-128`, `AES-192`, or `AES-256`).
pub struct PaceSecureChannel {
    ks_enc: AesKey,
    ks_mac: AesKey,
    ssc: u128,
}

impl PaceSecureChannel {
    /// Construct an AES-128 PACE SM session from derived keys and initial SSC
    /// (used by tests and fuzzing).
    pub fn from_keys(ks_enc: [u8; 16], ks_mac: [u8; 16], ssc: u128) -> Self {
        Self {
            ks_enc: AesKey::Aes128(ks_enc),
            ks_mac: AesKey::Aes128(ks_mac),
            ssc,
        }
    }

    /// Construct an AES-192 PACE SM session from derived keys and initial SSC.
    pub fn from_aes192_keys(ks_enc: [u8; 24], ks_mac: [u8; 24], ssc: u128) -> Self {
        Self {
            ks_enc: AesKey::Aes192(ks_enc),
            ks_mac: AesKey::Aes192(ks_mac),
            ssc,
        }
    }

    /// Construct an AES-256 PACE SM session from derived keys and initial SSC.
    pub fn from_aes256_keys(ks_enc: [u8; 32], ks_mac: [u8; 32], ssc: u128) -> Self {
        Self {
            ks_enc: AesKey::Aes256(ks_enc),
            ks_mac: AesKey::Aes256(ks_mac),
            ssc,
        }
    }

    /// Negotiated AES cipher suite active on this Secure Messaging channel.
    pub const fn cipher(&self) -> PaceCipher {
        self.ks_enc.cipher()
    }

    /// Execute the 4-step BSI TR-03110 PACE-ECDH-GM-AES-128 handshake using a CAN over `transport`.
    pub fn establish(
        transport: &mut dyn ApduTransport,
        can: &str,
        curve: PaceCurve,
    ) -> Result<Self, DnieError> {
        let pwd = PacePassword::can(can);
        Self::establish_with_password(
            transport,
            &pwd,
            PaceInfo {
                cipher: PaceCipher::Aes128,
                curve,
            },
        )
    }

    /// Execute the 4-step BSI TR-03110 PACE-ECDH-GM handshake with an explicit cipher suite
    /// (`AES-128`/`192`/`256`), curve (`P-256`/`BrainpoolP256r1`/`P-384`/`BrainpoolP384r1`),
    /// and password (`CAN` `0x02` or `MRZ` `0x01`).
    pub fn establish_with_password(
        transport: &mut dyn ApduTransport,
        password: &PacePassword,
        info: PaceInfo,
    ) -> Result<Self, DnieError> {
        // 1. MSE:Set AT (00 22 C1 A4)
        let mut mse_data = Vec::new();
        mse_data.extend_from_slice(&tlv(0x80, info.cipher.oid_bytes()));
        mse_data.extend_from_slice(&tlv(0x83, &[password.password_ref()]));
        mse_data.extend_from_slice(&tlv(0x84, &[info.curve.parameter_id()]));
        let mse_apdu = encode_apdu(0x00, 0x22, 0xC1, 0xA4, &mse_data, None);
        let r = transmit_apdu(transport, &mse_apdu)?;
        if !r.is_ok() {
            return Err(DnieError::TokenCanIncorrect);
        }

        // 2. Step 1: Encrypted nonce s (Tag 0x80)
        let step1 = transmit_apdu(
            transport,
            &encode_apdu(0x10, 0x86, 0x00, 0x00, &[0x7C, 0x00], Some(0)),
        )?;
        if !step1.is_ok() {
            return Err(DnieError::TokenCanIncorrect);
        }
        let enc_nonce = extract_7c_tag(&step1.data, 0x80)?;
        if enc_nonce.is_empty() || !enc_nonce.len().is_multiple_of(16) || enc_nonce.len() > 48 {
            return Err(DnieError::Protocol);
        }
        let k_pi = pace_kdf(info.cipher, password.secret_bytes(), 3);
        let nonce_s = aes_cbc_decrypt_nopad(&k_pi, &[0u8; 16], &enc_nonce)?;

        // 3 & 4. Generic Mapping + Ephemeral Key Agreement on curve
        let (shared_x, pk_pcd2_bytes, pk_icc2_bytes) = match info.curve {
            PaceCurve::BrainpoolP256r1 => pace_gm_bp256(transport, &nonce_s)?,
            PaceCurve::NistP256 => pace_gm_p256(transport, &nonce_s)?,
            PaceCurve::BrainpoolP384r1 => pace_gm_bp384(transport, &nonce_s)?,
            PaceCurve::NistP384 => pace_gm_p384(transport, &nonce_s)?,
        };
        let ks_enc = pace_kdf(info.cipher, &shared_x, 1);
        let ks_mac = pace_kdf(info.cipher, &shared_x, 2);

        // 5. Step 4: Mutual Authentication
        let t_pcd = pace_auth_token(info.cipher, &ks_mac, &pk_icc2_bytes);
        let step4 = transmit_apdu(
            transport,
            &encode_apdu(
                0x00,
                0x86,
                0x00,
                0x00,
                &tlv(0x7C, &tlv(0x85, &t_pcd)),
                Some(0),
            ),
        )?;
        if !step4.is_ok() {
            return Err(DnieError::TokenCanIncorrect);
        }
        let t_icc = extract_7c_tag(&step4.data, 0x86)?;
        let expected_t_icc = pace_auth_token(info.cipher, &ks_mac, &pk_pcd2_bytes);
        if t_icc.len() != 8 || !bool::from(t_icc.as_slice().ct_eq(&expected_t_icc)) {
            return Err(DnieError::TokenCanIncorrect);
        }

        Ok(Self {
            ks_enc,
            ks_mac,
            ssc: 0,
        })
    }

    fn next_iv(&self) -> [u8; 16] {
        aes_ecb_block(&self.ks_enc, &self.ssc.to_be_bytes())
    }

    /// Wrap one plaintext APDU in ISO 7816-4 SM (`CLA = 0x0C`), transmit over `transport`,
    /// verify the response MAC, decrypt `DO'87'`, and handle `61 XX` chaining inside SM.
    #[allow(clippy::too_many_arguments)]
    pub fn transmit_sm(
        &mut self,
        transport: &mut dyn ApduTransport,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
        le: Option<usize>,
    ) -> Result<ApduResponse, DnieError> {
        let mut resp = self.exchange_once(transport, cla, ins, p1, p2, data, le)?;
        let mut rounds = 0usize;
        while resp.sw1 == 0x61 && rounds < 260 {
            rounds += 1;
            let want = if resp.sw2 == 0 {
                256
            } else {
                resp.sw2 as usize
            };
            let next = self.exchange_once(transport, 0x00, 0xC0, 0x00, 0x00, &[], Some(want))?;
            if resp.data.len().saturating_add(next.data.len()) > 65536 {
                return Err(DnieError::Protocol);
            }
            resp.data.extend_from_slice(&next.data);
            resp.sw1 = next.sw1;
            resp.sw2 = next.sw2;
        }
        Ok(resp)
    }

    /// Unwrap an incoming SM response body (`DO'87' || DO'99' || DO'8E'`), advancing SSC.
    pub fn unwrap_sm_response_body(&mut self, body: &[u8]) -> Result<ApduResponse, DnieError> {
        self.ssc = self.ssc.wrapping_add(1);
        let dos = parse_ber_tlvs(body).map_err(|()| DnieError::Protocol)?;
        let mut do87: Option<&[u8]> = None;
        let mut do99: Option<[u8; 2]> = None;
        let mut do8e: Option<&[u8]> = None;
        let mut resp_protected = Vec::new();
        for (tag, val, raw) in &dos {
            match *tag {
                0x87 => {
                    do87 = Some(val);
                    resp_protected.extend_from_slice(raw);
                }
                0x99 if val.len() == 2 => {
                    do99 = Some([val[0], val[1]]);
                    resp_protected.extend_from_slice(raw);
                }
                0x8E => do8e = Some(val),
                _ => return Err(DnieError::Protocol),
            }
        }
        let received_mac = do8e.ok_or(DnieError::Protocol)?;
        let sw = do99.ok_or(DnieError::Protocol)?;
        let mut resp_mac_in = Vec::new();
        resp_mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        resp_mac_in.extend_from_slice(&iso7816_pad(&resp_protected));
        let expected_mac = aes_cmac_8(&self.ks_mac, &resp_mac_in);
        if received_mac.len() != 8 || !bool::from(received_mac.ct_eq(&expected_mac)) {
            return Err(DnieError::Protocol);
        }

        let plain_data = if let Some(val) = do87 {
            if val.len() < 17 || val[0] != 0x01 || !(val.len() - 1).is_multiple_of(16) {
                return Err(DnieError::Protocol);
            }
            let iv = self.next_iv();
            let padded = aes_cbc_decrypt_nopad(&self.ks_enc, &iv, &val[1..])?;
            iso7816_unpad(&padded).ok_or(DnieError::Protocol)?
        } else {
            Vec::new()
        };

        Ok(ApduResponse {
            data: plain_data,
            sw1: sw[0],
            sw2: sw[1],
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn exchange_once(
        &mut self,
        transport: &mut dyn ApduTransport,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
        le: Option<usize>,
    ) -> Result<ApduResponse, DnieError> {
        self.ssc = self.ssc.wrapping_add(1);
        let sm_cla = (cla & 0xFC) | 0x0C;
        let header = [sm_cla, ins, p1, p2];

        let mut protected_dos = Vec::new();
        if !data.is_empty() {
            let iv = self.next_iv();
            let padded = iso7816_pad(data);
            let ct = aes_cbc_encrypt_nopad(&self.ks_enc, &iv, &padded)?;
            let mut val = Vec::with_capacity(1 + ct.len());
            val.push(0x01);
            val.extend_from_slice(&ct);
            protected_dos.extend_from_slice(&tlv(0x87, &val));
        }
        if let Some(l) = le {
            let le_bytes = if l == 256 {
                vec![0x00]
            } else if l < 256 {
                vec![l as u8]
            } else if l == 65536 {
                vec![0x00, 0x00]
            } else {
                (l as u16).to_be_bytes().to_vec()
            };
            protected_dos.extend_from_slice(&tlv(0x97, &le_bytes));
        }

        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&self.ssc.to_be_bytes());
        mac_input.extend_from_slice(&iso7816_pad(&header));
        if !protected_dos.is_empty() {
            mac_input.extend_from_slice(&iso7816_pad(&protected_dos));
        }
        let mac = aes_cmac_8(&self.ks_mac, &mac_input);
        let mut sm_data = protected_dos;
        sm_data.extend_from_slice(&tlv(0x8E, &mac));

        let wire = encode_apdu(sm_cla, ins, p1, p2, &sm_data, Some(0));
        let outer = transmit_single(transport, &wire)?;
        if outer.data.is_empty() {
            return Ok(outer);
        }

        self.unwrap_sm_response_body(&outer.data)
    }
}

type PaceKeyAgreement = (Vec<u8>, Vec<u8>, Vec<u8>);

fn random_bytes<const N: usize>() -> Result<[u8; N], DnieError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|_| DnieError::Unavailable)?;
    Ok(buf)
}

macro_rules! impl_pace_gm {
    ($fn_name:ident, $curve:ty, $affine:ty, $proj:ty, $scalar:ty, $uint:ty, $n:expr) => {
        fn $fn_name(
            transport: &mut dyn ApduTransport,
            nonce_s: &[u8],
        ) -> Result<PaceKeyAgreement, DnieError> {
            let random_scalar = || -> Result<$scalar, DnieError> {
                loop {
                    let raw = random_bytes::<$n>()?;
                    let s = <$scalar as Reduce<$uint>>::reduce(&<$uint>::from_be_slice(&raw));
                    if !bool::from(s.is_zero()) {
                        return Ok(s);
                    }
                }
            };

            // Step 2: Generic Mapping -> G' = s*G + H
            let sk_pcd1 = random_scalar()?;
            let pk_pcd1 = (<$proj>::GENERATOR * sk_pcd1).to_affine();
            let pk_pcd1_bytes = pk_pcd1.to_sec1_point(false).as_bytes().to_vec();
            let step2 = transmit_apdu(
                transport,
                &encode_apdu(
                    0x10,
                    0x86,
                    0x00,
                    0x00,
                    &tlv(0x7C, &tlv(0x81, &pk_pcd1_bytes)),
                    Some(0),
                ),
            )?;
            if !step2.is_ok() {
                return Err(DnieError::TokenCanIncorrect);
            }
            let pk_icc1_bytes = extract_7c_tag(&step2.data, 0x82)?;
            let ep_icc1 =
                Sec1Point::<$curve>::from_bytes(&pk_icc1_bytes).map_err(|_| DnieError::Protocol)?;
            let pk_icc1: $proj = Option::<$affine>::from(<$affine>::from_sec1_point(&ep_icc1))
                .ok_or(DnieError::Protocol)?
                .into();
            let h = pk_icc1 * sk_pcd1;

            let mut s_padded = [0u8; $n];
            let copy_len = nonce_s.len().min($n);
            s_padded[$n - copy_len..].copy_from_slice(&nonce_s[nonce_s.len() - copy_len..]);
            let s_scalar = <$scalar as Reduce<$uint>>::reduce(&<$uint>::from_be_slice(&s_padded));
            let g_prime = <$proj>::GENERATOR * s_scalar + h;

            // Step 3: Ephemeral Key Agreement on mapped generator G'
            let sk_pcd2 = random_scalar()?;
            let pk_pcd2 = (g_prime * sk_pcd2).to_affine();
            let pk_pcd2_bytes = pk_pcd2.to_sec1_point(false).as_bytes().to_vec();
            let step3 = transmit_apdu(
                transport,
                &encode_apdu(
                    0x10,
                    0x86,
                    0x00,
                    0x00,
                    &tlv(0x7C, &tlv(0x83, &pk_pcd2_bytes)),
                    Some(0),
                ),
            )?;
            if !step3.is_ok() {
                return Err(DnieError::TokenCanIncorrect);
            }
            let pk_icc2_bytes = extract_7c_tag(&step3.data, 0x84)?;
            let ep_icc2 =
                Sec1Point::<$curve>::from_bytes(&pk_icc2_bytes).map_err(|_| DnieError::Protocol)?;
            let pk_icc2: $proj = Option::<$affine>::from(<$affine>::from_sec1_point(&ep_icc2))
                .ok_or(DnieError::Protocol)?
                .into();
            let shared_affine = (pk_icc2 * sk_pcd2).to_affine();
            let shared_ep = shared_affine.to_sec1_point(false);
            let x_bytes = shared_ep.x().ok_or(DnieError::Protocol)?;
            Ok((x_bytes.as_slice().to_vec(), pk_pcd2_bytes, pk_icc2_bytes))
        }
    };
}

impl_pace_gm!(
    pace_gm_bp256,
    bp256::r1::BrainpoolP256r1,
    bp256::r1::AffinePoint,
    bp256::r1::ProjectivePoint,
    bp256::r1::Scalar,
    elliptic_curve::bigint::U256,
    32
);

impl_pace_gm!(
    pace_gm_p256,
    p256::NistP256,
    p256::AffinePoint,
    p256::ProjectivePoint,
    p256::Scalar,
    elliptic_curve::bigint::U256,
    32
);

impl_pace_gm!(
    pace_gm_bp384,
    bp384::r1::BrainpoolP384r1,
    bp384::r1::AffinePoint,
    bp384::r1::ProjectivePoint,
    bp384::r1::Scalar,
    elliptic_curve::bigint::U384,
    48
);

impl_pace_gm!(
    pace_gm_p384,
    p384::NistP384,
    p384::AffinePoint,
    p384::ProjectivePoint,
    p384::Scalar,
    elliptic_curve::bigint::U384,
    48
);

type BerTlv<'a> = (u8, &'a [u8], &'a [u8]);

fn pace_kdf(cipher: PaceCipher, secret: &[u8], counter: u32) -> AesKey {
    match cipher {
        PaceCipher::Aes128 => {
            let mut h = Sha1::new();
            h.update(secret);
            h.update(counter.to_be_bytes());
            let digest = h.finalize();
            let mut out = [0u8; 16];
            out.copy_from_slice(&digest[..16]);
            AesKey::Aes128(out)
        }
        PaceCipher::Aes192 => {
            let mut h = Sha256::new();
            h.update(secret);
            h.update(counter.to_be_bytes());
            let digest = h.finalize();
            let mut out = [0u8; 24];
            out.copy_from_slice(&digest[..24]);
            AesKey::Aes192(out)
        }
        PaceCipher::Aes256 => {
            let mut h = Sha256::new();
            h.update(secret);
            h.update(counter.to_be_bytes());
            let digest = h.finalize();
            let mut out = [0u8; 32];
            out.copy_from_slice(&digest[..32]);
            AesKey::Aes256(out)
        }
    }
}

fn pace_auth_token(cipher: PaceCipher, ks_mac: &AesKey, pk_uncompressed: &[u8]) -> [u8; 8] {
    let mut inner = Vec::new();
    inner.extend_from_slice(&tlv(0x06, cipher.oid_bytes()));
    inner.extend_from_slice(&tlv(0x86, pk_uncompressed));
    let mut obj = vec![0x7F, 0x49];
    encode_ber_len(&mut obj, inner.len());
    obj.extend_from_slice(&inner);
    aes_cmac_8(ks_mac, &obj)
}

fn aes_ecb_block(key: &AesKey, block: &[u8; 16]) -> [u8; 16] {
    let mut out = *block;
    match key {
        AesKey::Aes128(k) => Aes128::new(k.into()).encrypt_block((&mut out).into()),
        AesKey::Aes192(k) => Aes192::new(k.into()).encrypt_block((&mut out).into()),
        AesKey::Aes256(k) => Aes256::new(k.into()).encrypt_block((&mut out).into()),
    }
    out
}

fn aes_cbc_encrypt_nopad(key: &AesKey, iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, DnieError> {
    if !data.len().is_multiple_of(16) {
        return Err(DnieError::Protocol);
    }
    let mut buf = data.to_vec();
    match key {
        AesKey::Aes128(k) => Aes128CbcEnc::new(k.into(), iv.into())
            .encrypt_padded::<NoPadding>(&mut buf, data.len())
            .map_err(|_| DnieError::Protocol)?,
        AesKey::Aes192(k) => Aes192CbcEnc::new(k.into(), iv.into())
            .encrypt_padded::<NoPadding>(&mut buf, data.len())
            .map_err(|_| DnieError::Protocol)?,
        AesKey::Aes256(k) => Aes256CbcEnc::new(k.into(), iv.into())
            .encrypt_padded::<NoPadding>(&mut buf, data.len())
            .map_err(|_| DnieError::Protocol)?,
    };
    Ok(buf)
}

fn aes_cbc_decrypt_nopad(key: &AesKey, iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, DnieError> {
    if !data.len().is_multiple_of(16) {
        return Err(DnieError::Protocol);
    }
    let mut buf = data.to_vec();
    let pt = match key {
        AesKey::Aes128(k) => Aes128CbcDec::new(k.into(), iv.into())
            .decrypt_padded::<NoPadding>(&mut buf)
            .map_err(|_| DnieError::Protocol)?,
        AesKey::Aes192(k) => Aes192CbcDec::new(k.into(), iv.into())
            .decrypt_padded::<NoPadding>(&mut buf)
            .map_err(|_| DnieError::Protocol)?,
        AesKey::Aes256(k) => Aes256CbcDec::new(k.into(), iv.into())
            .decrypt_padded::<NoPadding>(&mut buf)
            .map_err(|_| DnieError::Protocol)?,
    };
    Ok(pt.to_vec())
}

fn aes_cmac(key: &AesKey, msg: &[u8]) -> [u8; 16] {
    let l = aes_ecb_block(key, &[0u8; 16]);
    let k1 = cmac_subkey(&l);
    let k2 = cmac_subkey(&k1);

    let n = msg.len().div_ceil(16).max(1);
    let complete = !msg.is_empty() && msg.len().is_multiple_of(16);

    let mut x = [0u8; 16];
    for block in msg.chunks(16).take(n - 1) {
        let mut y = [0u8; 16];
        for i in 0..16 {
            y[i] = x[i] ^ block[i];
        }
        x = aes_ecb_block(key, &y);
    }

    let mut last = [0u8; 16];
    let last_slice = if msg.is_empty() {
        &[][..]
    } else {
        &msg[(n - 1) * 16..]
    };
    if complete {
        for i in 0..16 {
            last[i] = last_slice[i] ^ k1[i];
        }
    } else {
        last[..last_slice.len()].copy_from_slice(last_slice);
        last[last_slice.len()] = 0x80;
        for i in 0..16 {
            last[i] ^= k2[i];
        }
    }
    for i in 0..16 {
        last[i] ^= x[i];
    }
    aes_ecb_block(key, &last)
}

fn aes_cmac_8(key: &AesKey, msg: &[u8]) -> [u8; 8] {
    let full = aes_cmac(key, msg);
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

fn cmac_subkey(input: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let msb = (input[0] & 0x80) != 0;
    let mut carry = 0u8;
    for i in (0..16).rev() {
        out[i] = (input[i] << 1) | carry;
        carry = (input[i] & 0x80) >> 7;
    }
    if msb {
        out[15] ^= 0x87;
    }
    out
}

fn iso7816_pad(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 16);
    out.extend_from_slice(data);
    out.push(0x80);
    while !out.len().is_multiple_of(16) {
        out.push(0x00);
    }
    out
}

fn iso7816_unpad(padded: &[u8]) -> Option<Vec<u8>> {
    let mut i = padded.len();
    while i > 0 {
        i -= 1;
        match padded[i] {
            0x00 => continue,
            0x80 => return Some(padded[..i].to_vec()),
            _ => return None,
        }
    }
    None
}

fn encode_ber_len(out: &mut Vec<u8>, len: usize) {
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
}

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 4);
    out.push(tag);
    encode_ber_len(&mut out, val.len());
    out.extend_from_slice(val);
    out
}

fn parse_ber_tlvs(mut input: &[u8]) -> Result<Vec<BerTlv<'_>>, ()> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let start = input;
        let tag = input[0];
        input = &input[1..];
        if input.is_empty() {
            return Err(());
        }
        let len_first = input[0];
        input = &input[1..];
        let len = if len_first < 0x80 {
            len_first as usize
        } else if len_first == 0x81 {
            if input.is_empty() {
                return Err(());
            }
            let l = input[0] as usize;
            input = &input[1..];
            l
        } else if len_first == 0x82 {
            if input.len() < 2 {
                return Err(());
            }
            let l = u16::from_be_bytes([input[0], input[1]]) as usize;
            input = &input[2..];
            l
        } else {
            return Err(());
        };
        if input.len() < len {
            return Err(());
        }
        let val = &input[..len];
        let consumed = start.len() - (input.len() - len);
        let raw_tlv = &start[..consumed];
        input = &input[len..];
        out.push((tag, val, raw_tlv));
    }
    Ok(out)
}

/// Extract an inner tag value from an ISO 7816-4 Dynamic Authentication Data (`0x7C`) wrapper.
pub fn extract_7c_tag(data: &[u8], inner_tag: u8) -> Result<Vec<u8>, DnieError> {
    let outer = parse_ber_tlvs(data).map_err(|()| DnieError::Protocol)?;
    let body = outer
        .iter()
        .find(|(t, _, _)| *t == 0x7C)
        .map(|(_, v, _)| *v)
        .ok_or(DnieError::Protocol)?;
    let inner = parse_ber_tlvs(body).map_err(|()| DnieError::Protocol)?;
    inner
        .iter()
        .find(|(t, _, _)| *t == inner_tag)
        .map(|(_, v, _)| v.to_vec())
        .ok_or(DnieError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes128_cmac_matches_rfc4493_vectors() {
        let key = AesKey::Aes128([
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ]);
        assert_eq!(
            aes_cmac(&key, &[]),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46,
            ]
        );
        let m16 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        assert_eq!(
            aes_cmac(&key, &m16),
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c,
            ]
        );
    }

    #[test]
    fn aes192_and_aes256_cmac_match_nist_sp800_38b_vectors() {
        let m16 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];

        // NIST SP 800-38B Appendix D.2 (AES-192)
        let k192 = AesKey::Aes192([
            0x8e, 0x73, 0xb0, 0xf7, 0xda, 0x0e, 0x64, 0x52, 0xc8, 0x10, 0xf3, 0x2b, 0x80, 0x90,
            0x79, 0xe5, 0x62, 0xf8, 0xea, 0xd2, 0x52, 0x2c, 0x6b, 0x7b,
        ]);
        assert_eq!(
            aes_cmac(&k192, &[]),
            [
                0xd1, 0x7d, 0xdf, 0x46, 0xad, 0xaa, 0xcd, 0xe5, 0x31, 0xca, 0xc4, 0x83, 0xde, 0x7a,
                0x93, 0x67,
            ]
        );
        assert_eq!(
            aes_cmac(&k192, &m16),
            [
                0x9e, 0x99, 0xa7, 0xbf, 0x31, 0xe7, 0x10, 0x90, 0x06, 0x62, 0xf6, 0x5e, 0x61, 0x7c,
                0x51, 0x84,
            ]
        );

        // NIST SP 800-38B Appendix D.3 (AES-256)
        let k256 = AesKey::Aes256([
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ]);
        assert_eq!(
            aes_cmac(&k256, &[]),
            [
                0x02, 0x89, 0x62, 0xf6, 0x1b, 0x7b, 0xf8, 0x9e, 0xfc, 0x6b, 0x55, 0x1f, 0x46, 0x67,
                0xd9, 0x83,
            ]
        );
        assert_eq!(
            aes_cmac(&k256, &m16),
            [
                0x28, 0xa7, 0x02, 0x3f, 0x45, 0x2e, 0x8f, 0x82, 0xbd, 0x4b, 0xf2, 0x8d, 0x8c, 0x37,
                0xc3, 0x5c,
            ]
        );
    }

    #[test]
    fn parses_ef_card_access_curves_and_dnie40_ciphers() {
        let bp = [
            0x31, 0x14, 0x30, 0x12, 0x06, 0x0A, 0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04,
            0x02, 0x02, 0x02, 0x01, 0x02, 0x02, 0x01, 0x0D,
        ];
        assert_eq!(parse_ef_card_access(&bp), Some(PaceCurve::BrainpoolP256r1));
        assert_eq!(
            parse_ef_card_access_info(&bp),
            Some(PaceInfo {
                cipher: PaceCipher::Aes128,
                curve: PaceCurve::BrainpoolP256r1,
            })
        );

        let mut p256 = bp;
        *p256.last_mut().unwrap() = 0x0C;
        assert_eq!(parse_ef_card_access(&p256), Some(PaceCurve::NistP256));
        assert_eq!(parse_ef_card_access(&[0x31, 0x00]), None);

        // Multi-entry EF.CardAccess advertising AES-128+bp256r1, AES-192+secp384r1, AES-256+bp384r1
        let make_seq = |oid: &[u8], param_id: u8| {
            let mut inner = Vec::new();
            inner.extend_from_slice(&tlv(0x06, oid));
            inner.extend_from_slice(&tlv(0x02, &[0x02]));
            inner.extend_from_slice(&tlv(0x02, &[param_id]));
            tlv(0x30, &inner)
        };
        let mut set_body = Vec::new();
        set_body.extend_from_slice(&make_seq(OID_PACE_ECDH_GM_AES_CBC_CMAC_128, 13));
        set_body.extend_from_slice(&make_seq(OID_PACE_ECDH_GM_AES_CBC_CMAC_192, 15));
        set_body.extend_from_slice(&make_seq(OID_PACE_ECDH_GM_AES_CBC_CMAC_256, 16));
        let card_access = tlv(0x31, &set_body);

        let all = parse_ef_card_access_all(&card_access);
        assert_eq!(
            all,
            vec![
                PaceInfo {
                    cipher: PaceCipher::Aes128,
                    curve: PaceCurve::BrainpoolP256r1,
                },
                PaceInfo {
                    cipher: PaceCipher::Aes192,
                    curve: PaceCurve::NistP384,
                },
                PaceInfo {
                    cipher: PaceCipher::Aes256,
                    curve: PaceCurve::BrainpoolP384r1,
                },
            ]
        );
        // Prefers strongest suite (AES-256 + brainpoolP384r1)
        assert_eq!(
            parse_ef_card_access_info(&card_access),
            Some(PaceInfo {
                cipher: PaceCipher::Aes256,
                curve: PaceCurve::BrainpoolP384r1,
            })
        );
    }

    #[test]
    fn icao_9303_mrz_check_digit_and_seed_derivation_match_appendix_d() {
        // ICAO Doc 9303 Part 11 Appendix D official vector:
        // Document number = "L898902C<", DOB = "690806", DOE = "940623"
        assert_eq!(icao_check_digit("L898902C<").unwrap(), 3);
        assert_eq!(icao_check_digit("690806").unwrap(), 1);
        assert_eq!(icao_check_digit("940623").unwrap(), 6);
        assert_eq!(
            icao_check_digit("BAD-CHAR"),
            Err(DnieError::TokenCanIncorrect)
        );

        let seed = derive_mrz_key_seed("L898902C", "690806", "940623").unwrap();
        // First 16 bytes of SHA-1("L898902C<369080619406236") match ICAO 9303 Appendix D K_seed
        assert_eq!(
            &seed[..16],
            &[
                0x23, 0x9A, 0xB9, 0xCB, 0x28, 0x2D, 0xAF, 0x66, 0x23, 0x1D, 0xC5, 0xA4, 0xDF, 0x6B,
                0xFB, 0xAE,
            ]
        );

        // Valid TD1 30-char lines (Spanish DNIe style)
        let l1 = "IDESPBAA000001999999999R<<<<<<";
        let doc_cd = icao_check_digit("BAA000001").unwrap();
        let l1_fixed = format!("IDESPBAA000001{doc_cd}99999999R<<<<<<");
        assert_eq!(l1_fixed.len(), 30);
        let dob_cd = icao_check_digit("850102").unwrap();
        let doe_cd = icao_check_digit("320102").unwrap();
        let l2 = format!("850102{dob_cd}M320102{doe_cd}ESP<<<<<<<<<<<0");
        assert_eq!(l2.len(), 30);
        let _ = l1;
        let pwd = PacePassword::from_td1_mrz_lines(&l1_fixed, &l2).unwrap();
        assert_eq!(pwd.password_ref(), PACE_PWD_REF_MRZ);
        assert_eq!(
            pwd.secret_bytes(),
            &derive_mrz_key_seed("BAA000001", "850102", "320102").unwrap()
        );

        // Tampered check digit fails closed
        let bad_l2 = format!("850102{}M320102{doe_cd}ESP<<<<<<<<<<<0", (dob_cd + 1) % 10);
        assert!(PacePassword::from_td1_mrz_lines(&l1_fixed, &bad_l2).is_err());
    }

    struct MockPaceCard {
        info: PaceInfo,
        expected_pwd_ref: u8,
        secret: Vec<u8>,
        nonce_s: Vec<u8>,
        step: u8,
        icc_sk1: Vec<u8>,
        icc_sk2: Vec<u8>,
        mapped_g_prime: Option<Vec<u8>>,
        shared_x: Option<Vec<u8>>,
        pk_pcd2: Option<Vec<u8>>,
        pk_icc2: Option<Vec<u8>>,
        sm_enc: Option<AesKey>,
        sm_mac: Option<AesKey>,
        sm_ssc: u128,
    }

    impl MockPaceCard {
        fn new(info: PaceInfo, password: &PacePassword, nonce_s: Vec<u8>) -> Self {
            Self {
                info,
                expected_pwd_ref: password.password_ref(),
                secret: password.secret_bytes().to_vec(),
                nonce_s,
                step: 0,
                icc_sk1: vec![0x17; 48],
                icc_sk2: vec![0x29; 48],
                mapped_g_prime: None,
                shared_x: None,
                pk_pcd2: None,
                pk_icc2: None,
                sm_enc: None,
                sm_mac: None,
                sm_ssc: 0,
            }
        }

        fn handle_gm_step2(&mut self, pk_pcd1_bytes: &[u8]) -> Vec<u8> {
            macro_rules! gm_step2 {
                ($curve:ty, $affine:ty, $proj:ty, $scalar:ty, $uint:ty, $n:expr) => {{
                    let sk1 = <$scalar as Reduce<$uint>>::reduce(&<$uint>::from_be_slice(
                        &self.icc_sk1[..$n],
                    ));
                    let pk_icc1 = (<$proj>::GENERATOR * sk1).to_affine();
                    let ep_pcd1 = Sec1Point::<$curve>::from_bytes(pk_pcd1_bytes).unwrap();
                    let pk_pcd1: $proj =
                        Option::<$affine>::from(<$affine>::from_sec1_point(&ep_pcd1))
                            .unwrap()
                            .into();
                    let h = pk_pcd1 * sk1;
                    let mut s_pad = [0u8; $n];
                    let copy_len = self.nonce_s.len().min($n);
                    s_pad[$n - copy_len..]
                        .copy_from_slice(&self.nonce_s[self.nonce_s.len() - copy_len..]);
                    let s_scalar =
                        <$scalar as Reduce<$uint>>::reduce(&<$uint>::from_be_slice(&s_pad));
                    let g_prime = (<$proj>::GENERATOR * s_scalar + h).to_affine();
                    self.mapped_g_prime = Some(g_prime.to_sec1_point(false).as_bytes().to_vec());
                    pk_icc1.to_sec1_point(false).as_bytes().to_vec()
                }};
            }
            match self.info.curve {
                PaceCurve::BrainpoolP256r1 => gm_step2!(
                    bp256::r1::BrainpoolP256r1,
                    bp256::r1::AffinePoint,
                    bp256::r1::ProjectivePoint,
                    bp256::r1::Scalar,
                    elliptic_curve::bigint::U256,
                    32
                ),
                PaceCurve::NistP256 => gm_step2!(
                    p256::NistP256,
                    p256::AffinePoint,
                    p256::ProjectivePoint,
                    p256::Scalar,
                    elliptic_curve::bigint::U256,
                    32
                ),
                PaceCurve::BrainpoolP384r1 => gm_step2!(
                    bp384::r1::BrainpoolP384r1,
                    bp384::r1::AffinePoint,
                    bp384::r1::ProjectivePoint,
                    bp384::r1::Scalar,
                    elliptic_curve::bigint::U384,
                    48
                ),
                PaceCurve::NistP384 => gm_step2!(
                    p384::NistP384,
                    p384::AffinePoint,
                    p384::ProjectivePoint,
                    p384::Scalar,
                    elliptic_curve::bigint::U384,
                    48
                ),
            }
        }

        fn handle_gm_step3(&mut self, pk_pcd2_bytes: &[u8]) -> Vec<u8> {
            let g_bytes = self.mapped_g_prime.clone().unwrap();
            macro_rules! gm_step3 {
                ($curve:ty, $affine:ty, $proj:ty, $scalar:ty, $uint:ty, $n:expr) => {{
                    let sk2 = <$scalar as Reduce<$uint>>::reduce(&<$uint>::from_be_slice(
                        &self.icc_sk2[..$n],
                    ));
                    let ep_g = Sec1Point::<$curve>::from_bytes(&g_bytes).unwrap();
                    let g_prime: $proj = Option::<$affine>::from(<$affine>::from_sec1_point(&ep_g))
                        .unwrap()
                        .into();
                    let pk_icc2 = (g_prime * sk2).to_affine();
                    let pk_icc2_bytes = pk_icc2.to_sec1_point(false).as_bytes().to_vec();

                    let ep_pcd2 = Sec1Point::<$curve>::from_bytes(pk_pcd2_bytes).unwrap();
                    let pk_pcd2: $proj =
                        Option::<$affine>::from(<$affine>::from_sec1_point(&ep_pcd2))
                            .unwrap()
                            .into();
                    let shared = (pk_pcd2 * sk2).to_affine();
                    let shared_x = shared.to_sec1_point(false).x().unwrap().as_slice().to_vec();
                    (shared_x, pk_icc2_bytes)
                }};
            }
            let (shared_x, pk_icc2_bytes) = match self.info.curve {
                PaceCurve::BrainpoolP256r1 => gm_step3!(
                    bp256::r1::BrainpoolP256r1,
                    bp256::r1::AffinePoint,
                    bp256::r1::ProjectivePoint,
                    bp256::r1::Scalar,
                    elliptic_curve::bigint::U256,
                    32
                ),
                PaceCurve::NistP256 => gm_step3!(
                    p256::NistP256,
                    p256::AffinePoint,
                    p256::ProjectivePoint,
                    p256::Scalar,
                    elliptic_curve::bigint::U256,
                    32
                ),
                PaceCurve::BrainpoolP384r1 => gm_step3!(
                    bp384::r1::BrainpoolP384r1,
                    bp384::r1::AffinePoint,
                    bp384::r1::ProjectivePoint,
                    bp384::r1::Scalar,
                    elliptic_curve::bigint::U384,
                    48
                ),
                PaceCurve::NistP384 => gm_step3!(
                    p384::NistP384,
                    p384::AffinePoint,
                    p384::ProjectivePoint,
                    p384::Scalar,
                    elliptic_curve::bigint::U384,
                    48
                ),
            };
            self.shared_x = Some(shared_x);
            self.pk_pcd2 = Some(pk_pcd2_bytes.to_vec());
            self.pk_icc2 = Some(pk_icc2_bytes.clone());
            pk_icc2_bytes
        }
    }

    fn extract_apdu_data(apdu: &[u8]) -> &[u8] {
        if apdu.len() <= 5 {
            return &[];
        }
        let lc = apdu[4] as usize;
        &apdu[5..5 + lc]
    }

    impl ApduTransport for MockPaceCard {
        fn atr(&self) -> &[u8] {
            &[]
        }

        fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
            // Secure Messaging echo command once established
            if (apdu[0] & 0x0C) == 0x0C && self.step == 5 {
                let ks_enc = self.sm_enc.as_ref().unwrap();
                let ks_mac = self.sm_mac.as_ref().unwrap();
                self.sm_ssc += 1; // command SSC
                self.sm_ssc += 1; // response SSC
                let iv = aes_ecb_block(ks_enc, &self.sm_ssc.to_be_bytes());
                let padded = iso7816_pad(b"PACE-4.0-OK");
                let ct = aes_cbc_encrypt_nopad(ks_enc, &iv, &padded).unwrap();
                let mut do87_val = vec![0x01];
                do87_val.extend_from_slice(&ct);
                let mut prot = tlv(0x87, &do87_val);
                prot.extend_from_slice(&tlv(0x99, &[0x90, 0x00]));
                let mut mac_in = self.sm_ssc.to_be_bytes().to_vec();
                mac_in.extend_from_slice(&iso7816_pad(&prot));
                let mac = aes_cmac_8(ks_mac, &mac_in);
                let mut out = prot;
                out.extend_from_slice(&tlv(0x8E, &mac));
                out.extend_from_slice(&[0x90, 0x00]);
                return Ok(out);
            }

            let data = extract_apdu_data(apdu);
            match self.step {
                0 => {
                    // MSE:Set AT
                    assert_eq!(&apdu[0..4], &[0x00, 0x22, 0xC1, 0xA4]);
                    let tlvs = parse_ber_tlvs(data).unwrap();
                    assert_eq!(tlvs[0].1, self.info.cipher.oid_bytes());
                    assert_eq!(tlvs[1].1, &[self.expected_pwd_ref]);
                    assert_eq!(tlvs[2].1, &[self.info.curve.parameter_id()]);
                    self.step = 1;
                    Ok(vec![0x90, 0x00])
                }
                1 => {
                    let k_pi = pace_kdf(self.info.cipher, &self.secret, 3);
                    let enc = aes_cbc_encrypt_nopad(&k_pi, &[0u8; 16], &self.nonce_s).unwrap();
                    let mut resp = tlv(0x7C, &tlv(0x80, &enc));
                    resp.extend_from_slice(&[0x90, 0x00]);
                    self.step = 2;
                    Ok(resp)
                }
                2 => {
                    let pk_pcd1 = extract_7c_tag(data, 0x81).unwrap();
                    let pk_icc1 = self.handle_gm_step2(&pk_pcd1);
                    let mut resp = tlv(0x7C, &tlv(0x82, &pk_icc1));
                    resp.extend_from_slice(&[0x90, 0x00]);
                    self.step = 3;
                    Ok(resp)
                }
                3 => {
                    let pk_pcd2 = extract_7c_tag(data, 0x83).unwrap();
                    let pk_icc2 = self.handle_gm_step3(&pk_pcd2);
                    let mut resp = tlv(0x7C, &tlv(0x84, &pk_icc2));
                    resp.extend_from_slice(&[0x90, 0x00]);
                    self.step = 4;
                    Ok(resp)
                }
                4 => {
                    let shared_x = self.shared_x.as_ref().unwrap();
                    let ks_enc = pace_kdf(self.info.cipher, shared_x, 1);
                    let ks_mac = pace_kdf(self.info.cipher, shared_x, 2);
                    let t_pcd_recv = extract_7c_tag(data, 0x85).unwrap();
                    let expected_t_pcd =
                        pace_auth_token(self.info.cipher, &ks_mac, self.pk_icc2.as_ref().unwrap());
                    if t_pcd_recv != expected_t_pcd {
                        return Ok(vec![0x63, 0x00]);
                    }
                    let t_icc =
                        pace_auth_token(self.info.cipher, &ks_mac, self.pk_pcd2.as_ref().unwrap());
                    self.sm_enc = Some(ks_enc);
                    self.sm_mac = Some(ks_mac);
                    self.step = 5;
                    let mut resp = tlv(0x7C, &tlv(0x86, &t_icc));
                    resp.extend_from_slice(&[0x90, 0x00]);
                    Ok(resp)
                }
                _ => Ok(vec![0x6F, 0x00]),
            }
        }
    }

    #[test]
    fn pace_gm_end_to_end_across_aes128_192_256_curves_and_mrz() {
        let can_pwd = PacePassword::can("654321");
        let mrz_pwd = PacePassword::from_mrz("L898902C", "690806", "940623").unwrap();

        let cases = [
            (
                PaceInfo {
                    cipher: PaceCipher::Aes128,
                    curve: PaceCurve::BrainpoolP256r1,
                },
                &can_pwd,
                vec![0xA5; 16],
            ),
            (
                PaceInfo {
                    cipher: PaceCipher::Aes192,
                    curve: PaceCurve::NistP384,
                },
                &can_pwd,
                vec![0x5A; 16],
            ),
            (
                PaceInfo {
                    cipher: PaceCipher::Aes256,
                    curve: PaceCurve::BrainpoolP384r1,
                },
                &mrz_pwd,
                vec![0x3C; 32],
            ),
        ];

        for (info, pwd, nonce) in cases {
            let mut card = MockPaceCard::new(info, pwd, nonce);
            let mut ch = PaceSecureChannel::establish_with_password(&mut card, pwd, info).unwrap();
            assert_eq!(ch.cipher(), info.cipher);

            let resp = ch
                .transmit_sm(&mut card, 0x00, 0xB0, 0x00, 0x00, &[], Some(16))
                .unwrap();
            assert!(resp.is_ok());
            assert_eq!(resp.data, b"PACE-4.0-OK");
        }

        // Wrong CAN fails closed with TokenCanIncorrect on AES-256 + BrainpoolP384r1
        let info = PaceInfo {
            cipher: PaceCipher::Aes256,
            curve: PaceCurve::BrainpoolP384r1,
        };
        let mut card = MockPaceCard::new(info, &can_pwd, vec![0x42; 16]);
        let wrong = PacePassword::can("000000");
        assert_eq!(
            PaceSecureChannel::establish_with_password(&mut card, &wrong, info).err(),
            Some(DnieError::TokenCanIncorrect)
        );
    }
}
