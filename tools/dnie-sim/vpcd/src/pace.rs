//! BSI TR-03110 / ICAO Doc 9303 Part 11 **PACE-ECDH-GM-AES-CBC-CMAC-128** (CAN-based)
//! and ISO/IEC 7816-4 Secure Messaging (`CLA = 0x0C`) for contactless Spanish DNIe 3.0 / 4.0.
//!
//! Includes both the card-side [`PaceCardState`] responder and a reusable [`PaceClient`]
//! implementation supporting `brainpoolP256r1` (parameter ID `13`, Spanish DNIe standard)
//! and `secp256r1` (parameter ID `12`).

use crate::apdu::{
    CommandApdu, ResponseApdu, SW_CONDITIONS_NOT_SATISFIED, SW_OK, SW_SECURITY_NOT_SATISFIED,
    SW_SM_DATA_INCORRECT, SW_SM_DATA_MISSING, SW_WRONG_DATA,
};
use dnie_sim_core::profile::PaceCurve;
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcPoint, PointConversionForm},
    nid::Nid,
    rand::rand_bytes,
    sha::sha1,
    symm::{Cipher, Crypter, Mode},
};

type BerTlv<'a> = (u8, &'a [u8], &'a [u8]);

/// DER OID value bytes for `id-PACE-ECDH-GM-AES-CBC-CMAC-128` (`0.4.0.127.0.7.2.2.4.2.2`).
pub const OID_PACE_ECDH_GM_AES_CBC_CMAC_128: &[u8] =
    &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02];

/// Password reference byte for MRZ-based PACE (`0x01`) per BSI TR-03110.
pub const PACE_PWD_REF_MRZ: u8 = 0x01;

/// Password reference byte for the 6-digit CAN (Card Access Number) per TR-03110.
pub const PACE_PWD_REF_CAN: u8 = 0x02;

/// Encode `EF.CardAccess` (`FID 01 1C`) DER `SecurityInfos` advertising
/// `id-PACE-ECDH-GM-AES-CBC-CMAC-128` with `curve`.
pub fn build_ef_card_access(curve: PaceCurve) -> Vec<u8> {
    // PaceInfo ::= SEQUENCE { protocol OBJECT IDENTIFIER, version INTEGER (2), parameterId INTEGER }
    let oid = tlv(0x06, OID_PACE_ECDH_GM_AES_CBC_CMAC_128);
    let version = tlv(0x02, &[0x02]);
    let param_id = tlv(0x02, &[curve.parameter_id()]);
    let mut pace_info_body = Vec::new();
    pace_info_body.extend_from_slice(&oid);
    pace_info_body.extend_from_slice(&version);
    pace_info_body.extend_from_slice(&param_id);
    let pace_info = tlv(0x30, &pace_info_body);
    // SecurityInfos ::= SET OF SecurityInfo
    tlv(0x31, &pace_info)
}

/// Active ISO/IEC 7816-4 AES-128-CBC + AES-128-CMAC Secure Messaging channel established by PACE.
#[derive(Clone, Debug)]
pub struct SecureMessagingSession {
    ks_enc: [u8; 16],
    ks_mac: [u8; 16],
    ssc: u128,
}

impl SecureMessagingSession {
    /// Construct a new session with `SSC = 0` from derived PACE session keys.
    pub const fn new(ks_enc: [u8; 16], ks_mac: [u8; 16]) -> Self {
        Self {
            ks_enc,
            ks_mac,
            ssc: 0,
        }
    }

    fn next_iv(&self) -> [u8; 16] {
        let ssc_bytes = self.ssc.to_be_bytes();
        aes128_ecb_block(&self.ks_enc, &ssc_bytes)
    }

    /// Wrap a plaintext Command APDU into an ISO/IEC 7816-4 Secure Messaging C-APDU (`CLA |= 0x0C`).
    pub fn wrap_command(&mut self, plain: &CommandApdu) -> Vec<u8> {
        self.ssc = self.ssc.wrapping_add(1);
        let sm_cla = (plain.cla & 0xFC) | 0x0C;
        let header = [sm_cla, plain.ins, plain.p1, plain.p2];

        let mut protected_dos = Vec::new();
        if !plain.data.is_empty() {
            let iv = self.next_iv();
            let padded = iso7816_pad(&plain.data);
            let ct = aes128_cbc_encrypt_nopad(&self.ks_enc, &iv, &padded);
            let mut val = Vec::with_capacity(1 + ct.len());
            val.push(0x01); // padding-content indicator
            val.extend_from_slice(&ct);
            protected_dos.extend_from_slice(&tlv(0x87, &val));
        }
        if let Some(le) = plain.le {
            let le_bytes = if le == 256 {
                vec![0x00]
            } else if le < 256 {
                vec![le as u8]
            } else if le == 65536 {
                vec![0x00, 0x00]
            } else {
                (le as u16).to_be_bytes().to_vec()
            };
            protected_dos.extend_from_slice(&tlv(0x97, &le_bytes));
        }

        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&self.ssc.to_be_bytes());
        mac_input.extend_from_slice(&iso7816_pad(&header));
        if !protected_dos.is_empty() {
            mac_input.extend_from_slice(&iso7816_pad(&protected_dos));
        }
        let mac = aes128_cmac_8(&self.ks_mac, &mac_input);
        let mut sm_data = protected_dos;
        sm_data.extend_from_slice(&tlv(0x8E, &mac));

        encode_apdu_bytes(sm_cla, plain.ins, plain.p1, plain.p2, &sm_data, Some(0))
    }

    /// Verify MAC and decrypt an incoming Secure Messaging C-APDU into a plaintext [`CommandApdu`].
    pub fn unwrap_command(&mut self, sm_cmd: &CommandApdu) -> Result<CommandApdu, [u8; 2]> {
        if !sm_cmd.is_secure_messaging() {
            return Err(SW_SM_DATA_MISSING);
        }
        self.ssc = self.ssc.wrapping_add(1);
        let dos = parse_ber_tlvs(&sm_cmd.data).map_err(|_| SW_SM_DATA_INCORRECT)?;

        let mut do87: Option<&[u8]> = None;
        let mut do97: Option<&[u8]> = None;
        let mut do8e: Option<&[u8]> = None;
        let mut protected_dos = Vec::new();

        for (tag, val, raw_tlv) in &dos {
            match *tag {
                0x87 => {
                    do87 = Some(val);
                    protected_dos.extend_from_slice(raw_tlv);
                }
                0x97 => {
                    do97 = Some(val);
                    protected_dos.extend_from_slice(raw_tlv);
                }
                0x8E => do8e = Some(val),
                _ => return Err(SW_SM_DATA_INCORRECT),
            }
        }
        let Some(received_mac) = do8e else {
            return Err(SW_SM_DATA_MISSING);
        };
        if received_mac.len() != 8 {
            return Err(SW_SM_DATA_INCORRECT);
        }

        let header = [sm_cmd.cla, sm_cmd.ins, sm_cmd.p1, sm_cmd.p2];
        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&self.ssc.to_be_bytes());
        mac_input.extend_from_slice(&iso7816_pad(&header));
        if !protected_dos.is_empty() {
            mac_input.extend_from_slice(&iso7816_pad(&protected_dos));
        }
        let expected_mac = aes128_cmac_8(&self.ks_mac, &mac_input);
        if !openssl::memcmp::eq(received_mac, &expected_mac) {
            return Err(SW_SM_DATA_INCORRECT);
        }

        let plain_data = if let Some(val) = do87 {
            if val.len() < 17 || val[0] != 0x01 || !(val.len() - 1).is_multiple_of(16) {
                return Err(SW_SM_DATA_INCORRECT);
            }
            let iv = self.next_iv();
            let padded = aes128_cbc_decrypt_nopad(&self.ks_enc, &iv, &val[1..]);
            iso7816_unpad(&padded).ok_or(SW_SM_DATA_INCORRECT)?
        } else {
            Vec::new()
        };

        let le = match do97 {
            None => None,
            Some([0x00]) => Some(256),
            Some([b]) => Some(*b as usize),
            Some([0x00, 0x00]) => Some(65536),
            Some([hi, lo]) => Some(u16::from_be_bytes([*hi, *lo]) as usize),
            _ => return Err(SW_SM_DATA_INCORRECT),
        };

        Ok(CommandApdu {
            cla: sm_cmd.cla & !0x0C,
            ins: sm_cmd.ins,
            p1: sm_cmd.p1,
            p2: sm_cmd.p2,
            data: plain_data,
            le,
        })
    }

    /// Wrap a plaintext [`ResponseApdu`] into a Secure Messaging R-APDU (`DO'87' || DO'99' || DO'8E' || SW`).
    pub fn wrap_response(&mut self, plain: &ResponseApdu) -> ResponseApdu {
        self.ssc = self.ssc.wrapping_add(1);
        let mut protected_dos = Vec::new();
        if !plain.data.is_empty() {
            let iv = self.next_iv();
            let padded = iso7816_pad(&plain.data);
            let ct = aes128_cbc_encrypt_nopad(&self.ks_enc, &iv, &padded);
            let mut val = Vec::with_capacity(1 + ct.len());
            val.push(0x01);
            val.extend_from_slice(&ct);
            protected_dos.extend_from_slice(&tlv(0x87, &val));
        }
        protected_dos.extend_from_slice(&tlv(0x99, &plain.sw));

        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&self.ssc.to_be_bytes());
        mac_input.extend_from_slice(&iso7816_pad(&protected_dos));
        let mac = aes128_cmac_8(&self.ks_mac, &mac_input);

        let mut out = protected_dos;
        out.extend_from_slice(&tlv(0x8E, &mac));
        ResponseApdu {
            data: out,
            sw: plain.sw,
        }
    }

    /// Verify MAC and decrypt an incoming Secure Messaging R-APDU into a plaintext [`ResponseApdu`].
    pub fn unwrap_response(&mut self, raw_resp: &[u8]) -> Result<ResponseApdu, &'static str> {
        if raw_resp.len() < 2 {
            return Err("truncated response APDU");
        }
        self.ssc = self.ssc.wrapping_add(1);
        let body = &raw_resp[..raw_resp.len() - 2];
        let dos = parse_ber_tlvs(body).map_err(|_| "malformed SM response TLV")?;

        let mut do87: Option<&[u8]> = None;
        let mut do99: Option<[u8; 2]> = None;
        let mut do8e: Option<&[u8]> = None;
        let mut protected_dos = Vec::new();

        for (tag, val, raw_tlv) in &dos {
            match *tag {
                0x87 => {
                    do87 = Some(val);
                    protected_dos.extend_from_slice(raw_tlv);
                }
                0x99 => {
                    if val.len() != 2 {
                        return Err("invalid DO'99' status word length");
                    }
                    do99 = Some([val[0], val[1]]);
                    protected_dos.extend_from_slice(raw_tlv);
                }
                0x8E => do8e = Some(val),
                _ => return Err("unexpected SM response DO"),
            }
        }
        let received_mac = do8e.ok_or("missing DO'8E' MAC")?;
        if received_mac.len() != 8 {
            return Err("invalid DO'8E' MAC length");
        }
        let sw = do99.ok_or("missing DO'99' status word")?;

        let mut mac_input = Vec::new();
        mac_input.extend_from_slice(&self.ssc.to_be_bytes());
        mac_input.extend_from_slice(&iso7816_pad(&protected_dos));
        let expected_mac = aes128_cmac_8(&self.ks_mac, &mac_input);
        if !openssl::memcmp::eq(received_mac, &expected_mac) {
            return Err("SM response MAC verification failed");
        }

        let data = if let Some(val) = do87 {
            if val.len() < 17 || val[0] != 0x01 || !(val.len() - 1).is_multiple_of(16) {
                return Err("malformed DO'87' cryptogram");
            }
            let iv = self.next_iv();
            let padded = aes128_cbc_decrypt_nopad(&self.ks_enc, &iv, &val[1..]);
            iso7816_unpad(&padded).ok_or("invalid ISO 7816-4 padding in response")?
        } else {
            Vec::new()
        };

        Ok(ResponseApdu { data, sw })
    }
}

/// Card-side PACE handshake state machine.
pub struct PaceCardState {
    curve: PaceCurve,
    stage: PaceStage,
    sm: Option<SecureMessagingSession>,
}

enum PaceStage {
    Idle,
    MseSelected {
        pwd_ref: u8,
    },
    NonceSent {
        nonce_s: [u8; 16],
    },
    Mapped {
        mapped_g_uncompressed: Vec<u8>,
    },
    KeyAgreed {
        ks_enc: [u8; 16],
        ks_mac: [u8; 16],
        pk_pcd2: Vec<u8>,
        pk_icc2: Vec<u8>,
    },
}

impl PaceCardState {
    /// Create a fresh card-side PACE state machine configured for `curve`.
    pub fn new(curve: PaceCurve) -> Self {
        Self {
            curve,
            stage: PaceStage::Idle,
            sm: None,
        }
    }

    /// Reset any in-progress handshake and drop any established Secure Messaging channel.
    pub fn reset(&mut self) {
        self.stage = PaceStage::Idle;
        self.sm = None;
    }

    /// Whether a PACE Secure Messaging channel is currently active.
    pub fn is_established(&self) -> bool {
        self.sm.is_some()
    }

    /// Mutable reference to the active Secure Messaging session, if established.
    pub fn session_mut(&mut self) -> Option<&mut SecureMessagingSession> {
        self.sm.as_mut()
    }

    /// Handle `MSE:Set AT` (`00 22 C1 A4`) selecting `id-PACE-ECDH-GM-AES-CBC-CMAC-128` + MRZ (`0x01`) or CAN (`0x02`).
    pub fn handle_mse_set_at(&mut self, data: &[u8]) -> ResponseApdu {
        let Ok(tlvs) = parse_ber_tlvs(data) else {
            return ResponseApdu::status(SW_WRONG_DATA);
        };
        let mut oid_ok = false;
        let mut pwd_ref: Option<u8> = None;
        for (tag, val, _) in tlvs {
            match tag {
                0x80 if val == OID_PACE_ECDH_GM_AES_CBC_CMAC_128 => oid_ok = true,
                0x83 if val == [PACE_PWD_REF_MRZ] => pwd_ref = Some(PACE_PWD_REF_MRZ),
                0x83 if val == [PACE_PWD_REF_CAN] => pwd_ref = Some(PACE_PWD_REF_CAN),
                0x84 if val == [self.curve.parameter_id()] => {}
                0x84 => return ResponseApdu::status(SW_WRONG_DATA),
                _ => {}
            }
        }
        let Some(pwd_ref) = pwd_ref else {
            return ResponseApdu::status(SW_WRONG_DATA);
        };
        if !oid_ok {
            return ResponseApdu::status(SW_WRONG_DATA);
        }
        self.stage = PaceStage::MseSelected { pwd_ref };
        self.sm = None;
        ResponseApdu::status(SW_OK)
    }

    /// Handle one step of `GENERAL AUTHENTICATE` (`10/00 86 00 00`).
    ///
    /// Supports both CAN (`pwd_ref = 0x02`) and MRZ (`pwd_ref = 0x01`, using `mrz_seed`).
    pub fn handle_general_authenticate(
        &mut self,
        can: &str,
        mrz_seed: &[u8; 20],
        data: &[u8],
    ) -> ResponseApdu {
        let Ok(outer) = parse_ber_tlvs(data) else {
            return ResponseApdu::status(SW_WRONG_DATA);
        };
        if outer.len() != 1 || outer[0].0 != 0x7C {
            return ResponseApdu::status(SW_WRONG_DATA);
        }
        let Ok(inner) = parse_ber_tlvs(outer[0].1) else {
            return ResponseApdu::status(SW_WRONG_DATA);
        };

        let group = ec_group(self.curve);
        let mut ctx = BigNumContext::new().expect("bn ctx");

        let current = std::mem::replace(&mut self.stage, PaceStage::Idle);
        match current {
            PaceStage::MseSelected { pwd_ref } => {
                // Step 1: empty 7C -> send encrypted nonce s (Tag 0x80)
                if !inner.is_empty() {
                    return ResponseApdu::status(SW_WRONG_DATA);
                }
                let mut nonce_s = [0u8; 16];
                if rand_bytes(&mut nonce_s).is_err() {
                    return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
                }
                let k_pi = if pwd_ref == PACE_PWD_REF_MRZ {
                    pace_kdf(mrz_seed, 3)
                } else {
                    pace_kdf(can.as_bytes(), 3)
                };
                let z = aes128_cbc_encrypt_nopad(&k_pi, &[0u8; 16], &nonce_s);
                self.stage = PaceStage::NonceSent { nonce_s };
                ResponseApdu::ok(tlv(0x7C, &tlv(0x80, &z)))
            }
            PaceStage::NonceSent { nonce_s } => {
                // Step 2: receive PK_PCD1 (Tag 0x81), reply PK_ICC1 (Tag 0x82) and compute G' = s*G + H
                let Some(pk_pcd1_bytes) = find_tag(&inner, 0x81) else {
                    return ResponseApdu::status(SW_WRONG_DATA);
                };
                let Ok(pk_pcd1) = EcPoint::from_bytes(&group, pk_pcd1_bytes, &mut ctx) else {
                    return ResponseApdu::status(SW_WRONG_DATA);
                };
                let (sk_icc1, pk_icc1_bytes) = random_ec_keypair(&group, &mut ctx);
                let h = ec_point_mul(&group, &pk_pcd1, &sk_icc1, &mut ctx);
                let s_bn = BigNum::from_slice(&nonce_s).expect("bn");
                let s_g = ec_point_mul_gen(&group, &s_bn, &mut ctx);
                let mut g_prime = EcPoint::new(&group).expect("point");
                g_prime.add(&group, &s_g, &h, &mut ctx).expect("add");
                let mapped_g_uncompressed = g_prime
                    .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
                    .expect("encode G'");
                self.stage = PaceStage::Mapped {
                    mapped_g_uncompressed,
                };
                ResponseApdu::ok(tlv(0x7C, &tlv(0x82, &pk_icc1_bytes)))
            }
            PaceStage::Mapped {
                mapped_g_uncompressed,
            } => {
                // Step 3: receive PK_PCD2 (Tag 0x83) on G', generate PK_ICC2 = sk_icc2 * G', derive session keys
                let Some(pk_pcd2_bytes) = find_tag(&inner, 0x83) else {
                    return ResponseApdu::status(SW_WRONG_DATA);
                };
                let Ok(pk_pcd2) = EcPoint::from_bytes(&group, pk_pcd2_bytes, &mut ctx) else {
                    return ResponseApdu::status(SW_WRONG_DATA);
                };
                let g_prime =
                    EcPoint::from_bytes(&group, &mapped_g_uncompressed, &mut ctx).expect("G'");
                let sk_icc2 = random_scalar(&group, &mut ctx);
                let pk_icc2 = ec_point_mul(&group, &g_prime, &sk_icc2, &mut ctx);
                let pk_icc2_bytes = pk_icc2
                    .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
                    .expect("encode PK_ICC2");
                let shared_pt = ec_point_mul(&group, &pk_pcd2, &sk_icc2, &mut ctx);
                let shared_x = affine_x_bytes(&group, &shared_pt, &mut ctx);
                let ks_enc = pace_kdf(&shared_x, 1);
                let ks_mac = pace_kdf(&shared_x, 2);
                self.stage = PaceStage::KeyAgreed {
                    ks_enc,
                    ks_mac,
                    pk_pcd2: pk_pcd2_bytes.to_vec(),
                    pk_icc2: pk_icc2_bytes.clone(),
                };
                ResponseApdu::ok(tlv(0x7C, &tlv(0x84, &pk_icc2_bytes)))
            }
            PaceStage::KeyAgreed {
                ks_enc,
                ks_mac,
                pk_pcd2,
                pk_icc2,
            } => {
                // Step 4: verify terminal token T_PCD (Tag 0x85), return card token T_ICC (Tag 0x86)
                let Some(t_pcd) = find_tag(&inner, 0x85) else {
                    return ResponseApdu::status(SW_WRONG_DATA);
                };
                let expected_t_pcd = pace_auth_token(&ks_mac, &pk_icc2);
                if t_pcd.len() != 8 || !openssl::memcmp::eq(t_pcd, &expected_t_pcd) {
                    return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
                }
                let t_icc = pace_auth_token(&ks_mac, &pk_pcd2);
                self.sm = Some(SecureMessagingSession::new(ks_enc, ks_mac));
                self.stage = PaceStage::Idle;
                ResponseApdu::ok(tlv(0x7C, &tlv(0x86, &t_icc)))
            }
            PaceStage::Idle => ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED),
        }
    }
}

/// Reusable BSI TR-03110 PACE-ECDH-GM-AES-CBC-CMAC-128 terminal/client helper.
///
/// Drives any APDU transport closure `transceive(&[u8]) -> Result<Vec<u8>, String>` (such as
/// `Iso7816Card::process_apdu`, `vpcd`, or a virtual/real NFC `IsoDep` bridge) to establish a
/// [`SecureMessagingSession`] using a 6-digit CAN.
pub struct PaceClient;

impl PaceClient {
    /// Execute the full 4-step PACE-ECDH-GM handshake with a 6-digit `can` over `transceive`.
    pub fn establish<F>(
        can: &str,
        curve: PaceCurve,
        transceive: F,
    ) -> Result<SecureMessagingSession, String>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
    {
        Self::establish_with_secret(PACE_PWD_REF_CAN, can.as_bytes(), curve, transceive)
    }

    /// Execute the full 4-step PACE-ECDH-GM handshake using the 20-byte MRZ password seed
    /// (`SHA-1(doc_num || check || dob || check || doe || check)`, `pwd_ref = 0x01`).
    pub fn establish_with_mrz<F>(
        mrz_seed: &[u8; 20],
        curve: PaceCurve,
        transceive: F,
    ) -> Result<SecureMessagingSession, String>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
    {
        Self::establish_with_secret(PACE_PWD_REF_MRZ, mrz_seed, curve, transceive)
    }

    fn establish_with_secret<F>(
        pwd_ref: u8,
        secret: &[u8],
        curve: PaceCurve,
        mut transceive: F,
    ) -> Result<SecureMessagingSession, String>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
    {
        // 1. MSE:Set AT (00 22 C1 A4)
        let mut mse_data = Vec::new();
        mse_data.extend_from_slice(&tlv(0x80, OID_PACE_ECDH_GM_AES_CBC_CMAC_128));
        mse_data.extend_from_slice(&tlv(0x83, &[pwd_ref]));
        mse_data.extend_from_slice(&tlv(0x84, &[curve.parameter_id()]));
        let mse_apdu = encode_apdu_bytes(0x00, 0x22, 0xC1, 0xA4, &mse_data, None);
        expect_ok(&transceive(&mse_apdu)?, "MSE:Set AT")?;

        let group = ec_group(curve);
        let mut ctx = BigNumContext::new().map_err(|e| e.to_string())?;

        // 2. Step 1: request encrypted nonce (10 86 00 00 02 7C 00 00)
        let step1_apdu = encode_apdu_bytes(0x10, 0x86, 0x00, 0x00, &[0x7C, 0x00], Some(0));
        let step1_data = expect_ok(&transceive(&step1_apdu)?, "PACE Step 1")?;
        let enc_nonce = extract_7c_tag(&step1_data, 0x80)?;
        if enc_nonce.len() != 16 {
            return Err("PACE Step 1 encrypted nonce must be 16 bytes".to_owned());
        }
        let k_pi = pace_kdf(secret, 3);
        let nonce_s = aes128_cbc_decrypt_nopad(&k_pi, &[0u8; 16], &enc_nonce);

        // 3. Step 2: Generic Mapping key exchange
        let (sk_pcd1, pk_pcd1_bytes) = random_ec_keypair(&group, &mut ctx);
        let step2_apdu = encode_apdu_bytes(
            0x10,
            0x86,
            0x00,
            0x00,
            &tlv(0x7C, &tlv(0x81, &pk_pcd1_bytes)),
            Some(0),
        );
        let step2_data = expect_ok(&transceive(&step2_apdu)?, "PACE Step 2")?;
        let pk_icc1_bytes = extract_7c_tag(&step2_data, 0x82)?;
        let pk_icc1 = EcPoint::from_bytes(&group, &pk_icc1_bytes, &mut ctx)
            .map_err(|e| format!("invalid PK_ICC1: {e}"))?;
        let h = ec_point_mul(&group, &pk_icc1, &sk_pcd1, &mut ctx);
        let s_bn = BigNum::from_slice(&nonce_s).map_err(|e| e.to_string())?;
        let s_g = ec_point_mul_gen(&group, &s_bn, &mut ctx);
        let mut g_prime = EcPoint::new(&group).map_err(|e| e.to_string())?;
        g_prime
            .add(&group, &s_g, &h, &mut ctx)
            .map_err(|e| e.to_string())?;

        // 4. Step 3: Key Agreement on mapped generator G'
        let sk_pcd2 = random_scalar(&group, &mut ctx);
        let pk_pcd2 = ec_point_mul(&group, &g_prime, &sk_pcd2, &mut ctx);
        let pk_pcd2_bytes = pk_pcd2
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .map_err(|e| e.to_string())?;
        let step3_apdu = encode_apdu_bytes(
            0x10,
            0x86,
            0x00,
            0x00,
            &tlv(0x7C, &tlv(0x83, &pk_pcd2_bytes)),
            Some(0),
        );
        let step3_data = expect_ok(&transceive(&step3_apdu)?, "PACE Step 3")?;
        let pk_icc2_bytes = extract_7c_tag(&step3_data, 0x84)?;
        let pk_icc2 = EcPoint::from_bytes(&group, &pk_icc2_bytes, &mut ctx)
            .map_err(|e| format!("invalid PK_ICC2: {e}"))?;
        let shared_pt = ec_point_mul(&group, &pk_icc2, &sk_pcd2, &mut ctx);
        let shared_x = affine_x_bytes(&group, &shared_pt, &mut ctx);
        let ks_enc = pace_kdf(&shared_x, 1);
        let ks_mac = pace_kdf(&shared_x, 2);

        // 5. Step 4: Mutual Authentication
        let t_pcd = pace_auth_token(&ks_mac, &pk_icc2_bytes);
        let step4_apdu = encode_apdu_bytes(
            0x00,
            0x86,
            0x00,
            0x00,
            &tlv(0x7C, &tlv(0x85, &t_pcd)),
            Some(0),
        );
        let step4_data = expect_ok(&transceive(&step4_apdu)?, "PACE Step 4")?;
        let t_icc = extract_7c_tag(&step4_data, 0x86)?;
        let expected_t_icc = pace_auth_token(&ks_mac, &pk_pcd2_bytes);
        if t_icc.len() != 8 || !openssl::memcmp::eq(&t_icc, &expected_t_icc) {
            return Err("PACE card authentication token T_ICC mismatch".to_owned());
        }

        Ok(SecureMessagingSession::new(ks_enc, ks_mac))
    }
}

// --- Cryptographic & TLV helpers ---

fn ec_group(curve: PaceCurve) -> EcGroup {
    let nid = match curve {
        PaceCurve::BrainpoolP256r1 => Nid::BRAINPOOL_P256R1,
        PaceCurve::NistP256 => Nid::X9_62_PRIME256V1,
    };
    EcGroup::from_curve_name(nid).expect("supported PACE curve")
}

fn random_scalar(group: &EcGroup, ctx: &mut BigNumContext) -> BigNum {
    let mut order = BigNum::new().expect("bn");
    group.order(&mut order, ctx).expect("order");
    loop {
        let mut buf = [0u8; 32];
        rand_bytes(&mut buf).expect("rand");
        let k = BigNum::from_slice(&buf).expect("bn");
        let mut rem = BigNum::new().expect("bn");
        rem.nnmod(&k, &order, ctx).expect("mod");
        if rem > BigNum::from_u32(0).expect("zero") {
            return rem;
        }
    }
}

fn random_ec_keypair(group: &EcGroup, ctx: &mut BigNumContext) -> (BigNum, Vec<u8>) {
    let sk = random_scalar(group, ctx);
    let pk = ec_point_mul_gen(group, &sk, ctx);
    let bytes = pk
        .to_bytes(group, PointConversionForm::UNCOMPRESSED, ctx)
        .expect("encode pk");
    (sk, bytes)
}

fn ec_point_mul_gen(group: &EcGroup, scalar: &BigNum, ctx: &mut BigNumContext) -> EcPoint {
    let mut pt = EcPoint::new(group).expect("point");
    pt.mul_generator2(group, scalar, ctx).expect("mul_gen");
    pt
}

fn ec_point_mul(
    group: &EcGroup,
    base: &EcPoint,
    scalar: &BigNum,
    ctx: &mut BigNumContext,
) -> EcPoint {
    let mut pt = EcPoint::new(group).expect("point");
    pt.mul2(group, base, scalar, ctx).expect("mul");
    pt
}

fn affine_x_bytes(group: &EcGroup, pt: &EcPoint, ctx: &mut BigNumContext) -> Vec<u8> {
    let mut x = BigNum::new().expect("x");
    let mut y = BigNum::new().expect("y");
    pt.affine_coordinates(group, &mut x, &mut y, ctx)
        .expect("affine");
    x.to_vec_padded(32).expect("padded x")
}

/// BSI TR-03110 Part 3 §A.2.3 KDF for AES-128 (`SHA-1(K || c_be32)[..16]`).
fn pace_kdf(secret: &[u8], counter: u32) -> [u8; 16] {
    let mut buf = Vec::with_capacity(secret.len() + 4);
    buf.extend_from_slice(secret);
    buf.extend_from_slice(&counter.to_be_bytes());
    let hash = sha1(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

/// TR-03110 Part 3 §4.4.1 authentication token: `AES-CMAC(KSMac, 7F49 { 06 OID, 86 PK })[..8]`.
fn pace_auth_token(ks_mac: &[u8; 16], pk_uncompressed: &[u8]) -> [u8; 8] {
    let mut inner = Vec::new();
    inner.extend_from_slice(&tlv(0x06, OID_PACE_ECDH_GM_AES_CBC_CMAC_128));
    inner.extend_from_slice(&tlv(0x86, pk_uncompressed));
    let mut obj = vec![0x7F, 0x49];
    encode_ber_len(&mut obj, inner.len());
    obj.extend_from_slice(&inner);
    aes128_cmac_8(ks_mac, &obj)
}

fn aes128_ecb_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let mut crypter = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, key, None).expect("ecb");
    crypter.pad(false);
    let mut out = [0u8; 32];
    let n = crypter.update(block, &mut out).expect("update");
    let m = crypter.finalize(&mut out[n..]).expect("final");
    debug_assert_eq!(n + m, 16);
    let mut res = [0u8; 16];
    res.copy_from_slice(&out[..16]);
    res
}

fn aes128_cbc_encrypt_nopad(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut crypter =
        Crypter::new(Cipher::aes_128_cbc(), Mode::Encrypt, key, Some(iv)).expect("cbc enc");
    crypter.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let n = crypter.update(data, &mut out).expect("update");
    let m = crypter.finalize(&mut out[n..]).expect("final");
    out.truncate(n + m);
    out
}

fn aes128_cbc_decrypt_nopad(key: &[u8; 16], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut crypter =
        Crypter::new(Cipher::aes_128_cbc(), Mode::Decrypt, key, Some(iv)).expect("cbc dec");
    crypter.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let n = crypter.update(data, &mut out).expect("update");
    let m = crypter.finalize(&mut out[n..]).expect("final");
    out.truncate(n + m);
    out
}

/// RFC 4493 AES-128-CMAC returning the full 16-byte tag.
pub(crate) fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let l = aes128_ecb_block(key, &[0u8; 16]);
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
        x = aes128_ecb_block(key, &y);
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
    aes128_ecb_block(key, &last)
}

fn aes128_cmac_8(key: &[u8; 16], msg: &[u8]) -> [u8; 8] {
    let full = aes128_cmac(key, msg);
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

fn find_tag<'a>(tlvs: &[BerTlv<'a>], tag: u8) -> Option<&'a [u8]> {
    tlvs.iter().find(|(t, _, _)| *t == tag).map(|(_, v, _)| *v)
}

fn extract_7c_tag(data: &[u8], inner_tag: u8) -> Result<Vec<u8>, String> {
    let outer = parse_ber_tlvs(data).map_err(|_| "malformed 7C envelope")?;
    let body = find_tag(&outer, 0x7C).ok_or("missing 7C envelope")?;
    let inner = parse_ber_tlvs(body).map_err(|_| "malformed inner 7C TLV")?;
    find_tag(&inner, inner_tag)
        .map(|s| s.to_vec())
        .ok_or_else(|| format!("missing PACE tag 0x{inner_tag:02X}"))
}

fn expect_ok(raw: &[u8], step: &str) -> Result<Vec<u8>, String> {
    if raw.len() < 2 {
        return Err(format!("{step}: truncated response"));
    }
    let sw = [raw[raw.len() - 2], raw[raw.len() - 1]];
    if sw != SW_OK {
        return Err(format!(
            "{step}: card returned SW={:02X}{:02X}",
            sw[0], sw[1]
        ));
    }
    Ok(raw[..raw.len() - 2].to_vec())
}

fn encode_apdu_bytes(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<usize>) -> Vec<u8> {
    let mut out = vec![cla, ins, p1, p2];
    let extended = data.len() > 255 || le.is_some_and(|l| l > 256);
    if !data.is_empty() {
        if extended {
            out.push(0x00);
            out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        } else {
            out.push(data.len() as u8);
        }
        out.extend_from_slice(data);
    }
    if let Some(l) = le {
        if extended {
            if data.is_empty() {
                out.push(0x00);
            }
            let enc = if l == 65536 { 0u16 } else { l as u16 };
            out.extend_from_slice(&enc.to_be_bytes());
        } else {
            let enc = if l == 256 { 0u8 } else { l as u8 };
            out.push(enc);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apdu::SW_WRONG_LENGTH;

    #[test]
    fn aes128_cmac_matches_rfc4493_test_vectors() {
        // RFC 4493 Section 4: K = 2b7e151628aed2a6abf7158809cf4f3c
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        // Example 1: M = <empty> -> bb1d6929e95937287fa37d129b756746
        assert_eq!(
            aes128_cmac(&key, &[]),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46
            ]
        );
        // Example 2: M = 6bc1bee22e409f96e93d7e117393172a -> 070a16b46b4d4144f79bdd9dd04a287c
        let m16 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        assert_eq!(
            aes128_cmac(&key, &m16),
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c
            ]
        );
    }

    #[test]
    fn pace_client_and_card_complete_handshake_on_brainpool_and_nist() {
        for curve in [PaceCurve::BrainpoolP256r1, PaceCurve::NistP256] {
            let mut card = PaceCardState::new(curve);
            let can = "654321";
            let mut client_sm = PaceClient::establish(can, curve, |apdu| {
                let parsed = CommandApdu::parse(apdu).map_err(|sw| format!("{sw:02X?}"))?;
                let resp = match parsed.ins {
                    0x22 => card.handle_mse_set_at(&parsed.data),
                    0x86 => card.handle_general_authenticate(can, &[0u8; 20], &parsed.data),
                    _ => ResponseApdu::status(SW_WRONG_LENGTH),
                };
                Ok(resp.to_bytes())
            })
            .expect("PACE handshake succeeds");

            assert!(card.is_established());

            // Verify bidirectional Secure Messaging command/response round-trip
            let plain_cmd = CommandApdu {
                cla: 0x00,
                ins: 0xA4,
                p1: 0x02,
                p2: 0x0C,
                data: vec![0x01, 0x01],
                le: None,
            };
            let sm_wire = client_sm.wrap_command(&plain_cmd);
            let parsed_sm = CommandApdu::parse(&sm_wire).unwrap();
            let unwrapped = card
                .session_mut()
                .unwrap()
                .unwrap_command(&parsed_sm)
                .unwrap();
            assert_eq!(unwrapped, plain_cmd);

            let plain_resp = ResponseApdu::ok(b"SYNTHETIC-DG1-MRZ".to_vec());
            let sm_resp = card.session_mut().unwrap().wrap_response(&plain_resp);
            let unwrapped_resp = client_sm.unwrap_response(&sm_resp.to_bytes()).unwrap();
            assert_eq!(unwrapped_resp, plain_resp);
        }
    }
}
