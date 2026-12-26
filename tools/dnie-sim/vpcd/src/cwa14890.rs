//! Contact Spanish DNIe CEN CWA-14890 Secure Messaging card responder, synthetic
//! test-CVCA ISO/IEC 9796-2 CVC hierarchy, DNIe 8-byte-header zlib certificate
//! compression, and reusable [`CwaClient`] helper.
//!
//! Uses a synthetic deterministic test CVCA (`TestCwaKeySet`) so CWA-14890 clients
//! can verify the full mutual authentication, 2-key 3DES-CBC + ISO/IEC 9797-1 Alg 3
//! Retail MAC Secure Messaging (`CLA = 0x0C`), and zlib-compressed certificate reads
//! end-to-end without physical hardware or real Spanish Police DGP CVCA keys.

use crate::apdu::{
    CommandApdu, ResponseApdu, SW_CONDITIONS_NOT_SATISFIED, SW_OK, SW_SECURITY_NOT_SATISFIED,
    SW_SM_DATA_INCORRECT, SW_SM_DATA_MISSING, SW_WRONG_DATA, SW_WRONG_LENGTH,
};
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use openssl::{
    bn::BigNum,
    rand::rand_bytes,
    rsa::{Padding, Rsa},
    sha::sha1,
    symm::{Cipher, Crypter, Mode},
};
use std::{
    io::{Read, Write},
    sync::OnceLock,
};

/// Public key reference for the test Root CVCA (`02 0F`).
pub const ROOT_CVCA_KEYREF: &[u8] = &[0x02, 0x0F];
/// Private key reference for the test ICC mutual-auth key (`02 1F`).
pub const ICC_PRIV_KEYREF: &[u8] = &[0x02, 0x1F];
/// Synthetic 7-byte DNIe chip serial number returned by `90 B8 00 00 07`.
pub const TEST_SN_ICC_7: [u8; 7] = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD];
/// Synthetic 8-byte IFD serial number.
pub const TEST_SN_IFD: [u8; 8] = [0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
/// Synthetic Sub-CA CHR (`esSDIt01`).
pub const TEST_SUB_CA_CHR: &[u8] = b"esSDIt01";
/// Synthetic IFD CHR (12 bytes).
pub const TEST_IFD_CHR: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
];
/// Synthetic ICC CHR (12 bytes).
pub const TEST_ICC_CHR: &[u8] = &[
    0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD,
];
/// Synthetic Root CVCA CAR (8 bytes).
const TEST_ROOT_CAR: &[u8] = b"esRDIt00";
/// Dummy 7-byte CHA + 10-byte OID matching DNIe CVC body framing.
const TEST_CVC_CHA: &[u8] = &[0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
const TEST_CVC_OID: &[u8] = &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x02, 0x01, 0x02];

/// Synthetic RSA-1024 CEN CWA-14890 test keyset and ISO/IEC 9796-2 CVCs.
#[derive(Clone)]
pub struct TestCwaKeySet {
    /// Synthetic Root CVCA public modulus (`n`, 128 bytes).
    pub root_ca_n: Vec<u8>,
    /// Synthetic Root CVCA public exponent (`e`).
    pub root_ca_e: Vec<u8>,
    /// Synthetic Sub-CA CVC (`3F00/6020`), signed by Root CVCA.
    pub c_cv_ca: Vec<u8>,
    /// Synthetic ICC CVC (`3F00/601F`), signed by Sub-CA.
    pub c_cv_icc: Vec<u8>,
    /// Synthetic IFD PIN-channel CVC, signed by Sub-CA.
    pub c_cv_ifd_pin: Vec<u8>,
    /// Synthetic ICC RSA-1024 private key (DER PKCS#1).
    icc_priv_der: Vec<u8>,
    /// Synthetic IFD RSA-1024 private key (DER PKCS#1).
    ifd_priv_der: Vec<u8>,
}

impl TestCwaKeySet {
    /// Return a cached process-wide synthetic CWA-14890 test keyset.
    pub fn shared() -> &'static Self {
        static SHARED: OnceLock<TestCwaKeySet> = OnceLock::new();
        SHARED.get_or_init(Self::generate)
    }

    /// Generate a fresh synthetic RSA-1024 CWA-14890 hierarchy with valid ISO/IEC 9796-2 CVCs.
    pub fn generate() -> Self {
        let root_rsa = Rsa::generate(1024).expect("RSA-1024 root");
        let sub_rsa = Rsa::generate(1024).expect("RSA-1024 sub");
        let icc_rsa = Rsa::generate(1024).expect("RSA-1024 icc");
        let ifd_rsa = Rsa::generate(1024).expect("RSA-1024 ifd");

        let root_ca_n = root_rsa.n().to_vec_padded(128).expect("n");
        let root_ca_e = root_rsa.e().to_vec();

        let c_cv_ca = build_iso9796_2_cvc(&root_rsa, TEST_ROOT_CAR, TEST_SUB_CA_CHR, &sub_rsa);
        let c_cv_icc = build_iso9796_2_cvc(&sub_rsa, TEST_SUB_CA_CHR, TEST_ICC_CHR, &icc_rsa);
        let c_cv_ifd_pin = build_iso9796_2_cvc(&sub_rsa, TEST_SUB_CA_CHR, TEST_IFD_CHR, &ifd_rsa);

        Self {
            root_ca_n,
            root_ca_e,
            c_cv_ca,
            c_cv_icc,
            c_cv_ifd_pin,
            icc_priv_der: icc_rsa.private_key_to_der().expect("icc der"),
            ifd_priv_der: ifd_rsa.private_key_to_der().expect("ifd der"),
        }
    }

    fn icc_rsa(&self) -> Rsa<openssl::pkey::Private> {
        Rsa::private_key_from_der(&self.icc_priv_der).expect("icc rsa")
    }

    fn ifd_rsa(&self) -> Rsa<openssl::pkey::Private> {
        Rsa::private_key_from_der(&self.ifd_priv_der).expect("ifd rsa")
    }

    /// Serialize this synthetic test keyset as JSON for test clients verifying contact CWA-14890 SM.
    pub fn export_json(&self) -> String {
        let ifd = self.ifd_rsa();
        let ifd_pin_n = ifd.n().to_vec_padded(128).expect("ifd n");
        let ifd_pin_d = ifd.d().to_vec_padded(128).expect("ifd d");
        let arr = |bytes: &[u8]| -> String {
            let mut s = String::from("[");
            for (idx, b) in bytes.iter().enumerate() {
                if idx > 0 {
                    s.push(',');
                }
                s.push_str(&b.to_string());
            }
            s.push(']');
            s
        };
        format!(
            "{{\"root_ca_n\":{},\"root_ca_e\":{},\"ifd_pin_n\":{},\"ifd_pin_d\":{},\"c_cv_ca\":{},\"c_cv_ifd_pin\":{},\"root_ca_keyref\":{},\"icc_priv_keyref\":{},\"cvc_intca_keyref\":{},\"cvc_ifd_pin_keyref\":{},\"sn_ifd_pin\":{}}}",
            arr(&self.root_ca_n),
            arr(&self.root_ca_e),
            arr(&ifd_pin_n),
            arr(&ifd_pin_d),
            arr(&self.c_cv_ca),
            arr(&self.c_cv_ifd_pin),
            arr(ROOT_CVCA_KEYREF),
            arr(ICC_PRIV_KEYREF),
            arr(TEST_SUB_CA_CHR),
            arr(TEST_IFD_CHR),
            arr(&TEST_SN_IFD),
        )
    }
}

/// Compress a raw DER X.509 certificate into Spanish DNIe 8-byte-header zlib format:
/// `[u32 LE uncompressed_len][u32 LE compressed_len][zlib stream]`.
pub fn compress_dnie_cert(der: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(der).expect("zlib write");
    let compressed = encoder.finish().expect("zlib finish");
    let mut out = Vec::with_capacity(8 + compressed.len());
    out.extend_from_slice(&(der.len() as u32).to_le_bytes());
    out.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
    out.extend_from_slice(&compressed);
    out
}

/// Decompress a Spanish DNIe 8-byte-header zlib certificate back to raw DER bytes.
pub fn decompress_dnie_cert(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    if raw.len() < 10 {
        return Err("truncated DNIe compressed certificate");
    }
    let uncompressed_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let compressed_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    if uncompressed_len == 0 || uncompressed_len > 65536 || 8 + compressed_len > raw.len() {
        return Err("invalid DNIe compressed certificate header");
    }
    let mut dec = ZlibDecoder::new(&raw[8..8 + compressed_len]);
    let mut out = Vec::with_capacity(uncompressed_len);
    dec.read_to_end(&mut out)
        .map_err(|_| "zlib decode failed")?;
    if out.len() != uncompressed_len {
        return Err("DNIe certificate uncompressed length mismatch");
    }
    Ok(out)
}

/// Active CEN CWA-14890 Secure Messaging session (2-key 3DES-CBC + ISO 9797-1 Alg 3 Retail MAC).
#[derive(Clone, Debug)]
pub struct CwaSmSession {
    k_enc: [u8; 16],
    k_mac: [u8; 16],
    ssc: u64,
}

impl CwaSmSession {
    /// Construct a CWA-14890 SM session from derived 2-key 3DES keys and initial 8-byte SSC.
    pub const fn new(k_enc: [u8; 16], k_mac: [u8; 16], ssc: u64) -> Self {
        Self { k_enc, k_mac, ssc }
    }

    /// Wrap a plaintext Command APDU into a CWA-14890 SM C-APDU (`CLA |= 0x0C`).
    pub fn wrap_command(&mut self, plain: &CommandApdu) -> Vec<u8> {
        self.ssc = self.ssc.wrapping_add(1);
        let sm_cla = (plain.cla & 0xFC) | 0x0C;
        let header = [sm_cla, plain.ins, plain.p1, plain.p2];

        let mut protected_dos = Vec::new();
        if !plain.data.is_empty() {
            let padded = iso7816_pad8(&plain.data);
            let ct = des_ede_cbc_encrypt_nopad(&self.k_enc, &[0u8; 8], &padded);
            let mut val = Vec::with_capacity(1 + ct.len());
            val.push(0x01);
            val.extend_from_slice(&ct);
            protected_dos.extend_from_slice(&tlv(0x87, &val));
        }
        if let Some(le) = plain.le {
            let le_byte = if le == 256 || le == 0 { 0x00 } else { le as u8 };
            protected_dos.extend_from_slice(&tlv(0x97, &[le_byte]));
        }

        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        mac_in.extend_from_slice(&iso7816_pad8(&header));
        if !protected_dos.is_empty() {
            mac_in.extend_from_slice(&iso7816_pad8(&protected_dos));
        }
        let mac = retail_mac(&self.k_mac, &mac_in);

        let mut sm_data = protected_dos;
        sm_data.extend_from_slice(&tlv(0x8E, &mac));
        encode_apdu_bytes(sm_cla, plain.ins, plain.p1, plain.p2, &sm_data, Some(0))
    }

    /// Verify Retail MAC and decrypt an incoming CWA-14890 SM C-APDU into plaintext.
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
        for (tag, val, raw) in &dos {
            match *tag {
                0x87 => {
                    do87 = Some(val);
                    protected_dos.extend_from_slice(raw);
                }
                0x97 => {
                    do97 = Some(val);
                    protected_dos.extend_from_slice(raw);
                }
                0x8E => do8e = Some(val),
                _ => return Err(SW_SM_DATA_INCORRECT),
            }
        }
        let received_mac = do8e.ok_or(SW_SM_DATA_MISSING)?;
        let header = [sm_cmd.cla, sm_cmd.ins, sm_cmd.p1, sm_cmd.p2];
        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        mac_in.extend_from_slice(&iso7816_pad8(&header));
        if !protected_dos.is_empty() {
            mac_in.extend_from_slice(&iso7816_pad8(&protected_dos));
        }
        let expected_mac = retail_mac(&self.k_mac, &mac_in);
        if received_mac.len() != 8 || !openssl::memcmp::eq(received_mac, &expected_mac) {
            return Err(SW_SM_DATA_INCORRECT);
        }

        let plain_data = if let Some(val) = do87 {
            if val.len() < 9 || val[0] != 0x01 || !(val.len() - 1).is_multiple_of(8) {
                return Err(SW_SM_DATA_INCORRECT);
            }
            let dec = des_ede_cbc_decrypt_nopad(&self.k_enc, &[0u8; 8], &val[1..]);
            iso7816_unpad8(&dec).ok_or(SW_SM_DATA_INCORRECT)?
        } else {
            Vec::new()
        };
        let le = match do97 {
            None => None,
            Some([0x00]) => Some(256),
            Some([b]) => Some(*b as usize),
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

    /// Wrap a plaintext [`ResponseApdu`] into a CWA-14890 SM R-APDU (`DO'87' || DO'99' || DO'8E' || SW`).
    pub fn wrap_response(&mut self, plain: &ResponseApdu) -> ResponseApdu {
        self.ssc = self.ssc.wrapping_add(1);
        let mut protected_dos = Vec::new();
        if !plain.data.is_empty() {
            let padded = iso7816_pad8(&plain.data);
            let ct = des_ede_cbc_encrypt_nopad(&self.k_enc, &[0u8; 8], &padded);
            let mut val = Vec::with_capacity(1 + ct.len());
            val.push(0x01);
            val.extend_from_slice(&ct);
            protected_dos.extend_from_slice(&tlv(0x87, &val));
        }
        protected_dos.extend_from_slice(&tlv(0x99, &plain.sw));
        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        mac_in.extend_from_slice(&iso7816_pad8(&protected_dos));
        let mac = retail_mac(&self.k_mac, &mac_in);

        let mut out = protected_dos;
        out.extend_from_slice(&tlv(0x8E, &mac));
        ResponseApdu {
            data: out,
            sw: plain.sw,
        }
    }

    /// Verify Retail MAC and decrypt an incoming CWA-14890 SM R-APDU into plaintext.
    pub fn unwrap_response(&mut self, raw_resp: &[u8]) -> Result<ResponseApdu, &'static str> {
        if raw_resp.len() < 2 {
            return Err("truncated CWA SM response");
        }
        self.ssc = self.ssc.wrapping_add(1);
        let body = &raw_resp[..raw_resp.len() - 2];
        let dos = parse_ber_tlvs(body).map_err(|_| "malformed CWA SM TLV")?;
        let mut do87: Option<&[u8]> = None;
        let mut do99: Option<[u8; 2]> = None;
        let mut do8e: Option<&[u8]> = None;
        let mut protected_dos = Vec::new();
        for (tag, val, raw) in &dos {
            match *tag {
                0x87 => {
                    do87 = Some(val);
                    protected_dos.extend_from_slice(raw);
                }
                0x99 if val.len() == 2 => {
                    do99 = Some([val[0], val[1]]);
                    protected_dos.extend_from_slice(raw);
                }
                0x8E => do8e = Some(val),
                _ => return Err("unexpected CWA SM response DO"),
            }
        }
        let received_mac = do8e.ok_or("missing DO'8E' MAC")?;
        let sw = do99.ok_or("missing DO'99' status word")?;
        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        mac_in.extend_from_slice(&iso7816_pad8(&protected_dos));
        let expected_mac = retail_mac(&self.k_mac, &mac_in);
        if received_mac.len() != 8 || !openssl::memcmp::eq(received_mac, &expected_mac) {
            return Err("CWA SM Retail MAC mismatch");
        }
        let data = if let Some(val) = do87 {
            if val.len() < 9 || val[0] != 0x01 || !(val.len() - 1).is_multiple_of(8) {
                return Err("malformed DO'87' cryptogram");
            }
            let dec = des_ede_cbc_decrypt_nopad(&self.k_enc, &[0u8; 8], &val[1..]);
            iso7816_unpad8(&dec).ok_or("invalid ISO 7816-4 padding")?
        } else {
            Vec::new()
        };
        Ok(ResponseApdu { data, sw })
    }
}

/// Card-side CEN CWA-14890 mutual authentication state machine.
pub struct CwaCardState {
    keyset: &'static TestCwaKeySet,
    selected_verify_key: VerifyKeyTarget,
    verified_sub_ca: Option<(Vec<u8>, Vec<u8>)>,
    verified_ifd: Option<(Vec<u8>, Vec<u8>)>,
    rnd_icc: Option<[u8; 8]>,
    k_ifd: Option<[u8; 32]>,
    sm: Option<CwaSmSession>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerifyKeyTarget {
    None,
    RootCvca,
    SubCa,
}

impl Default for CwaCardState {
    fn default() -> Self {
        Self::new()
    }
}

impl CwaCardState {
    /// Construct a fresh card-side CWA-14890 state machine using [`TestCwaKeySet::shared`].
    pub fn new() -> Self {
        Self {
            keyset: TestCwaKeySet::shared(),
            selected_verify_key: VerifyKeyTarget::None,
            verified_sub_ca: None,
            verified_ifd: None,
            rnd_icc: None,
            k_ifd: None,
            sm: None,
        }
    }

    /// Reset volatile authentication and drop any active SM channel.
    pub fn reset(&mut self) {
        self.selected_verify_key = VerifyKeyTarget::None;
        self.verified_sub_ca = None;
        self.verified_ifd = None;
        self.rnd_icc = None;
        self.k_ifd = None;
        self.sm = None;
    }

    /// Whether a CWA-14890 Secure Messaging channel is currently active.
    pub fn is_established(&self) -> bool {
        self.sm.is_some()
    }

    /// Mutable access to the active SM session, if established.
    pub fn session_mut(&mut self) -> Option<&mut CwaSmSession> {
        self.sm.as_mut()
    }

    /// Handle `90 B8 00 00 07` (read 7-byte DNIe chip serial number).
    pub fn handle_get_chip_serial(&self) -> ResponseApdu {
        ResponseApdu::ok(TEST_SN_ICC_7.to_vec())
    }

    /// Handle `MSE:SET DST` (`00 22 81 B6`) selecting the CA key for `PSO:VERIFY CERTIFICATE`.
    pub fn handle_mse_set_verify(&mut self, data: &[u8]) -> ResponseApdu {
        let Ok(tlvs) = parse_ber_tlvs(data) else {
            return ResponseApdu::status(SW_WRONG_DATA);
        };
        let keyref = tlvs.iter().find(|(t, _, _)| *t == 0x83).map(|(_, v, _)| *v);
        match keyref {
            Some(v) if v == ROOT_CVCA_KEYREF => {
                self.selected_verify_key = VerifyKeyTarget::RootCvca;
                ResponseApdu::status(SW_OK)
            }
            Some(v) if v == TEST_SUB_CA_CHR && self.verified_sub_ca.is_some() => {
                self.selected_verify_key = VerifyKeyTarget::SubCa;
                ResponseApdu::status(SW_OK)
            }
            _ => ResponseApdu::status(SW_WRONG_DATA),
        }
    }

    /// Handle `PSO:VERIFY CERTIFICATE` (`00 2A 00 AE`) verifying an incoming ISO 9796-2 CVC.
    pub fn handle_verify_certificate(&mut self, data: &[u8]) -> ResponseApdu {
        let (ca_n, ca_e) = match self.selected_verify_key {
            VerifyKeyTarget::RootCvca => (
                self.keyset.root_ca_n.as_slice(),
                self.keyset.root_ca_e.as_slice(),
            ),
            VerifyKeyTarget::SubCa => {
                let Some((ref n, ref e)) = self.verified_sub_ca else {
                    return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
                };
                (n.as_slice(), e.as_slice())
            }
            VerifyKeyTarget::None => return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED),
        };
        let Ok((sub_n, sub_e)) = verify_iso9796_2_cvc(data, ca_n, ca_e) else {
            return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
        };
        match self.selected_verify_key {
            VerifyKeyTarget::RootCvca => self.verified_sub_ca = Some((sub_n, sub_e)),
            VerifyKeyTarget::SubCa => self.verified_ifd = Some((sub_n, sub_e)),
            VerifyKeyTarget::None => {}
        }
        ResponseApdu::status(SW_OK)
    }

    /// Handle `MSE:SET AT` (`00 22 C1 A4`) preparing CWA-14890 mutual authentication.
    pub fn handle_mse_set_at(&mut self, data: &[u8]) -> ResponseApdu {
        if self.verified_ifd.is_none() {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        }
        let Ok(tlvs) = parse_ber_tlvs(data) else {
            return ResponseApdu::status(SW_WRONG_DATA);
        };
        let has_icc = tlvs
            .iter()
            .any(|(t, v, _)| *t == 0x84 && *v == ICC_PRIV_KEYREF);
        if !has_icc {
            return ResponseApdu::status(SW_WRONG_DATA);
        }
        self.sm = None;
        self.rnd_icc = None;
        self.k_ifd = None;
        ResponseApdu::status(SW_OK)
    }

    /// Handle `GET CHALLENGE` (`00 84 00 00 08`) for CWA-14890 mutual authentication.
    pub fn handle_get_challenge(&mut self) -> ResponseApdu {
        let mut rnd = [0u8; 8];
        if rand_bytes(&mut rnd).is_err() {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        }
        self.rnd_icc = Some(rnd);
        ResponseApdu::ok(rnd.to_vec())
    }

    /// Handle `EXTERNAL AUTHENTICATE` (`00 82 00 00`) verifying the IFD's signed `K_IFD` block.
    pub fn handle_external_authenticate(&mut self, data: &[u8]) -> ResponseApdu {
        let (Some((ifd_n, ifd_e)), Some(rnd_icc)) = (&self.verified_ifd, self.rnd_icc) else {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        };
        if data.len() != 128 {
            return ResponseApdu::status(SW_WRONG_LENGTH);
        }
        // Step 1: decrypt outer ICC RSA layer
        let icc = self.keyset.icc_rsa();
        let mut mid = vec![0u8; 128];
        let Ok(n) = icc.private_decrypt(data, &mut mid, Padding::NONE) else {
            return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
        };
        mid.truncate(n);

        // Step 2: verify inner IFD ISO 9796-2 signature
        let Ok(ifd_pub) = rsa_from_pub(ifd_n, ifd_e) else {
            return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
        };
        let Ok(block) = iso9796_2_recover(&mid, &ifd_pub) else {
            return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
        };
        // block = 6A || PRND1(74) || K_IFD(32) || SHA-1(PRND1 || K_IFD || RND.ICC || SN.ICC_8)(20) || BC
        let prnd1 = &block[1..75];
        let k_ifd = &block[75..107];
        let hash_in_block = &block[107..127];

        let mut sn_icc_8 = [0u8; 8];
        sn_icc_8[1..8].copy_from_slice(&TEST_SN_ICC_7);
        let mut expected_in = Vec::with_capacity(74 + 32 + 8 + 8);
        expected_in.extend_from_slice(prnd1);
        expected_in.extend_from_slice(k_ifd);
        expected_in.extend_from_slice(&rnd_icc);
        expected_in.extend_from_slice(&sn_icc_8);
        if !openssl::memcmp::eq(hash_in_block, &sha1(&expected_in)) {
            return ResponseApdu::status(SW_SECURITY_NOT_SATISFIED);
        }

        let mut stored_k_ifd = [0u8; 32];
        stored_k_ifd.copy_from_slice(k_ifd);
        self.k_ifd = Some(stored_k_ifd);
        ResponseApdu::status(SW_OK)
    }

    /// Handle `INTERNAL AUTHENTICATE` (`00 88 00 00`) completing mutual authentication and
    /// activating the CWA-14890 Secure Messaging channel.
    pub fn handle_internal_authenticate(&mut self, data: &[u8]) -> ResponseApdu {
        let (Some((ifd_n, ifd_e)), Some(rnd_icc), Some(k_ifd)) =
            (&self.verified_ifd, self.rnd_icc, self.k_ifd)
        else {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        };
        if data.len() != 16 {
            return ResponseApdu::status(SW_WRONG_LENGTH);
        }
        let rnd_ifd = &data[0..8];
        let sn_ifd = &data[8..16];

        let mut prnd2 = [0u8; 74];
        let mut k_icc = [0u8; 32];
        if rand_bytes(&mut prnd2).is_err() || rand_bytes(&mut k_icc).is_err() {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        }

        let mut h_in = Vec::with_capacity(74 + 32 + 8 + 8);
        h_in.extend_from_slice(&prnd2);
        h_in.extend_from_slice(&k_icc);
        h_in.extend_from_slice(rnd_ifd);
        h_in.extend_from_slice(sn_ifd);
        let h = sha1(&h_in);

        let mut block = Vec::with_capacity(128);
        block.push(0x6A);
        block.extend_from_slice(&prnd2);
        block.extend_from_slice(&k_icc);
        block.extend_from_slice(&h);
        block.push(0xBC);

        let icc = self.keyset.icc_rsa();
        let signed = iso9796_2_sign_block(&block, &icc);
        let Ok(ifd_pub) = rsa_from_pub(ifd_n, ifd_e) else {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        };
        let mut encrypted = vec![0u8; 128];
        let Ok(n) = ifd_pub.public_encrypt(&signed, &mut encrypted, Padding::NONE) else {
            return ResponseApdu::status(SW_CONDITIONS_NOT_SATISFIED);
        };
        encrypted.truncate(n);

        // Derive CWA-14890 session keys & SSC
        let mut k_seed = [0u8; 32];
        for i in 0..32 {
            k_seed[i] = k_ifd[i] ^ k_icc[i];
        }
        let k_enc = derive_cwa_des_key(&k_seed, 1);
        let k_mac = derive_cwa_des_key(&k_seed, 2);
        let mut ssc_bytes = [0u8; 8];
        ssc_bytes[..4].copy_from_slice(&rnd_icc[4..8]);
        ssc_bytes[4..8].copy_from_slice(&rnd_ifd[4..8]);
        let ssc = u64::from_be_bytes(ssc_bytes);
        self.sm = Some(CwaSmSession::new(k_enc, k_mac, ssc));

        ResponseApdu::ok(encrypted)
    }
}

/// Reusable CWA-14890 client helper for driving [`TestCwaKeySet`] mutual authentication
/// over any APDU transport closure.
pub struct CwaClient;

impl CwaClient {
    /// Establish a [`CwaSmSession`] against a card using [`TestCwaKeySet::shared`].
    pub fn establish_test<F>(mut transceive: F) -> Result<CwaSmSession, String>
    where
        F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
    {
        let ks = TestCwaKeySet::shared();
        // 1. Read 7-byte chip serial
        let sn_resp = expect_ok(&transceive(&[0x90, 0xB8, 0x00, 0x00, 0x07])?, "GET SN.ICC")?;
        if sn_resp.len() != 7 {
            return Err("expected 7-byte SN.ICC".to_owned());
        }
        let mut sn_icc_8 = [0u8; 8];
        sn_icc_8[1..8].copy_from_slice(&sn_resp);

        // 2. Verify card's own 6020 (C_CV_CA) and 601F (C_CV_ICC) to obtain ICC pubkey
        let c_cv_ca_card = read_ef_plain(&mut transceive, &[0x60, 0x20])?;
        let c_cv_icc_card = read_ef_plain(&mut transceive, &[0x60, 0x1F])?;
        let (sub_n, sub_e) = verify_iso9796_2_cvc(&c_cv_ca_card, &ks.root_ca_n, &ks.root_ca_e)?;
        let (icc_n, icc_e) = verify_iso9796_2_cvc(&c_cv_icc_card, &sub_n, &sub_e)?;
        let icc_pub = rsa_from_pub(&icc_n, &icc_e)?;

        // 3. Present IFD chain to card: MSE:SET DST(root) -> PSO:VERIFY(C_CV_CA) -> MSE:SET DST(sub) -> PSO:VERIFY(C_CV_IFD)
        let mse_root =
            encode_apdu_bytes(0x00, 0x22, 0x81, 0xB6, &tlv(0x83, ROOT_CVCA_KEYREF), None);
        expect_ok(&transceive(&mse_root)?, "MSE:SET root")?;
        let pso_ca = encode_apdu_bytes(0x00, 0x2A, 0x00, 0xAE, &ks.c_cv_ca, None);
        expect_ok(&transceive(&pso_ca)?, "PSO:VERIFY C_CV_CA")?;

        let mse_sub = encode_apdu_bytes(0x00, 0x22, 0x81, 0xB6, &tlv(0x83, TEST_SUB_CA_CHR), None);
        expect_ok(&transceive(&mse_sub)?, "MSE:SET sub")?;
        let pso_ifd = encode_apdu_bytes(0x00, 0x2A, 0x00, 0xAE, &ks.c_cv_ifd_pin, None);
        expect_ok(&transceive(&pso_ifd)?, "PSO:VERIFY C_CV_IFD")?;

        // 4. MSE:SET AT
        let mut mse_at_data = Vec::new();
        mse_at_data.extend_from_slice(&tlv(0x84, ICC_PRIV_KEYREF));
        mse_at_data.extend_from_slice(&tlv(0x83, TEST_IFD_CHR));
        let mse_at = encode_apdu_bytes(0x00, 0x22, 0xC1, 0xA4, &mse_at_data, None);
        expect_ok(&transceive(&mse_at)?, "MSE:SET AT")?;

        // 5. GET CHALLENGE -> RND.ICC(8)
        let rnd_icc = expect_ok(
            &transceive(&[0x00, 0x84, 0x00, 0x00, 0x08])?,
            "GET CHALLENGE",
        )?;
        if rnd_icc.len() != 8 {
            return Err("expected 8-byte RND.ICC".to_owned());
        }

        // 6. EXTERNAL AUTHENTICATE
        let mut prnd1 = [0u8; 74];
        let mut k_ifd = [0u8; 32];
        rand_bytes(&mut prnd1).map_err(|e| e.to_string())?;
        rand_bytes(&mut k_ifd).map_err(|e| e.to_string())?;
        let mut h_in = Vec::with_capacity(74 + 32 + 8 + 8);
        h_in.extend_from_slice(&prnd1);
        h_in.extend_from_slice(&k_ifd);
        h_in.extend_from_slice(&rnd_icc);
        h_in.extend_from_slice(&sn_icc_8);
        let h = sha1(&h_in);
        let mut block = Vec::with_capacity(128);
        block.push(0x6A);
        block.extend_from_slice(&prnd1);
        block.extend_from_slice(&k_ifd);
        block.extend_from_slice(&h);
        block.push(0xBC);

        let ifd_priv = ks.ifd_rsa();
        let signed = iso9796_2_sign_block(&block, &ifd_priv);
        let mut enc = vec![0u8; 128];
        let n = icc_pub
            .public_encrypt(&signed, &mut enc, Padding::NONE)
            .map_err(|e| e.to_string())?;
        enc.truncate(n);
        let ext_apdu = encode_apdu_bytes(0x00, 0x82, 0x00, 0x00, &enc, None);
        expect_ok(&transceive(&ext_apdu)?, "EXTERNAL AUTHENTICATE")?;

        // 7. INTERNAL AUTHENTICATE
        let mut rnd_ifd = [0u8; 8];
        rand_bytes(&mut rnd_ifd).map_err(|e| e.to_string())?;
        let mut int_in = Vec::with_capacity(16);
        int_in.extend_from_slice(&rnd_ifd);
        int_in.extend_from_slice(&TEST_SN_IFD);
        let int_apdu = encode_apdu_bytes(0x00, 0x88, 0x00, 0x00, &int_in, Some(128));
        let int_resp = expect_ok(&transceive(&int_apdu)?, "INTERNAL AUTHENTICATE")?;
        if int_resp.len() != 128 {
            return Err("expected 128-byte INTERNAL AUTHENTICATE response".to_owned());
        }
        let mut mid = vec![0u8; 128];
        let n = ifd_priv
            .private_decrypt(&int_resp, &mut mid, Padding::NONE)
            .map_err(|e| e.to_string())?;
        mid.truncate(n);
        let icc_block = iso9796_2_recover(&mid, &icc_pub)?;
        let prnd2 = &icc_block[1..75];
        let k_icc = &icc_block[75..107];
        let h_icc = &icc_block[107..127];
        let mut h2_in = Vec::with_capacity(74 + 32 + 8 + 8);
        h2_in.extend_from_slice(prnd2);
        h2_in.extend_from_slice(k_icc);
        h2_in.extend_from_slice(&rnd_ifd);
        h2_in.extend_from_slice(&TEST_SN_IFD);
        if !openssl::memcmp::eq(h_icc, &sha1(&h2_in)) {
            return Err("INTERNAL AUTHENTICATE hash mismatch".to_owned());
        }

        let mut k_seed = [0u8; 32];
        for i in 0..32 {
            k_seed[i] = k_ifd[i] ^ k_icc[i];
        }
        let k_enc = derive_cwa_des_key(&k_seed, 1);
        let k_mac = derive_cwa_des_key(&k_seed, 2);
        let mut ssc_bytes = [0u8; 8];
        ssc_bytes[..4].copy_from_slice(&rnd_icc[4..8]);
        ssc_bytes[4..8].copy_from_slice(&rnd_ifd[4..8]);
        Ok(CwaSmSession::new(
            k_enc,
            k_mac,
            u64::from_be_bytes(ssc_bytes),
        ))
    }
}

fn read_ef_plain<F>(transceive: &mut F, fid: &[u8; 2]) -> Result<Vec<u8>, String>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, String>,
{
    let sel = encode_apdu_bytes(0x00, 0xA4, 0x08, 0x0C, fid, None);
    expect_ok(&transceive(&sel)?, "SELECT EF")?;
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let rd = [
            0x00,
            0xB0,
            ((offset >> 8) & 0x7F) as u8,
            (offset & 0xFF) as u8,
            0xE0,
        ];
        let raw = transceive(&rd)?;
        if raw.len() < 2 {
            return Err("short READ BINARY response".to_owned());
        }
        let sw = [raw[raw.len() - 2], raw[raw.len() - 1]];
        if sw == [0x6B, 0x00] {
            break;
        }
        if sw != [0x90, 0x00] {
            return Err(format!("READ BINARY failed: {:02X}{:02X}", sw[0], sw[1]));
        }
        let data = &raw[..raw.len() - 2];
        if data.is_empty() {
            break;
        }
        out.extend_from_slice(data);
        offset += data.len();
        if data.len() < 0xE0 {
            break;
        }
    }
    Ok(out)
}

fn expect_ok(raw: &[u8], step: &str) -> Result<Vec<u8>, String> {
    if raw.len() < 2 {
        return Err(format!("{step}: truncated response"));
    }
    let sw = [raw[raw.len() - 2], raw[raw.len() - 1]];
    if sw != [0x90, 0x00] {
        return Err(format!("{step}: card returned {:02X}{:02X}", sw[0], sw[1]));
    }
    Ok(raw[..raw.len() - 2].to_vec())
}

// --- ISO/IEC 9796-2 CVC helpers ---

fn build_iso9796_2_cvc(
    issuer: &Rsa<openssl::pkey::Private>,
    car: &[u8],
    chr: &[u8],
    subject: &Rsa<openssl::pkey::Private>,
) -> Vec<u8> {
    let sub_n = subject.n().to_vec_padded(128).expect("sub n");
    let sub_e = subject.e().to_vec_padded(4).expect("sub e");
    // Body = cpi(1) || car(8) || chr(len) || cha(7) || oid(10) || sub_n(128) || sub_e(4)
    let mut body = Vec::new();
    body.push(0x01);
    body.extend_from_slice(car);
    body.extend_from_slice(chr);
    body.extend_from_slice(TEST_CVC_CHA);
    body.extend_from_slice(TEST_CVC_OID);
    body.extend_from_slice(&sub_n);
    body.extend_from_slice(&sub_e);

    let recoverable_len = 128 - 22; // 106 bytes
    let hash = sha1(&body);
    let mut block = Vec::with_capacity(128);
    block.push(0x6A);
    block.extend_from_slice(&body[..recoverable_len]);
    block.extend_from_slice(&hash);
    block.push(0xBC);
    let sig = iso9796_2_sign_block(&block, issuer);
    let remainder = &body[recoverable_len..];

    let mut inner = Vec::new();
    inner.extend_from_slice(&tlv2(&[0x5F, 0x37], &sig));
    inner.extend_from_slice(&tlv2(&[0x5F, 0x38], remainder));
    inner.extend_from_slice(&tlv(0x42, car));
    tlv2(&[0x7F, 0x21], &inner)
}

/// Verify a synthetic ISO/IEC 9796-2 CVC (`7F 21`) and extract `(modulus_n, exponent_e)`.
pub fn verify_iso9796_2_cvc(
    cvc: &[u8],
    ca_n: &[u8],
    ca_e: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let inner = if cvc.starts_with(&[0x7F, 0x21]) {
        let (v, _) = read_ber_len(&cvc[2..]).map_err(|_| "invalid 7F21 length")?;
        v
    } else {
        cvc
    };
    let mut sig: Option<&[u8]> = None;
    let mut rem: Option<&[u8]> = None;
    let mut pos = 0usize;
    while pos < inner.len() {
        let tag_start = pos;
        let b0 = inner[pos];
        pos += 1;
        if (b0 & 0x1F) == 0x1F {
            if pos >= inner.len() {
                return Err("truncated 2-byte tag".to_owned());
            }
            pos += 1;
        }
        let tag = &inner[tag_start..pos];
        let (val, rest) = read_ber_len(&inner[pos..]).map_err(|_| "invalid CVC inner len")?;
        pos = inner.len() - rest.len();
        match tag {
            [0x5F, 0x37] => sig = Some(val),
            [0x5F, 0x38] => rem = Some(val),
            _ => {}
        }
    }
    let sig = sig.ok_or("CVC missing 5F37 signature")?;
    let rem = rem.ok_or("CVC missing 5F38 remainder")?;
    let ca_pub = rsa_from_pub(ca_n, ca_e)?;
    let recovered = iso9796_2_recover(sig, &ca_pub)?;
    let rec_msg = &recovered[1..recovered.len() - 21];
    let rec_hash = &recovered[recovered.len() - 21..recovered.len() - 1];

    let mut full = Vec::with_capacity(rec_msg.len() + rem.len());
    full.extend_from_slice(rec_msg);
    full.extend_from_slice(rem);
    if !openssl::memcmp::eq(rec_hash, &sha1(&full)) {
        return Err("CVC SHA-1 verification failed".to_owned());
    }
    if full.len() < 128 + 4 {
        return Err("CVC body too short for RSA-1024 pubkey".to_owned());
    }
    let mut e = full[full.len() - 4..].to_vec();
    while e.len() > 1 && e[0] == 0x00 {
        e.remove(0);
    }
    let n = full[full.len() - 4 - 128..full.len() - 4].to_vec();
    Ok((n, e))
}

fn rsa_from_pub(n: &[u8], e: &[u8]) -> Result<Rsa<openssl::pkey::Public>, String> {
    let bn_n = BigNum::from_slice(n).map_err(|err| err.to_string())?;
    let bn_e = BigNum::from_slice(e).map_err(|err| err.to_string())?;
    Rsa::from_public_components(bn_n, bn_e).map_err(|err| err.to_string())
}

fn iso9796_2_sign_block(block: &[u8], key: &Rsa<openssl::pkey::Private>) -> Vec<u8> {
    let k = key.size() as usize;
    let mut sig = vec![0u8; k];
    let n = key
        .private_encrypt(block, &mut sig, Padding::NONE)
        .expect("RSA private op");
    sig.truncate(n);
    // ISO/IEC 9796-2 / CEN CWA-14890 normalization: `min(s, n - s)` guarantees
    // `s < n/2 < 2^(8*k - 1) <= n_other` for any peer RSA modulus of the same bit length.
    let s_bn = BigNum::from_slice(&sig).expect("sig bn");
    let mut alt = BigNum::new().expect("alt bn");
    alt.checked_sub(key.n(), &s_bn).expect("n - s");
    let chosen = if alt < s_bn { &alt } else { &s_bn };
    chosen
        .to_vec_padded(k as i32)
        .expect("padded min(s, n - s)")
}

fn iso9796_2_recover(sig: &[u8], pub_key: &Rsa<openssl::pkey::Public>) -> Result<Vec<u8>, String> {
    let k = pub_key.size() as usize;
    let mut out = vec![0u8; k];
    let n = pub_key
        .public_decrypt(sig, &mut out, Padding::NONE)
        .map_err(|e| e.to_string())?;
    out.truncate(n);
    if out.len() == k && out[0] == 0x6A && out[k - 1] == 0xBC {
        return Ok(out);
    }
    // Check n - out per ISO/IEC 9796-2 min(s, n-s) normalization
    let m_bn = BigNum::from_slice(&out).map_err(|e| e.to_string())?;
    let mut alt = BigNum::new().map_err(|e| e.to_string())?;
    alt.checked_sub(pub_key.n(), &m_bn)
        .map_err(|e| e.to_string())?;
    let alt_bytes = alt.to_vec_padded(k as i32).map_err(|e| e.to_string())?;
    if alt_bytes[0] == 0x6A && alt_bytes[k - 1] == 0xBC {
        return Ok(alt_bytes);
    }
    Err("ISO/IEC 9796-2 recovery failed (invalid 0x6A..0xBC framing)".to_owned())
}

// --- 2-key 3DES-CBC + ISO 9797-1 Alg 3 Retail MAC (OpenSSL 3 default provider) ---

fn derive_cwa_des_key(k_seed: &[u8; 32], counter: u32) -> [u8; 16] {
    let mut input = Vec::with_capacity(36);
    input.extend_from_slice(k_seed);
    input.extend_from_slice(&counter.to_be_bytes());
    let h = sha1(&input);
    let mut key = [0u8; 16];
    key.copy_from_slice(&h[..16]);
    for b in &mut key {
        let ones = (*b & 0xFE).count_ones();
        *b = if ones.is_multiple_of(2) {
            (*b & 0xFE) | 0x01
        } else {
            *b & 0xFE
        };
    }
    key
}

fn single_des_ecb_encrypt(key8: &[u8], block: &[u8; 8]) -> [u8; 8] {
    let mut k24 = [0u8; 24];
    k24[..8].copy_from_slice(key8);
    k24[8..16].copy_from_slice(key8);
    k24[16..24].copy_from_slice(key8);
    let mut c = Crypter::new(Cipher::des_ede3_ecb(), Mode::Encrypt, &k24, None).expect("3des");
    c.pad(false);
    let mut out = [0u8; 16];
    let n = c.update(block, &mut out).expect("upd");
    let m = c.finalize(&mut out[n..]).expect("fin");
    debug_assert_eq!(n + m, 8);
    let mut res = [0u8; 8];
    res.copy_from_slice(&out[..8]);
    res
}

fn single_des_ecb_decrypt(key8: &[u8], block: &[u8; 8]) -> [u8; 8] {
    let mut k24 = [0u8; 24];
    k24[..8].copy_from_slice(key8);
    k24[8..16].copy_from_slice(key8);
    k24[16..24].copy_from_slice(key8);
    let mut c = Crypter::new(Cipher::des_ede3_ecb(), Mode::Decrypt, &k24, None).expect("3des");
    c.pad(false);
    let mut out = [0u8; 16];
    let n = c.update(block, &mut out).expect("upd");
    let m = c.finalize(&mut out[n..]).expect("fin");
    debug_assert_eq!(n + m, 8);
    let mut res = [0u8; 8];
    res.copy_from_slice(&out[..8]);
    res
}

/// ISO/IEC 9797-1 MAC Algorithm 3 (Retail MAC) over 8-byte-aligned padded bytes.
pub fn retail_mac(k_mac: &[u8; 16], data_padded: &[u8]) -> [u8; 8] {
    let k1 = &k_mac[..8];
    let k2 = &k_mac[8..16];
    let mut state = [0u8; 8];
    for chunk in data_padded.as_chunks::<8>().0 {
        for i in 0..8 {
            state[i] ^= chunk[i];
        }
        state = single_des_ecb_encrypt(k1, &state);
    }
    state = single_des_ecb_decrypt(k2, &state);
    single_des_ecb_encrypt(k1, &state)
}

fn expand_2key_3des(k16: &[u8; 16]) -> [u8; 24] {
    let mut k24 = [0u8; 24];
    k24[..16].copy_from_slice(k16);
    k24[16..24].copy_from_slice(&k16[..8]);
    k24
}

fn des_ede_cbc_encrypt_nopad(k_enc: &[u8; 16], iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let k24 = expand_2key_3des(k_enc);
    let mut c = Crypter::new(Cipher::des_ede3_cbc(), Mode::Encrypt, &k24, Some(iv)).expect("cbc");
    c.pad(false);
    let mut out = vec![0u8; data.len() + 8];
    let n = c.update(data, &mut out).expect("upd");
    let m = c.finalize(&mut out[n..]).expect("fin");
    out.truncate(n + m);
    out
}

fn des_ede_cbc_decrypt_nopad(k_enc: &[u8; 16], iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
    let k24 = expand_2key_3des(k_enc);
    let mut c = Crypter::new(Cipher::des_ede3_cbc(), Mode::Decrypt, &k24, Some(iv)).expect("cbc");
    c.pad(false);
    let mut out = vec![0u8; data.len() + 8];
    let n = c.update(data, &mut out).expect("upd");
    let m = c.finalize(&mut out[n..]).expect("fin");
    out.truncate(n + m);
    out
}

fn iso7816_pad8(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 8);
    out.extend_from_slice(data);
    out.push(0x80);
    while !out.len().is_multiple_of(8) {
        out.push(0x00);
    }
    out
}

fn iso7816_unpad8(padded: &[u8]) -> Option<Vec<u8>> {
    let pos = padded.iter().rposition(|&b| b != 0x00)?;
    if padded[pos] != 0x80 {
        return None;
    }
    Some(padded[..pos].to_vec())
}

// --- TLV & APDU helpers ---

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    tlv2(&[tag], val)
}

fn tlv2(tag: &[u8], val: &[u8]) -> Vec<u8> {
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

fn read_ber_len(bytes: &[u8]) -> Result<(&[u8], &[u8]), ()> {
    let (&b0, rest) = bytes.split_first().ok_or(())?;
    let (len, tail) = if b0 < 0x80 {
        (b0 as usize, rest)
    } else {
        let cnt = (b0 & 0x7F) as usize;
        if cnt == 0 || cnt > 2 || rest.len() < cnt {
            return Err(());
        }
        let mut l = 0usize;
        for &b in &rest[..cnt] {
            l = (l << 8) | (b as usize);
        }
        (l, &rest[cnt..])
    };
    if tail.len() < len {
        return Err(());
    }
    Ok((&tail[..len], &tail[len..]))
}

type BerTlv<'a> = (u8, &'a [u8], &'a [u8]);

fn parse_ber_tlvs(bytes: &[u8]) -> Result<Vec<BerTlv<'_>>, ()> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let start = pos;
        let tag = bytes[pos];
        pos += 1;
        let (val, rest) = read_ber_len(&bytes[pos..])?;
        pos = bytes.len() - rest.len();
        out.push((tag, val, &bytes[start..pos]));
    }
    Ok(out)
}

fn encode_apdu_bytes(cla: u8, ins: u8, p1: u8, p2: u8, data: &[u8], le: Option<usize>) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 9);
    out.extend_from_slice(&[cla, ins, p1, p2]);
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

    #[test]
    fn iso9796_2_min_normalization_always_fits_any_peer_modulus() {
        let signer = Rsa::generate(1024).expect("signer key");
        let peer = Rsa::generate(1024).expect("peer key");
        let signer_pub = rsa_from_pub(&signer.n().to_vec(), &signer.e().to_vec()).expect("pub");
        let peer_pub = rsa_from_pub(&peer.n().to_vec(), &peer.e().to_vec()).expect("peer pub");

        for i in 0..25u8 {
            let mut block = [0u8; 128];
            block[0] = 0x6A;
            rand_bytes(&mut block[1..127]).expect("rand");
            block[1] = i;
            block[127] = 0xBC;

            let sig = iso9796_2_sign_block(&block, &signer);
            assert_eq!(sig.len(), 128);
            assert!(
                sig[0] < 0x80,
                "min(s, n - s) must always clear MSB so it fits any 1024-bit peer modulus"
            );

            let mut enc = vec![0u8; 128];
            let n = peer_pub
                .public_encrypt(&sig, &mut enc, Padding::NONE)
                .expect("peer public_encrypt must never fail with DATA_TOO_LARGE_FOR_MODULUS");
            enc.truncate(n);

            let mut dec = vec![0u8; 128];
            let m = peer
                .private_decrypt(&enc, &mut dec, Padding::NONE)
                .expect("peer decrypt");
            dec.truncate(m);

            let recovered = iso9796_2_recover(&dec, &signer_pub).expect("recover");
            assert_eq!(recovered.as_slice(), &block);
        }
    }
}
