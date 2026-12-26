//! BSI TR-03110 / ICAO Doc 9303 Part 11 **PACE-ECDH-GM-AES-CBC-CMAC-128** client
//! and ISO/IEC 7816-4 AES-128-CBC + AES-128-CMAC Secure Messaging (`CLA = 0x0C`)
//! for contactless Spanish DNIe 3.0 / 4.0 over PC/SC NFC readers.

use super::transport::{encode_apdu, transmit_apdu, transmit_single, ApduResponse, ApduTransport};
use crate::WorkerError;
use openssl::{
    bn::{BigNum, BigNumContext},
    ec::{EcGroup, EcPoint, PointConversionForm},
    nid::Nid,
    rand::rand_bytes,
    sha::sha1,
    symm::{Cipher, Crypter, Mode},
};

/// DER OID value bytes for `id-PACE-ECDH-GM-AES-CBC-CMAC-128` (`0.4.0.127.0.7.2.2.4.2.2`).
const OID_PACE_ECDH_GM_AES_CBC_CMAC_128: &[u8] =
    &[0x04, 0x00, 0x7F, 0x00, 0x07, 0x02, 0x02, 0x04, 0x02, 0x02];

const PACE_PWD_REF_CAN: u8 = 0x02;

/// Standardized BSI TR-03110 PACE domain parameter curve detected in `EF.CardAccess`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PaceCurve {
    /// BSI TR-03110 parameter ID `13` (`brainpoolP256r1`, Spanish DNIe 3.0 / 4.0).
    BrainpoolP256r1,
    /// BSI TR-03110 parameter ID `12` (`secp256r1` / NIST P-256).
    NistP256,
}

impl PaceCurve {
    pub(crate) const fn parameter_id(self) -> u8 {
        match self {
            Self::NistP256 => 12,
            Self::BrainpoolP256r1 => 13,
        }
    }
}

/// Probe `EF.CardAccess` (`FID 01 1C`) pre-PACE and detect if the card advertises
/// `id-PACE-ECDH-GM-AES-CBC-CMAC-128` on `brainpoolP256r1` or `secp256r1`.
pub(crate) fn probe_card_access(transport: &mut dyn ApduTransport) -> Option<PaceCurve> {
    // Reset current DF to MF (3F 00) first so a prior worker session that left the
    // card inside DF 5015 (Disposition::LeaveCard) still resolves 3F00/011C cleanly.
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
    parse_ef_card_access(&read.data)
}

pub(crate) fn parse_ef_card_access(der: &[u8]) -> Option<PaceCurve> {
    if !der
        .windows(OID_PACE_ECDH_GM_AES_CBC_CMAC_128.len())
        .any(|w| w == OID_PACE_ECDH_GM_AES_CBC_CMAC_128)
    {
        return None;
    }
    if der.windows(3).any(|w| w == [0x02, 0x01, 13]) {
        Some(PaceCurve::BrainpoolP256r1)
    } else if der.windows(3).any(|w| w == [0x02, 0x01, 12]) {
        Some(PaceCurve::NistP256)
    } else {
        Some(PaceCurve::BrainpoolP256r1)
    }
}

/// Active ISO/IEC 7816-4 AES-128-CBC + AES-128-CMAC Secure Messaging session established by PACE.
pub(crate) struct PaceSecureChannel {
    ks_enc: [u8; 16],
    ks_mac: [u8; 16],
    ssc: u128,
}

impl PaceSecureChannel {
    /// Execute the 4-step BSI TR-03110 PACE-ECDH-GM handshake using `can` over `transport`.
    pub(crate) fn establish(
        transport: &mut dyn ApduTransport,
        can: &str,
        curve: PaceCurve,
    ) -> Result<Self, WorkerError> {
        // 1. MSE:Set AT (00 22 C1 A4)
        let mut mse_data = Vec::new();
        mse_data.extend_from_slice(&tlv(0x80, OID_PACE_ECDH_GM_AES_CBC_CMAC_128));
        mse_data.extend_from_slice(&tlv(0x83, &[PACE_PWD_REF_CAN]));
        mse_data.extend_from_slice(&tlv(0x84, &[curve.parameter_id()]));
        let mse_apdu = encode_apdu(0x00, 0x22, 0xC1, 0xA4, &mse_data, None);
        let r = transmit_apdu(transport, &mse_apdu)?;
        if !r.is_ok() {
            return Err(WorkerError::TokenCanIncorrect);
        }

        let group = ec_group(curve)?;
        let mut ctx = BigNumContext::new().map_err(|_| WorkerError::Unavailable)?;

        // 2. Step 1: Encrypted nonce s (Tag 0x80)
        let step1 = transmit_apdu(
            transport,
            &encode_apdu(0x10, 0x86, 0x00, 0x00, &[0x7C, 0x00], Some(0)),
        )?;
        if !step1.is_ok() {
            return Err(WorkerError::TokenCanIncorrect);
        }
        let enc_nonce = extract_7c_tag(&step1.data, 0x80)?;
        if enc_nonce.len() != 16 {
            return Err(WorkerError::Protocol);
        }
        let k_pi = pace_kdf(can.as_bytes(), 3);
        let nonce_s = aes128_cbc_decrypt_nopad(&k_pi, &[0u8; 16], &enc_nonce)?;

        // 3. Step 2: Generic Mapping key exchange -> G' = s*G + H
        let (sk_pcd1, pk_pcd1_bytes) = random_ec_keypair(&group, &mut ctx)?;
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
            return Err(WorkerError::TokenCanIncorrect);
        }
        let pk_icc1_bytes = extract_7c_tag(&step2.data, 0x82)?;
        let pk_icc1 = EcPoint::from_bytes(&group, &pk_icc1_bytes, &mut ctx)
            .map_err(|_| WorkerError::Protocol)?;
        let h = ec_point_mul(&group, &pk_icc1, &sk_pcd1, &mut ctx)?;
        let s_bn = BigNum::from_slice(&nonce_s).map_err(|_| WorkerError::Unavailable)?;
        let s_g = ec_point_mul_gen(&group, &s_bn, &mut ctx)?;
        let mut g_prime = EcPoint::new(&group).map_err(|_| WorkerError::Unavailable)?;
        g_prime
            .add(&group, &s_g, &h, &mut ctx)
            .map_err(|_| WorkerError::Unavailable)?;

        // 4. Step 3: Key Agreement on mapped generator G'
        let sk_pcd2 = random_scalar(&group, &mut ctx)?;
        let pk_pcd2 = ec_point_mul(&group, &g_prime, &sk_pcd2, &mut ctx)?;
        let pk_pcd2_bytes = pk_pcd2
            .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut ctx)
            .map_err(|_| WorkerError::Unavailable)?;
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
            return Err(WorkerError::TokenCanIncorrect);
        }
        let pk_icc2_bytes = extract_7c_tag(&step3.data, 0x84)?;
        let pk_icc2 = EcPoint::from_bytes(&group, &pk_icc2_bytes, &mut ctx)
            .map_err(|_| WorkerError::Protocol)?;
        let shared_pt = ec_point_mul(&group, &pk_icc2, &sk_pcd2, &mut ctx)?;
        let shared_x = affine_x_bytes(&group, &shared_pt, &mut ctx)?;
        let ks_enc = pace_kdf(&shared_x, 1);
        let ks_mac = pace_kdf(&shared_x, 2);

        // 5. Step 4: Mutual Authentication
        let t_pcd = pace_auth_token(&ks_mac, &pk_icc2_bytes)?;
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
            return Err(WorkerError::TokenCanIncorrect);
        }
        let t_icc = extract_7c_tag(&step4.data, 0x86)?;
        let expected_t_icc = pace_auth_token(&ks_mac, &pk_pcd2_bytes)?;
        if t_icc.len() != 8 || !openssl::memcmp::eq(&t_icc, &expected_t_icc) {
            return Err(WorkerError::TokenCanIncorrect);
        }

        Ok(Self {
            ks_enc,
            ks_mac,
            ssc: 0,
        })
    }

    fn next_iv(&self) -> Result<[u8; 16], WorkerError> {
        aes128_ecb_block(&self.ks_enc, &self.ssc.to_be_bytes())
    }

    /// Wrap one plaintext APDU in ISO 7816-4 SM (`CLA = 0x0C`), transmit over `transport`,
    /// verify the response MAC, decrypt `DO'87'`, and handle `61 XX` chaining inside SM.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn transmit_sm(
        &mut self,
        transport: &mut dyn ApduTransport,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
        le: Option<usize>,
    ) -> Result<ApduResponse, WorkerError> {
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
                return Err(WorkerError::Protocol);
            }
            resp.data.extend_from_slice(&next.data);
            resp.sw1 = next.sw1;
            resp.sw2 = next.sw2;
        }
        Ok(resp)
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
    ) -> Result<ApduResponse, WorkerError> {
        self.ssc = self.ssc.wrapping_add(1);
        let sm_cla = (cla & 0xFC) | 0x0C;
        let header = [sm_cla, ins, p1, p2];

        let mut protected_dos = Vec::new();
        if !data.is_empty() {
            let iv = self.next_iv()?;
            let padded = iso7816_pad(data);
            let ct = aes128_cbc_encrypt_nopad(&self.ks_enc, &iv, &padded)?;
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
        let mac = aes128_cmac_8(&self.ks_mac, &mac_input)?;
        let mut sm_data = protected_dos;
        sm_data.extend_from_slice(&tlv(0x8E, &mac));

        let wire = encode_apdu(sm_cla, ins, p1, p2, &sm_data, Some(0));
        let outer = transmit_single(transport, &wire)?;
        if outer.data.is_empty() {
            return Ok(outer);
        }

        // Unwrap SM response
        self.ssc = self.ssc.wrapping_add(1);
        let dos = parse_ber_tlvs(&outer.data).map_err(|()| WorkerError::Protocol)?;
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
                _ => return Err(WorkerError::Protocol),
            }
        }
        let received_mac = do8e.ok_or(WorkerError::Protocol)?;
        let sw = do99.ok_or(WorkerError::Protocol)?;
        let mut resp_mac_in = Vec::new();
        resp_mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        resp_mac_in.extend_from_slice(&iso7816_pad(&resp_protected));
        let expected_mac = aes128_cmac_8(&self.ks_mac, &resp_mac_in)?;
        if received_mac.len() != 8 || !openssl::memcmp::eq(received_mac, &expected_mac) {
            return Err(WorkerError::Protocol);
        }

        let plain_data = if let Some(val) = do87 {
            if val.len() < 17 || val[0] != 0x01 || !(val.len() - 1).is_multiple_of(16) {
                return Err(WorkerError::Protocol);
            }
            let iv = self.next_iv()?;
            let padded = aes128_cbc_decrypt_nopad(&self.ks_enc, &iv, &val[1..])?;
            iso7816_unpad(&padded).ok_or(WorkerError::Protocol)?
        } else {
            Vec::new()
        };

        Ok(ApduResponse {
            data: plain_data,
            sw1: sw[0],
            sw2: sw[1],
        })
    }
}

type BerTlv<'a> = (u8, &'a [u8], &'a [u8]);

fn ec_group(curve: PaceCurve) -> Result<EcGroup, WorkerError> {
    let nid = match curve {
        PaceCurve::BrainpoolP256r1 => Nid::BRAINPOOL_P256R1,
        PaceCurve::NistP256 => Nid::X9_62_PRIME256V1,
    };
    EcGroup::from_curve_name(nid).map_err(|_| WorkerError::Unavailable)
}

fn random_scalar(group: &EcGroup, ctx: &mut BigNumContext) -> Result<BigNum, WorkerError> {
    let mut order = BigNum::new().map_err(|_| WorkerError::Unavailable)?;
    group
        .order(&mut order, ctx)
        .map_err(|_| WorkerError::Unavailable)?;
    let zero = BigNum::from_u32(0).map_err(|_| WorkerError::Unavailable)?;
    loop {
        let mut buf = [0u8; 32];
        rand_bytes(&mut buf).map_err(|_| WorkerError::Unavailable)?;
        let k = BigNum::from_slice(&buf).map_err(|_| WorkerError::Unavailable)?;
        let mut rem = BigNum::new().map_err(|_| WorkerError::Unavailable)?;
        rem.nnmod(&k, &order, ctx)
            .map_err(|_| WorkerError::Unavailable)?;
        if rem > zero {
            return Ok(rem);
        }
    }
}

fn random_ec_keypair(
    group: &EcGroup,
    ctx: &mut BigNumContext,
) -> Result<(BigNum, Vec<u8>), WorkerError> {
    let sk = random_scalar(group, ctx)?;
    let pk = ec_point_mul_gen(group, &sk, ctx)?;
    let bytes = pk
        .to_bytes(group, PointConversionForm::UNCOMPRESSED, ctx)
        .map_err(|_| WorkerError::Unavailable)?;
    Ok((sk, bytes))
}

fn ec_point_mul_gen(
    group: &EcGroup,
    scalar: &BigNum,
    ctx: &mut BigNumContext,
) -> Result<EcPoint, WorkerError> {
    let mut pt = EcPoint::new(group).map_err(|_| WorkerError::Unavailable)?;
    pt.mul_generator2(group, scalar, ctx)
        .map_err(|_| WorkerError::Unavailable)?;
    Ok(pt)
}

fn ec_point_mul(
    group: &EcGroup,
    base: &EcPoint,
    scalar: &BigNum,
    ctx: &mut BigNumContext,
) -> Result<EcPoint, WorkerError> {
    let mut pt = EcPoint::new(group).map_err(|_| WorkerError::Unavailable)?;
    pt.mul2(group, base, scalar, ctx)
        .map_err(|_| WorkerError::Unavailable)?;
    Ok(pt)
}

fn affine_x_bytes(
    group: &EcGroup,
    pt: &EcPoint,
    ctx: &mut BigNumContext,
) -> Result<Vec<u8>, WorkerError> {
    let mut x = BigNum::new().map_err(|_| WorkerError::Unavailable)?;
    let mut y = BigNum::new().map_err(|_| WorkerError::Unavailable)?;
    pt.affine_coordinates(group, &mut x, &mut y, ctx)
        .map_err(|_| WorkerError::Unavailable)?;
    x.to_vec_padded(32).map_err(|_| WorkerError::Unavailable)
}

fn pace_kdf(secret: &[u8], counter: u32) -> [u8; 16] {
    let mut buf = Vec::with_capacity(secret.len() + 4);
    buf.extend_from_slice(secret);
    buf.extend_from_slice(&counter.to_be_bytes());
    let hash = sha1(&buf);
    let mut out = [0u8; 16];
    out.copy_from_slice(&hash[..16]);
    out
}

fn pace_auth_token(ks_mac: &[u8; 16], pk_uncompressed: &[u8]) -> Result<[u8; 8], WorkerError> {
    let mut inner = Vec::new();
    inner.extend_from_slice(&tlv(0x06, OID_PACE_ECDH_GM_AES_CBC_CMAC_128));
    inner.extend_from_slice(&tlv(0x86, pk_uncompressed));
    let mut obj = vec![0x7F, 0x49];
    encode_ber_len(&mut obj, inner.len());
    obj.extend_from_slice(&inner);
    aes128_cmac_8(ks_mac, &obj)
}

fn aes128_ecb_block(key: &[u8; 16], block: &[u8; 16]) -> Result<[u8; 16], WorkerError> {
    let mut crypter = Crypter::new(Cipher::aes_128_ecb(), Mode::Encrypt, key, None)
        .map_err(|_| WorkerError::Unavailable)?;
    crypter.pad(false);
    let mut out = [0u8; 32];
    let n = crypter
        .update(block, &mut out)
        .map_err(|_| WorkerError::Unavailable)?;
    let m = crypter
        .finalize(&mut out[n..])
        .map_err(|_| WorkerError::Unavailable)?;
    if n + m != 16 {
        return Err(WorkerError::Unavailable);
    }
    let mut res = [0u8; 16];
    res.copy_from_slice(&out[..16]);
    Ok(res)
}

fn aes128_cbc_encrypt_nopad(
    key: &[u8; 16],
    iv: &[u8; 16],
    data: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let mut crypter = Crypter::new(Cipher::aes_128_cbc(), Mode::Encrypt, key, Some(iv))
        .map_err(|_| WorkerError::Unavailable)?;
    crypter.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let n = crypter
        .update(data, &mut out)
        .map_err(|_| WorkerError::Unavailable)?;
    let m = crypter
        .finalize(&mut out[n..])
        .map_err(|_| WorkerError::Unavailable)?;
    out.truncate(n + m);
    Ok(out)
}

fn aes128_cbc_decrypt_nopad(
    key: &[u8; 16],
    iv: &[u8; 16],
    data: &[u8],
) -> Result<Vec<u8>, WorkerError> {
    let mut crypter = Crypter::new(Cipher::aes_128_cbc(), Mode::Decrypt, key, Some(iv))
        .map_err(|_| WorkerError::Unavailable)?;
    crypter.pad(false);
    let mut out = vec![0u8; data.len() + 16];
    let n = crypter
        .update(data, &mut out)
        .map_err(|_| WorkerError::Unavailable)?;
    let m = crypter
        .finalize(&mut out[n..])
        .map_err(|_| WorkerError::Unavailable)?;
    out.truncate(n + m);
    Ok(out)
}

fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> Result<[u8; 16], WorkerError> {
    let l = aes128_ecb_block(key, &[0u8; 16])?;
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
        x = aes128_ecb_block(key, &y)?;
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

fn aes128_cmac_8(key: &[u8; 16], msg: &[u8]) -> Result<[u8; 8], WorkerError> {
    let full = aes128_cmac(key, msg)?;
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    Ok(out)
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

fn extract_7c_tag(data: &[u8], inner_tag: u8) -> Result<Vec<u8>, WorkerError> {
    let outer = parse_ber_tlvs(data).map_err(|()| WorkerError::Protocol)?;
    let body = outer
        .iter()
        .find(|(t, _, _)| *t == 0x7C)
        .map(|(_, v, _)| *v)
        .ok_or(WorkerError::Protocol)?;
    let inner = parse_ber_tlvs(body).map_err(|()| WorkerError::Protocol)?;
    inner
        .iter()
        .find(|(t, _, _)| *t == inner_tag)
        .map(|(_, v, _)| v.to_vec())
        .ok_or(WorkerError::Protocol)
}
