//! CEN CWA-14890 Secure Messaging (2-key 3DES-CBC + ISO 9797-1 Alg 3 Retail MAC)
//! and mutual authentication for contact Spanish DNIe 2.0 / 3.0 / 4.0 smart cards.
//!
//! Uses OpenSSL 3's default-provider `DES-EDE-ECB`/`DES-EDE-CBC` (`K1||K1||K1` single-DES
//! equivalence for Retail MAC so OpenSSL 3's legacy provider is never required).

use crate::{
    cwa_keys::{DnieCwaKeySet, DNIE_KEYSET_GEN1, DNIE_KEYSET_GEN2},
    transport::{encode_apdu, transmit_apdu, transmit_single, ApduResponse, ApduTransport},
    DnieError,
};
use openssl::{
    bn::{BigNum, BigNumContext},
    rand::rand_bytes,
    sha::sha1,
    symm::{Cipher, Crypter, Mode},
};

/// Active CEN CWA-14890 Secure Messaging session (`CLA = 0x0C`, 3DES-CBC + Retail MAC).
pub struct CwaSecureChannel {
    k_enc: [u8; 16],
    k_mac: [u8; 16],
    ssc: u64,
}

#[cfg(feature = "test-cwa-keyset")]
#[derive(serde::Deserialize)]
struct TestCwaKeysetJson {
    root_ca_n: Vec<u8>,
    root_ca_e: Vec<u8>,
    ifd_pin_n: Vec<u8>,
    ifd_pin_d: Vec<u8>,
    c_cv_ca: Vec<u8>,
    c_cv_ifd_pin: Vec<u8>,
    root_ca_keyref: Vec<u8>,
    icc_priv_keyref: Vec<u8>,
    cvc_intca_keyref: Vec<u8>,
    cvc_ifd_pin_keyref: Vec<u8>,
    sn_ifd_pin: Vec<u8>,
}

enum SelectedKeySet {
    Static(&'static DnieCwaKeySet),
    #[cfg(feature = "test-cwa-keyset")]
    TestOwned(Box<TestCwaKeysetJson>),
}

impl SelectedKeySet {
    fn root_ca_n(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.root_ca_n,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.root_ca_n,
        }
    }
    fn root_ca_e(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.root_ca_e,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.root_ca_e,
        }
    }
    fn ifd_pin_n(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.ifd_pin_n,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.ifd_pin_n,
        }
    }
    fn ifd_pin_d(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.ifd_pin_d,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.ifd_pin_d,
        }
    }
    fn c_cv_ca(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.c_cv_ca,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.c_cv_ca,
        }
    }
    fn c_cv_ifd_pin(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.c_cv_ifd_pin,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.c_cv_ifd_pin,
        }
    }
    fn root_ca_keyref(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.root_ca_keyref,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.root_ca_keyref,
        }
    }
    fn icc_priv_keyref(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.icc_priv_keyref,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.icc_priv_keyref,
        }
    }
    fn cvc_intca_keyref(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.cvc_intca_keyref,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.cvc_intca_keyref,
        }
    }
    fn cvc_ifd_pin_keyref(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.cvc_ifd_pin_keyref,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.cvc_ifd_pin_keyref,
        }
    }
    fn sn_ifd_pin(&self) -> &[u8] {
        match self {
            Self::Static(k) => k.sn_ifd_pin,
            #[cfg(feature = "test-cwa-keyset")]
            Self::TestOwned(k) => &k.sn_ifd_pin,
        }
    }
}

impl CwaSecureChannel {
    /// Construct a session directly from derived keys and SSC (used by tests and fuzzing).
    pub fn from_keys(k_enc: [u8; 16], k_mac: [u8; 16], ssc: u64) -> Self {
        Self { k_enc, k_mac, ssc }
    }

    /// Establish a CWA-14890 Secure Messaging channel with a contact Spanish DNIe 2.0/3.0/4.0.
    pub fn establish(transport: &mut dyn ApduTransport) -> Result<Self, DnieError> {
        // 1. Read card chip serial number (`90 B8 00 00 07` -> 7 bytes, left-padded to 8 bytes)
        let sn_resp = transmit_apdu(transport, &[0x90, 0xB8, 0x00, 0x00, 0x07])?;
        if !sn_resp.is_ok() || sn_resp.data.len() < 7 {
            return Err(DnieError::TokenIdentity);
        }
        let mut sn_icc = [0u8; 8];
        sn_icc[1..8].copy_from_slice(&sn_resp.data[..7]);

        // 2. Read card's Intermediate CA CVC (3F00/6020) and ICC CVC (3F00/601F)
        let ef_6020 = read_plain_ef_by_path(transport, &[0x60, 0x20])?;
        let ef_601f = read_plain_ef_by_path(transport, &[0x60, 0x1F])?;

        // Select test keyset ONLY when compiled with `test-cwa-keyset`, `FIRMICA_TEST_CWA_KEYSET`
        // is set, and the card's EF 6020 carries the synthetic simulator CAR `ESTEST01`.
        let keyset = select_keyset(&ef_6020)?;

        // 3. Recover and verify card public key (pk_icc) via ISO 9796-2 CVC chain
        let (sub_ca_n, sub_ca_e) =
            recover_cvc_rsa_key(&ef_6020, keyset.root_ca_n(), keyset.root_ca_e())?;
        let (icc_n, icc_e) = recover_cvc_rsa_key(&ef_601f, &sub_ca_n, &sub_ca_e)?;

        // 4. Send IFD CVC chain to card: MSE:SET DST + PSO:VERIFY CERTIFICATE (CA, then IFD PIN)
        let mse_ca = encode_apdu(
            0x00,
            0x22,
            0x81,
            0xB6,
            &tlv(0x83, keyset.root_ca_keyref()),
            None,
        );
        if !transmit_apdu(transport, &mse_ca)?.is_ok() {
            return Err(DnieError::TokenIdentity);
        }
        let pso_ca = encode_apdu(
            0x00,
            0x2A,
            0x00,
            0xAE,
            strip_cvc_outer(keyset.c_cv_ca())?,
            None,
        );
        if !transmit_apdu(transport, &pso_ca)?.is_ok() {
            return Err(DnieError::TokenIdentity);
        }

        let mse_ifd = encode_apdu(
            0x00,
            0x22,
            0x81,
            0xB6,
            &tlv(0x83, keyset.cvc_intca_keyref()),
            None,
        );
        if !transmit_apdu(transport, &mse_ifd)?.is_ok() {
            return Err(DnieError::TokenIdentity);
        }
        let pso_ifd = encode_apdu(
            0x00,
            0x2A,
            0x00,
            0xAE,
            strip_cvc_outer(keyset.c_cv_ifd_pin())?,
            None,
        );
        if !transmit_apdu(transport, &pso_ifd)?.is_ok() {
            return Err(DnieError::TokenIdentity);
        }

        // 5. MSE:SET AT (`00 22 C1 A4`) selecting sk_icc (0x84) and pk_ifd (0x83)
        let mut mse_at_data = Vec::new();
        mse_at_data.extend_from_slice(&tlv(0x84, keyset.icc_priv_keyref()));
        mse_at_data.extend_from_slice(&tlv(0x83, keyset.cvc_ifd_pin_keyref()));
        if !transmit_apdu(
            transport,
            &encode_apdu(0x00, 0x22, 0xC1, 0xA4, &mse_at_data, None),
        )?
        .is_ok()
        {
            return Err(DnieError::TokenIdentity);
        }

        // 6. GET CHALLENGE (8-byte rnd_icc)
        let ch_resp = transmit_apdu(transport, &[0x00, 0x84, 0x00, 0x00, 0x08])?;
        if !ch_resp.is_ok() || ch_resp.data.len() != 8 {
            return Err(DnieError::Protocol);
        }
        let rnd_icc = &ch_resp.data[..8];

        // 7. EXTERNAL AUTHENTICATE (CWA-14890 §9.2.2):
        //    H = SHA-1(PRND1(74) || K_IFD(32) || RND.ICC(8) || SN.ICC_8(8))
        let mut prnd1 = [0u8; 74];
        let mut k_ifd = [0u8; 32];
        rand_bytes(&mut prnd1).map_err(|_| DnieError::Unavailable)?;
        rand_bytes(&mut k_ifd).map_err(|_| DnieError::Unavailable)?;

        let mut ext_plain = Vec::with_capacity(1 + 74 + 32 + 20 + 1);
        ext_plain.push(0x6A);
        ext_plain.extend_from_slice(&prnd1);
        ext_plain.extend_from_slice(&k_ifd);
        let mut hash_in = Vec::with_capacity(74 + 32 + 8 + 8);
        hash_in.extend_from_slice(&prnd1);
        hash_in.extend_from_slice(&k_ifd);
        hash_in.extend_from_slice(rnd_icc);
        hash_in.extend_from_slice(&sn_icc);
        ext_plain.extend_from_slice(&sha1(&hash_in));
        ext_plain.push(0xBC);

        let sig_ext = rsa_raw_modexp_min(&ext_plain, keyset.ifd_pin_d(), keyset.ifd_pin_n())?;
        let enc_ext = rsa_raw_modexp(&sig_ext, &icc_e, &icc_n)?;
        if !transmit_apdu(
            transport,
            &encode_apdu(0x00, 0x82, 0x00, 0x00, &enc_ext, None),
        )?
        .is_ok()
        {
            return Err(DnieError::TokenIdentity);
        }

        // 8. INTERNAL AUTHENTICATE (CWA-14890 §9.2.3)
        let mut rnd_ifd = [0u8; 8];
        rand_bytes(&mut rnd_ifd).map_err(|_| DnieError::Unavailable)?;
        let mut int_in = Vec::with_capacity(16);
        int_in.extend_from_slice(&rnd_ifd);
        int_in.extend_from_slice(keyset.sn_ifd_pin());
        let int_resp = transmit_apdu(
            transport,
            &encode_apdu(0x00, 0x88, 0x00, 0x00, &int_in, Some(128)),
        )?;
        if !int_resp.is_ok() || int_resp.data.len() != 128 {
            return Err(DnieError::Protocol);
        }

        let dec_int = rsa_raw_modexp(&int_resp.data, keyset.ifd_pin_d(), keyset.ifd_pin_n())?;
        let rec_int = rsa_recover_iso9796_min(&dec_int, &icc_e, &icc_n)?;
        if rec_int.len() != 128 || rec_int[0] != 0x6A || rec_int[127] != 0xBC {
            return Err(DnieError::Protocol);
        }
        let prnd2 = &rec_int[1..75];
        let k_icc = &rec_int[75..107];
        let recv_hash = &rec_int[107..127];

        let mut verify_in = Vec::with_capacity(74 + 32 + 8 + 8);
        verify_in.extend_from_slice(prnd2);
        verify_in.extend_from_slice(k_icc);
        verify_in.extend_from_slice(&rnd_ifd);
        verify_in.extend_from_slice(keyset.sn_ifd_pin());
        if !openssl::memcmp::eq(recv_hash, &sha1(&verify_in)) {
            return Err(DnieError::Protocol);
        }

        // 9. Derive K_enc, K_mac, and initial 8-byte SSC
        let mut k_seed = [0u8; 32];
        for i in 0..32 {
            k_seed[i] = k_ifd[i] ^ k_icc[i];
        }
        let k_enc = derive_des_key(&k_seed, 1);
        let k_mac = derive_des_key(&k_seed, 2);
        let mut ssc_bytes = [0u8; 8];
        ssc_bytes[..4].copy_from_slice(&rnd_icc[4..8]);
        ssc_bytes[4..8].copy_from_slice(&rnd_ifd[4..8]);
        let ssc = u64::from_be_bytes(ssc_bytes);

        Ok(Self { k_enc, k_mac, ssc })
    }

    /// Wrap a plaintext APDU in CWA-14890 SM (`CLA |= 0x0C`), transmit, and verify/decrypt reply.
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
        let wire = self.wrap_command(cla, ins, p1, p2, data, le)?;
        let outer = transmit_single(transport, &wire)?;
        if outer.data.is_empty() {
            return Ok(outer);
        }
        self.unwrap_response(&outer.data)
    }

    /// Wrap a plaintext command into a CWA-14890 SM Command APDU.
    pub fn wrap_command(
        &mut self,
        cla: u8,
        ins: u8,
        p1: u8,
        p2: u8,
        data: &[u8],
        le: Option<usize>,
    ) -> Result<Vec<u8>, DnieError> {
        self.ssc = self.ssc.wrapping_add(1);
        let sm_cla = (cla & 0xFC) | 0x0C;
        let header = [sm_cla, ins, p1, p2];

        let mut protected_dos = Vec::new();
        if !data.is_empty() {
            let padded = iso7816_pad8(data);
            let ct = des_ede_cbc_encrypt_nopad(&self.k_enc, &[0u8; 8], &padded)?;
            let mut val = Vec::with_capacity(1 + ct.len());
            val.push(0x01);
            val.extend_from_slice(&ct);
            protected_dos.extend_from_slice(&tlv(0x87, &val));
        }
        if let Some(l) = le {
            let le_b = if l >= 256 { 0x00 } else { l as u8 };
            protected_dos.extend_from_slice(&tlv(0x97, &[le_b]));
        }

        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        mac_in.extend_from_slice(&iso7816_pad8(&header));
        if !protected_dos.is_empty() {
            mac_in.extend_from_slice(&iso7816_pad8(&protected_dos));
        }
        let mac = retail_mac(&self.k_mac, &mac_in)?;
        let mut sm_data = protected_dos;
        sm_data.extend_from_slice(&tlv(0x8E, &mac));

        Ok(encode_apdu(sm_cla, ins, p1, p2, &sm_data, Some(0)))
    }

    /// Verify Retail MAC and decrypt a CWA-14890 SM response body.
    pub fn unwrap_response(&mut self, body: &[u8]) -> Result<ApduResponse, DnieError> {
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
        let mut mac_in = Vec::new();
        mac_in.extend_from_slice(&self.ssc.to_be_bytes());
        mac_in.extend_from_slice(&iso7816_pad8(&resp_protected));
        let expected_mac = retail_mac(&self.k_mac, &mac_in)?;
        if received_mac.len() != 8 || !openssl::memcmp::eq(received_mac, &expected_mac) {
            return Err(DnieError::Protocol);
        }

        let data = if let Some(val) = do87 {
            if val.len() < 9 || val[0] != 0x01 || !(val.len() - 1).is_multiple_of(8) {
                return Err(DnieError::Protocol);
            }
            let padded = des_ede_cbc_decrypt_nopad(&self.k_enc, &[0u8; 8], &val[1..])?;
            iso7816_unpad8(&padded).ok_or(DnieError::Protocol)?
        } else {
            Vec::new()
        };

        Ok(ApduResponse {
            data,
            sw1: sw[0],
            sw2: sw[1],
        })
    }
}

fn select_keyset(ef_6020: &[u8]) -> Result<SelectedKeySet, DnieError> {
    #[cfg(feature = "test-cwa-keyset")]
    if ef_6020.windows(8).any(|w| w == b"esRDIt00") {
        if let Ok(path) = std::env::var("FIRMICA_TEST_CWA_KEYSET") {
            let raw = std::fs::read(&path).map_err(|_| DnieError::TokenIdentity)?;
            let parsed: TestCwaKeysetJson =
                serde_json::from_slice(&raw).map_err(|_| DnieError::Protocol)?;
            return Ok(SelectedKeySet::TestOwned(Box::new(parsed)));
        }
    }

    if ef_6020
        .windows(8)
        .any(|w| w == [0x65, 0x73, 0x52, 0x44, 0x49, 0x62, 0x00, 0x18])
    {
        Ok(SelectedKeySet::Static(&DNIE_KEYSET_GEN2))
    } else {
        Ok(SelectedKeySet::Static(&DNIE_KEYSET_GEN1))
    }
}

fn read_plain_ef_by_path(
    transport: &mut dyn ApduTransport,
    path: &[u8],
) -> Result<Vec<u8>, DnieError> {
    let sel = transmit_apdu(
        transport,
        &encode_apdu(0x00, 0xA4, 0x08, 0x00, path, Some(0)),
    )?;
    if !sel.is_ok() {
        return Err(DnieError::TokenIdentity);
    }
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < 4096 {
        let p1 = ((offset >> 8) & 0x7F) as u8;
        let p2 = (offset & 0xFF) as u8;
        let r = transmit_apdu(transport, &[0x00, 0xB0, p1, p2, 0x00])?;
        if !r.is_ok() {
            if out.is_empty() {
                return Err(DnieError::TokenIdentity);
            }
            break;
        }
        if r.data.is_empty() {
            break;
        }
        let chunk_len = r.data.len();
        out.extend_from_slice(&r.data);
        offset += chunk_len;
        if chunk_len < 256 {
            break;
        }
    }
    Ok(out)
}

/// Strip the outer `7F 21` CVC envelope if present, returning inner TLV bytes.
pub fn strip_cvc_outer(cvc: &[u8]) -> Result<&[u8], DnieError> {
    if cvc.len() >= 4 && cvc[0] == 0x7F && cvc[1] == 0x21 {
        let (hdr, len) = parse_ber_len(&cvc[2..]).map_err(|()| DnieError::Protocol)?;
        let start = 2 + hdr;
        if start.checked_add(len).is_some_and(|end| end <= cvc.len()) {
            return Ok(&cvc[start..start + len]);
        }
    }
    Ok(cvc)
}

/// Recover an RSA public key `(n, e)` from a CWA-14890 / ISO 7816-8 CVC (`7F 21 { 5F 37, 5F 38, 42 }`).
pub fn recover_cvc_rsa_key(
    cvc: &[u8],
    issuer_n: &[u8],
    issuer_e: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), DnieError> {
    let inner = strip_cvc_outer(cvc)?;
    let mut sig: Option<&[u8]> = None;
    let mut pu_rem: Option<&[u8]> = None;
    let mut i = 0usize;
    while i < inner.len() {
        let (tag, tag_len) = if inner[i] & 0x1F == 0x1F && i + 1 < inner.len() {
            (((inner[i] as u16) << 8) | (inner[i + 1] as u16), 2)
        } else {
            (inner[i] as u16, 1)
        };
        i += tag_len;
        let (len_bytes, len) = parse_ber_len(&inner[i..]).map_err(|()| DnieError::Protocol)?;
        i += len_bytes;
        if i.checked_add(len).is_none_or(|end| end > inner.len()) {
            return Err(DnieError::Protocol);
        }
        let val = &inner[i..i + len];
        i += len;
        match tag {
            0x5F37 => sig = Some(val),
            0x5F38 => pu_rem = Some(val),
            _ => {}
        }
    }
    let sig = sig.ok_or(DnieError::Protocol)?;
    let pu_rem = pu_rem.ok_or(DnieError::Protocol)?;
    let rec = rsa_recover_iso9796_min(sig, issuer_e, issuer_n)?;
    if rec.len() < 23 || rec[0] != 0x6A || rec[rec.len() - 1] != 0xBC {
        return Err(DnieError::Protocol);
    }
    let msg_part = &rec[1..rec.len() - 21];
    let recv_hash = &rec[rec.len() - 21..rec.len() - 1];
    let mut full = Vec::with_capacity(msg_part.len() + pu_rem.len());
    full.extend_from_slice(msg_part);
    full.extend_from_slice(pu_rem);
    if !openssl::memcmp::eq(recv_hash, &sha1(&full)) {
        return Err(DnieError::Protocol);
    }
    // Official DGP CVCs encode `n (128 bytes) || e (4 bytes: 00 01 00 01)`.
    if full.len() < 132 {
        return Err(DnieError::Protocol);
    }
    let n = full[full.len() - 132..full.len() - 4].to_vec();
    let mut e = full[full.len() - 4..].to_vec();
    while e.len() > 1 && e[0] == 0x00 {
        e.remove(0);
    }
    Ok((n, e))
}

fn rsa_raw_modexp(msg: &[u8], exp: &[u8], modulus: &[u8]) -> Result<Vec<u8>, DnieError> {
    if modulus.is_empty() || exp.is_empty() {
        return Err(DnieError::Protocol);
    }
    let mut ctx = BigNumContext::new().map_err(|_| DnieError::Unavailable)?;
    let m = BigNum::from_slice(msg).map_err(|_| DnieError::Unavailable)?;
    let e = BigNum::from_slice(exp).map_err(|_| DnieError::Unavailable)?;
    let n = BigNum::from_slice(modulus).map_err(|_| DnieError::Unavailable)?;
    let mut out = BigNum::new().map_err(|_| DnieError::Unavailable)?;
    out.mod_exp(&m, &e, &n, &mut ctx)
        .map_err(|_| DnieError::Unavailable)?;
    out.to_vec_padded(modulus.len() as i32)
        .map_err(|_| DnieError::Unavailable)
}

fn rsa_raw_modexp_min(msg: &[u8], exp: &[u8], modulus: &[u8]) -> Result<Vec<u8>, DnieError> {
    let mut ctx = BigNumContext::new().map_err(|_| DnieError::Unavailable)?;
    let m = BigNum::from_slice(msg).map_err(|_| DnieError::Unavailable)?;
    let e = BigNum::from_slice(exp).map_err(|_| DnieError::Unavailable)?;
    let n = BigNum::from_slice(modulus).map_err(|_| DnieError::Unavailable)?;
    let mut s = BigNum::new().map_err(|_| DnieError::Unavailable)?;
    s.mod_exp(&m, &e, &n, &mut ctx)
        .map_err(|_| DnieError::Unavailable)?;
    let mut alt = BigNum::new().map_err(|_| DnieError::Unavailable)?;
    alt.checked_sub(&n, &s)
        .map_err(|_| DnieError::Unavailable)?;
    let chosen = if alt < s { alt } else { s };
    chosen
        .to_vec_padded(modulus.len() as i32)
        .map_err(|_| DnieError::Unavailable)
}

fn rsa_recover_iso9796_min(sig: &[u8], exp: &[u8], modulus: &[u8]) -> Result<Vec<u8>, DnieError> {
    if modulus.is_empty() || exp.is_empty() {
        return Err(DnieError::Protocol);
    }
    let mut ctx = BigNumContext::new().map_err(|_| DnieError::Unavailable)?;
    let s = BigNum::from_slice(sig).map_err(|_| DnieError::Unavailable)?;
    let e = BigNum::from_slice(exp).map_err(|_| DnieError::Unavailable)?;
    let n = BigNum::from_slice(modulus).map_err(|_| DnieError::Unavailable)?;
    let mut r = BigNum::new().map_err(|_| DnieError::Unavailable)?;
    r.mod_exp(&s, &e, &n, &mut ctx)
        .map_err(|_| DnieError::Unavailable)?;
    let bytes = r
        .to_vec_padded(modulus.len() as i32)
        .map_err(|_| DnieError::Unavailable)?;
    if bytes.last() == Some(&0xBC) {
        return Ok(bytes);
    }
    let mut alt = BigNum::new().map_err(|_| DnieError::Unavailable)?;
    alt.checked_sub(&n, &r)
        .map_err(|_| DnieError::Unavailable)?;
    alt.to_vec_padded(modulus.len() as i32)
        .map_err(|_| DnieError::Unavailable)
}

fn derive_des_key(seed: &[u8; 32], counter: u32) -> [u8; 16] {
    let mut input = Vec::with_capacity(36);
    input.extend_from_slice(seed);
    input.extend_from_slice(&counter.to_be_bytes());
    let h = sha1(&input);
    let mut key = [0u8; 16];
    for i in 0..16 {
        let b = h[i] & 0xFE;
        key[i] = if b.count_ones().is_multiple_of(2) {
            b | 0x01
        } else {
            b
        };
    }
    key
}

fn single_des_ecb_encrypt(key8: &[u8], block: &[u8; 8]) -> Result<[u8; 8], DnieError> {
    let mut k24 = [0u8; 24];
    k24[..8].copy_from_slice(key8);
    k24[8..16].copy_from_slice(key8);
    k24[16..24].copy_from_slice(key8);
    let mut c = Crypter::new(Cipher::des_ede3_ecb(), Mode::Encrypt, &k24, None)
        .map_err(|_| DnieError::Unavailable)?;
    c.pad(false);
    let mut out = [0u8; 16];
    let n = c
        .update(block, &mut out)
        .map_err(|_| DnieError::Unavailable)?;
    let m = c
        .finalize(&mut out[n..])
        .map_err(|_| DnieError::Unavailable)?;
    if n + m != 8 {
        return Err(DnieError::Unavailable);
    }
    let mut res = [0u8; 8];
    res.copy_from_slice(&out[..8]);
    Ok(res)
}

fn single_des_ecb_decrypt(key8: &[u8], block: &[u8; 8]) -> Result<[u8; 8], DnieError> {
    let mut k24 = [0u8; 24];
    k24[..8].copy_from_slice(key8);
    k24[8..16].copy_from_slice(key8);
    k24[16..24].copy_from_slice(key8);
    let mut c = Crypter::new(Cipher::des_ede3_ecb(), Mode::Decrypt, &k24, None)
        .map_err(|_| DnieError::Unavailable)?;
    c.pad(false);
    let mut out = [0u8; 16];
    let n = c
        .update(block, &mut out)
        .map_err(|_| DnieError::Unavailable)?;
    let m = c
        .finalize(&mut out[n..])
        .map_err(|_| DnieError::Unavailable)?;
    if n + m != 8 {
        return Err(DnieError::Unavailable);
    }
    let mut res = [0u8; 8];
    res.copy_from_slice(&out[..8]);
    Ok(res)
}

/// ISO/IEC 9797-1 MAC Algorithm 3 (Retail MAC) over 8-byte-aligned `data` using 16-byte `k_mac`.
pub fn retail_mac(k_mac: &[u8; 16], data_padded: &[u8]) -> Result<[u8; 8], DnieError> {
    let k1 = &k_mac[..8];
    let k2 = &k_mac[8..16];
    let mut state = [0u8; 8];
    for chunk in data_padded.as_chunks::<8>().0 {
        for i in 0..8 {
            state[i] ^= chunk[i];
        }
        state = single_des_ecb_encrypt(k1, &state)?;
    }
    state = single_des_ecb_decrypt(k2, &state)?;
    single_des_ecb_encrypt(k1, &state)
}

fn expand_2key_3des(k16: &[u8; 16]) -> [u8; 24] {
    let mut k24 = [0u8; 24];
    k24[..16].copy_from_slice(k16);
    k24[16..24].copy_from_slice(&k16[..8]);
    k24
}

fn des_ede_cbc_encrypt_nopad(
    k_enc: &[u8; 16],
    iv: &[u8; 8],
    data: &[u8],
) -> Result<Vec<u8>, DnieError> {
    let k24 = expand_2key_3des(k_enc);
    let mut c = Crypter::new(Cipher::des_ede3_cbc(), Mode::Encrypt, &k24, Some(iv))
        .map_err(|_| DnieError::Unavailable)?;
    c.pad(false);
    let mut out = vec![0u8; data.len() + 8];
    let n = c
        .update(data, &mut out)
        .map_err(|_| DnieError::Unavailable)?;
    let m = c
        .finalize(&mut out[n..])
        .map_err(|_| DnieError::Unavailable)?;
    out.truncate(n + m);
    Ok(out)
}

fn des_ede_cbc_decrypt_nopad(
    k_enc: &[u8; 16],
    iv: &[u8; 8],
    data: &[u8],
) -> Result<Vec<u8>, DnieError> {
    let k24 = expand_2key_3des(k_enc);
    let mut c = Crypter::new(Cipher::des_ede3_cbc(), Mode::Decrypt, &k24, Some(iv))
        .map_err(|_| DnieError::Unavailable)?;
    c.pad(false);
    let mut out = vec![0u8; data.len() + 8];
    let n = c
        .update(data, &mut out)
        .map_err(|_| DnieError::Unavailable)?;
    let m = c
        .finalize(&mut out[n..])
        .map_err(|_| DnieError::Unavailable)?;
    out.truncate(n + m);
    Ok(out)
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

/// Strip ISO/IEC 7816-4 8-byte `0x80 0x00*` padding.
pub fn iso7816_unpad8(padded: &[u8]) -> Option<Vec<u8>> {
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

fn tlv(tag: u8, val: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(val.len() + 4);
    out.push(tag);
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

fn parse_ber_len(input: &[u8]) -> Result<(usize, usize), ()> {
    let first = *input.first().ok_or(())?;
    if first < 0x80 {
        Ok((1, first as usize))
    } else if first == 0x81 {
        let b = *input.get(1).ok_or(())?;
        Ok((2, b as usize))
    } else if first == 0x82 {
        let hi = *input.get(1).ok_or(())?;
        let lo = *input.get(2).ok_or(())?;
        Ok((3, u16::from_be_bytes([hi, lo]) as usize))
    } else {
        Err(())
    }
}

type BerTlv<'a> = (u8, &'a [u8], &'a [u8]);

fn parse_ber_tlvs(mut input: &[u8]) -> Result<Vec<BerTlv<'_>>, ()> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let start = input;
        let tag = input[0];
        let (len_bytes, len) = parse_ber_len(&input[1..])?;
        let val_start = 1 + len_bytes;
        if val_start
            .checked_add(len)
            .is_none_or(|end| end > input.len())
        {
            return Err(());
        }
        let val = &input[val_start..val_start + len];
        let raw = &start[..val_start + len];
        input = &input[val_start + len..];
        out.push((tag, val, raw));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retail_mac_and_cwa14890_sm_round_trip() {
        let k_enc = derive_des_key(&[0x11; 32], 1);
        let k_mac = derive_des_key(&[0x11; 32], 2);
        let mac1 = retail_mac(&k_mac, &iso7816_pad8(b"CWA-14890 test")).unwrap();
        let mac2 = retail_mac(&k_mac, &iso7816_pad8(b"CWA-14890 test")).unwrap();
        assert_eq!(mac1, mac2);

        let mut ch = CwaSecureChannel::from_keys(k_enc, k_mac, 0x0102_0304_0506_0708);
        let wire = ch
            .wrap_command(0x00, 0xA4, 0x08, 0x00, &[0x50, 0x15], Some(256))
            .unwrap();
        assert_eq!(wire[0], 0x0C);

        let resp_ssc = ch.ssc.wrapping_add(1);
        let padded = iso7816_pad8(b"OK-DATA");
        let ct = des_ede_cbc_encrypt_nopad(&k_enc, &[0u8; 8], &padded).unwrap();
        let mut do87_val = vec![0x01];
        do87_val.extend_from_slice(&ct);
        let mut prot = tlv(0x87, &do87_val);
        prot.extend_from_slice(&tlv(0x99, &[0x90, 0x00]));
        let mut mac_in = resp_ssc.to_be_bytes().to_vec();
        mac_in.extend_from_slice(&iso7816_pad8(&prot));
        let mac = retail_mac(&k_mac, &mac_in).unwrap();
        let mut resp_body = prot.clone();
        resp_body.extend_from_slice(&tlv(0x8E, &mac));

        let unwrapped = ch.unwrap_response(&resp_body).unwrap();
        assert_eq!(unwrapped.data, b"OK-DATA");
        assert!(unwrapped.is_ok());

        let mut ch2 = CwaSecureChannel::from_keys(k_enc, k_mac, resp_ssc - 1);
        let mut tampered = resp_body;
        *tampered.last_mut().unwrap() ^= 0xFF;
        assert_eq!(ch2.unwrap_response(&tampered), Err(DnieError::Protocol));
    }

    #[test]
    fn dnie_gen1_and_gen2_c_cv_ca_verify_against_root_ca_keys() {
        for ks in [&DNIE_KEYSET_GEN1, &DNIE_KEYSET_GEN2] {
            let (sub_n, sub_e) = recover_cvc_rsa_key(ks.c_cv_ca, ks.root_ca_n, ks.root_ca_e)
                .expect("official DGP C_CV_CA must verify against DGP Root CA");
            assert_eq!(sub_n.len(), 128);
            assert_eq!(sub_e, vec![0x01, 0x00, 0x01]);
            let (ifd_n, ifd_e) = recover_cvc_rsa_key(ks.c_cv_ifd_pin, &sub_n, &sub_e)
                .expect("official DGP C_CV_IFD_PIN must verify against Sub-CA");
            assert_eq!(ifd_n, ks.ifd_pin_n);
            assert_eq!(ifd_e, ks.root_ca_e);
        }
    }
}
