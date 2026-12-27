//! Pure-Rust FIPS 46-3 DES, 2-key 3DES-CBC (NIST SP 800-67), and ISO/IEC 9797-1
//! MAC Algorithm 3 (Retail MAC) for CEN CWA-14890 Secure Messaging.
//!
//! Zero `unsafe` code, zero OpenSSL dependency, and explicit zeroization of derived
//! round subkeys on drop.

use zeroize::Zeroize;

/// Initial Permutation (IP) bit positions (1-indexed per FIPS 46-3).
#[rustfmt::skip]
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10,  2,
    60, 52, 44, 36, 28, 20, 12,  4,
    62, 54, 46, 38, 30, 22, 14,  6,
    64, 56, 48, 40, 32, 24, 16,  8,
    57, 49, 41, 33, 25, 17,  9,  1,
    59, 51, 43, 35, 27, 19, 11,  3,
    61, 53, 45, 37, 29, 21, 13,  5,
    63, 55, 47, 39, 31, 23, 15,  7,
];

/// Final Permutation (IP^-1) bit positions (1-indexed per FIPS 46-3).
#[rustfmt::skip]
const FP: [u8; 64] = [
    40,  8, 48, 16, 56, 24, 64, 32,
    39,  7, 47, 15, 55, 23, 63, 31,
    38,  6, 46, 14, 54, 22, 62, 30,
    37,  5, 45, 13, 53, 21, 61, 29,
    36,  4, 44, 12, 52, 20, 60, 28,
    35,  3, 43, 11, 51, 19, 59, 27,
    34,  2, 42, 10, 50, 18, 58, 26,
    33,  1, 41,  9, 49, 17, 57, 25,
];

/// Expansion permutation (E) from 32 bits to 48 bits (1-indexed per FIPS 46-3).
#[rustfmt::skip]
const E: [u8; 48] = [
    32,  1,  2,  3,  4,  5,
     4,  5,  6,  7,  8,  9,
     8,  9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32,  1,
];

/// Feistel P-box permutation (1-indexed per FIPS 46-3).
#[rustfmt::skip]
const P: [u8; 32] = [
    16,  7, 20, 21, 29, 12, 28, 17,
     1, 15, 23, 26,  5, 18, 31, 10,
     2,  8, 24, 14, 32, 27,  3,  9,
    19, 13, 30,  6, 22, 11,  4, 25,
];

/// Key schedule Permuted Choice 1 (PC-1, 64 -> 56 bits, 1-indexed per FIPS 46-3).
#[rustfmt::skip]
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17,  9,
     1, 58, 50, 42, 34, 26, 18,
    10,  2, 59, 51, 43, 35, 27,
    19, 11,  3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
     7, 62, 54, 46, 38, 30, 22,
    14,  6, 61, 53, 45, 37, 29,
    21, 13,  5, 28, 20, 12,  4,
];

/// Key schedule Permuted Choice 2 (PC-2, 56 -> 48 bits, 1-indexed per FIPS 46-3).
#[rustfmt::skip]
const PC2: [u8; 48] = [
    14, 17, 11, 24,  1,  5,  3, 28,
    15,  6, 21, 10, 23, 19, 12,  4,
    26,  8, 16,  7, 27, 20, 13,  2,
    41, 52, 31, 37, 47, 55, 30, 40,
    51, 45, 33, 48, 44, 49, 39, 56,
    34, 53, 46, 42, 50, 36, 29, 32,
];

/// Per-round left-rotation schedule for C/D 28-bit key halves (FIPS 46-3).
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// Standard FIPS 46-3 S-boxes S1..S8 (each 4 rows x 16 columns).
#[rustfmt::skip]
const SBOX: [[u8; 64]; 8] = [
    // S1
    [
        14,  4, 13,  1,  2, 15, 11,  8,  3, 10,  6, 12,  5,  9,  0,  7,
         0, 15,  7,  4, 14,  2, 13,  1, 10,  6, 12, 11,  9,  5,  3,  8,
         4,  1, 14,  8, 13,  6,  2, 11, 15, 12,  9,  7,  3, 10,  5,  0,
        15, 12,  8,  2,  4,  9,  1,  7,  5, 11,  3, 14, 10,  0,  6, 13,
    ],
    // S2
    [
        15,  1,  8, 14,  6, 11,  3,  4,  9,  7,  2, 13, 12,  0,  5, 10,
         3, 13,  4,  7, 15,  2,  8, 14, 12,  0,  1, 10,  6,  9, 11,  5,
         0, 14,  7, 11, 10,  4, 13,  1,  5,  8, 12,  6,  9,  3,  2, 15,
        13,  8, 10,  1,  3, 15,  4,  2, 11,  6,  7, 12,  0,  5, 14,  9,
    ],
    // S3
    [
        10,  0,  9, 14,  6,  3, 15,  5,  1, 13, 12,  7, 11,  4,  2,  8,
        13,  7,  0,  9,  3,  4,  6, 10,  2,  8,  5, 14, 12, 11, 15,  1,
        13,  6,  4,  9,  8, 15,  3,  0, 11,  1,  2, 12,  5, 10, 14,  7,
         1, 10, 13,  0,  6,  9,  8,  7,  4, 15, 14,  3, 11,  5,  2, 12,
    ],
    // S4
    [
         7, 13, 14,  3,  0,  6,  9, 10,  1,  2,  8,  5, 11, 12,  4, 15,
        13,  8, 11,  5,  6, 15,  0,  3,  4,  7,  2, 12,  1, 10, 14,  9,
        10,  6,  9,  0, 12, 11,  7, 13, 15,  1,  3, 14,  5,  2,  8,  4,
         3, 15,  0,  6, 10,  1, 13,  8,  9,  4,  5, 11, 12,  7,  2, 14,
    ],
    // S5
    [
         2, 12,  4,  1,  7, 10, 11,  6,  8,  5,  3, 15, 13,  0, 14,  9,
        14, 11,  2, 12,  4,  7, 13,  1,  5,  0, 15, 10,  3,  9,  8,  6,
         4,  2,  1, 11, 10, 13,  7,  8, 15,  9, 12,  5,  6,  3,  0, 14,
        11,  8, 12,  7,  1, 14,  2, 13,  6, 15,  0,  9, 10,  4,  5,  3,
    ],
    // S6
    [
        12,  1, 10, 15,  9,  2,  6,  8,  0, 13,  3,  4, 14,  7,  5, 11,
        10, 15,  4,  2,  7, 12,  9,  5,  6,  1, 13, 14,  0, 11,  3,  8,
         9, 14, 15,  5,  2,  8, 12,  3,  7,  0,  4, 10,  1, 13, 11,  6,
         4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13,
    ],
    // S7
    [
         4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1,
        13,  0, 11,  7,  4,  9,  1, 10, 14,  3,  5, 12,  2, 15,  8,  6,
         1,  4, 11, 13, 12,  3,  7, 14, 10, 15,  6,  8,  0,  5,  9,  2,
         6, 11, 13,  8,  1,  4, 10,  7,  9,  5,  0, 15, 14,  2,  3, 12,
    ],
    // S8
    [
        13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7,
         1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2,
         7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8,
         2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11,
    ],
];

struct DesKeySchedule {
    subkeys: [u64; 16],
}

impl Drop for DesKeySchedule {
    fn drop(&mut self) {
        self.subkeys.zeroize();
    }
}

impl DesKeySchedule {
    fn new(key: &[u8; 8]) -> Self {
        let key_bits = u64::from_be_bytes(*key);
        let perm56 = permute(key_bits, 64, &PC1);
        let mut c = ((perm56 >> 28) & 0x0FFF_FFFF) as u32;
        let mut d = (perm56 & 0x0FFF_FFFF) as u32;
        let mut subkeys = [0u64; 16];

        for (round, &shift) in SHIFTS.iter().enumerate() {
            c = ((c << shift) | (c >> (28 - shift))) & 0x0FFF_FFFF;
            d = ((d << shift) | (d >> (28 - shift))) & 0x0FFF_FFFF;
            let cd = ((c as u64) << 28) | (d as u64);
            subkeys[round] = permute(cd, 56, &PC2);
        }
        Self { subkeys }
    }

    fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.crypt_block(block, false)
    }

    fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        self.crypt_block(block, true)
    }

    fn crypt_block(&self, block: [u8; 8], decrypt: bool) -> [u8; 8] {
        let input = u64::from_be_bytes(block);
        let ip = permute(input, 64, &IP);
        let mut left = (ip >> 32) as u32;
        let mut right = ip as u32;

        for round in 0..16 {
            let k = if decrypt {
                self.subkeys[15 - round]
            } else {
                self.subkeys[round]
            };
            let next_right = left ^ feistel(right, k);
            left = right;
            right = next_right;
        }

        // Pre-output swaps halves: R16 || L16
        let pre = ((right as u64) << 32) | (left as u64);
        permute(pre, 64, &FP).to_be_bytes()
    }
}

fn permute(input: u64, in_bits: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let bit = (input >> (in_bits - pos as u32)) & 1;
        out = (out << 1) | bit;
    }
    out
}

fn feistel(r: u32, subkey48: u64) -> u32 {
    let expanded = permute(r as u64, 32, &E) ^ subkey48;
    let mut s_out = 0u32;
    for (box_idx, sbox) in SBOX.iter().enumerate() {
        let chunk = ((expanded >> (42 - box_idx * 6)) & 0x3F) as usize;
        let row = ((chunk & 0x20) >> 4) | (chunk & 0x01);
        let col = (chunk >> 1) & 0x0F;
        let nib = sbox[row * 16 + col] as u32;
        s_out = (s_out << 4) | nib;
    }
    permute(s_out as u64, 32, &P) as u32
}

/// Encrypt 8-byte-aligned plaintext using 2-key 3DES-CBC (`EDE` with `K1 || K2 || K1`), no padding.
pub(crate) fn des_ede2_cbc_encrypt(key: &[u8; 16], iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len().is_multiple_of(8));
    let k1_arr: [u8; 8] = key[..8].try_into().expect("8-byte K1");
    let k2_arr: [u8; 8] = key[8..16].try_into().expect("8-byte K2");
    let k1 = DesKeySchedule::new(&k1_arr);
    let k2 = DesKeySchedule::new(&k2_arr);

    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.as_chunks::<8>().0 {
        let mut xored = [0u8; 8];
        for i in 0..8 {
            xored[i] = chunk[i] ^ prev[i];
        }
        let step1 = k1.encrypt_block(xored);
        let step2 = k2.decrypt_block(step1);
        let ct = k1.encrypt_block(step2);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    out
}

/// Decrypt 8-byte-aligned ciphertext using 2-key 3DES-CBC (`DED` with `K1 || K2 || K1`), no padding.
pub(crate) fn des_ede2_cbc_decrypt(key: &[u8; 16], iv: &[u8; 8], data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len().is_multiple_of(8));
    let k1_arr: [u8; 8] = key[..8].try_into().expect("8-byte K1");
    let k2_arr: [u8; 8] = key[8..16].try_into().expect("8-byte K2");
    let k1 = DesKeySchedule::new(&k1_arr);
    let k2 = DesKeySchedule::new(&k2_arr);

    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.as_chunks::<8>().0 {
        let step1 = k1.decrypt_block(*chunk);
        let step2 = k2.encrypt_block(step1);
        let pt_block = k1.decrypt_block(step2);
        let mut plain = [0u8; 8];
        for i in 0..8 {
            plain[i] = pt_block[i] ^ prev[i];
        }
        out.extend_from_slice(&plain);
        prev = *chunk;
    }
    out
}

/// ISO/IEC 9797-1 MAC Algorithm 3 (Retail MAC) over 8-byte-aligned `data_padded` using 16-byte `k_mac`.
pub(crate) fn retail_mac(k_mac: &[u8; 16], data_padded: &[u8]) -> [u8; 8] {
    let k1_arr: [u8; 8] = k_mac[..8].try_into().expect("8-byte K1");
    let k2_arr: [u8; 8] = k_mac[8..16].try_into().expect("8-byte K2");
    let k1 = DesKeySchedule::new(&k1_arr);
    let k2 = DesKeySchedule::new(&k2_arr);

    let mut state = [0u8; 8];
    for chunk in data_padded.as_chunks::<8>().0 {
        for i in 0..8 {
            state[i] ^= chunk[i];
        }
        state = k1.encrypt_block(state);
    }
    state = k2.decrypt_block(state);
    k1.encrypt_block(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn des_matches_fips46_3_and_nbs_sp500_20_vectors() {
        // Classic FIPS 46-3 / NBS SP 500-20 vector:
        // K = 133457799BBCDFF1, P = 0123456789ABCDEF -> C = 85E813540F0AB405
        let ks = DesKeySchedule::new(&[0x13, 0x34, 0x57, 0x79, 0x9B, 0xBC, 0xDF, 0xF1]);
        let pt = [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF];
        let ct = ks.encrypt_block(pt);
        assert_eq!(ct, [0x85, 0xE8, 0x13, 0x54, 0x0F, 0x0A, 0xB4, 0x05]);
        assert_eq!(ks.decrypt_block(ct), pt);

        // NBS SP 500-20 known-answer vector:
        // K = 0123456789ABCDEF, P = 4E6F772069732074 ("Now is t") -> C = 3FA40E8A984D4815
        let ks2 = DesKeySchedule::new(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]);
        let pt2 = *b"Now is t";
        let ct2 = ks2.encrypt_block(pt2);
        assert_eq!(ct2, [0x3F, 0xA4, 0x0E, 0x8A, 0x98, 0x4D, 0x48, 0x15]);
        assert_eq!(ks2.decrypt_block(ct2), pt2);
    }

    #[test]
    fn tdes_2key_cbc_matches_nist_sp800_67_vector() {
        // NIST SP 800-67 / ICAO Doc 9303 Appendix D.3 2-key 3DES-CBC vector:
        // K_enc = AB94FDECF2674FDF B9B391F85D7F76F2, IV = 00*8
        // Plaintext = 781723860C06C226 4608F91988702212 0B795240CB7049B0 1C19B33E32804F0B
        // Ciphertext = 72C29C2371CC9BDB 65B779B8E8D37B29 ECC154AA56A8799F AE2F498F76ED92F2
        let key: [u8; 16] = [
            0xAB, 0x94, 0xFD, 0xEC, 0xF2, 0x67, 0x4F, 0xDF, 0xB9, 0xB3, 0x91, 0xF8, 0x5D, 0x7F,
            0x76, 0xF2,
        ];
        let iv = [0u8; 8];
        let pt: [u8; 32] = [
            0x78, 0x17, 0x23, 0x86, 0x0C, 0x06, 0xC2, 0x26, 0x46, 0x08, 0xF9, 0x19, 0x88, 0x70,
            0x22, 0x12, 0x0B, 0x79, 0x52, 0x40, 0xCB, 0x70, 0x49, 0xB0, 0x1C, 0x19, 0xB3, 0x3E,
            0x32, 0x80, 0x4F, 0x0B,
        ];
        let expected_ct: [u8; 32] = [
            0x72, 0xC2, 0x9C, 0x23, 0x71, 0xCC, 0x9B, 0xDB, 0x65, 0xB7, 0x79, 0xB8, 0xE8, 0xD3,
            0x7B, 0x29, 0xEC, 0xC1, 0x54, 0xAA, 0x56, 0xA8, 0x79, 0x9F, 0xAE, 0x2F, 0x49, 0x8F,
            0x76, 0xED, 0x92, 0xF2,
        ];
        let ct = des_ede2_cbc_encrypt(&key, &iv, &pt);
        assert_eq!(ct.as_slice(), expected_ct.as_slice());
        let decrypted = des_ede2_cbc_decrypt(&key, &iv, &ct);
        assert_eq!(decrypted.as_slice(), pt.as_slice());
    }

    #[test]
    fn retail_mac_matches_icao_doc_9303_appendix_d3_vector() {
        // Official ICAO Doc 9303 Part 11 Appendix D.3 ISO/IEC 9797-1 Alg 3 Retail MAC vector:
        // K_mac = 7962D9ECE03D1ACD 4C76089DCE131543
        // Padded E_IFD = 72C29C2371CC9BDB 65B779B8E8D37B29 ECC154AA56A8799F AE2F498F76ED92F2 8000000000000000
        // Expected M_IFD = 5F1448EEA8AD90A7
        let k_mac: [u8; 16] = [
            0x79, 0x62, 0xD9, 0xEC, 0xE0, 0x3D, 0x1A, 0xCD, 0x4C, 0x76, 0x08, 0x9D, 0xCE, 0x13,
            0x15, 0x43,
        ];
        let data_padded: [u8; 40] = [
            0x72, 0xC2, 0x9C, 0x23, 0x71, 0xCC, 0x9B, 0xDB, 0x65, 0xB7, 0x79, 0xB8, 0xE8, 0xD3,
            0x7B, 0x29, 0xEC, 0xC1, 0x54, 0xAA, 0x56, 0xA8, 0x79, 0x9F, 0xAE, 0x2F, 0x49, 0x8F,
            0x76, 0xED, 0x92, 0xF2, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let mac = retail_mac(&k_mac, &data_padded);
        assert_eq!(mac, [0x5F, 0x14, 0x48, 0xEE, 0xA8, 0xAD, 0x90, 0xA7]);
    }
}
