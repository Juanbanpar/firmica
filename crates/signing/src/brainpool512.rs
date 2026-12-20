//! Pure-Rust RFC 5639 §3.7 `brainpoolP512r1` (`1.3.36.3.3.2.8.1.1.13`) ECDSA verification
//! over `crypto_bigint::U512` (zero unsafe code, zero non-OSI third-party curve crates).

use crypto_bigint::{
    modular::{FixedMontyForm, FixedMontyParams},
    NonZero, Odd, U512,
};

// RFC 5639 §3.7 brainpoolP512r1 domain parameters.
const P: U512 = U512::from_be_hex(
    "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330871\
     7D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3",
);
const A: U512 = U512::from_be_hex(
    "7830A3318B603B89E2327145AC234CC594CBDD8D3DF91610A83441CAEA9863BC\
     2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A72BF2C7B9E7C1AC4D77FC94CA",
);
const B: U512 = U512::from_be_hex(
    "3DF91610A83441CAEA9863BC2DED5D5AA8253AA10A2EF1C98B9AC8B57F1117A7\
     2BF2C7B9E7C1AC4D77FC94CADC083E67984050B75EBAE5DD2809BD638016F723",
);
const GX: U512 = U512::from_be_hex(
    "81AEE4BDD82ED9645A21322E9C4C6A9385ED9F70B5D916C1B43B62EEF4D0098E\
     FF3B1F78E2D0D48D50D1687B93B97D5F7C6D5047406A5E688B352209BCB9F822",
);
const GY: U512 = U512::from_be_hex(
    "7DDE385D566332ECC0EABFA9CF7822FDF209F70024A57B1AA000C55B881F8111\
     B2DCDE494A5F485E5BCA4BD88A2763AED1CA2B2FA8F0540678CD1E0F3AD80892",
);
const N: U512 = U512::from_be_hex(
    "AADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA70330870\
     553E5C414CA92619418661197FAC10471DB1D381085DDADDB58796829CA90069",
);
// (P + 1) / 4 since P ≡ 3 (mod 4), used for square-root decompression of compressed SEC1 keys.
const P_PLUS_1_DIV_4: U512 = U512::from_be_hex(
    "2AB7676E36FA7122CFF539AB8CF27F01F2CC236CECF27483B598E7329C0CC21C\
     5F5366C026F19A10ABB3684AB9A8E0398A207FCBCB60B1A14A2A9815960E923D",
);

type Fp = FixedMontyForm<{ U512::LIMBS }>;
type Params = FixedMontyParams<{ U512::LIMBS }>;

#[derive(Clone, Copy)]
struct JacobianPoint {
    x: Fp,
    y: Fp,
    z: Fp,
    infinity: bool,
}

impl JacobianPoint {
    fn infinity(params: Params) -> Self {
        Self {
            x: FixedMontyForm::one(&params),
            y: FixedMontyForm::one(&params),
            z: FixedMontyForm::zero(&params),
            infinity: true,
        }
    }

    fn from_affine(x: Fp, y: Fp, params: Params) -> Self {
        Self {
            x,
            y,
            z: FixedMontyForm::one(&params),
            infinity: false,
        }
    }
}

fn fp_from(v: &U512, params: Params) -> Fp {
    FixedMontyForm::new(v, &params)
}

fn fp_pow(base: Fp, exp: &U512, params: Params) -> Fp {
    let mut acc = FixedMontyForm::one(&params);
    let mut sq = base;
    for bit_idx in 0..512 {
        if bool::from(exp.bit(bit_idx)) {
            acc *= sq;
        }
        sq = sq.square();
    }
    acc
}

fn point_double(p: JacobianPoint, a: Fp, params: Params) -> JacobianPoint {
    if p.infinity || p.y.retrieve() == U512::ZERO {
        return JacobianPoint::infinity(params);
    }
    let y2 = p.y.square();
    let y4 = y2.square();
    let z2 = p.z.square();
    let z4 = z2.square();
    let x2 = p.x.square();

    let two_x_y2 = (p.x * y2) + (p.x * y2);
    let s = two_x_y2 + two_x_y2;
    let m = (x2 + x2 + x2) + (a * z4);
    let x3 = m.square() - (s + s);
    let two_y4 = y4 + y4;
    let four_y4 = two_y4 + two_y4;
    let eight_y4 = four_y4 + four_y4;
    let y3 = m * (s - x3) - eight_y4;
    let z3 = (p.y * p.z) + (p.y * p.z);

    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn point_add(p: JacobianPoint, q: JacobianPoint, a: Fp, params: Params) -> JacobianPoint {
    if p.infinity {
        return q;
    }
    if q.infinity {
        return p;
    }
    let z1z1 = p.z.square();
    let z2z2 = q.z.square();
    let u1 = p.x * z2z2;
    let u2 = q.x * z1z1;
    let s1 = p.y * q.z * z2z2;
    let s2 = q.y * p.z * z1z1;

    if u1.retrieve() == u2.retrieve() {
        if s1.retrieve() != s2.retrieve() {
            return JacobianPoint::infinity(params);
        }
        return point_double(p, a, params);
    }

    let h = u2 - u1;
    let i = (h + h).square();
    let j = h * i;
    let r = (s2 - s1) + (s2 - s1);
    let v = u1 * i;
    let x3 = r.square() - j - (v + v);
    let two_s1_j = (s1 * j) + (s1 * j);
    let y3 = r * (v - x3) - two_s1_j;
    let z3 = ((p.z + q.z).square() - z1z1 - z2z2) * h;

    JacobianPoint {
        x: x3,
        y: y3,
        z: z3,
        infinity: false,
    }
}

fn scalar_mul(point: JacobianPoint, scalar: &U512, a: Fp, params: Params) -> JacobianPoint {
    let mut acc = JacobianPoint::infinity(params);
    for bit_idx in (0..512).rev() {
        acc = point_double(acc, a, params);
        if bool::from(scalar.bit(bit_idx)) {
            acc = point_add(acc, point, a, params);
        }
    }
    acc
}

fn parse_sec1_point(sec1: &[u8], params: Params, a: Fp, b: Fp) -> Option<(Fp, Fp)> {
    match sec1.first().copied()? {
        0x04 if sec1.len() == 129 => {
            let x_raw = U512::from_be_slice(&sec1[1..65]);
            let y_raw = U512::from_be_slice(&sec1[65..129]);
            if x_raw >= P || y_raw >= P {
                return None;
            }
            let x = fp_from(&x_raw, params);
            let y = fp_from(&y_raw, params);
            let rhs = x.square() * x + a * x + b;
            if y.square().retrieve() != rhs.retrieve() {
                return None;
            }
            Some((x, y))
        }
        tag @ (0x02 | 0x03) if sec1.len() == 65 => {
            let x_raw = U512::from_be_slice(&sec1[1..65]);
            if x_raw >= P {
                return None;
            }
            let x = fp_from(&x_raw, params);
            let rhs = x.square() * x + a * x + b;
            let mut y = fp_pow(rhs, &P_PLUS_1_DIV_4, params);
            if y.square().retrieve() != rhs.retrieve() {
                return None;
            }
            let y_odd = bool::from(y.retrieve().bit(0));
            let want_odd = tag == 0x03;
            if y_odd != want_odd {
                y = y.neg();
            }
            Some((x, y))
        }
        _ => None,
    }
}

fn parse_r_s(sig: &[u8], fixed_ecdsa: bool) -> Option<(U512, U512)> {
    if fixed_ecdsa {
        if sig.len() != 128 {
            return None;
        }
        return Some((
            U512::from_be_slice(&sig[..64]),
            U512::from_be_slice(&sig[64..128]),
        ));
    }
    use der::{asn1::UintRef, Decode, Reader, SliceReader};
    let mut reader = SliceReader::new(sig).ok()?;
    let (r_bytes, s_bytes): (Vec<u8>, Vec<u8>) = reader
        .sequence(|seq| {
            let r = UintRef::decode(seq)?;
            let s = UintRef::decode(seq)?;
            Ok((r.as_bytes().to_vec(), s.as_bytes().to_vec()))
        })
        .ok()?;
    if !reader.is_finished() || r_bytes.len() > 64 || s_bytes.len() > 64 {
        return None;
    }
    let mut r_buf = [0u8; 64];
    r_buf[64 - r_bytes.len()..].copy_from_slice(&r_bytes);
    let mut s_buf = [0u8; 64];
    s_buf[64 - s_bytes.len()..].copy_from_slice(&s_bytes);
    Some((U512::from_be_slice(&r_buf), U512::from_be_slice(&s_buf)))
}

/// Verify an ECDSA signature over `digest` on RFC 5639 `brainpoolP512r1`.
pub(crate) fn verify_prehash(
    sec1_pubkey: &[u8],
    digest: &[u8],
    sig: &[u8],
    fixed_ecdsa: bool,
) -> bool {
    let Some(odd_p) = Odd::new(P).into_option() else {
        return false;
    };
    let Some(odd_n) = Odd::new(N).into_option() else {
        return false;
    };
    let p_params = FixedMontyParams::new(odd_p);
    let n_params = FixedMontyParams::new(odd_n);
    let a = fp_from(&A, p_params);
    let b = fp_from(&B, p_params);

    let Some((qx, qy)) = parse_sec1_point(sec1_pubkey, p_params, a, b) else {
        return false;
    };
    let Some((r, s)) = parse_r_s(sig, fixed_ecdsa) else {
        return false;
    };
    if r == U512::ZERO || r >= N || s == U512::ZERO || s >= N {
        return false;
    }

    let take = digest.len().min(64);
    let mut e_buf = [0u8; 64];
    e_buf[64 - take..].copy_from_slice(&digest[..take]);
    let e_int = U512::from_be_slice(&e_buf);
    let e = FixedMontyForm::new(&e_int, &n_params);

    let s_mod = FixedMontyForm::new(&s, &n_params);
    let Some(w) = s_mod.invert().into_option() else {
        return false;
    };
    let r_mod = FixedMontyForm::new(&r, &n_params);
    let u1 = (e * w).retrieve();
    let u2 = (r_mod * w).retrieve();

    let g = JacobianPoint::from_affine(fp_from(&GX, p_params), fp_from(&GY, p_params), p_params);
    let q = JacobianPoint::from_affine(qx, qy, p_params);
    let pt = point_add(
        scalar_mul(g, &u1, a, p_params),
        scalar_mul(q, &u2, a, p_params),
        a,
        p_params,
    );
    if pt.infinity || pt.z.retrieve() == U512::ZERO {
        return false;
    }
    let Some(z_inv) = pt.z.invert().into_option() else {
        return false;
    };
    let x_affine = (pt.x * z_inv.square()).retrieve();
    let Some(nz_n) = NonZero::new(N).into_option() else {
        return false;
    };
    let v = x_affine.rem(&nz_n);
    v == r
}
