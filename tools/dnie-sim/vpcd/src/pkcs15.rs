//! ASN.1 DER builders for an ISO/IEC 7816-15 (PKCS#15) smart-card filesystem matching
//! OpenSC's `/usr/share/opensc/isoApplet.profile` layout (`3F00/2F00` `EF.DIR`, `3F00/5015`
//! PKCS#15 AppDF with `EF.ODF`, `EF.TokenInfo`, `EF.AODF`, `EF.PrKDF`, `EF.PuKDF`, `EF.CDF`,
//! and raw DER certificates/SPKIs).

use crate::{
    cwa14890::{compress_dnie_cert, TestCwaKeySet},
    emrtd::EmrtdFiles,
};
use dnie_sim_core::{state::PublicKeyDetails, KeySlot, VirtualCard};
use openssl::x509::X509;
use std::collections::BTreeMap;

/// Standard ISO/IEC 7816-15 PKCS#15 Application Identifier (`A000000063504B43532D3135`).
pub const PKCS15_AID: &[u8] = &[
    0xA0, 0x00, 0x00, 0x00, 0x63, 0x50, 0x4B, 0x43, 0x53, 0x2D, 0x31, 0x35,
];

/// OpenSC built-in `IsoApplet` AID (`F276A288BCFBA69D34F31001`) matched automatically by
/// stock unpatched `opensc-pkcs11.so` with zero `opensc.conf` changes.
pub const ISOAPPLET_AID: &[u8] = &[
    0xF2, 0x76, 0xA2, 0x88, 0xBC, 0xFB, 0xA6, 0x9D, 0x34, 0xF3, 0x10, 0x01,
];

/// In-memory virtual filesystem mapping absolute ISO 7816-4 paths (e.g. `[0x3F, 0x00, 0x50, 0x15, 0x50, 0x31]`)
/// to Elementary File contents or Directory markers.
#[derive(Clone, Debug)]
pub struct Pkcs15Filesystem {
    /// Map of full path bytes -> EF binary contents.
    pub files: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Known DF paths (MF `3F00`, PKCS#15 DF `3F005015`).
    pub dirs: Vec<Vec<u8>>,
}

impl Pkcs15Filesystem {
    /// Build a complete ISO/IEC 7816-15 PKCS#15 filesystem from `card`'s current configuration
    /// and synthetic DNIe PKI bundle (uncompressed DER certificates for standard `IsoApplet`).
    pub fn from_card(card: &VirtualCard) -> Option<Self> {
        Self::from_card_with_compression(card, false)
    }

    /// Build a PKCS#15 filesystem, optionally storing certificates in Spanish DNIe
    /// 8-byte-header zlib-compressed format (for `ApduProfile::DnieCwa14890`).
    pub fn from_card_with_compression(card: &VirtualCard, compress_certs: bool) -> Option<Self> {
        let cfg = card.config();
        let certs = card.certificates_der().ok()?;
        let (sub_ca_der, auth_der, sign_der) =
            (certs.sub_ca_der, certs.auth_cert_der, certs.sign_cert_der);
        let auth_pk = card.public_key_details(KeySlot::Authentication).ok()?;
        let sign_pk = card.public_key_details(KeySlot::Signature).ok()?;

        let auth_spki = X509::from_der(&auth_der)
            .ok()?
            .public_key()
            .ok()?
            .public_key_to_der()
            .ok()?;
        let sign_spki = X509::from_der(&sign_der)
            .ok()?
            .public_key()
            .ok()?
            .public_key_to_der()
            .ok()?;

        let mut files = BTreeMap::new();
        // 3F00/2F00: EF.DIR pointing to PKCS#15 AppDF 5015
        files.insert(vec![0x3F, 0x00, 0x2F, 0x00], build_ef_dir(&cfg.label));
        // 3F00/5015/5031: EF.ODF
        files.insert(vec![0x3F, 0x00, 0x50, 0x15, 0x50, 0x31], build_ef_odf());
        // 3F00/5015/5032: EF.TokenInfo
        files.insert(
            vec![0x3F, 0x00, 0x50, 0x15, 0x50, 0x32],
            build_ef_token_info(&cfg.serial, &cfg.manufacturer, &cfg.label),
        );
        // 3F00/5015/4401: EF.AODF (User PIN ref 1 + PUK ref 2)
        files.insert(vec![0x3F, 0x00, 0x50, 0x15, 0x44, 0x01], build_ef_aodf());
        // 3F00/5015/4402: EF.PrKDF (KprivAutenticacion + KprivFirmaDigital with userConsent=1)
        files.insert(
            vec![0x3F, 0x00, 0x50, 0x15, 0x44, 0x02],
            build_ef_prkdf(&auth_pk, &sign_pk, cfg.always_authenticate_sign_key),
        );
        // 3F00/5015/4403: EF.PuKDF
        files.insert(
            vec![0x3F, 0x00, 0x50, 0x15, 0x44, 0x03],
            build_ef_pukdf(&auth_pk, &sign_pk),
        );
        // 3F00/5015/4404: EF.CDF (CertAutenticacion + CertFirma + AC DNIE 001 TEST)
        files.insert(vec![0x3F, 0x00, 0x50, 0x15, 0x44, 0x04], build_ef_cdf());
        // 3F00/5015/3300..3301: Public key SPKI files
        files.insert(vec![0x3F, 0x00, 0x50, 0x15, 0x33, 0x00], auth_spki);
        files.insert(vec![0x3F, 0x00, 0x50, 0x15, 0x33, 0x01], sign_spki);
        // 3F00/5015/3400..3402: Raw DER or Spanish DNIe 8-byte-header zlib-compressed X.509 certificates
        let store_cert = |der: Vec<u8>| {
            if compress_certs {
                compress_dnie_cert(&der)
            } else {
                der
            }
        };
        files.insert(
            vec![0x3F, 0x00, 0x50, 0x15, 0x34, 0x00],
            store_cert(auth_der),
        );
        files.insert(
            vec![0x3F, 0x00, 0x50, 0x15, 0x34, 0x01],
            store_cert(sign_der),
        );
        files.insert(
            vec![0x3F, 0x00, 0x50, 0x15, 0x34, 0x02],
            store_cert(sub_ca_der),
        );

        // Authentic ISO/IEC 9796-2 test CVCs (3F00/601F C_CV_ICC, 3F00/6020 C_CV_CA) for CWA-14890
        let cwa_ks = TestCwaKeySet::shared();
        files.insert(vec![0x3F, 0x00, 0x60, 0x1F], cwa_ks.c_cv_icc.clone());
        files.insert(vec![0x3F, 0x00, 0x60, 0x20], cwa_ks.c_cv_ca.clone());

        // Contactless ICAO 9303 eMRTD / DNIe 3.0 & 4.0 PACE + identity data groups
        let emrtd = EmrtdFiles::from_card(card)?;
        files.insert(vec![0x3F, 0x00, 0x01, 0x1C], emrtd.ef_card_access);
        files.insert(vec![0x3F, 0x00, 0x01, 0x1E], emrtd.ef_com);
        files.insert(vec![0x3F, 0x00, 0x01, 0x01], emrtd.ef_dg1);
        files.insert(vec![0x3F, 0x00, 0x01, 0x02], emrtd.ef_dg2);
        files.insert(vec![0x3F, 0x00, 0x01, 0x07], emrtd.ef_dg7);
        files.insert(vec![0x3F, 0x00, 0x01, 0x0B], emrtd.ef_dg11);
        files.insert(vec![0x3F, 0x00, 0x01, 0x0D], emrtd.ef_dg13);
        files.insert(vec![0x3F, 0x00, 0x01, 0x0F], emrtd.ef_dg15);
        files.insert(vec![0x3F, 0x00, 0x01, 0x1D], emrtd.ef_sod);

        Some(Self {
            files,
            dirs: vec![vec![0x3F, 0x00], vec![0x3F, 0x00, 0x50, 0x15]],
        })
    }

    /// Check whether `path` is a known Dedicated File (directory).
    pub fn is_dir(&self, path: &[u8]) -> bool {
        self.dirs.iter().any(|d| d.as_slice() == path)
    }

    /// Look up Elementary File contents by full path.
    pub fn get_file(&self, path: &[u8]) -> Option<&[u8]> {
        self.files.get(path).map(Vec::as_slice)
    }
}

// --- Minimal DER TLV helpers ---

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(value.len() + 4);
    out.push(tag);
    if value.len() < 0x80 {
        out.push(value.len() as u8);
    } else if value.len() <= 0xFF {
        out.push(0x81);
        out.push(value.len() as u8);
    } else {
        out.push(0x82);
        out.push((value.len() >> 8) as u8);
        out.push((value.len() & 0xFF) as u8);
    }
    out.extend_from_slice(value);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let body: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
    tlv(0x30, &body)
}

fn oct(bytes: &[u8]) -> Vec<u8> {
    tlv(0x04, bytes)
}

fn utf8(s: &str) -> Vec<u8> {
    tlv(0x0C, s.as_bytes())
}

fn int_u32(v: u32) -> Vec<u8> {
    if v == 0 {
        return tlv(0x02, &[0x00]);
    }
    let be = v.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(3);
    let slice = &be[start..];
    if slice[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(slice.len() + 1);
        padded.push(0x00);
        padded.extend_from_slice(slice);
        tlv(0x02, &padded)
    } else {
        tlv(0x02, slice)
    }
}

fn bool_tlv(v: bool) -> Vec<u8> {
    tlv(0x01, &[if v { 0xFF } else { 0x00 }])
}

fn bitstring(unused_bits: u8, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 1);
    body.push(unused_bits);
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

fn pkcs15_path(path: &[u8]) -> Vec<u8> {
    // Path ::= SEQUENCE { path OCTET STRING }
    seq(&[oct(path)])
}

/// `EF.DIR` (`3F00/2F00`): ISO 7816-4 Application Template (`0x61`).
fn build_ef_dir(label: &str) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&tlv(0x4F, PKCS15_AID));
    body.extend_from_slice(&tlv(0x50, label.as_bytes()));
    body.extend_from_slice(&tlv(0x51, &[0x50, 0x15]));
    tlv(0x61, &body)
}

/// `EF.ODF` (`3F00/5015/5031`): PKCS#15 Object Directory File.
fn build_ef_odf() -> Vec<u8> {
    let mut out = Vec::new();
    // [0] privateKeys -> 3F0050154402
    out.extend_from_slice(&tlv(
        0xA0,
        &pkcs15_path(&[0x3F, 0x00, 0x50, 0x15, 0x44, 0x02]),
    ));
    // [1] publicKeys -> 3F0050154403
    out.extend_from_slice(&tlv(
        0xA1,
        &pkcs15_path(&[0x3F, 0x00, 0x50, 0x15, 0x44, 0x03]),
    ));
    // [4] certificates -> 3F0050154404
    out.extend_from_slice(&tlv(
        0xA4,
        &pkcs15_path(&[0x3F, 0x00, 0x50, 0x15, 0x44, 0x04]),
    ));
    // [8] authObjects -> 3F0050154401
    out.extend_from_slice(&tlv(
        0xA8,
        &pkcs15_path(&[0x3F, 0x00, 0x50, 0x15, 0x44, 0x01]),
    ));
    out
}

/// `EF.TokenInfo` (`3F00/5015/5032`): PKCS#15 TokenInfo ASN.1 DER.
fn build_ef_token_info(serial: &str, manufacturer: &str, label: &str) -> Vec<u8> {
    // TokenFlags: readonly(0)=1, loginRequired(1)=1, prnGeneration(2)=1, eidCompliant(3)=1 -> 0xF0
    seq(&[
        int_u32(0),
        oct(serial.as_bytes()),
        utf8(manufacturer),
        tlv(0x80, label.as_bytes()),
        bitstring(4, &[0xF0]),
    ])
}

/// `EF.AODF` (`3F00/5015/4401`): Authentication Object Directory File (User PIN + PUK).
fn build_ef_aodf() -> Vec<u8> {
    let pin_entry = |label: &str, auth_id: u8, pin_ref: u32, pin_flags: &[u8], min_len: u32| {
        // CommonObjectAttributes: label, flags (modifiable=false, private=false)
        let coa = seq(&[utf8(label), bitstring(6, &[0x00])]);
        // CommonAuthenticationObjectAttributes: authId
        let caoa = seq(&[oct(&[auth_id])]);
        // PinAttributes ::= SEQUENCE { pinFlags, pinType, minLength, storedLength,
        //   maxLength INTEGER OPTIONAL, pinReference [0] IMPLICIT Reference, padChar OCTET STRING }
        let pin_attrs = seq(&[
            bitstring(0, pin_flags),
            tlv(0x0A, &[0x01]), // ENUMERATED ascii-numeric
            int_u32(min_len),
            int_u32(16),
            int_u32(16),                 // maxLength
            tlv(0x80, &[pin_ref as u8]), // pinReference [0] IMPLICIT INTEGER
            oct(&[0x00]),                // padChar
        ]);
        seq(&[coa, caoa, tlv(0xA1, &pin_attrs)])
    };

    // User PIN flags: case-sensitive(0), local(1), initialized(4), needs-padding(5) -> 0xCC, 0x00
    let mut out = pin_entry("PIN DNIe", 0x01, 1, &[0xCC, 0x00], 4);
    // PUK flags: case-sensitive(0), change-disabled(2), unblock-disabled(3), initialized(4), unblockingPin(6) -> 0xBE, 0x00
    out.extend_from_slice(&pin_entry("PUK DNIe", 0x02, 2, &[0xBE, 0x00], 8));
    out
}

/// `EF.PrKDF` (`3F00/5015/4402`): Private Key Directory File.
fn build_ef_prkdf(
    auth_pk: &PublicKeyDetails,
    sign_pk: &PublicKeyDetails,
    always_auth_sign: bool,
) -> Vec<u8> {
    let mut out = build_prkdf_entry(
        "KprivAutenticacion",
        0x01,
        1,
        &[0x20, 0x00], // usage: sign (bit 2)
        None,
        auth_pk,
    );
    out.extend_from_slice(&build_prkdf_entry(
        "KprivFirmaDigital",
        0x02,
        2,
        &[0x20, 0x40], // usage: sign (bit 2) | nonRepudiation (bit 9)
        always_auth_sign.then_some(1),
        sign_pk,
    ));
    out
}

fn build_prkdf_entry(
    label: &str,
    id: u8,
    key_ref: u32,
    usage_bits: &[u8],
    user_consent: Option<u32>,
    pk: &PublicKeyDetails,
) -> Vec<u8> {
    // CommonObjectAttributes: label, flags (private=bit 0 -> 0x80), authId = [0x01], optional userConsent
    let mut coa_parts = vec![utf8(label), bitstring(6, &[0x80]), oct(&[0x01])];
    if let Some(uc) = user_consent {
        coa_parts.push(int_u32(uc));
    }
    let coa = seq(&coa_parts);

    // CommonKeyAttributes: iD, usage, native=TRUE, accessFlags (sensitive|alwaysSensitive|neverExtractable|local = 0xB8), keyReference
    let cka = seq(&[
        oct(&[id]),
        bitstring(6, usage_bits),
        bool_tlv(true),
        bitstring(3, &[0xB8]),
        int_u32(key_ref),
    ]);

    // CommonPrivateKeyAttributes (empty SEQUENCE)
    let cpka = tlv(0xA0, &seq(&[]));

    // Type-specific PrivateRSAKeyAttributes or [0] PrivateECKeyAttributes
    match pk {
        PublicKeyDetails::Rsa { bits, .. } => {
            let rsa_attrs = seq(&[pkcs15_path(&[0x3F, 0x00, 0x50, 0x15]), int_u32(*bits)]);
            seq(&[coa, cka, cpka, tlv(0xA1, &rsa_attrs)])
        }
        PublicKeyDetails::Ec { .. } => {
            let ec_attrs = seq(&[pkcs15_path(&[0x3F, 0x00, 0x50, 0x15])]);
            // PrivateKeyType ::= CHOICE { privateRSAKey ..., privateECKey [0] ... }
            tlv(0xA0, &[coa, cka, cpka, tlv(0xA1, &ec_attrs)].concat())
        }
    }
}

/// `EF.PuKDF` (`3F00/5015/4403`): Public Key Directory File.
fn build_ef_pukdf(auth_pk: &PublicKeyDetails, sign_pk: &PublicKeyDetails) -> Vec<u8> {
    let mut out = build_pukdf_entry(
        "KpubAutenticacion",
        0x01,
        &[0x3F, 0x00, 0x50, 0x15, 0x33, 0x00],
        auth_pk,
    );
    out.extend_from_slice(&build_pukdf_entry(
        "KpubFirmaDigital",
        0x02,
        &[0x3F, 0x00, 0x50, 0x15, 0x33, 0x01],
        sign_pk,
    ));
    out
}

fn build_pukdf_entry(label: &str, id: u8, path: &[u8], pk: &PublicKeyDetails) -> Vec<u8> {
    let coa = seq(&[utf8(label), bitstring(6, &[0x00])]);
    let cka = seq(&[oct(&[id]), bitstring(6, &[0x02, 0x00])]); // verify (bit 6)
    let spka = tlv(0xA0, &seq(&[]));
    match pk {
        PublicKeyDetails::Rsa { bits, .. } => {
            let rsa_attrs = seq(&[pkcs15_path(path), int_u32(*bits)]);
            seq(&[coa, cka, spka, tlv(0xA1, &rsa_attrs)])
        }
        PublicKeyDetails::Ec { .. } => {
            let ec_attrs = seq(&[pkcs15_path(path)]);
            tlv(0xA0, &[coa, cka, spka, tlv(0xA1, &ec_attrs)].concat())
        }
    }
}

/// `EF.CDF` (`3F00/5015/4404`): Certificate Directory File.
fn build_ef_cdf() -> Vec<u8> {
    let cert_entry = |label: &str, id: u8, authority: bool, path: &[u8]| {
        let coa = seq(&[utf8(label), bitstring(6, &[0x00])]);
        let cca = if authority {
            seq(&[oct(&[id]), bool_tlv(true)])
        } else {
            seq(&[oct(&[id])])
        };
        let x509_attrs = seq(&[pkcs15_path(path)]);
        seq(&[coa, cca, tlv(0xA1, &x509_attrs)])
    };

    let mut out = cert_entry(
        "CertAutenticacion",
        0x01,
        false,
        &[0x3F, 0x00, 0x50, 0x15, 0x34, 0x00],
    );
    out.extend_from_slice(&cert_entry(
        "CertFirma",
        0x02,
        false,
        &[0x3F, 0x00, 0x50, 0x15, 0x34, 0x01],
    ));
    out.extend_from_slice(&cert_entry(
        "AC DNIE 001 TEST",
        0x03,
        true,
        &[0x3F, 0x00, 0x50, 0x15, 0x34, 0x02],
    ));
    out
}

/// Encode an ISO/IEC 7816-4 File Control Parameters (`0x62`) TLV returned by `SELECT`.
pub fn encode_fcp(fid: [u8; 2], is_df: bool, size: usize) -> Vec<u8> {
    let mut body = Vec::new();
    // Tag 0x82: File Descriptor Byte (0x38 = DF, 0x01 = transparent EF)
    body.extend_from_slice(&tlv(0x82, &[if is_df { 0x38 } else { 0x01 }]));
    // Tag 0x83: File Identifier
    body.extend_from_slice(&tlv(0x83, &fid));
    if !is_df {
        // Tag 0x80: File size (2 bytes big-endian)
        body.extend_from_slice(&tlv(0x80, &(size as u16).to_be_bytes()));
    }
    tlv(0x62, &body)
}
