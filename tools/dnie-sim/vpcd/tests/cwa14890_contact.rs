//! End-to-end contact Spanish DNIe CEN CWA-14890 Secure Messaging tests:
//! - Pre-SM fail-closed (`69 82`) on `VERIFY` / `PSO:CDS`
//! - Full CWA-14890 mutual authentication (`90 B8`, `6020`/`601F` CVCs, `PSO:VERIFY CERTIFICATE`,
//!   `EXTERNAL AUTHENTICATE`, `INTERNAL AUTHENTICATE`)
//! - Tampered Retail MAC rejection (`69 88`)
//! - Reading DNIe 8-byte-header zlib-compressed `CertFirma` inside CWA-14890 SM and decompressing
//! - Contact PIN verify (`00 20 00 00`), `MSE:SET DST`, and RSA-2048 signing inside CWA-14890 SM

use dnie_sim_core::{CardConfig, Preset, VirtualCard};
use dnie_sim_vpcd::{decompress_dnie_cert, ApduProfile, CommandApdu, CwaClient, Iso7816Card};
use openssl::{hash::MessageDigest, sign::Verifier, x509::X509};
use sha2::{Digest, Sha256};

fn sha256_digest_info(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    out.extend_from_slice(&Sha256::digest(msg));
    out
}

#[test]
fn contact_dnie_cwa14890_mutual_auth_zlib_cert_and_sm_signing_work() {
    let card = VirtualCard::new(CardConfig::from_preset(Preset::Dnie30Rsa2048)).unwrap();
    let expected_sign_cert = card.certificates_der().unwrap().sign_cert_der;
    let sign_pubkey = X509::from_der(&expected_sign_cert)
        .unwrap()
        .public_key()
        .unwrap();

    let mut iso = Iso7816Card::new(card, ApduProfile::DnieCwa14890);
    iso.power_on();

    // 1. ATR contains official "jDNIe" signature
    assert!(iso
        .atr()
        .windows(5)
        .any(|w| w == [0x6A, 0x44, 0x4E, 0x49, 0x65]));

    // 2. Pre-SM plaintext VERIFY must fail closed with 69 82
    let pre_verify = iso.process_apdu(&[
        0x00, 0x20, 0x00, 0x00, 0x08, b'1', b'2', b'3', b'4', b'5', b'6', b'7', b'8',
    ]);
    assert_eq!(&pre_verify[pre_verify.len() - 2..], &[0x69, 0x82]);

    // 3. Establish CWA-14890 Secure Messaging via TestCwaKeySet mutual authentication
    let mut sm = CwaClient::establish_test(|apdu| Ok(iso.process_apdu(apdu)))
        .expect("CWA-14890 mutual auth must succeed");

    // 4. Tampered Retail MAC must fail with 69 88
    {
        let mut tampered = sm.clone();
        let mut wire = tampered.wrap_command(&CommandApdu {
            cla: 0x00,
            ins: 0x20,
            p1: 0x00,
            p2: 0x00,
            data: vec![],
            le: None,
        });
        let idx = wire.len() - 2;
        wire[idx] ^= 0xFF;
        let bad = iso.process_apdu(&wire);
        assert_eq!(&bad[bad.len() - 2..], &[0x69, 0x88]);
        // Re-sync client SSC (card incremented SSC before rejecting MAC)
        let _ = sm.wrap_command(&CommandApdu {
            cla: 0x00,
            ins: 0x00,
            p1: 0x00,
            p2: 0x00,
            data: vec![],
            le: None,
        });
    }

    let mut sm_call = |plain: CommandApdu| -> (Vec<u8>, [u8; 2]) {
        let wire = sm.wrap_command(&plain);
        let raw = iso.process_apdu(&wire);
        let resp = sm.unwrap_response(&raw).expect("valid CWA SM response");
        (resp.data, resp.sw)
    };

    // 5. Read zlib-compressed CertFirma (3F00/5015/3401) over CWA-14890 SM and decompress
    let (_, sw) = sm_call(CommandApdu {
        cla: 0x00,
        ins: 0xA4,
        p1: 0x08,
        p2: 0x0C,
        data: vec![0x50, 0x15, 0x34, 0x01],
        le: None,
    });
    assert_eq!(sw, [0x90, 0x00]);
    let mut compressed_cert = Vec::new();
    let mut offset = 0usize;
    loop {
        let (chunk, sw) = sm_call(CommandApdu {
            cla: 0x00,
            ins: 0xB0,
            p1: ((offset >> 8) & 0x7F) as u8,
            p2: (offset & 0xFF) as u8,
            data: vec![],
            le: Some(200),
        });
        if sw == [0x6B, 0x00] || chunk.is_empty() {
            break;
        }
        assert_eq!(sw, [0x90, 0x00]);
        compressed_cert.extend_from_slice(&chunk);
        offset += chunk.len();
        if chunk.len() < 200 {
            break;
        }
    }
    assert_ne!(
        compressed_cert.first(),
        Some(&0x30),
        "CWA-14890 profile must store CertFirma in Spanish DNIe 8-byte-header zlib format"
    );
    let decompressed = decompress_dnie_cert(&compressed_cert).expect("decompress DNIe zlib cert");
    assert_eq!(decompressed, expected_sign_cert);

    // 6. Verify contact PIN (P2=0x00), MSE:SET DST, and PSO:CDS RSA-2048 inside CWA-14890 SM
    let (_, sw) = sm_call(CommandApdu {
        cla: 0x00,
        ins: 0x20,
        p1: 0x00,
        p2: 0x00,
        data: b"12345678".to_vec(),
        le: None,
    });
    assert_eq!(sw, [0x90, 0x00]);

    let (_, sw) = sm_call(CommandApdu {
        cla: 0x00,
        ins: 0x22,
        p1: 0x41,
        p2: 0xB6,
        data: vec![0x80, 0x01, 0x11, 0x84, 0x01, 0x02],
        le: None,
    });
    assert_eq!(sw, [0x90, 0x00]);

    let msg = b"Contact Spanish DNIe CEN CWA-14890 Secure Messaging signature test";
    let (sig, sw) = sm_call(CommandApdu {
        cla: 0x00,
        ins: 0x2A,
        p1: 0x9E,
        p2: 0x9A,
        data: sha256_digest_info(msg),
        le: Some(256),
    });
    assert_eq!(sw, [0x90, 0x00]);
    assert_eq!(sig.len(), 256);

    let mut verifier = Verifier::new(MessageDigest::sha256(), &sign_pubkey).unwrap();
    verifier.update(msg).unwrap();
    assert!(verifier.verify(&sig).unwrap());
}
