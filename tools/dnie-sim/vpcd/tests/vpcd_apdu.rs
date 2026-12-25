//! End-to-end `vsmartcard` (`vpcd`) TCP wire protocol + ISO/IEC 7816-4 + PKCS#15 tests.

use dnie_sim_core::{CardConfig, Preset, VirtualCard};
use dnie_sim_vpcd::{
    iso7816::{ApduProfile, Iso7816Card, ISOAPPLET_ATR},
    pkcs15::ISOAPPLET_AID,
    vpcd_wire::{serve_stream, write_vpcd_frame},
};
use openssl::{hash::MessageDigest, sign::Verifier, x509::X509};
use sha2::{Digest, Sha256};
use std::{
    io::Read,
    net::{TcpListener, TcpStream},
    thread,
};

fn read_frame(stream: &mut TcpStream) -> Vec<u8> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).unwrap();
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut data = vec![0u8; len];
    stream.read_exact(&mut data).unwrap();
    data
}

fn exchange_apdu(stream: &mut TcpStream, apdu: &[u8]) -> (Vec<u8>, [u8; 2]) {
    write_vpcd_frame(stream, apdu).unwrap();
    let mut resp = read_frame(stream);
    assert!(resp.len() >= 2);
    let sw2 = resp.pop().unwrap();
    let sw1 = resp.pop().unwrap();
    (resp, [sw1, sw2])
}

fn read_entire_selected_ef(stream: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let p1 = ((offset >> 8) & 0x7F) as u8;
        let p2 = (offset & 0xFF) as u8;
        let (chunk, sw) = exchange_apdu(stream, &[0x00, 0xB0, p1, p2, 0x00]);
        assert_eq!(sw, [0x90, 0x00]);
        if chunk.is_empty() {
            break;
        }
        offset += chunk.len();
        out.extend_from_slice(&chunk);
        if chunk.len() < 256 {
            break;
        }
    }
    out
}

fn sha256_digest_info(msg: &[u8]) -> Vec<u8> {
    // RFC 8017 §9.2 DigestInfo prefix for SHA-256
    let mut di = vec![
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    di.extend_from_slice(&Sha256::digest(msg));
    di
}

#[test]
fn vpcd_isoapplet_pkcs15_full_apdu_and_user_consent_round_trip() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let card = VirtualCard::new(CardConfig::from_preset(Preset::Dnie40Rsa3072)).unwrap();
    let card_for_ctl = card.clone();
    let handle = thread::spawn(move || {
        let mut client = TcpStream::connect(addr).unwrap();
        let mut iso = Iso7816Card::new(card, ApduProfile::IsoAppletPkcs15);
        let _ = serve_stream(&mut client, &mut iso);
    });

    let (mut vpcd, _) = listener.accept().unwrap();

    // 1. Power On (no reply) + Get ATR
    write_vpcd_frame(&mut vpcd, &[0x01]).unwrap();
    write_vpcd_frame(&mut vpcd, &[0x04]).unwrap();
    let atr = read_frame(&mut vpcd);
    assert_eq!(atr, ISOAPPLET_ATR);

    // 2. SELECT IsoApplet AID
    let mut select_aid = vec![0x00, 0xA4, 0x04, 0x00, ISOAPPLET_AID.len() as u8];
    select_aid.extend_from_slice(ISOAPPLET_AID);
    select_aid.push(0x00);
    let (fci, sw) = exchange_apdu(&mut vpcd, &select_aid);
    assert_eq!(sw, [0x90, 0x00]);
    assert_eq!(fci[0], 0x6F);

    // 3. SELECT EF.DIR (3F00/2F00) and read
    let (_, sw) = exchange_apdu(&mut vpcd, &[0x00, 0xA4, 0x08, 0x00, 0x02, 0x2F, 0x00, 0x00]);
    assert_eq!(sw, [0x90, 0x00]);
    let ef_dir = read_entire_selected_ef(&mut vpcd);
    assert_eq!(ef_dir[0], 0x61);

    // 4. Read EF.ODF, EF.PrKDF, EF.CDF, and CertFirma (3F00/5015/3401)
    for path in [
        &[0x50, 0x15, 0x50, 0x31][..],
        &[0x50, 0x15, 0x50, 0x32][..],
        &[0x50, 0x15, 0x44, 0x01][..],
        &[0x50, 0x15, 0x44, 0x02][..],
        &[0x50, 0x15, 0x44, 0x04][..],
    ] {
        let mut apdu = vec![0x00, 0xA4, 0x08, 0x00, path.len() as u8];
        apdu.extend_from_slice(path);
        apdu.push(0x00);
        let (_, sw) = exchange_apdu(&mut vpcd, &apdu);
        assert_eq!(sw, [0x90, 0x00]);
        assert!(!read_entire_selected_ef(&mut vpcd).is_empty());
    }

    let (_, sw) = exchange_apdu(
        &mut vpcd,
        &[0x00, 0xA4, 0x08, 0x00, 0x04, 0x50, 0x15, 0x34, 0x01, 0x00],
    );
    assert_eq!(sw, [0x90, 0x00]);
    let sign_cert_der = read_entire_selected_ef(&mut vpcd);
    let sign_x509 = X509::from_der(&sign_cert_der).expect("valid DER CertFirma");
    let sign_pubkey = sign_x509.public_key().unwrap();

    // 5. Wrong PIN 3 times -> 63 C2, 63 C1, 69 83 (locked!)
    let bad_verify = [0x00, 0x20, 0x00, 0x01, 0x04, b'0', b'0', b'0', b'0'];
    assert_eq!(exchange_apdu(&mut vpcd, &bad_verify).1, [0x63, 0xC2]);
    assert_eq!(exchange_apdu(&mut vpcd, &bad_verify).1, [0x63, 0xC1]);
    assert_eq!(exchange_apdu(&mut vpcd, &bad_verify).1, [0x69, 0x83]);

    // Reset PIN via shared card state, then VERIFY valid PIN
    card_for_ctl.reset_pin();
    let mut ok_verify = vec![0x00, 0x20, 0x00, 0x01, 0x08];
    ok_verify.extend_from_slice(b"12345678");
    assert_eq!(exchange_apdu(&mut vpcd, &ok_verify).1, [0x90, 0x00]);

    // 6. MSE:SET (key ref 0x02 = CertFirma, alg 0x11 = RSA PKCS#1 v1.5)
    let mse = [
        0x00, 0x22, 0x41, 0xB6, 0x06, 0x80, 0x01, 0x11, 0x84, 0x01, 0x02,
    ];
    assert_eq!(exchange_apdu(&mut vpcd, &mse).1, [0x90, 0x00]);

    // 7. PSO:COMPUTE DIGITAL SIGNATURE for 3072-bit RSA (384 bytes -> requires GET RESPONSE chaining!)
    let msg = b"vpcd ISO 7816-4 RSA-3072 test payload";
    let di = sha256_digest_info(msg);
    let mut pso = vec![0x00, 0x2A, 0x9E, 0x9A, di.len() as u8];
    pso.extend_from_slice(&di);
    pso.push(0x00); // short Le = 256 -> forces 61 80 chaining for remaining 128 bytes
    let (mut sig, sw) = exchange_apdu(&mut vpcd, &pso);
    assert_eq!(sig.len(), 256);
    assert_eq!(sw, [0x61, 128]);

    let (rest, sw2) = exchange_apdu(&mut vpcd, &[0x00, 0xC0, 0x00, 0x00, 128]);
    assert_eq!(sw2, [0x90, 0x00]);
    sig.extend_from_slice(&rest);
    assert_eq!(sig.len(), 384);

    let mut verifier = Verifier::new(MessageDigest::sha256(), &sign_pubkey).unwrap();
    verifier.update(msg).unwrap();
    assert!(verifier.verify(&sig).unwrap());

    // 8. Second PSO:CDS without fresh VERIFY must fail with 69 82 (userConsent = 1 enforced!)
    let (_, sw_second) = exchange_apdu(&mut vpcd, &pso);
    assert_eq!(sw_second, [0x69, 0x82]);

    drop(vpcd);
    handle.join().unwrap();
}
