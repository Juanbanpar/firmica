//! End-to-end contactless NFC DNIe 4.0 tests:
//! - Pre-PACE `EF.CardAccess` (`01 1C`) discovery and fail-closed `69 82` on protected files
//! - Wrong-CAN rejection
//! - Full BSI TR-03110 PACE-ECDH-GM-AES-CBC-CMAC-128 (`brainpoolP256r1`) over virtual `IsoDep` bridge
//! - Tampered Secure Messaging MAC rejection (`69 88`)
//! - Secure Messaging `EF.DG1` / `EF.DG11` / `EF.SOD` reads + `VERIFY` + `MSE:SET` + `PSO:CDS` signing

use dnie_sim_core::{profile::PaceCurve, CardConfig, Preset, VirtualCard};
use dnie_sim_vpcd::{
    serve_nfc_stream, transceive_length_prefixed, ApduProfile, CommandApdu, Iso7816Card,
    NfcFraming, PaceClient,
};
use openssl::{hash::MessageDigest, sign::Verifier, x509::X509};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    thread,
};

fn sha256_digest_info(msg: &[u8]) -> Vec<u8> {
    let mut out = vec![
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    out.extend_from_slice(&Sha256::digest(msg));
    out
}

#[test]
fn contactless_dnie_pace_brainpool_emrtd_and_sm_signing_over_nfc_bridge() {
    let cfg = CardConfig::from_preset(Preset::Dnie40PaceNfc);
    let card = VirtualCard::new(cfg).unwrap();
    let sign_cert_der = card.certificates_der().unwrap().sign_cert_der;
    let sign_pubkey = X509::from_der(&sign_cert_der)
        .unwrap()
        .public_key()
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server_card = card.clone();
    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut iso = Iso7816Card::new(server_card, ApduProfile::DnieNfcPace);
        iso.power_on();
        serve_nfc_stream(stream, &mut iso, NfcFraming::LengthPrefixed).unwrap();
    });

    let mut client = TcpStream::connect(addr).unwrap();

    // 1. Pre-PACE: reading EF.CardAccess (01 1C) succeeds
    let r = transceive_length_prefixed(&mut client, &[0x00, 0xA4, 0x02, 0x0C, 0x02, 0x01, 0x1C])
        .unwrap();
    assert_eq!(&r[r.len() - 2..], &[0x90, 0x00]);
    let ca_resp = transceive_length_prefixed(&mut client, &[0x00, 0xB0, 0x00, 0x00, 0x00]).unwrap();
    assert_eq!(&ca_resp[ca_resp.len() - 2..], &[0x90, 0x00]);
    // Verify OID id-PACE-ECDH-GM-AES-CBC-CMAC-128 + paramId 13 (brainpoolP256r1)
    assert!(ca_resp
        .windows(10)
        .any(|w| w == dnie_sim_vpcd::pace::OID_PACE_ECDH_GM_AES_CBC_CMAC_128));
    assert!(ca_resp.windows(3).any(|w| w == [0x02, 0x01, 0x0D]));

    // 2. Pre-PACE: selecting EF.DG1 (01 01) or PKCS#15 DF (50 15) must fail closed with 69 82
    let denied_dg1 =
        transceive_length_prefixed(&mut client, &[0x00, 0xA4, 0x02, 0x0C, 0x02, 0x01, 0x01])
            .unwrap();
    assert_eq!(&denied_dg1[denied_dg1.len() - 2..], &[0x69, 0x82]);

    let denied_p15 =
        transceive_length_prefixed(&mut client, &[0x00, 0xA4, 0x00, 0x0C, 0x02, 0x50, 0x15])
            .unwrap();
    assert_eq!(&denied_p15[denied_p15.len() - 2..], &[0x69, 0x82]);

    // 3. Wrong CAN fails PACE mutual authentication
    let wrong = PaceClient::establish("999999", PaceCurve::BrainpoolP256r1, |apdu| {
        transceive_length_prefixed(&mut client, apdu).map_err(|e| e.to_string())
    });
    assert!(wrong.is_err(), "wrong CAN must fail PACE");

    // 4. Valid CAN ("123456") completes PACE-ECDH-GM on brainpoolP256r1
    let mut sm = PaceClient::establish("123456", PaceCurve::BrainpoolP256r1, |apdu| {
        transceive_length_prefixed(&mut client, apdu).map_err(|e| e.to_string())
    })
    .expect("valid CAN completes PACE");

    // 5. Tampered SM MAC is rejected with 69 88 without breaking subsequent sync
    //    (test on a cloned SM so we don't desynchronize the main client's SSC!)
    {
        let mut tampered_sm = sm.clone();
        let mut bad_wire = tampered_sm.wrap_command(&CommandApdu {
            cla: 0x00,
            ins: 0xA4,
            p1: 0x02,
            p2: 0x0C,
            data: vec![0x01, 0x01],
            le: None,
        });
        let last_mac_byte = bad_wire.len() - 2;
        bad_wire[last_mac_byte] ^= 0xFF;
        let bad_resp = transceive_length_prefixed(&mut client, &bad_wire).unwrap();
        assert_eq!(&bad_resp[bad_resp.len() - 2..], &[0x69, 0x88]);
        // Re-sync client SSC with card (card incremented SSC on unwrap attempt before rejecting MAC)
        let _ = sm.wrap_command(&CommandApdu {
            cla: 0x00,
            ins: 0x00,
            p1: 0x00,
            p2: 0x00,
            data: vec![],
            le: None,
        });
    }

    let mut sm_exchange = |plain: CommandApdu| -> (Vec<u8>, [u8; 2]) {
        let wire = sm.wrap_command(&plain);
        let raw_resp = transceive_length_prefixed(&mut client, &wire).unwrap();
        let resp = sm.unwrap_response(&raw_resp).expect("valid SM response");
        (resp.data, resp.sw)
    };

    // 6. Read synthetic eMRTD EF.DG1 (MRZ) and EF.SOD inside Secure Messaging
    let (_, sw) = sm_exchange(CommandApdu {
        cla: 0x00,
        ins: 0xA4,
        p1: 0x02,
        p2: 0x0C,
        data: vec![0x01, 0x01],
        le: None,
    });
    assert_eq!(sw, [0x90, 0x00]);
    let (dg1, sw) = sm_exchange(CommandApdu {
        cla: 0x00,
        ins: 0xB0,
        p1: 0x00,
        p2: 0x00,
        data: vec![],
        le: Some(256),
    });
    assert_eq!(sw, [0x90, 0x00]);
    let dg1_str = String::from_utf8_lossy(&dg1);
    assert!(
        dg1_str.contains("IDESPBAA") && dg1_str.contains("GARCIA<LOPEZ"),
        "unexpected synthetic DG1 MRZ: {dg1_str}"
    );

    // 7. Complete VERIFY + MSE:SET + PSO:CDS (RSA-3072) inside PACE Secure Messaging!
    let (_, sw) = sm_exchange(CommandApdu {
        cla: 0x00,
        ins: 0x20,
        p1: 0x00,
        p2: 0x81,
        data: b"12345678".to_vec(),
        le: None,
    });
    assert_eq!(sw, [0x90, 0x00]);

    let (_, sw) = sm_exchange(CommandApdu {
        cla: 0x00,
        ins: 0x22,
        p1: 0x41,
        p2: 0xB6,
        data: vec![0x80, 0x01, 0x11, 0x84, 0x01, 0x02],
        le: None,
    });
    assert_eq!(sw, [0x90, 0x00]);

    let msg = b"Contactless NFC PACE + Secure Messaging DNIe 4.0 signature";
    let (mut sig, sw) = sm_exchange(CommandApdu {
        cla: 0x00,
        ins: 0x2A,
        p1: 0x9E,
        p2: 0x9A,
        data: sha256_digest_info(msg),
        le: Some(256),
    });
    assert_eq!(sw, [0x61, 128]);
    let (rest, sw2) = sm_exchange(CommandApdu {
        cla: 0x00,
        ins: 0xC0,
        p1: 0x00,
        p2: 0x00,
        data: vec![],
        le: Some(128),
    });
    assert_eq!(sw2, [0x90, 0x00]);
    sig.extend_from_slice(&rest);
    assert_eq!(sig.len(), 384);

    let mut verifier = Verifier::new(MessageDigest::sha256(), &sign_pubkey).unwrap();
    verifier.update(msg).unwrap();
    assert!(verifier.verify(&sig).unwrap());

    drop(client);
    server.join().unwrap();
}

#[test]
fn nfc_bridge_json_lines_framing_round_trips_apdu() {
    let card = VirtualCard::new(CardConfig::from_preset(Preset::Dnie40PaceNfc)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut iso = Iso7816Card::new(card, ApduProfile::DnieNfcPace);
        iso.power_on();
        serve_nfc_stream(stream, &mut iso, NfcFraming::JsonLines).unwrap();
    });

    let mut client = TcpStream::connect(addr).unwrap();
    let mut reader = BufReader::new(client.try_clone().unwrap());
    client
        .write_all(b"{\"apdu\":\"00A4020C02011C\"}\n")
        .unwrap();
    client.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.contains("\"sw\":\"9000\""), "unexpected JSON: {line}");

    drop(reader);
    drop(client);
    server.join().unwrap();
}

#[test]
fn emrtd_mrz_pace_passive_auth_cms_sod_and_active_auth_work() {
    use dnie_sim_vpcd::emrtd::{
        td1_mrz_info, unwrap_ef_sod_cms, verify_active_auth, verify_passive_auth,
    };

    let cfg = CardConfig::from_preset(Preset::Dnie40PaceNfc);
    let mrz_seed = td1_mrz_info(&cfg).pace_key_seed();
    let card = VirtualCard::new(cfg).unwrap();
    let csca_der = card.csca_cert_der();

    let mut iso = Iso7816Card::new(card, ApduProfile::DnieNfcPace);
    iso.power_on();

    // 1. Establish PACE using MRZ password seed (pwd_ref = 0x01) instead of CAN
    let mut sm = PaceClient::establish_with_mrz(&mrz_seed, PaceCurve::BrainpoolP256r1, |apdu| {
        Ok(iso.process_apdu(apdu))
    })
    .expect("MRZ-based PACE must succeed");

    let mut read_ef = |fid: [u8; 2]| -> Vec<u8> {
        let sel = sm.wrap_command(&CommandApdu {
            cla: 0x00,
            ins: 0xA4,
            p1: 0x02,
            p2: 0x0C,
            data: fid.to_vec(),
            le: None,
        });
        let sel_resp = sm.unwrap_response(&iso.process_apdu(&sel)).unwrap();
        assert_eq!(sel_resp.sw, [0x90, 0x00], "SELECT {fid:02X?} failed");

        let mut out = Vec::new();
        let mut offset = 0usize;
        loop {
            let rd = sm.wrap_command(&CommandApdu {
                cla: 0x00,
                ins: 0xB0,
                p1: ((offset >> 8) & 0x7F) as u8,
                p2: (offset & 0xFF) as u8,
                data: vec![],
                le: Some(224),
            });
            let resp = sm.unwrap_response(&iso.process_apdu(&rd)).unwrap();
            if resp.sw == [0x6B, 0x00] || resp.data.is_empty() {
                break;
            }
            assert_eq!(resp.sw, [0x90, 0x00]);
            out.extend_from_slice(&resp.data);
            offset += resp.data.len();
            if resp.data.len() < 224 {
                break;
            }
        }
        out
    };

    // 2. Read all eMRTD data groups + CMS-signed EF.SOD over PACE SM
    let dg1 = read_ef([0x01, 0x01]);
    let dg2 = read_ef([0x01, 0x02]);
    let dg7 = read_ef([0x01, 0x07]);
    let dg11 = read_ef([0x01, 0x0B]);
    let dg13 = read_ef([0x01, 0x0D]);
    let dg15 = read_ef([0x01, 0x0F]);
    let sod = read_ef([0x01, 0x1D]);

    assert!(dg2.windows(4).any(|w| w == b"FAC\0"));
    assert!(dg2.windows(2).any(|w| w == [0xFF, 0xD8])); // JPEG SOI
    assert!(dg7.windows(2).any(|w| w == [0xFF, 0xD8]));

    // 3. Verify ICAO 9303 Passive Authentication in pure Rust
    verify_passive_auth(
        &sod,
        &csca_der,
        &[
            (1, &dg1),
            (2, &dg2),
            (7, &dg7),
            (11, &dg11),
            (13, &dg13),
            (15, &dg15),
        ],
    )
    .expect("Passive Authentication over CMS EF.SOD must pass");

    // 4. Independently verify CMS EF.SOD using OpenSSL CLI if available
    if std::process::Command::new("openssl")
        .arg("version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let dir = std::env::temp_dir().join(format!("dnie-sim-sod-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cms_path = dir.join("sod.cms");
        let csca_path = dir.join("csca.pem");
        let out_path = dir.join("lds.der");
        std::fs::write(&cms_path, unwrap_ef_sod_cms(&sod).unwrap()).unwrap();
        let csca_pem = X509::from_der(&csca_der).unwrap().to_pem().unwrap();
        std::fs::write(&csca_path, csca_pem).unwrap();

        let status = std::process::Command::new("openssl")
            .args([
                "cms",
                "-verify",
                "-inform",
                "DER",
                "-in",
                &cms_path.to_string_lossy(),
                "-CAfile",
                &csca_path.to_string_lossy(),
                "-purpose",
                "any",
                "-out",
                &out_path.to_string_lossy(),
            ])
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            status.status.success(),
            "openssl cms -verify failed on EF.SOD:\n{}",
            String::from_utf8_lossy(&status.stderr)
        );
    }

    // 5. Execute ICAO 9303 Active Authentication (INTERNAL AUTHENTICATE 00 88) over PACE SM
    let challenge = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    let aa_wire = sm.wrap_command(&CommandApdu {
        cla: 0x00,
        ins: 0x88,
        p1: 0x00,
        p2: 0x00,
        data: challenge.to_vec(),
        le: Some(256),
    });
    let aa_resp = sm.unwrap_response(&iso.process_apdu(&aa_wire)).unwrap();
    assert_eq!(aa_resp.sw, [0x90, 0x00]);
    assert_eq!(aa_resp.data.len(), 256);
    verify_active_auth(&dg15, &challenge, &aa_resp.data)
        .expect("Active Authentication signature must verify against EF.DG15");
}
