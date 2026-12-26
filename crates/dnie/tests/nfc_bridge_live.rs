//! Live end-to-end test of pure-Rust `firmica-dnie` (zero OpenSSL, zero PC/SC)
//! against `dnie-sim nfc-bridge --framing json`, mirroring Android `IsoDep` and iOS
//! `CoreNFC` contactless NFC DNIe 3.0 / 4.0 sessions.
//!
//! Run with a built `tools/dnie-sim` binary:
//! ```bash
//! cargo build --locked --manifest-path tools/dnie-sim/Cargo.toml -p dnie-sim
//! cargo test --locked -p firmica-dnie --test nfc_bridge_live -- --ignored --nocapture
//! ```

use firmica_cades::{
    sign as sign_cades, verify as verify_cades, ContentMode, SigningOptions, Verification,
};
use firmica_dnie::{
    discover_on_transport, open_signing_key_on_transport, ApduTransport, CardProtocol,
    DiscoveryResult, DnieError,
};
use firmica_signing::{verification::Integrity, SignatureAlgorithm};
use secrecy::SecretString;
use sha2_11::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, SystemTime},
};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Transport speaking `dnie-sim nfc-bridge --framing json` (`{"apdu":"..."}\n`).
struct TcpNfcBridgeTransport {
    stream: TcpStream,
    reader: BufReader<TcpStream>,
}

impl TcpNfcBridgeTransport {
    fn connect(addr: &str) -> Self {
        let mut last_err = None;
        for _ in 0..40 {
            match TcpStream::connect(addr) {
                Ok(stream) => {
                    stream
                        .set_read_timeout(Some(Duration::from_secs(10)))
                        .expect("read timeout");
                    stream
                        .set_write_timeout(Some(Duration::from_secs(10)))
                        .expect("write timeout");
                    let cloned = stream.try_clone().expect("clone stream");
                    return Self {
                        stream,
                        reader: BufReader::new(cloned),
                    };
                }
                Err(e) => {
                    last_err = Some(e);
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
        panic!("failed to connect to nfc-bridge at {addr}: {last_err:?}");
    }
}

impl ApduTransport for TcpNfcBridgeTransport {
    fn atr(&self) -> &[u8] {
        // Contactless Android IsoDep / iOS CoreNFC do not expose a contact ATR.
        &[]
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        let hex: String = apdu.iter().map(|b| format!("{b:02X}")).collect();
        let req = format!("{{\"apdu\":\"{hex}\"}}\n");
        self.stream
            .write_all(req.as_bytes())
            .map_err(|_| DnieError::TokenRemoved)?;
        self.stream.flush().map_err(|_| DnieError::TokenRemoved)?;

        let mut line = String::new();
        let n = self
            .reader
            .read_line(&mut line)
            .map_err(|_| DnieError::TokenRemoved)?;
        if n == 0 {
            return Err(DnieError::TokenRemoved);
        }
        let val: serde_json::Value =
            serde_json::from_str(&line).map_err(|_| DnieError::Protocol)?;
        let rapdu_hex = val
            .get("rapdu")
            .and_then(|v| v.as_str())
            .ok_or(DnieError::Protocol)?;
        decode_hex(rapdu_hex).ok_or(DnieError::Protocol)
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().as_chunks::<2>().0 {
        let str_pair = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(str_pair, 16).ok()?);
    }
    Some(out)
}

fn dnie_sim_bin() -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let exe = format!("dnie-sim{}", std::env::consts::EXE_SUFFIX);
    for candidate in [
        root.join("tools/dnie-sim/target/debug").join(&exe),
        root.join("target/debug").join(&exe),
    ] {
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("missing built `dnie-sim` binary — run `cargo build --locked --manifest-path tools/dnie-sim/Cargo.toml -p dnie-sim`");
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn spawn_nfc_bridge(profile: &str) -> (ChildGuard, String) {
    let port = free_loopback_port();
    let addr = format!("127.0.0.1:{port}");
    let sim = dnie_sim_bin();
    let mut child = Command::new(&sim)
        .args([
            "nfc-bridge",
            "--listen",
            &addr,
            "--framing",
            "json",
            "--profile",
            profile,
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", sim.display()));

    let stderr = child.stderr.take().expect("piped stderr");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stderr");
        assert!(n > 0, "dnie-sim nfc-bridge exited before listening");
        if line.contains("listening") || line.contains(&addr) {
            break;
        }
    }
    thread::spawn(move || {
        let mut buf = String::new();
        while reader.read_line(&mut buf).unwrap_or(0) > 0 {
            buf.clear();
        }
    });
    (ChildGuard(child), addr)
}

#[test]
#[ignore = "requires built tools/dnie-sim binary"]
fn pure_rust_pace_nfc_discover_retap_pin_retries_and_cades_sign() {
    let (_sim, addr) = spawn_nfc_bridge("dnie40-pace-nfc");

    // 1. Tap without CAN -> detects EF.CardAccess (brainpoolP256r1 param ID 13) and prompts for CAN
    let mut disc = DiscoveryResult::default();
    discover_on_transport(
        "Mobile NFC",
        TcpNfcBridgeTransport::connect(&addr),
        None,
        &mut disc,
    )
    .expect("passive discovery");
    assert!(disc.cards.is_empty());
    assert_eq!(disc.pace_prompts.len(), 1);
    assert_eq!(disc.pace_prompts[0].parameter_id, 13);

    // 2. Wrong CAN fails closed with TokenCanIncorrect
    let wrong_can = SecretString::from("000000");
    let mut disc_bad = DiscoveryResult::default();
    let err = discover_on_transport(
        "Mobile NFC",
        TcpNfcBridgeTransport::connect(&addr),
        Some(&wrong_can),
        &mut disc_bad,
    )
    .unwrap_err();
    assert_eq!(err, DnieError::TokenCanIncorrect);

    // 3. Valid 6-digit CAN discovers CertAutenticacion + CertFirma over pure-Rust PACE SM
    let valid_can = SecretString::from("123456");
    let mut disc_ok = DiscoveryResult::default();
    discover_on_transport(
        "Mobile NFC",
        TcpNfcBridgeTransport::connect(&addr),
        Some(&valid_can),
        &mut disc_ok,
    )
    .expect("PACE discovery");
    assert!(disc_ok.pace_prompts.is_empty());
    assert_eq!(disc_ok.cards.len(), 1);
    assert_eq!(disc_ok.cards[0].protocol, CardProtocol::DnieNfcPace);
    assert_eq!(disc_ok.cards[0].pin_retries_left, Some(3));
    assert_eq!(disc_ok.cards[0].certificates.len(), 2);

    let sign_cert = disc_ok.cards[0]
        .certificates
        .iter()
        .find(|c| c.label.contains("CertFirma"))
        .expect("CertFirma")
        .clone();
    let expected_sha256: [u8; 32] = Sha256::digest(&sign_cert.der).into();

    // 4. Simulate mobile card lift + re-tap with wrong PIN -> retries decrement 3 -> 2
    let bad_pin_err = open_signing_key_on_transport(
        TcpNfcBridgeTransport::connect(&addr),
        &expected_sha256,
        sign_cert.key_ref,
        SecretString::from("00000000"),
        Some(valid_can.clone()),
    )
    .err()
    .expect("wrong PIN must fail");
    assert_eq!(
        bad_pin_err,
        DnieError::TokenPinIncorrect {
            retries_left: Some(2)
        }
    );

    // 5. Second re-tap with valid PIN signs CAdES-B-B over pure-Rust brainpoolP256r1 PACE SM
    let mut key = open_signing_key_on_transport(
        TcpNfcBridgeTransport::connect(&addr),
        &expected_sha256,
        sign_cert.key_ref,
        SecretString::from("12345678"),
        Some(valid_can),
    )
    .expect("open NFC signing key");

    let payload = b"Mobile pure-Rust PACE NFC Spanish DNIe signature payload";
    let cms = sign_cades(
        &mut key,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Attached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .expect("CAdES sign over pure-Rust PACE SM");

    let Verification::Signatures(checks) = verify_cades(&cms, None).expect("verify CAdES") else {
        panic!("expected embedded signature verification");
    };
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(
        checks[0].certificate_der.as_deref(),
        Some(sign_cert.der.as_slice())
    );
}
