//! Host integration test for `mobile::nfc_dnie` driving pure-Rust PACE NFC
//! discovery and signing against `dnie-sim nfc-bridge`.

use firmica_dnie::{ApduTransport, DnieError};
use firmica_signing::{SignatureAlgorithm, SigningInput};
use mobile::nfc_dnie::{discover_dnie_on_transport, sign_input_on_transport, validate_can};
use secrecy::SecretString;
use std::{
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct BridgeTransport {
    stream: TcpStream,
    reader: BufReader<TcpStream>,
}

impl BridgeTransport {
    fn connect(addr: &str) -> Self {
        for _ in 0..40 {
            if let Ok(stream) = TcpStream::connect(addr) {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let cloned = stream.try_clone().expect("clone");
                return Self {
                    stream,
                    reader: BufReader::new(cloned),
                };
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("could not connect to nfc-bridge at {addr}");
    }
}

impl ApduTransport for BridgeTransport {
    fn atr(&self) -> &[u8] {
        &[]
    }

    fn transmit_raw(&mut self, apdu: &[u8]) -> Result<Vec<u8>, DnieError> {
        let hex: String = apdu.iter().map(|b| format!("{b:02X}")).collect();
        self.stream
            .write_all(format!("{{\"apdu\":\"{hex}\"}}\n").as_bytes())
            .map_err(|_| DnieError::TokenRemoved)?;
        self.stream.flush().map_err(|_| DnieError::TokenRemoved)?;
        let mut line = String::new();
        if self.reader.read_line(&mut line).unwrap_or(0) == 0 {
            return Err(DnieError::TokenRemoved);
        }
        let start = line.find("\"rapdu\":\"").ok_or(DnieError::Protocol)? + 9;
        let rest = &line[start..];
        let end = rest.find('"').ok_or(DnieError::Protocol)?;
        let hex_str = &rest[..end];
        let mut out = Vec::with_capacity(hex_str.len() / 2);
        for chunk in hex_str.as_bytes().as_chunks::<2>().0 {
            let s = std::str::from_utf8(chunk).map_err(|_| DnieError::Protocol)?;
            out.push(u8::from_str_radix(s, 16).map_err(|_| DnieError::Protocol)?);
        }
        Ok(out)
    }
}

#[test]
#[ignore = "requires built tools/dnie-sim binary"]
fn mobile_nfc_dnie_coordinator_discovers_and_signs_over_nfc_bridge() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest.parent().unwrap().parent().unwrap();
    let sim = root
        .join("tools/dnie-sim/target/debug")
        .join(format!("dnie-sim{}", std::env::consts::EXE_SUFFIX));
    assert!(sim.is_file(), "missing {}", sim.display());

    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addr = format!("127.0.0.1:{port}");
    let mut child = Command::new(&sim)
        .args([
            "nfc-bridge",
            "--listen",
            &addr,
            "--framing",
            "json",
            "--profile",
            "dnie40-pace-nfc",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap_or(0) > 0 {
        if line.contains("listening") || line.contains(&addr) {
            break;
        }
        line.clear();
    }
    let _guard = ChildGuard(child);

    let can = validate_can("123456").unwrap();
    let certs = discover_dnie_on_transport(BridgeTransport::connect(&addr), &can).unwrap();
    assert_eq!(certs.len(), 2);
    let sign_cert = certs
        .iter()
        .find(|c| c.label.contains("CertFirma"))
        .unwrap();

    let sig = sign_input_on_transport(
        BridgeTransport::connect(&addr),
        sign_cert,
        can,
        SecretString::from("12345678"),
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        SigningInput::Message(b"mobile NFC coordinator payload"),
    )
    .unwrap();
    // `dnie40-pace-nfc` uses RSA-3072 (384-byte signature) over brainpoolP256r1 PACE SM.
    assert_eq!(sig.len(), 384);
}
