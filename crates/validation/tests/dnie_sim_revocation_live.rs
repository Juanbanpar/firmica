//! Live end-to-end ETSI EN 319 102-1 revocation validation test driving `firmica-validation`
//! against `tools/dnie-sim`'s live loopback CRL (`/crls/dnie-test.crl`) and OCSP (`/ocsp`)
//! HTTP responder with dynamic `dnie-sim ctl revoke` / `ctl unrevoke` transitions.
//!
//! Run with a built `tools/dnie-sim` binary:
//! ```bash
//! cargo build --locked --manifest-path tools/dnie-sim/Cargo.toml -p dnie-sim
//! cargo test --locked -p firmica-validation --test dnie_sim_revocation_live -- --ignored --nocapture
//! ```

use firmica_signing::DigestAlgorithm;
use firmica_validation::{
    build_ocsp_request_with_nonce, validate_certificate_etsi, verify_crl_detailed,
    verify_ocsp_response_detailed, CertificateValidationInput, EtsiValidationPolicy,
    RevocationCheckOptions, RevocationStatus, TrustAnchor, ValidationIndication,
    ValidationSubIndication,
};
use openssl::x509::X509;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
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
    panic!("missing built `dnie-sim` binary");
}

fn free_loopback_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

fn http_get(port: u16, path: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect ca-server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("write GET");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read GET");
    split_http_200_body(&raw)
}

fn http_post_ocsp(port: u16, ocsp_req_der: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect ca-server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("timeout");
    let header = format!(
        "POST /ocsp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/ocsp-request\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        ocsp_req_der.len()
    );
    stream.write_all(header.as_bytes()).expect("write header");
    stream.write_all(ocsp_req_der).expect("write body");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read POST");
    split_http_200_body(&raw)
}

fn split_http_200_body(raw: &[u8]) -> Vec<u8> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = std::str::from_utf8(&raw[..sep]).expect("HTTP status UTF-8");
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "unexpected HTTP status: {head}"
    );
    raw[sep + 4..].to_vec()
}

fn run_ctl(sim: &Path, control_port: u16, args: &[&str]) {
    let out = Command::new(sim)
        .arg("ctl")
        .args(["--addr", &format!("127.0.0.1:{control_port}")])
        .args(args)
        .output()
        .expect("run dnie-sim ctl");
    assert!(
        out.status.success(),
        "dnie-sim ctl {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
#[ignore = "requires built tools/dnie-sim binary"]
fn etsi_validation_tracks_live_dnie_sim_ocsp_and_crl_revoke_unrevoke_lifecycle() {
    let sim = dnie_sim_bin();
    let dir = std::env::temp_dir().join(format!("firmica-dnie-revocation-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    // 1. Initialize persistent synthetic `dnie30-revoked` card bundle (CertFirma revoked by default)
    let init = Command::new(&sim)
        .args([
            "init",
            "--dir",
            dir.to_str().unwrap(),
            "--profile",
            "dnie30-revoked",
        ])
        .output()
        .expect("run dnie-sim init");
    assert!(
        init.status.success(),
        "dnie-sim init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let root_ca_der = X509::from_pem(&std::fs::read(dir.join("root-ca.pem")).unwrap())
        .unwrap()
        .to_der()
        .unwrap();
    let sub_ca_der = X509::from_pem(&std::fs::read(dir.join("sub-ca.pem")).unwrap())
        .unwrap()
        .to_der()
        .unwrap();
    let sign_cert_der = X509::from_pem(&std::fs::read(dir.join("sign-cert.pem")).unwrap())
        .unwrap()
        .to_der()
        .unwrap();

    // 2. Spawn `dnie-sim ca-server` on ephemeral loopback HTTP + control ports
    let http_port = free_loopback_port();
    let control_port = free_loopback_port();
    let mut child = Command::new(&sim)
        .args([
            "ca-server",
            "--config",
            dir.join("card.toml").to_str().unwrap(),
            "--port",
            &http_port.to_string(),
            "--control-port",
            &control_port.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dnie-sim ca-server");

    let stderr = child.stderr.take().expect("piped stderr");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let mut saw_http = false;
    let mut saw_ctl = false;
    while !(saw_http && saw_ctl) {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stderr");
        assert!(n > 0, "dnie-sim ca-server exited prematurely");
        if line.contains("listening on http://") {
            saw_http = true;
        }
        if line.contains("control server listening") {
            saw_ctl = true;
        }
    }
    thread::spawn(move || {
        let mut buf = String::new();
        while reader.read_line(&mut buf).unwrap_or(0) > 0 {
            buf.clear();
        }
    });
    let _guard = ChildGuard(child);

    let now = SystemTime::now();
    // Like the official Spanish eIDAS TSL (which lists AC DNIE 001..006 directly as CA/QC
    // trust anchors), anchor on the issuing Sub-CA so leaf revocation drives the full verdict.
    let policy = EtsiValidationPolicy {
        validation_time: now,
        trust_anchors: TrustAnchor {
            certificate_der: sub_ca_der.clone(),
            label: Some("AC DNIE 001 TEST".to_owned()),
            qualified_service_type: None,
        }
        .into(),
        require_revocation_check: true,
        ..EtsiValidationPolicy::default()
    };

    let check_state = |expected_revoked: bool, nonce_byte: u8| {
        let crl_der = http_get(http_port, "/crls/dnie-test.crl");
        let nonce = [nonce_byte; 16];
        let ocsp_req = build_ocsp_request_with_nonce(
            &sign_cert_der,
            &sub_ca_der,
            DigestAlgorithm::Sha256,
            Some(&nonce),
        )
        .expect("build OCSP request");
        let ocsp_resp = http_post_ocsp(http_port, &ocsp_req);

        let rev_opts = RevocationCheckOptions {
            extra_certs_der: vec![sub_ca_der.clone(), root_ca_der.clone()],
            expected_nonce: Some(nonce.to_vec()),
            ..RevocationCheckOptions::default()
        };
        let ocsp_detail =
            verify_ocsp_response_detailed(&ocsp_resp, &sign_cert_der, &sub_ca_der, now, &rev_opts);
        let crl_detail = verify_crl_detailed(&crl_der, &sign_cert_der, &sub_ca_der, now, &rev_opts);

        let report_ocsp = validate_certificate_etsi(
            &CertificateValidationInput {
                certificate_der: sign_cert_der.clone(),
                extra_certificates_der: vec![sub_ca_der.clone()],
                crls_der: Vec::new(),
                ocsps_der: vec![ocsp_resp],
            },
            &policy,
        );
        let report_crl = validate_certificate_etsi(
            &CertificateValidationInput {
                certificate_der: sign_cert_der.clone(),
                extra_certificates_der: vec![sub_ca_der.clone()],
                crls_der: vec![crl_der],
                ocsps_der: Vec::new(),
            },
            &policy,
        );

        if expected_revoked {
            assert!(
                matches!(ocsp_detail.status, RevocationStatus::Revoked { .. }),
                "expected OCSP Revoked, got {:?}",
                ocsp_detail.status
            );
            assert!(
                matches!(crl_detail.status, RevocationStatus::Revoked { .. }),
                "expected CRL Revoked, got {:?}",
                crl_detail.status
            );
            // ETSI EN 319 102-1 §5.2.6.1: revoked cert with no POE before revocation -> Indeterminate/RevokedNoPoe
            assert_eq!(report_ocsp.indication, ValidationIndication::Indeterminate);
            assert_eq!(
                report_ocsp.sub_indication,
                Some(ValidationSubIndication::RevokedNoPoe)
            );
            assert_eq!(report_crl.indication, ValidationIndication::Indeterminate);
            assert_eq!(
                report_crl.sub_indication,
                Some(ValidationSubIndication::RevokedNoPoe)
            );
        } else {
            assert!(
                matches!(ocsp_detail.status, RevocationStatus::Good { .. }),
                "expected OCSP Good, got {:?}",
                ocsp_detail.status
            );
            assert!(
                matches!(crl_detail.status, RevocationStatus::Good { .. }),
                "expected CRL Good, got {:?}",
                crl_detail.status
            );
            assert_eq!(
                report_ocsp.indication,
                ValidationIndication::TotalPassed,
                "expected OCSP TotalPassed, got {:?} / {:?}",
                report_ocsp.indication,
                report_ocsp.sub_indication
            );
            assert_eq!(
                report_crl.indication,
                ValidationIndication::TotalPassed,
                "expected CRL TotalPassed, got {:?} / {:?}",
                report_crl.indication,
                report_crl.sub_indication
            );
        }
    };

    // Phase A: `dnie30-revoked` starts with CertFirma revoked -> TotalFailed / Revoked on both OCSP & CRL
    check_state(true, 0xA1);

    // Phase B: `ctl unrevoke sign` -> TotalPassed on both OCSP & CRL
    run_ctl(&sim, control_port, &["unrevoke", "sign"]);
    check_state(false, 0xB2);

    // Phase C: `ctl revoke sign --reason key-compromise` -> RevokedNoPoe again
    run_ctl(
        &sim,
        control_port,
        &["revoke", "sign", "--reason", "key-compromise"],
    );
    check_state(true, 0xC3);

    let _ = std::fs::remove_dir_all(&dir);
}
