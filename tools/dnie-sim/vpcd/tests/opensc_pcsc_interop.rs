//! Live end-to-end PC/SC + OpenSC interoperability test against `pcscd`,
//! `vsmartcard`'s `ifd-vpcd` reader driver, and stock unpatched `opensc-pkcs11.so`.
//!
//! Run on Linux/CI with `pcscd`, `opensc`, and `vsmartcard-vpcd` installed:
//! ```bash
//! cargo test --locked -p dnie-sim-vpcd --test opensc_pcsc_interop -- --ignored --nocapture
//! ```

use dnie_sim_core::{CardConfig, Preset, TraceConfig, TraceSink, VirtualCard};
use dnie_sim_vpcd::{connect_and_serve, ApduProfile, Iso7816Card};
use std::{
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::Duration,
};

fn find_opensc_pkcs11() -> PathBuf {
    for candidate in [
        "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib64/opensc-pkcs11.so",
        "/usr/lib/opensc-pkcs11.so",
        "/opt/homebrew/lib/opensc-pkcs11.so",
        "/usr/local/lib/opensc-pkcs11.so",
    ] {
        let p = Path::new(candidate);
        if p.is_file() {
            return p.to_path_buf();
        }
    }
    panic!("could not locate stock opensc-pkcs11.so on this host");
}

fn run_cmd(bin: &str, args: &[&str]) -> String {
    let out = Command::new(bin)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute `{bin}`: {e}"));
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(
        out.status.success(),
        "`{bin} {}` failed ({:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        args.join(" "),
        out.status.code()
    );
    stdout
}

#[test]
#[ignore = "requires live pcscd, vsmartcard-vpcd, and OpenSC"]
fn live_pcscd_vpcd_and_stock_opensc_discover_and_sign() {
    let vpcd_host = std::env::var("DNIE_SIM_VPCD_HOST").unwrap_or_else(|_| "127.0.0.1".to_owned());
    let vpcd_port: u16 = std::env::var("DNIE_SIM_VPCD_PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(35963);

    let card = VirtualCard::new(CardConfig::from_preset(Preset::Dnie30Rsa2048)).unwrap();
    let sign_cert_der = card.certificates_der().unwrap().sign_cert_der;
    let vpcd_card = card.clone();
    thread::spawn(move || {
        let mut iso = Iso7816Card::new(vpcd_card, ApduProfile::IsoAppletPkcs15).with_trace(
            TraceSink::new(TraceConfig::Stderr {
                redact_secrets: true,
            }),
        );
        let _ = connect_and_serve(&vpcd_host, vpcd_port, &mut iso);
    });

    // Give pcscd/ifd-vpcd a moment to detect the virtual card insertion.
    thread::sleep(Duration::from_millis(800));

    let readers = run_cmd("opensc-tool", &["--list-readers"]);
    assert!(
        readers.to_ascii_lowercase().contains("virtual"),
        "expected Virtual PCD reader in opensc-tool output:\n{readers}"
    );

    let dump = run_cmd("pkcs15-tool", &["--dump"]);
    assert!(
        dump.contains("CertAutenticacion") && dump.contains("CertFirma"),
        "expected DNIe certificates in pkcs15-tool --dump:\n{dump}"
    );

    let opensc_module = find_opensc_pkcs11();
    let opensc_str = opensc_module.to_string_lossy().to_string();

    let objects = run_cmd(
        "pkcs11-tool",
        &[
            "--module",
            &opensc_str,
            "-L",
            "-O",
            "--login",
            "--pin",
            "12345678",
        ],
    );
    assert!(
        objects.contains("CertFirma") && objects.contains("always authenticate"),
        "expected CertFirma + always authenticate via stock opensc-pkcs11.so:\n{objects}"
    );

    // Perform an actual signature with stock opensc-pkcs11.so and verify with OpenSSL
    let dir = std::env::temp_dir().join(format!("dnie-sim-opensc-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let msg_path = dir.join("msg.bin");
    let sig_path = dir.join("msg.sig");
    let payload = b"Live pcscd + vsmartcard-vpcd + stock OpenSC signature check";
    std::fs::write(&msg_path, payload).unwrap();

    run_cmd(
        "pkcs11-tool",
        &[
            "--module",
            &opensc_str,
            "--sign",
            "--id",
            "02",
            "--mechanism",
            "SHA256-RSA-PKCS",
            "--login",
            "--pin",
            "12345678",
            "--always-auth",
            "--input-file",
            &msg_path.to_string_lossy(),
            "--output-file",
            &sig_path.to_string_lossy(),
        ],
    );

    let sig = std::fs::read(&sig_path).unwrap();
    let cert = openssl::x509::X509::from_der(&sign_cert_der).unwrap();
    let pubkey = cert.public_key().unwrap();
    let mut verifier =
        openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), &pubkey).unwrap();
    verifier.update(payload).unwrap();
    assert!(
        verifier.verify(&sig).unwrap(),
        "signature produced through stock opensc-pkcs11.so failed OpenSSL verification"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
