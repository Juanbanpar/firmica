//! Live end-to-end zero-OpenSC PC/SC Spanish DNIe provider tests exercising:
//!
//! `PcscDnieProvider` -> `firmica-key-worker` -> `pcscd` -> `vsmartcard-vpcd` -> `dnie-sim vpcd`
//!
//! Covers both:
//! 1. Standard ISO/IEC 7816-4 / PKCS#15 (`isoapplet-pkcs15`) without OpenSC, including
//!    PIN retry counter inspection, wrong-PIN retry decrement (`3 -> 2`), and CAdES signing.
//! 2. Contactless NFC DNIe (`dnie-nfc-pace`, `brainpoolP256r1`) without OpenSC, including
//!    pre-PACE prompt detection, wrong-CAN rejection (`TokenCanIncorrect`), valid 6-digit CAN
//!    PACE Secure Messaging certificate discovery, and CAdES signing over PACE SM.
//!
//! Run on Linux/CI with `pcscd --disable-polkit`, `vsmartcard-vpcd`, and built
//! `firmica-key-worker` + `dnie-sim` binaries:
//! ```bash
//! cargo build --locked -p firmica-key-worker -p dnie-sim
//! cargo test --locked -p firmica-providers --test pcsc_dnie_live -- --ignored --test-threads=1 --nocapture
//! ```

#![cfg(target_os = "linux")]

use firmica_cades::{sign, verify, ContentMode, SigningOptions, Verification};
use firmica_providers::{
    pcsc_dnie::PcscDnieProvider, Authentication, Credentials, Error, Registry, Selection,
    WorkerError,
};
use firmica_signing::{verification::Integrity, SignatureAlgorithm};
use secrecy::SecretString;
use std::{
    io::{BufRead, BufReader},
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

fn workspace_debug_bin(name: &str) -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let root = manifest
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    for candidate in [
        root.join("tools/dnie-sim/target/debug").join(name),
        root.join("target/debug").join(name),
    ] {
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!("missing built binary `{name}` — build firmica-key-worker and tools/dnie-sim first");
}

fn spawn_vpcd_sim(profile: &str, apdu_profile: &str) -> ChildGuard {
    spawn_vpcd_sim_with_args(profile, apdu_profile, &[])
}

fn spawn_vpcd_sim_with_args(profile: &str, apdu_profile: &str, extra_args: &[&str]) -> ChildGuard {
    let sim = workspace_debug_bin("dnie-sim");
    let mut cmd = Command::new(&sim);
    cmd.args(["vpcd", "--profile", profile, "--apdu-profile", apdu_profile])
        .args(extra_args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .unwrap_or_else(|e| panic!("failed to spawn {}: {e}", sim.display()));

    // Wait until keygen completes and `dnie-sim-vpcd` actually connects to `vpcd`,
    // then allow `pcscd` to poll the virtual card insertion before discovery starts.
    let stderr = child.stderr.take().expect("piped stderr");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read dnie-sim stderr");
        if n == 0 {
            panic!(
                "dnie-sim vpcd exited before connecting to vpcd (profile={profile}, apdu_profile={apdu_profile})"
            );
        }
        eprint!("{line}");
        if line.contains("connected to vpcd") {
            break;
        }
    }
    thread::spawn(move || {
        let mut buf = String::new();
        while reader.read_line(&mut buf).unwrap_or(0) > 0 {
            eprint!("{buf}");
            buf.clear();
        }
    });
    thread::sleep(Duration::from_millis(600));
    ChildGuard(child)
}

/// Retry initial discovery briefly while `pcscd` finishes polling a freshly connected `vpcd` slot.
fn discover_until_ready(
    provider: &PcscDnieProvider,
    can: Option<&SecretString>,
) -> (
    Vec<firmica_providers::CertificateCandidate>,
    Vec<firmica_providers::pcsc_dnie::PcscPacePrompt>,
) {
    for attempt in 0..12 {
        let (candidates, prompts) = provider.discover_with_can(can, &|| false).unwrap();
        if !candidates.is_empty() || !prompts.is_empty() || attempt == 11 {
            return (candidates, prompts);
        }
        thread::sleep(Duration::from_millis(500));
    }
    unreachable!()
}

#[test]
#[ignore = "requires live pcscd, vsmartcard-vpcd, built firmica-key-worker and dnie-sim"]
fn direct_pcsc_discovers_tracks_pin_retries_and_signs_cades_without_opensc() {
    let _sim = spawn_vpcd_sim("dnie30-rsa2048", "isoapplet-pkcs15");
    let worker = workspace_debug_bin("firmica-key-worker");
    let provider = PcscDnieProvider::new(worker.clone()).unwrap();

    let (candidates, pace_prompts) = discover_until_ready(&provider, None);
    assert!(
        pace_prompts.is_empty(),
        "contact ISO 7816-4 card should not request PACE CAN"
    );
    assert_eq!(
        candidates.len(),
        2,
        "expected CertAutenticacion + CertFirma via zero-OpenSC PC/SC"
    );
    for c in &candidates {
        assert_eq!(c.authentication(), Authentication::Pin);
        assert_eq!(c.pin_retries_left(), Some(3));
    }

    let sign_cert = candidates
        .iter()
        .find(|c| {
            PcscDnieProvider::selection_label(c).is_some_and(|label| label.contains("CertFirma"))
        })
        .expect("expected CertFirma candidate")
        .clone();

    let mut registry = Registry::default();
    registry
        .register(PcscDnieProvider::new(worker).unwrap())
        .unwrap();

    // 1. Wrong PIN must report exact remaining retries (3 -> 2)
    let bad_err = match registry.open(
        Selection::Candidate(&sign_cert),
        Credentials::PcscDnie {
            pin: SecretString::from("00000000"),
            can: None,
        },
    ) {
        Ok(_) => panic!("wrong PIN must not open a signing session"),
        Err(err) => err,
    };
    assert_eq!(
        bad_err,
        Error::Worker(WorkerError::TokenPinIncorrect {
            retries_left: Some(2)
        })
    );

    // 2. Valid PIN signs CAdES-B-B with per-signature consent and closes cleanly
    let mut session = registry
        .open(
            Selection::Candidate(&sign_cert),
            Credentials::PcscDnie {
                pin: SecretString::from("12345678"),
                can: None,
            },
        )
        .unwrap();
    let payload = b"Zero-OpenSC direct PC/SC DNIe signature payload";
    let cms = sign(
        &mut session,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Attached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .unwrap();
    session.close().unwrap();

    let Verification::Signatures(checks) = verify(&cms, None).unwrap() else {
        panic!("expected embedded CAdES signature checks");
    };
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(
        checks[0].algorithm,
        Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
    );
    assert_eq!(
        checks[0].certificate_der.as_deref(),
        Some(sign_cert.identity().certificate_der.as_slice())
    );
}

#[test]
#[ignore = "requires live pcscd, vsmartcard-vpcd, built firmica-key-worker and dnie-sim"]
fn direct_pcsc_nfc_pace_prompts_for_can_rejects_wrong_can_and_signs_over_sm() {
    let _sim = spawn_vpcd_sim("dnie40-pace-nfc", "dnie-nfc-pace");
    let worker = workspace_debug_bin("firmica-key-worker");
    let provider = PcscDnieProvider::new(worker.clone()).unwrap();

    // 1. Passive discovery (no CAN) detects EF.CardAccess and prompts for 6-digit CAN
    let (cards_before, prompts) = discover_until_ready(&provider, None);
    assert!(
        cards_before.is_empty(),
        "contactless PACE card must not expose certificates pre-PACE"
    );
    assert_eq!(prompts.len(), 1, "expected 1 contactless PACE prompt");
    assert_eq!(
        prompts[0].parameter_id, 13,
        "expected brainpoolP256r1 (parameter ID 13) in EF.CardAccess"
    );

    // 2. Wrong CAN fails closed with TokenCanIncorrect
    let wrong_can = SecretString::from("000000");
    let err = match provider.discover_with_can(Some(&wrong_can), &|| false) {
        Ok(_) => panic!("wrong CAN must not unlock contactless PACE"),
        Err(err) => err,
    };
    assert_eq!(err, Error::Worker(WorkerError::TokenCanIncorrect));

    // 3. Valid 6-digit CAN establishes PACE SM and discovers certificates
    let valid_can = SecretString::from("123456");
    let (candidates, prompts_after) = provider
        .discover_with_can(Some(&valid_can), &|| false)
        .unwrap();
    assert!(prompts_after.is_empty());
    assert_eq!(candidates.len(), 2);
    for c in &candidates {
        assert_eq!(c.authentication(), Authentication::PinAndCan);
        assert_eq!(c.pin_retries_left(), Some(3));
    }

    let sign_cert = candidates
        .iter()
        .find(|c| {
            PcscDnieProvider::selection_label(c).is_some_and(|label| label.contains("CertFirma"))
        })
        .expect("expected CertFirma over PACE SM")
        .clone();

    let mut registry = Registry::default();
    registry
        .register(PcscDnieProvider::new(worker).unwrap())
        .unwrap();

    // 4. Sign a real CAdES-B-B document over BSI TR-03110 PACE AES-128-CBC/CMAC SM
    let mut session = registry
        .open(
            Selection::Candidate(&sign_cert),
            Credentials::PcscDnie {
                pin: SecretString::from("12345678"),
                can: Some(SecretString::from("123456")),
            },
        )
        .unwrap();
    let payload = b"Zero-OpenSC contactless NFC PACE DNIe signature payload";
    let cms = sign(
        &mut session,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Attached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .unwrap();
    session.close().unwrap();

    let Verification::Signatures(checks) = verify(&cms, None).unwrap() else {
        panic!("expected embedded CAdES signature checks");
    };
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(
        checks[0].algorithm,
        Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
    );
    assert_eq!(
        checks[0].certificate_der.as_deref(),
        Some(sign_cert.identity().certificate_der.as_slice())
    );
}

#[test]
#[ignore = "requires live pcscd, vsmartcard-vpcd, firmica-key-worker built with --features test-cwa-keyset, and dnie-sim"]
fn direct_pcsc_contact_dnie_cwa14890_mutual_auth_zlib_cert_and_sm_signs_without_opensc() {
    let keyset_path =
        std::env::temp_dir().join(format!("firmica-cwa-keyset-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&keyset_path);
    let keyset_str = keyset_path.to_str().expect("utf8 path").to_owned();
    let _sim = spawn_vpcd_sim_with_args(
        "dnie30-rsa2048",
        "dnie-cwa14890",
        &["--export-cwa-keyset", &keyset_str],
    );
    assert!(
        keyset_path.is_file(),
        "dnie-sim must export synthetic CWA-14890 keyset JSON"
    );
    // Test-only environment variable honored solely when firmica-key-worker is compiled with `--features test-cwa-keyset`.
    std::env::set_var("FIRMICA_TEST_CWA_KEYSET", &keyset_path);

    let worker = workspace_debug_bin("firmica-key-worker");
    let provider = PcscDnieProvider::new(worker.clone()).unwrap();

    // 1. Discovery runs full CEN CWA-14890 mutual auth, 3DES-CBC/Retail-MAC SM, and DNIe zlib decompression
    let (candidates, pace_prompts) = discover_until_ready(&provider, None);
    assert!(pace_prompts.is_empty());
    assert_eq!(
        candidates.len(),
        2,
        "expected CertAutenticacion + CertFirma via contact CWA-14890 SM"
    );
    for c in &candidates {
        assert_eq!(c.authentication(), Authentication::Pin);
        assert_eq!(c.pin_retries_left(), Some(3));
    }

    let sign_cert = candidates
        .iter()
        .find(|c| {
            PcscDnieProvider::selection_label(c).is_some_and(|label| label.contains("CertFirma"))
        })
        .expect("expected CertFirma over CWA-14890 SM")
        .clone();

    let mut registry = Registry::default();
    registry
        .register(PcscDnieProvider::new(worker).unwrap())
        .unwrap();

    // 2. Wrong PIN over CWA-14890 SM decrements retry counter (3 -> 2)
    let bad_err = match registry.open(
        Selection::Candidate(&sign_cert),
        Credentials::PcscDnie {
            pin: SecretString::from("00000000"),
            can: None,
        },
    ) {
        Ok(_) => panic!("wrong PIN must fail over CWA-14890 SM"),
        Err(err) => err,
    };
    assert_eq!(
        bad_err,
        Error::Worker(WorkerError::TokenPinIncorrect {
            retries_left: Some(2)
        })
    );

    // 3. Valid PIN signs CAdES-B-B over 2-key 3DES-CBC + Retail MAC SM
    let mut session = registry
        .open(
            Selection::Candidate(&sign_cert),
            Credentials::PcscDnie {
                pin: SecretString::from("12345678"),
                can: None,
            },
        )
        .unwrap();
    let payload = b"Zero-OpenSC contact DNIe CWA-14890 Secure Messaging CAdES payload";
    let cms = sign(
        &mut session,
        payload,
        SigningOptions {
            algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
            mode: ContentMode::Attached,
            signing_time: SystemTime::now(),
            policy: None,
            claimed_roles: Vec::new(),
        },
    )
    .unwrap();
    session.close().unwrap();

    std::env::remove_var("FIRMICA_TEST_CWA_KEYSET");
    let _ = std::fs::remove_file(&keyset_path);

    let Verification::Signatures(checks) = verify(&cms, None).unwrap() else {
        panic!("expected embedded CAdES signature checks");
    };
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].status, Integrity::Valid);
    assert_eq!(
        checks[0].certificate_der.as_deref(),
        Some(sign_cert.identity().certificate_der.as_slice())
    );
}
