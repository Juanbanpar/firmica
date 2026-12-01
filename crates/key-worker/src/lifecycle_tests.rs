use super::*;
use std::{fs, path::PathBuf, time::Instant};

const MODULE: &str = "/test-module";
const CERTIFICATE: &str = "pkcs11:serial=123;id=%01;type=cert";
const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;

fn pins() -> Pkcs11Pins {
    Pkcs11Pins {
        user: "synthetic-only".into(),
        context: None,
    }
}

fn fixture(mode: &str) -> (tempfile::TempDir, PathBuf) {
    let executable = super::test_support::worker_fixture();
    let directory = tempfile::tempdir_in(executable.parent().unwrap()).unwrap();
    let worker = directory.path().join(mode);
    fs::hard_link(executable, &worker).unwrap();
    (directory, worker)
}

fn assert_reaped(worker: &Path) {
    let pid = fs::read_to_string(worker.with_extension("pid")).unwrap();
    assert!(!Path::new("/proc").join(pid).exists());
}

#[test]
fn token_authentication_may_finish_after_the_software_deadline() {
    let (_directory, worker) = fixture("token-slow");
    let start = Instant::now();
    WorkerKey::open_pkcs11(&worker, Path::new(MODULE), CERTIFICATE, pins())
        .unwrap()
        .close()
        .unwrap();
    assert!(start.elapsed() > OPERATION_TIMEOUT);
    assert_reaped(&worker);
}

#[test]
fn stalled_token_authentication_times_out_and_reaps_the_worker() {
    let (_directory, worker) = fixture("token-open");
    let request =
        wire::pkcs11::open_request(Path::new(MODULE), None, CERTIFICATE, &pins()).unwrap();
    assert_eq!(
        WorkerKey::connect(
            || crate::process::Process::spawn(&worker),
            request,
            Duration::from_millis(250),
            &|| false,
        )
        .err(),
        Some(WorkerError::TimedOut)
    );
    assert!(worker.with_extension("waiting").exists());
    assert_reaped(&worker);
}

#[test]
fn cancellation_reaps_worker_during_discovery_authentication_signing_and_close() {
    for mode in ["token-discovery", "token-open", "token-sign", "token-close"] {
        let (_directory, worker) = fixture(mode);
        let waiting = worker.with_extension("waiting");
        let cancelled = || waiting.exists();
        let start = Instant::now();
        let module = Path::new(MODULE);
        let error = match mode {
            "token-discovery" => discover_pkcs11_if_active(&worker, module, &cancelled).err(),
            "token-open" => {
                WorkerKey::open_pkcs11_if_active(&worker, module, CERTIFICATE, pins(), &cancelled)
                    .err()
            }
            _ => {
                let mut key = WorkerKey::open_pkcs11(&worker, module, CERTIFICATE, pins()).unwrap();
                let result =
                    key.sign_if_active(ALGORITHM, SigningInput::Message(b"test"), &cancelled);
                assert_eq!(result.is_err(), mode == "token-sign");
                key.close_if_active(&cancelled).err()
            }
        };
        assert_eq!(error, Some(WorkerError::Cancelled));
        assert!(start.elapsed() < OPERATION_TIMEOUT);
        assert_reaped(&worker);
    }
}
