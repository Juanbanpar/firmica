//! End-to-end Firmica integration test driving the real isolated `firmica-key-worker`
//! and `Pkcs11Provider` against the standalone `dnie-sim-pkcs11` simulator.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use desktop::signing::{native::NativeSource, read_document, Error, Prepared};
use firmica_core::verification::{verify, Verification};
use firmica_providers::{
    pkcs11::{fingerprint_pkcs11_module, Pkcs11Provider},
    Credentials, Error as ProviderError, Provider, Registry, WorkerError,
};
use firmica_signing::{
    format::{ContentMode, Format},
    verification::Integrity,
};
use firmica_validation::assess_document_signing;
use secrecy::SecretString;
use std::{
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::SystemTime,
};

fn find_artifact(filename: &str) -> PathBuf {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some(root) = manifest.parent().and_then(|p| p.parent()) {
        let standalone = root.join("tools/dnie-sim/target/debug").join(filename);
        if standalone.is_file() {
            return standalone;
        }
    }
    let exe = std::env::current_exe().expect("test binary path");
    for ancestor in exe.ancestors() {
        let candidate = ancestor.join(filename);
        if candidate.is_file() {
            return candidate;
        }
    }
    if let Some(root) = manifest.parent().and_then(|p| p.parent()) {
        let root_target = root.join("target/debug").join(filename);
        if root_target.is_file() {
            return root_target;
        }
    }
    panic!(
        "missing built artifact `{filename}` under target directory; build firmica-key-worker and tools/dnie-sim first"
    );
}

fn worker_path() -> PathBuf {
    find_artifact(if cfg!(windows) {
        "firmica-key-worker.exe"
    } else {
        "firmica-key-worker"
    })
}

fn dnie_sim_cli_path() -> PathBuf {
    find_artifact(if cfg!(windows) {
        "dnie-sim.exe"
    } else {
        "dnie-sim"
    })
}

fn dnie_sim_pkcs11_path() -> PathBuf {
    find_artifact(if cfg!(target_os = "macos") {
        "libdnie_sim_pkcs11.dylib"
    } else if cfg!(windows) {
        "dnie_sim_pkcs11.dll"
    } else {
        "libdnie_sim_pkcs11.so"
    })
}

fn registry_for_sim(module: &Path) -> Registry {
    let canonical = module.canonicalize().unwrap();
    let digest = fingerprint_pkcs11_module(&canonical).unwrap();
    let provider = Pkcs11Provider::with_fingerprint(worker_path(), canonical, digest).unwrap();
    let mut registry = Registry::default();
    registry.register(provider).unwrap();
    registry
}

#[test]
#[ignore = "requires built firmica-key-worker, dnie-sim and dnie-sim-pkcs11"]
fn firmica_key_worker_discovers_filters_and_signs_with_dnie_simulator() {
    let dir = tempfile::tempdir().unwrap();
    let card_dir = dir.path().join("dnie-card");
    let init_status = std::process::Command::new(dnie_sim_cli_path())
        .args(["init", "--dir"])
        .arg(&card_dir)
        .args(["--profile", "dnie30-rsa2048", "--pin", "12345678"])
        .status()
        .expect("run dnie-sim init");
    assert!(init_status.success(), "dnie-sim init failed");
    std::env::set_var("DNIE_SIM_CONFIG", card_dir.join("card.toml"));

    let module = dnie_sim_pkcs11_path();
    let canonical = module.canonicalize().unwrap();
    let digest = fingerprint_pkcs11_module(&canonical).unwrap();
    let provider = Pkcs11Provider::with_fingerprint(worker_path(), canonical, digest).unwrap();

    // 1. Discover certificates through real firmica-key-worker IPC
    let candidates = provider.discover().expect("discover DNIe simulator tokens");
    assert!(
        candidates.len() >= 2,
        "expected CertAutenticacion and CertFirma, found {}",
        candidates.len()
    );

    let now = SystemTime::now();
    let mut auth_candidate = None;
    let mut sign_candidate = None;
    for cand in &candidates {
        let assessment = assess_document_signing(&cand.identity().certificate_der, now).unwrap();
        if assessment.is_dnie_auth() {
            assert!(
                !assessment.restrictions().is_empty(),
                "DNIe Auth cert must be blocked for document signing"
            );
            auth_candidate = Some(cand.clone());
        } else if assessment.restrictions().is_empty() && assessment.is_qualified() {
            assert!(assessment.is_qscd(), "CertFirma must declare QCQSCD");
            sign_candidate = Some(cand.clone());
        }
    }
    assert!(
        auth_candidate.is_some(),
        "CertAutenticacion not discovered or not flagged as is_dnie_auth"
    );
    let sign_candidate = sign_candidate.expect("eligible qualified CertFirma not discovered");

    let doc_path = dir.path().join("contract.txt");
    std::fs::write(
        &doc_path,
        b"Firmica real key-worker DNIe simulator document",
    )
    .unwrap();

    // 2. Omitting context_pin on CertFirma (CKA_ALWAYS_AUTHENTICATE=TRUE) must fail closed!
    let missing_ctx = Prepared::open_native(
        read_document(&doc_path).unwrap(),
        NativeSource::Pkcs11,
        &sign_candidate,
        Credentials::Token {
            user: SecretString::from("12345678"),
            context: None,
        },
        (None, Format::cades(ContentMode::Attached)),
        registry_for_sim(&module),
        &|| false,
    );
    assert!(
        matches!(
            missing_ctx,
            Err(Error::Provider(ProviderError::Worker(
                WorkerError::TokenAuthentication
            )))
        ),
        "expected TokenAuthentication when CKA_ALWAYS_AUTHENTICATE context PIN is omitted"
    );

    // 3. Providing user PIN + context PIN completes real CAdES signing via firmica-key-worker!
    let prepared = Prepared::open_native(
        read_document(&doc_path).unwrap(),
        NativeSource::Pkcs11,
        &sign_candidate,
        Credentials::Token {
            user: SecretString::from("12345678"),
            context: Some(SecretString::from("12345678")),
        },
        (None, Format::cades(ContentMode::Attached)),
        registry_for_sim(&module),
        &|| false,
    )
    .expect("open CertFirma with user + context PIN");

    let out_path = dir.path().join("contract.txt.csig");
    let cancel = AtomicBool::new(false);
    prepared
        .sign_and_save(&out_path, &cancel)
        .expect("sign and save with DNIe simulator");

    let signed_bytes = std::fs::read(&out_path).unwrap();
    assert!(matches!(
        verify(&signed_bytes, None),
        Verification::Signatures(ref sigs)
            if sigs.len() == 1 && sigs[0].check.status == Integrity::Valid
    ));
}
