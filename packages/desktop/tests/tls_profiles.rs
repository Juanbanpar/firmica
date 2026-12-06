#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use desktop::local_tls::{Error, Profiles};
use openssl::x509::X509;
use std::{
    collections::BTreeSet,
    fs,
    path::Path,
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

const ORIGIN: &str = "https://example.invalid";

fn certificate(path: &Path) -> X509 {
    X509::from_pem(&fs::read(path).unwrap()).unwrap()
}

#[test]
fn provisioning_is_private_unique_and_verifiable_without_a_retained_ca_key() {
    let temporary = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temporary.path().join("config"));
    let profile = profiles.initialize(ORIGIN).unwrap();
    let directory = profile.certificate.parent().unwrap().to_owned();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(fs::metadata(&directory).unwrap().mode() & 0o777, 0o700);
    let mut names = fs::read_dir(&directory)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            assert_eq!(entry.metadata().unwrap().mode() & 0o777, 0o600);
            entry.file_name().into_string().unwrap()
        })
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(
        names,
        ["ca.pem", "certificate.pem", "origin", "private-key.pem"]
    );
    assert_eq!(
        profiles.load().unwrap().unwrap().origins,
        BTreeSet::from([ORIGIN.to_owned()])
    );
    assert!(firmica_transport::load_tls(&profile.certificate, &profile.key).is_ok());
    let output = Command::new("openssl")
        .args([
            "verify",
            "-x509_strict",
            "-purpose",
            "sslserver",
            "-verify_ip",
            "127.0.0.1",
            "-CAfile",
        ])
        .arg(directory.join("ca.pem"))
        .arg(&profile.certificate)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text =
        String::from_utf8(certificate(&directory.join("ca.pem")).to_text().unwrap()).unwrap();
    assert!(text.contains("CA:TRUE, pathlen:0"));
    assert!(text.contains("X509v3 Name Constraints: critical"));
    assert!(text.contains("DNS:localhost"));
    assert!(text.contains("IP:127.0.0.1/255.255.255.255"));
    let later = (SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 365 * 24 * 60 * 60
        + 60)
        .to_string();
    assert!(!Command::new("openssl")
        .args(["verify", "-attime", &later, "-CAfile"])
        .arg(directory.join("ca.pem"))
        .arg(&profile.certificate)
        .output()
        .unwrap()
        .status
        .success());
    let another = Profiles::at(temporary.path().join("another"))
        .initialize(ORIGIN)
        .unwrap();
    assert_ne!(
        certificate(&profile.certificate.with_file_name("ca.pem"))
            .to_der()
            .unwrap(),
        certificate(&another.certificate.with_file_name("ca.pem"))
            .to_der()
            .unwrap()
    );
    assert_ne!(
        certificate(&profile.certificate).to_der().unwrap(),
        certificate(&another.certificate).to_der().unwrap()
    );
}

#[test]
fn existing_and_concurrently_created_profiles_are_never_replaced() {
    let temporary = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temporary.path().join("config"));
    let first = std::thread::scope(|scope| {
        let tasks = [
            scope.spawn(|| profiles.initialize(ORIGIN)),
            scope.spawn(|| profiles.initialize(ORIGIN)),
        ];
        let results = tasks.map(|task| task.join().unwrap());
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(Error::Exists)))
                .count(),
            1
        );
        results.into_iter().find_map(Result::ok).unwrap()
    });
    let first_leaf = certificate(&first.certificate).to_der().unwrap();
    assert!(matches!(
        profiles.initialize("https://other.invalid"),
        Err(Error::Exists)
    ));
    assert_eq!(
        certificate(&profiles.load().unwrap().unwrap().certificate)
            .to_der()
            .unwrap(),
        first_leaf
    );
    assert_eq!(
        fs::read_dir(first.certificate.parent().unwrap().parent().unwrap())
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn legacy_origins_can_be_extended_and_revoked_without_changing_tls_identity() {
    const OTHER: &str = "https://other.invalid:8443";
    const THIRD: &str = "http://127.0.0.1:8080";
    let temporary = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temporary.path().join("config"));
    let initial = profiles.initialize(ORIGIN).unwrap();
    let directory = initial.certificate.parent().unwrap();
    let initial_leaf = certificate(&initial.certificate).to_der().unwrap();
    let initial_authority = certificate(&directory.join("ca.pem")).to_der().unwrap();
    let origin_file = directory.join("origin");
    fs::write(&origin_file, ORIGIN).unwrap(); // Legacy file without a final newline.
    let before = profiles.load().unwrap().unwrap().origins;
    std::thread::scope(|scope| {
        let second = scope.spawn(|| profiles.update_origin(OTHER.into(), true));
        let third = scope.spawn(|| profiles.update_origin(THIRD.into(), true));
        second.join().unwrap().unwrap();
        third.join().unwrap().unwrap();
    });
    let all = BTreeSet::from([ORIGIN.into(), OTHER.into(), THIRD.into()]);
    assert_eq!(profiles.load().unwrap().unwrap().origins, all);
    assert_eq!(before, BTreeSet::from([ORIGIN.into()]));
    assert_eq!(
        profiles.update_origin(OTHER.into(), true).unwrap().origins,
        all
    );
    assert!(matches!(
        profiles.update_origin("https://*.invalid".into(), true),
        Err(Error::Origin)
    ));
    assert_eq!(profiles.load().unwrap().unwrap().origins, all);
    for origin in [ORIGIN, OTHER, THIRD, THIRD] {
        profiles.update_origin(origin.into(), false).unwrap();
    }
    assert!(profiles.load().unwrap().unwrap().origins.is_empty());
    let after = profiles.load().unwrap().unwrap();
    assert_eq!(
        certificate(&after.certificate).to_der().unwrap(),
        initial_leaf
    );
    assert_eq!(
        certificate(&after.certificate.with_file_name("ca.pem"))
            .to_der()
            .unwrap(),
        initial_authority
    );
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    for path in [origin_file.as_path(), &directory.join("origins.lock")] {
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
    }
    for invalid in [format!("{ORIGIN}\n{ORIGIN}\n"), format!("{ORIGIN}\n\n")] {
        fs::write(&origin_file, invalid).unwrap();
        assert!(matches!(profiles.load(), Err(Error::Origin)));
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
#[test]
fn unsafe_permissions_symlinks_and_partial_profiles_fail_closed() {
    let temporary = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temporary.path().join("config"));
    assert!(profiles.load().unwrap().is_none());
    let profile = profiles.initialize(ORIGIN).unwrap();
    let directory = profile.certificate.parent().unwrap().to_owned();
    for path in [
        directory.parent().unwrap(),
        &directory,
        &profile.key,
        &directory.join("origin"),
    ] {
        let original = fs::metadata(path).unwrap().permissions();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(profiles.load(), Err(Error::Permissions)));
        fs::set_permissions(path, original).unwrap();
    }
    let saved = directory.join("saved-key");
    fs::rename(&profile.key, &saved).unwrap();
    symlink(&saved, &profile.key).unwrap();
    assert!(profiles.load().is_err());
    fs::remove_file(&profile.key).unwrap();
    fs::rename(saved, &profile.key).unwrap();
    fs::write(directory.join("origin"), vec![b'x'; 1024 * 1024]).unwrap();
    assert!(matches!(profiles.load(), Err(Error::Invalid)));
    fs::write(directory.join("origin"), ORIGIN).unwrap();
    fs::remove_file(&profile.certificate).unwrap();
    assert!(profiles.load().is_err());
}

#[test]
fn mismatched_keys_and_trust_certificates_are_rejected() {
    let temporary = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temporary.path().join("config"));
    let profile = profiles.initialize(ORIGIN).unwrap();
    let other = Profiles::at(temporary.path().join("another"))
        .initialize(ORIGIN)
        .unwrap();
    fs::copy(&other.key, &profile.key).unwrap();
    assert!(matches!(profiles.load(), Err(Error::Invalid)));
    fs::copy(&other.certificate, &profile.certificate).unwrap();
    assert!(matches!(profiles.load(), Err(Error::Invalid)));
}

#[cfg(target_os = "macos")]
#[test]
fn acl_grants_on_profile_files_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(directory.path().join("config"));
    let profile = profiles.initialize(ORIGIN).unwrap();
    assert!(Command::new("/bin/chmod")
        .args(["+a", "everyone allow read"])
        .arg(&profile.key)
        .status()
        .unwrap()
        .success());
    assert!(matches!(profiles.load(), Err(Error::Permissions)));
}

#[test]
fn invalid_origin_cannot_create_a_profile() {
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().join("config");
    assert!(matches!(
        Profiles::at(base.clone()).initialize("https://example.invalid/path"),
        Err(Error::Origin)
    ));
    assert!(!base.exists());
}

#[test]
fn profile_can_initialize_without_origin_export_ca_safely_and_pass_self_test() {
    let temporary = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temporary.path().join("config"));
    assert!(matches!(profiles.self_test(), Err(Error::Missing)));

    let profile = profiles.initialize_profile(None).unwrap();
    assert!(profile.origins.is_empty());

    let status = profiles.self_test().unwrap();
    assert!(status.origins.is_empty());
    assert!(!status.fingerprint.is_empty());

    let exported = temporary.path().join("firmica-local-ca.pem");
    profiles.export_trust_certificate(&exported).unwrap();
    assert_eq!(
        certificate(&exported).to_der().unwrap(),
        certificate(&status.trust_certificate).to_der().unwrap()
    );
    assert!(matches!(
        profiles.export_trust_certificate(&exported),
        Err(Error::DestinationExists)
    ));
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let link = temporary.path().join("dangling-link.pem");
        symlink(temporary.path().join("does-not-exist"), &link).unwrap();
        assert!(matches!(
            profiles.export_trust_certificate(&link),
            Err(Error::DestinationExists)
        ));
    }

    let updated = profiles.update_origin(ORIGIN.into(), true).unwrap();
    assert_eq!(updated.origins, BTreeSet::from([ORIGIN.to_owned()]));
}

#[test]
fn ensure_initialized_is_idempotent_under_concurrency_and_renew_preserves_origins() {
    const SECOND_ORIGIN: &str = "https://sede.example.gob.es";
    let temporary = tempfile::tempdir().unwrap();
    let profiles = Profiles::at(temporary.path().join("config"));

    // Concurrent ensure_initialized calls converge on the exact same identity.
    let (first_status, second_status) = std::thread::scope(|scope| {
        let a = scope.spawn(|| profiles.ensure_initialized().unwrap().status().unwrap());
        let b = scope.spawn(|| profiles.ensure_initialized().unwrap().status().unwrap());
        (a.join().unwrap(), b.join().unwrap())
    });
    assert_eq!(first_status.fingerprint, second_status.fingerprint);
    assert!(!first_status.expires_soon);
    assert!(first_status.origins.is_empty());

    // Authorize two origins, then renew: both CA and leaf rotate, origins stay intact.
    profiles.update_origin(ORIGIN.into(), true).unwrap();
    profiles.update_origin(SECOND_ORIGIN.into(), true).unwrap();
    let before = profiles.load().unwrap().unwrap();
    let before_ca = certificate(&before.certificate.with_file_name("ca.pem"))
        .to_der()
        .unwrap();
    let before_leaf = certificate(&before.certificate).to_der().unwrap();

    let renewed = profiles.renew().unwrap();
    let renewed_status = renewed.status().unwrap();
    assert_eq!(
        renewed_status.origins,
        BTreeSet::from([ORIGIN.to_owned(), SECOND_ORIGIN.to_owned()])
    );
    assert_ne!(renewed_status.fingerprint, first_status.fingerprint);
    assert!(!renewed_status.expires_soon);

    let after = profiles.load().unwrap().unwrap();
    let after_ca_path = after.certificate.with_file_name("ca.pem");
    assert_ne!(certificate(&after_ca_path).to_der().unwrap(), before_ca);
    assert_ne!(
        certificate(&after.certificate).to_der().unwrap(),
        before_leaf
    );
    assert!(firmica_transport::load_tls(&after.certificate, &after.key).is_ok());
    let ca_text = String::from_utf8(certificate(&after_ca_path).to_text().unwrap()).unwrap();
    assert!(ca_text.contains("CA:TRUE, pathlen:0"));
    assert!(ca_text.contains("X509v3 Name Constraints: critical"));
    assert!(ca_text.contains("DNS:localhost"));
    assert!(ca_text.contains("IP:127.0.0.1/255.255.255.255"));

    // Renewal also recovers an expired/mismatched certificate pair while keeping saved origins.
    let other = Profiles::at(temporary.path().join("other"))
        .ensure_initialized()
        .unwrap();
    fs::copy(&other.certificate, &after.certificate).unwrap();
    assert!(matches!(profiles.load(), Err(Error::Invalid)));
    assert!(matches!(profiles.ensure_initialized(), Err(Error::Invalid)));
    let recovered = profiles.renew().unwrap();
    assert_eq!(
        recovered.origins,
        BTreeSet::from([ORIGIN.to_owned(), SECOND_ORIGIN.to_owned()])
    );
    assert!(profiles.self_test().is_ok());
}
