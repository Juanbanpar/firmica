#![cfg(any(target_os = "linux", target_os = "macos", windows))]

use firmica_key_worker::{discover_nss, WorkerError, WorkerKey};
use firmica_signing::{DigestAlgorithm, SignatureAlgorithm, SigningInput, SigningKey};
use openssl::{
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::PKey,
    rsa::Rsa,
    sign::Verifier,
    x509::{extension::BasicConstraints, X509Name, X509},
};
use secrecy::SecretString;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

fn nss_tool(name: &str) -> Command {
    let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
    let path = std::env::var_os("FIRMICA_TEST_NSS_TOOLS").map_or_else(
        || PathBuf::from(&file),
        |dir| PathBuf::from(dir).join(&file),
    );
    Command::new(path)
}

fn worker() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_firmica-key-worker"))
}

fn run(command: &mut Command) {
    let result = command.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

fn setup_database(profile: &Path, password: &str) {
    let secret = profile.parent().unwrap().join(if password.is_empty() {
        "empty"
    } else {
        "primary"
    });
    fs::write(&secret, format!("{password}\n")).unwrap();
    let mut command = nss_tool("certutil");
    command.current_dir(profile).args(["-N", "-d", "sql:."]);
    if password.is_empty() {
        command.arg("--empty-password");
    } else {
        command.arg("-f").arg(&secret);
    }
    run(&mut command);
    for (name, curve, private) in [
        ("rsa", None, true),
        ("ec", Some(Nid::X9_62_PRIME256V1), true),
        ("ec384", Some(Nid::SECP384R1), true),
        ("ec521", Some(Nid::SECP521R1), true),
        ("public", None, false),
    ] {
        let key = if let Some(curve) = curve {
            let group = EcGroup::from_curve_name(curve).unwrap();
            PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
        } else {
            PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
        };
        let mut subject = X509Name::builder().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        builder.set_subject_name(&subject).unwrap();
        builder.set_issuer_name(&subject).unwrap();
        builder.set_pubkey(&key).unwrap();
        builder
            .set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&openssl::asn1::Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        builder
            .append_extension(BasicConstraints::new().critical().build().unwrap())
            .unwrap();
        builder.sign(&key, MessageDigest::sha256()).unwrap();
        let certificate = builder.build();
        let file = profile.parent().unwrap().join(format!("{name}.bin"));
        if private {
            let container = Pkcs12::builder()
                .name(name)
                .pkey(&key)
                .cert(&certificate)
                .build2("fixture")
                .unwrap()
                .to_der()
                .unwrap();
            fs::write(&file, container).unwrap();
            let mut command = nss_tool("pk12util");
            command
                .current_dir(profile)
                .args(["-d", "sql:.", "-W", "fixture", "-i"])
                .arg(&file);
            if !password.is_empty() {
                command.arg("-k").arg(&secret);
            }
            run(&mut command);
        } else {
            fs::write(&file, certificate.to_der().unwrap()).unwrap();
            run(nss_tool("certutil")
                .current_dir(profile)
                .args(["-A", "-d", "sql:.", "-n", name, "-t", ",,", "-i"])
                .arg(&file));
        }
    }
    let modules = profile.join("pkcs11.txt");
    fs::write(
        &modules,
        b"library=/firmica-test/module-must-not-load.so\nname=Untrusted profile module\n",
    )
    .unwrap();
}

#[test]
#[ignore = "requires NSS 3.98+, certutil and pk12util"]
fn isolated_sql_profiles_support_primary_password_and_read_only_signing() {
    let fixture = tempfile::tempdir().unwrap();
    let unlocked = fixture.path().join("standard SQL profile");
    #[cfg(windows)]
    let locked = fixture.path().join("firefox 'perfil' á 签名");
    #[cfg(unix)]
    let locked = fixture.path().join("firefox 'perfil' á 签名 > ]");
    fs::create_dir(&unlocked).unwrap();
    fs::create_dir(&locked).unwrap();
    setup_database(&unlocked, "");
    setup_database(&locked, "synthetic-password");
    let snapshot = |path: &Path| {
        let mut files: Vec<_> = fs::read_dir(path)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.file_name(), fs::read(entry.path()).unwrap())
            })
            .collect();
        files.sort_unstable();
        files
    };
    let before = [snapshot(&unlocked), snapshot(&locked)];
    #[cfg(unix)]
    for path in [&unlocked, &locked] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o500)).unwrap();
    }
    let (unlocked_certs, locked_certs) = std::thread::scope(|scope| {
        let first = scope.spawn(|| discover_nss(worker(), &unlocked, &|| false).unwrap());
        let second = scope.spawn(|| discover_nss(worker(), &locked, &|| false).unwrap());
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_eq!(unlocked_certs.len(), 5);
    assert_eq!(unlocked_certs.iter().filter(|cert| cert.has_key).count(), 4);
    assert!(unlocked_certs.iter().all(|cert| !cert.locked));
    assert_eq!(locked_certs.len(), 5);
    assert!(locked_certs.iter().all(|cert| cert.locked && !cert.has_key));

    let open = |path: &Path, locator: &[u8; 48], password: &str| {
        WorkerKey::open_nss(
            worker(),
            path,
            locator,
            SecretString::from(password),
            &|| false,
        )
    };
    let document = b"synthetic reviewed content";
    for (path, certificates, password) in [
        (&unlocked, &unlocked_certs, ""),
        (&locked, &locked_certs, "synthetic-password"),
    ] {
        let mut algorithms = Vec::new();
        for cert in certificates {
            let parsed = X509::from_der(&cert.der).unwrap();
            let subject = parsed
                .subject_name()
                .entries_by_nid(Nid::COMMONNAME)
                .next()
                .unwrap();
            if subject.data().as_slice() == b"public" {
                assert!(matches!(
                    open(path, &cert.locator, password),
                    Err(WorkerError::NssIdentity)
                ));
                continue;
            }
            let mut key = open(path, &cert.locator, password).unwrap();
            assert_eq!(key.identity().certificate_der, cert.der);
            let public = parsed.public_key().unwrap();
            for &sign_algorithm in cert.algorithm.supported_sha2_for_key() {
                let digest = sign_algorithm.digest().digest(document);
                let md = match sign_algorithm.digest() {
                    DigestAlgorithm::Sha256 => MessageDigest::sha256(),
                    DigestAlgorithm::Sha384 => MessageDigest::sha384(),
                    DigestAlgorithm::Sha512 => MessageDigest::sha512(),
                    DigestAlgorithm::Sha3_256 => MessageDigest::sha3_256(),
                    DigestAlgorithm::Sha3_384 => MessageDigest::sha3_384(),
                    DigestAlgorithm::Sha3_512 => MessageDigest::sha3_512(),
                    DigestAlgorithm::Sha1 => MessageDigest::sha1(),
                    DigestAlgorithm::Sha224 => MessageDigest::sha224(),
                    DigestAlgorithm::Sha3_224 => MessageDigest::sha3_224(),
                    DigestAlgorithm::Ripemd160 => MessageDigest::ripemd160(),
                    DigestAlgorithm::Shake256 => MessageDigest::shake_256(),
                };
                for input in [
                    SigningInput::Message(document),
                    SigningInput::from_digest(sign_algorithm, &digest).unwrap(),
                ] {
                    let signature = key.sign(sign_algorithm, input).unwrap();
                    let mut verify = Verifier::new(md, &public).unwrap();
                    if sign_algorithm.is_rsa_pss() {
                        verify
                            .set_rsa_padding(openssl::rsa::Padding::PKCS1_PSS)
                            .unwrap();
                        verify.set_rsa_mgf1_md(md).unwrap();
                        verify
                            .set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::DIGEST_LENGTH)
                            .unwrap();
                    }
                    verify.update(document).unwrap();
                    assert!(verify.verify(&signature.value).unwrap());
                }
            }
            key.close().unwrap();
            algorithms.push(cert.algorithm);
        }
        assert!(algorithms.contains(&SignatureAlgorithm::RsaPkcs1v15Sha256));
        assert!(algorithms.contains(&SignatureAlgorithm::EcdsaP256Sha256));
        assert!(algorithms.contains(&SignatureAlgorithm::EcdsaP384Sha384));
        assert!(algorithms.contains(&SignatureAlgorithm::EcdsaP521Sha512));
    }
    assert!(matches!(
        open(&locked, &locked_certs[0].locator, "incorrect"),
        Err(WorkerError::NssAuthentication)
    ));
    assert!(matches!(
        open(&locked, &unlocked_certs[0].locator, "synthetic-password"),
        Err(WorkerError::NssIdentity)
    ));
    assert!(matches!(
        discover_nss(worker(), &unlocked, &|| true),
        Err(WorkerError::Cancelled)
    ));
    assert_eq!([snapshot(&unlocked), snapshot(&locked)], before);
    #[cfg(unix)]
    for path in [&unlocked, &locked] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    for name in ["key4.db", "cert9.db"] {
        let file = unlocked.join(name);
        let original = fixture.path().join(name);
        fs::rename(&file, &original).unwrap();
        assert!(matches!(
            discover_nss(worker(), &unlocked, &|| false),
            Err(WorkerError::Unavailable)
        ));
        fs::copy(&original, &file).unwrap();
        assert!(matches!(
            open(&unlocked, &unlocked_certs[0].locator, ""),
            Err(WorkerError::NssIdentity)
        ));
        fs::remove_file(&file).unwrap();
        fs::rename(original, file).unwrap();
    }
    let signing_cert = unlocked_certs.iter().find(|cert| cert.has_key).unwrap();
    let mut pending = open(&unlocked, &signing_cert.locator, "").unwrap();
    let key_file = unlocked.join("key4.db");
    let moved_key = fixture.path().join("active-key.db");
    #[cfg(unix)]
    {
        fs::rename(&key_file, &moved_key).unwrap();
        fs::copy(&moved_key, &key_file).unwrap();
        assert!(pending
            .sign(signing_cert.algorithm, SigningInput::Message(document))
            .is_err());
        assert!(pending.close().is_err());
        fs::remove_file(&key_file).unwrap();
        fs::rename(moved_key, key_file).unwrap();
    }
    #[cfg(windows)]
    {
        assert!(fs::rename(key_file, moved_key).is_err());
        pending
            .sign(signing_cert.algorithm, SigningInput::Message(document))
            .unwrap();
        pending.close().unwrap();
    }

    fs::rename(&unlocked, fixture.path().join("original")).unwrap();
    fs::create_dir(&unlocked).unwrap();
    for (name, bytes) in &before[0] {
        fs::write(unlocked.join(name), bytes).unwrap();
    }
    assert!(matches!(
        open(&unlocked, &unlocked_certs[0].locator, ""),
        Err(WorkerError::NssIdentity)
    ));
}
