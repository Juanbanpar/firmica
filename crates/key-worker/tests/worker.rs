#[cfg(any(target_os = "linux", target_os = "macos"))]
mod support;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod native {
    use der::{Any, Decode, Encode, Sequence};
    use firmica_cades::ContentMode;
    use firmica_core::signing::SigningReview;
    use firmica_key_worker::ImportError;
    use firmica_key_worker::{
        KeyStore, KeyStoreFormat, WorkerError, WorkerKey, MAX_PASSWORD_BYTES, MAX_PKCS12_BYTES,
        MAX_SIGNING_INPUT_BYTES,
    };
    use firmica_signing::{
        DigestAlgorithm, SignatureAlgorithm, SigningError, SigningInput, SigningKey,
    };
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkcs12::Pkcs12,
        pkey::PKey,
        rsa::Rsa,
        sha::sha256,
        x509::{extension::KeyUsage, X509Name, X509},
    };
    use secrecy::SecretBox;
    use std::path::Path;
    use std::{fs, process::Command};
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use {firmica_key_worker::OPERATION_TIMEOUT, std::time::Instant};

    #[cfg(target_os = "linux")]
    use firmica_key_worker::{MAX_ADDRESS_SPACE_BYTES, MAX_CPU_SECONDS};
    #[cfg(target_os = "linux")]
    use std::{
        io::{Read, Write},
        os::unix::ffi::OsStrExt,
        process::Stdio,
    };

    const RSA: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;
    const RSA384: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha384;
    const RSA512: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha512;
    const PSS256: SignatureAlgorithm = SignatureAlgorithm::RsaPssSha256;
    const PSS384: SignatureAlgorithm = SignatureAlgorithm::RsaPssSha384;
    const PSS512: SignatureAlgorithm = SignatureAlgorithm::RsaPssSha512;
    const EC: SignatureAlgorithm = SignatureAlgorithm::EcdsaP256Sha256;
    const EC384: SignatureAlgorithm = SignatureAlgorithm::EcdsaP384Sha384;
    const EC521: SignatureAlgorithm = SignatureAlgorithm::EcdsaP521Sha512;
    const MESSAGE: &[u8] = b"Synthetic worker document\x00\xff\r\n";
    const PASSWORD: &str = "synthetic-only ü";

    fn executable() -> &'static Path {
        Path::new(env!("CARGO_BIN_EXE_firmica-key-worker"))
    }
    fn load(
        executable: &Path,
        container: Vec<u8>,
        password: &str,
    ) -> Result<KeyStore, WorkerError> {
        KeyStore::load(
            KeyStoreFormat::Pkcs12,
            executable,
            SecretBox::new(Box::new(container)),
            password.into(),
            &|| false,
        )
    }

    fn unlock(store: KeyStore, algorithm: SignatureAlgorithm) -> WorkerKey {
        let index = store
            .certificates()
            .iter()
            .find(|entry| {
                entry
                    .algorithm
                    .is_some_and(|key_alg| algorithm.compatible_with(key_alg))
            })
            .unwrap()
            .index;
        store.unlock(index, "".into(), &|| false).unwrap()
    }

    fn identity(algorithm: SignatureAlgorithm) -> (PKey<openssl::pkey::Private>, X509) {
        let key = match algorithm {
            RSA | RSA384 | RSA512 | PSS256 | PSS384 | PSS512 => {
                PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap()
            }
            EC => PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
            )
            .unwrap(),
            EC384 => PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP384R1).unwrap()).unwrap(),
            )
            .unwrap(),
            EC521 => PKey::from_ec_key(
                EcKey::generate(&EcGroup::from_curve_name(Nid::SECP521R1).unwrap()).unwrap(),
            )
            .unwrap(),
            SignatureAlgorithm::Ed25519 => PKey::generate_ed25519().unwrap(),
            other => panic!("unexpected algorithm in default worker fixture: {other:?}"),
        };
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_nid(Nid::COMMONNAME, "Firmica synthetic worker")
            .unwrap();
        let name = name.build();
        let mut certificate = X509::builder().unwrap();
        certificate.set_version(2).unwrap();
        certificate
            .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(7).unwrap()).unwrap())
            .unwrap();
        certificate.set_subject_name(&name).unwrap();
        certificate.set_issuer_name(&name).unwrap();
        certificate
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        certificate
            .set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        certificate.set_pubkey(&key).unwrap();
        certificate
            .append_extension(KeyUsage::new().digital_signature().build().unwrap())
            .unwrap();
        let md = if algorithm.is_ed25519() {
            MessageDigest::null()
        } else {
            MessageDigest::sha256()
        };
        certificate.sign(&key, md).unwrap();
        (key, certificate.build())
    }

    fn fixture(algorithm: SignatureAlgorithm) -> (Vec<u8>, X509) {
        let (key, certificate) = identity(algorithm);
        let container = Pkcs12::builder()
            .pkey(&key)
            .cert(&certificate)
            .build2(PASSWORD)
            .unwrap()
            .to_der()
            .unwrap();
        (container, certificate)
    }

    fn cms_valid(certificate: &X509, encoded: &[u8], detached: Option<&[u8]>) -> bool {
        let temp = tempfile::tempdir().unwrap();
        fs::write(temp.path().join("signature.der"), encoded).unwrap();
        fs::write(temp.path().join("trust.pem"), certificate.to_pem().unwrap()).unwrap();
        let mut command = Command::new("openssl");
        command.current_dir(temp.path()).args([
            "cms",
            "-verify",
            "-cades",
            "-binary",
            "-inform",
            "DER",
            "-in",
            "signature.der",
            "-CAfile",
            "trust.pem",
            "-no-CApath",
            "-no-CAstore",
            "-partial_chain",
            "-purpose",
            "any",
            "-out",
            "verified.bin",
        ]);
        if let Some(content) = detached {
            fs::write(temp.path().join("document.bin"), content).unwrap();
            command.args(["-content", "document.bin"]);
        }
        let output = command.output().expect("OpenSSL CLI is required");
        output.status.success() && fs::read(temp.path().join("verified.bin")).unwrap() == MESSAGE
    }

    #[test]
    fn imported_keys_sign_cades_and_digests_before_confirmed_close() {
        for algorithm in [
            RSA, RSA384, RSA512, PSS256, PSS384, PSS512, EC, EC384, EC521,
        ] {
            let (container, certificate) = fixture(algorithm);
            let mut worker = unlock(load(executable(), container, PASSWORD).unwrap(), algorithm);
            assert_eq!(
                worker.identity().certificate_der,
                certificate.to_der().unwrap()
            );
            assert_eq!(
                worker.capabilities().len(),
                algorithm.supported_for_key().len() * 2
            );
            assert!(worker.identity().additional_certificates.is_empty());
            let other = if algorithm.is_rsa() { EC } else { RSA };
            assert_eq!(
                worker.sign(other, SigningInput::Message(MESSAGE)).err(),
                Some(SigningError::UnsupportedOperation)
            );
            assert_eq!(
                worker
                    .sign(
                        algorithm,
                        SigningInput::Message(&vec![0; MAX_SIGNING_INPUT_BYTES + 1])
                    )
                    .err(),
                Some(SigningError::UnsupportedOperation)
            );
            let digest = algorithm.digest().digest(MESSAGE);
            let primitive = worker
                .sign(
                    algorithm,
                    SigningInput::from_digest(algorithm, &digest).unwrap(),
                )
                .unwrap();
            let mut produced = Vec::new();
            for mode in [ContentMode::Attached, ContentMode::Detached] {
                let review = SigningReview::prepare(
                    "synthetic.bin".into(),
                    MESSAGE.to_vec(),
                    worker.identity(),
                    worker.capabilities(),
                    algorithm,
                    mode,
                )
                .unwrap();
                assert_eq!(review.document_hash(), &sha256(MESSAGE));
                assert_eq!(
                    review.certificate().fingerprint(),
                    &sha256(&certificate.to_der().unwrap())
                );
                assert_eq!(review.certificate().unchecked_checks().len(), 4);
                produced.push((mode, review.approve().sign(&mut worker).unwrap()));
            }
            // Cleanup acknowledgement and successful child exit gate all consumption.
            worker.close().unwrap();
            let temp = tempfile::tempdir().unwrap();
            fs::write(
                temp.path().join("public.pem"),
                certificate
                    .public_key()
                    .unwrap()
                    .public_key_to_pem()
                    .unwrap(),
            )
            .unwrap();
            fs::write(temp.path().join("signature.bin"), primitive.value).unwrap();
            fs::write(temp.path().join("document.bin"), MESSAGE).unwrap();
            let digest_flag = match algorithm.digest() {
                DigestAlgorithm::Sha256 => "-sha256",
                DigestAlgorithm::Sha384 => "-sha384",
                DigestAlgorithm::Sha512 => "-sha512",
                DigestAlgorithm::Sha3_256 => "-sha3-256",
                DigestAlgorithm::Sha3_384 => "-sha3-384",
                DigestAlgorithm::Sha3_512 => "-sha3-512",
                DigestAlgorithm::Sha1 => "-sha1",
                DigestAlgorithm::Sha224 => "-sha224",
                DigestAlgorithm::Sha3_224 => "-sha3-224",
                DigestAlgorithm::Ripemd160 => "-ripemd160",
                DigestAlgorithm::Shake256 => "-shake256",
            };
            let mut verify_cmd = Command::new("openssl");
            verify_cmd.current_dir(temp.path()).args([
                "dgst",
                digest_flag,
                "-verify",
                "public.pem",
            ]);
            if algorithm.is_rsa_pss() {
                let md_name = match algorithm.digest() {
                    DigestAlgorithm::Sha256 => "sha256",
                    DigestAlgorithm::Sha384 => "sha384",
                    DigestAlgorithm::Sha512 => "sha512",
                    DigestAlgorithm::Sha3_256 => "sha3-256",
                    DigestAlgorithm::Sha3_384 => "sha3-384",
                    DigestAlgorithm::Sha3_512 => "sha3-512",
                    DigestAlgorithm::Sha1 => "sha1",
                    DigestAlgorithm::Sha224 => "sha224",
                    DigestAlgorithm::Sha3_224 => "sha3-224",
                    DigestAlgorithm::Ripemd160 => "ripemd160",
                    DigestAlgorithm::Shake256 => "shake256",
                };
                verify_cmd.args([
                    "-sigopt",
                    "rsa_padding_mode:pss",
                    "-sigopt",
                    "rsa_pss_saltlen:digest",
                    "-sigopt",
                    &format!("rsa_mgf1_md:{md_name}"),
                ]);
            }
            let verified = verify_cmd
                .args(["-signature", "signature.bin", "document.bin"])
                .output()
                .unwrap();
            assert!(verified.status.success());
            for (mode, encoded) in produced {
                assert!(cms_valid(
                    &certificate,
                    &encoded,
                    (mode == ContentMode::Detached).then_some(MESSAGE)
                ));
                assert!(!cms_valid(&certificate, &encoded, Some(b"modified")));
            }
        }
    }

    #[test]
    fn bad_inputs_and_import_errors_do_not_return_a_key() {
        for (bytes, password) in [
            (vec![], "".to_owned()),
            (vec![0; MAX_PKCS12_BYTES + 1], "".to_owned()),
            (vec![1], "NUL\0password".to_owned()),
            (vec![1], "x".repeat(MAX_PASSWORD_BYTES + 1)),
        ] {
            assert_eq!(
                load(executable(), bytes, &password).err(),
                Some(WorkerError::InvalidInput)
            );
        }
        assert_eq!(
            load(Path::new("relative-worker"), vec![1], "").err(),
            Some(WorkerError::InvalidInput)
        );
        assert_eq!(
            load(
                &executable().with_file_name("nonexistent-firmica-worker.exe"),
                vec![1],
                ""
            )
            .err(),
            Some(WorkerError::Unavailable)
        );
        assert_eq!(
            load(executable(), vec![1, 2], PASSWORD).err(),
            Some(WorkerError::Import(ImportError::InvalidContainer))
        );
        let (container, _) = fixture(EC);
        assert_eq!(
            load(executable(), container.clone(), "wrong password").err(),
            Some(WorkerError::Import(ImportError::UnlockFailed))
        );
        let mut trailing = container.clone();
        trailing.push(0);
        assert_eq!(
            load(executable(), trailing, PASSWORD).err(),
            Some(WorkerError::Import(ImportError::InvalidContainer))
        );
        let mut pfx = Pfx::from_der(&container).unwrap();
        let mut digest = pfx.mac.digest.to_der().unwrap();
        *digest.last_mut().unwrap() ^= 1;
        pfx.mac.digest = Any::from_der(&digest).unwrap();
        assert_eq!(
            load(executable(), pfx.to_der().unwrap(), PASSWORD).err(),
            Some(WorkerError::Import(ImportError::UnlockFailed))
        );
    }

    #[test]
    fn public_only_container_has_no_unlockable_entry() {
        let (_, certificate) = identity(EC);
        let mut certificates = openssl::stack::Stack::new().unwrap();
        certificates.push(certificate).unwrap();
        let container = Pkcs12::builder().ca(certificates).build2(PASSWORD).unwrap();
        let store = load(executable(), container.to_der().unwrap(), PASSWORD).unwrap();
        let [entry] = store.certificates() else {
            panic!("expected one public certificate");
        };
        assert_eq!(entry.algorithm, None);
        let index = entry.index;
        assert_eq!(
            store.unlock(index, "".into(), &|| false).err(),
            Some(WorkerError::Import(ImportError::MissingIdentity))
        );
    }

    #[test]
    fn single_entry_supports_empty_password_and_triple_des_key_encryption() {
        let (key, certificate) = identity(RSA);
        for password in ["", PASSWORD] {
            let container = Pkcs12::builder()
                .pkey(&key)
                .cert(&certificate)
                .key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
                .build2(password)
                .unwrap();
            let store = load(executable(), container.to_der().unwrap(), password).unwrap();
            let mut worker = unlock(store, RSA);
            let signature = worker.sign(RSA, SigningInput::Message(MESSAGE)).unwrap();
            worker.close().unwrap();
            let public = certificate.public_key().unwrap();
            let mut verifier =
                openssl::sign::Verifier::new(MessageDigest::sha256(), &public).unwrap();
            assert!(verifier.verify_oneshot(&signature.value, MESSAGE).unwrap());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_rejects_unrecognized_startup_commands() {
        for opcode in [1, u8::MAX] {
            let mut child = Command::new(executable())
                .arg("--stdio")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            child
                .stdin
                .take()
                .unwrap()
                .write_all(&[0, 0, 0, 1, opcode])
                .unwrap();
            let output = child.wait_with_output().unwrap();
            assert_eq!(output.status.code(), Some(1));
            assert_eq!(output.stdout, b"\0\0\0\x07FRMKEY\x01");
        }
    }

    #[cfg(target_os = "linux")]
    fn pipe_fixture(mode: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let source = super::support::worker_fixture();
        // Stay on the same filesystem and never open the executable for writing:
        // parallel fork/exec can otherwise reject a newly written file with ETXTBSY.
        let directory = tempfile::tempdir_in(source.parent().unwrap()).unwrap();
        let path = directory.path().join(mode);
        fs::hard_link(source, &path).unwrap();
        if mode == "forward" {
            fs::write(
                path.with_extension("target"),
                executable().as_os_str().as_bytes(),
            )
            .unwrap();
        }
        (directory, path)
    }
    #[cfg(target_os = "linux")]
    fn pid(executable: &Path) -> u32 {
        fs::read_to_string(executable.with_extension("pid"))
            .unwrap()
            .parse()
            .unwrap()
    }
    #[cfg(target_os = "linux")]
    fn gone(pid: u32) {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "worker must be terminated and reaped"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn deadlines_cover_stalled_startup_and_blocked_pipe_writes() {
        for mode in ["silent", "blocked"] {
            let (_directory, launcher) = pipe_fixture(mode);
            let start = Instant::now();
            assert_eq!(
                load(&launcher, vec![0; MAX_PKCS12_BYTES], PASSWORD).err(),
                Some(WorkerError::TimedOut)
            );
            assert!(start.elapsed() < OPERATION_TIMEOUT + std::time::Duration::from_secs(3));
            gone(pid(&launcher));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn malformed_replies_fail_before_allocating_unbounded_output() {
        let (_directory, launcher) = pipe_fixture("malformed");
        assert_eq!(
            load(&launcher, vec![1], PASSWORD).err(),
            Some(WorkerError::Protocol)
        );
        gone(pid(&launcher));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn dropping_or_losing_a_worker_reaps_it_and_prevents_publication() {
        for killed in [false, true] {
            let (_directory, launcher) = pipe_fixture("forward");
            let (container, _) = fixture(EC);
            let mut key = unlock(load(&launcher, container, PASSWORD).unwrap(), EC);
            let pid = pid(&launcher);
            let args = fs::read(format!("/proc/{pid}/cmdline")).unwrap();
            assert!(!String::from_utf8_lossy(&args).contains(PASSWORD));
            if killed {
                let _unpublished = key.sign(EC, SigningInput::Message(MESSAGE)).unwrap();
                rustix::process::kill_process(
                    rustix::process::Pid::from_raw(pid as i32).unwrap(),
                    rustix::process::Signal::KILL,
                )
                .unwrap();
                assert_eq!(
                    key.sign(EC, SigningInput::Message(MESSAGE)).err(),
                    Some(SigningError::BackendFailure)
                );
                assert_eq!(
                    key.sign(EC, SigningInput::Message(MESSAGE)).err(),
                    Some(SigningError::BackendFailure)
                );
                assert_eq!(key.close(), Err(WorkerError::Unavailable));
            } else {
                drop(key);
            }
            gone(pid);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_limits_are_installed_before_the_worker_accepts_credentials() {
        use rustix::process::{prlimit, Pid, Resource, Rlimit};
        let mut child = Command::new(executable())
            .arg("--stdio")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let output = child.stdout.take().unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            let mut output = output;
            let mut hello = [0; 11];
            let result = output.read_exact(&mut hello).map(|_| hello);
            let _ = send.send(result);
        });
        let hello = receive.recv_timeout(OPERATION_TIMEOUT);
        let limits = [
            (Resource::As, MAX_ADDRESS_SPACE_BYTES),
            (Resource::Cpu, MAX_CPU_SECONDS),
            (Resource::Core, 0),
        ]
        .map(|(resource, value)| {
            let expected = Rlimit {
                current: Some(value),
                maximum: Some(value),
            };
            (
                prlimit(Pid::from_raw(pid as i32), resource, expected),
                expected,
            )
        });
        // Cleanup even if a startup assertion would fail.
        child.kill().unwrap();
        child.wait().unwrap();
        reader.join().unwrap();
        assert_eq!(hello.unwrap().unwrap(), *b"\0\0\0\x07FRMKEY\x01");
        for (actual, expected) in limits {
            assert_eq!(actual.unwrap(), expected);
        }
        gone(pid);
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "requires native macOS process controls"]
    fn macos_pipe_deadlines_and_malformed_replies_reap_the_worker() {
        let fixture = super::support::worker_fixture();
        for (mode, expected) in [
            ("silent", WorkerError::TimedOut),
            ("blocked", WorkerError::TimedOut),
            ("malformed", WorkerError::Protocol),
            ("nonzero", WorkerError::Unavailable),
        ] {
            let directory = tempfile::tempdir().unwrap();
            let launcher = directory.path().join(mode);
            fs::copy(fixture, &launcher).expect("cannot copy the worker fixture");
            let start = Instant::now();
            assert_eq!(
                load(&launcher, vec![0; MAX_PKCS12_BYTES], PASSWORD).err(),
                Some(expected)
            );
            assert!(start.elapsed() < OPERATION_TIMEOUT + std::time::Duration::from_secs(3));
            let pid: i32 = fs::read_to_string(launcher.with_extension("pid"))
                .unwrap()
                .parse()
                .unwrap();
            // SAFETY: signal zero checks existence without sending a signal.
            assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::ESRCH)
            );
        }
    }

    #[derive(Sequence)]
    struct Pfx {
        version: u8,
        auth_safe: Any,
        mac: MacData,
    }
    #[derive(Sequence)]
    struct MacData {
        digest: Any,
        salt: der::asn1::OctetString,
        iterations: u32,
    }

    #[test]
    fn excessive_mac_kdf_work_is_rejected_before_derivation() {
        let (container, _) = fixture(EC);
        let mut pfx = Pfx::from_der(&container).unwrap();
        pfx.mac.iterations = 1_000_000_000;
        #[cfg(target_os = "linux")]
        let (_directory, launcher) = pipe_fixture("forward");
        #[cfg(any(windows, target_os = "macos"))]
        let launcher = executable().to_path_buf();
        assert_eq!(
            load(&launcher, pfx.to_der().unwrap(), PASSWORD).err(),
            Some(WorkerError::Import(ImportError::InvalidContainer))
        );
        #[cfg(target_os = "linux")]
        gone(pid(&launcher));
    }
}
