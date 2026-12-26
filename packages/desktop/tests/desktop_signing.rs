#![cfg(any(target_os = "linux", target_os = "macos", windows))]

mod support;

use desktop::signing::{
    keystore::{FileType, KeyStoreSelection},
    native::NativeSource,
    read_bounded, read_document, save_private_file, DocumentInput, Error, Prepared,
};
use firmica_core::signing::ApprovalError;
use firmica_providers::{Credentials, Registry, Selection};
use firmica_signing::{
    format::{ContentMode, Format, PdfOptions, XmlMode},
    SignatureAlgorithm, SigningKey,
};
use openssl::x509::X509;
use secrecy::{ExposeSecret, SecretString};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
};
use support::signing::*;

#[cfg(target_os = "macos")]
use std::os::unix::fs::symlink;

#[cfg(target_os = "linux")]
#[path = "desktop_signing/java.rs"]
mod java;
#[cfg(target_os = "macos")]
#[path = "desktop_signing/macos_keychain.rs"]
mod macos_keychain;
#[cfg(any(windows, target_os = "macos"))]
#[path = "desktop_signing/native_store.rs"]
mod native_store;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[path = "desktop_signing/nss.rs"]
mod nss;
#[cfg(target_os = "linux")]
#[path = "desktop_signing/pkcs11.rs"]
mod pkcs11;
#[cfg(target_os = "linux")]
#[path = "desktop_signing/pkcs12_entries.rs"]
mod pkcs12_entries;
#[cfg(target_os = "linux")]
#[path = "desktop_signing/pkcs8.rs"]
mod pkcs8;
#[cfg(windows)]
#[path = "desktop_signing/windows_store.rs"]
mod windows_store;

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn pdf_and_xml_use_the_controlled_worker_and_cleanup_before_publication() {
    for algorithm in [RSA, EC] {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path(), algorithm, false);
        for (format, document) in [
            (Format::Pades(PdfOptions::default()), PDF),
            (Format::xades(XmlMode::Enveloped), b"<document/>".as_slice()),
            (Format::xades(XmlMode::Enveloping), DOCUMENT),
            (Format::xades(XmlMode::Detached), DOCUMENT),
        ] {
            let before = children();
            let pending = prepare_pkcs12(
                ("test".into(), document.to_vec()),
                &temp.path().join("identity.p12"),
                SecretString::from(PASSWORD),
                algorithm,
                format.clone(),
            )
            .unwrap();
            assert_eq!(pending.review().format(), &format);
            let response = pending
                .sign_for_browser_if_active(&|| false)
                .unwrap()
                .into_wire();
            assert_eq!(
                children(),
                before,
                "cleanup must finish before returning any format"
            );
            let (_, encoded) = response.split_once('|').unwrap();
            use base64::Engine;
            let bytes = base64::engine::general_purpose::URL_SAFE
                .decode(encoded)
                .unwrap();
            if matches!(format, Format::Pades(_)) {
                assert!(bytes.starts_with(PDF));
            } else {
                assert!(std::str::from_utf8(&bytes)
                    .unwrap()
                    .contains("<ds:SignatureValue"));
            }
            #[cfg(target_os = "linux")]
            verify_pdf_or_xml(temp.path(), &format, &bytes);
        }
    }
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn select_certificate_returns_leaf_der_and_closes_worker_before_release() {
    for algorithm in [RSA, EC] {
        let temp = tempfile::tempdir().unwrap();
        let expected_cert = fixture(temp.path(), algorithm, false);
        let before = children();
        let store = KeyStoreSelection::load(
            &worker(),
            &temp.path().join("identity.p12"),
            SecretString::from(PASSWORD),
            FileType::Pkcs12,
            None,
            &|| false,
        )
        .unwrap();
        assert!(store.ready());
        let (der, assessment, _) = store.into_selected_certificate().unwrap();
        assert_eq!(
            children(),
            before,
            "worker cleanup must complete before returning the selected certificate"
        );
        assert_eq!(der, expected_cert.to_der().unwrap());
        assert!(assessment.unwrap().permits_local_signing());
    }
}

#[test]
fn bounded_reads_reject_nonregular_and_oversize_inputs() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().join("document");
    fs::write(&path, DOCUMENT).unwrap();
    assert_eq!(
        read_bounded(&path, DOCUMENT.len()).unwrap().expose_secret(),
        DOCUMENT
    );
    assert!(matches!(
        read_bounded(&path, DOCUMENT.len() - 1),
        Err(Error::InputTooLarge)
    ));
    assert!(matches!(
        read_bounded(temp.path(), 1024),
        Err(Error::ReadInput)
    ));
    assert!(matches!(
        read_bounded(&temp.path().join("absent"), 1024),
        Err(Error::ReadInput)
    ));
    #[cfg(target_os = "macos")]
    {
        let link = temp.path().join("document-link");
        symlink(&path, &link).unwrap();
        assert!(matches!(read_bounded(&link, 1024), Err(Error::ReadInput)));
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        let fifo = temp.path().join("pipe");
        assert!(Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        assert!(matches!(read_bounded(&fifo, 1024), Err(Error::ReadInput)));
    }
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn approved_frozen_documents_verify_after_worker_exit() {
    for algorithm in [RSA, EC] {
        for mode in [ContentMode::Attached, ContentMode::Detached] {
            let temp = tempfile::tempdir().unwrap();
            fixture(temp.path(), algorithm, false);
            let before = children();
            let pending = open(temp.path(), algorithm, mode).unwrap();
            assert_eq!(children().difference(&before).count(), 1);
            assert_eq!(pending.review().document_size(), DOCUMENT.len());
            fs::write(temp.path().join("document.bin"), b"changed after review").unwrap();
            pending
                .sign_and_save(&temp.path().join("result.csig"), &AtomicBool::new(false))
                .unwrap();
            assert_eq!(
                children(),
                before,
                "worker cleanup must complete before publication"
            );
            fs::write(temp.path().join("original.bin"), DOCUMENT).unwrap();
            let mut command = Command::new("openssl");
            command.current_dir(temp.path()).args([
                "cms",
                "-verify",
                "-cades",
                "-binary",
                "-inform",
                "DER",
                "-in",
                "result.csig",
                "-CAfile",
                "certificate.pem",
                "-no-CApath",
                "-no-CAstore",
                "-partial_chain",
                "-purpose",
                "any",
                "-out",
                "verified.bin",
            ]);
            if mode == ContentMode::Detached {
                command.args(["-content", "original.bin"]);
            }
            let output = command.output().unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            assert_eq!(
                fs::read(temp.path().join("verified.bin")).unwrap(),
                DOCUMENT
            );
        }
    }
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn cancellation_policy_import_and_destination_failures_leave_no_output_or_worker() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path(), EC, false);
    let before = children();
    open(temp.path(), EC, ContentMode::Attached)
        .unwrap()
        .cancel()
        .unwrap();
    assert_eq!(children(), before);
    let pending = open(temp.path(), EC, ContentMode::Attached).unwrap();
    assert!(matches!(
        pending.sign_and_save(&temp.path().join("cancelled.csig"), &AtomicBool::new(true)),
        Err(Error::Cancelled)
    ));
    assert!(!temp.path().join("cancelled.csig").exists());
    assert_eq!(children(), before);
    let pending = open(temp.path(), EC, ContentMode::Attached).unwrap();
    assert!(matches!(
        pending.sign_and_save(&temp.path().join("document.bin"), &AtomicBool::new(false)),
        Err(Error::DestinationExists)
    ));
    assert_eq!(
        fs::read(temp.path().join("document.bin")).unwrap(),
        DOCUMENT
    );
    assert_eq!(children(), before);
    // Non-destructive pre-check rejects existing files without closing the prepared session,
    // allowing an immediate retry to a fresh destination.
    let pending = open(temp.path(), EC, ContentMode::Attached).unwrap();
    assert!(matches!(
        pending.check_destination(&temp.path().join("document.bin")),
        Err(Error::DestinationExists)
    ));
    let retry_output = temp.path().join("retry-ok.csig");
    assert!(pending.check_destination(&retry_output).is_ok());
    pending
        .sign_and_save(&retry_output, &AtomicBool::new(false))
        .unwrap();
    assert!(retry_output.exists());
    assert_eq!(children(), before);
    assert!(matches!(
        prepare_pkcs12(
            read_document(&temp.path().join("document.bin")).unwrap(),
            &temp.path().join("identity.p12"),
            SecretString::from("wrong"),
            EC,
            ContentMode::Attached
        ),
        Err(Error::Provider(_))
    ));
    assert_eq!(children(), before);
    fixture(temp.path(), EC, true);
    assert!(matches!(
        open(temp.path(), EC, ContentMode::Attached),
        Err(Error::Provider(
            firmica_providers::Error::NotSigningIdentity
        ))
    ));
    assert_eq!(children(), before);
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn worker_failure_blocks_publication_and_is_reaped() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path(), EC, false);
    let before = children();
    let pending = open(temp.path(), EC, ContentMode::Attached).unwrap();
    let pid = *children().difference(&before).next().unwrap();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    rustix::process::kill_process(
        rustix::process::Pid::from_raw(pid as i32).unwrap(),
        rustix::process::Signal::KILL,
    )
    .unwrap();
    #[cfg(windows)]
    assert!(Command::new("taskkill.exe")
        .args(["/F", "/PID", &pid.to_string()])
        .status()
        .unwrap()
        .success());
    assert!(matches!(
        pending.sign_and_save(&temp.path().join("failed.csig"), &AtomicBool::new(false)),
        Err(Error::Provider(_))
    ));
    assert!(!temp.path().join("failed.csig").exists());
    assert_eq!(children(), before);
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn cleanup_failure_and_expiry_discard_late_signatures() {
    use firmica_providers::{
        keystore::{KeyStoreFormat, KeyStoreProvider, MAX_PKCS12_BYTES},
        CertificateCandidate, Error as ProviderError, IdentityReference, Provider, ProviderId,
        ProviderKey,
    };
    use firmica_signing::{
        CertificateIdentity, Signature, SigningCapability, SigningError, SigningInput,
    };
    use std::sync::Arc;

    struct Behavior {
        signed: Arc<AtomicBool>,
        fail_cleanup: bool,
        expire: Option<async_channel::Receiver<firmica_core::ReviewOutcome>>,
    }
    struct TestProvider(KeyStoreProvider, Option<Behavior>);
    struct TestKey(Box<dyn ProviderKey>, Behavior);

    impl Provider for TestProvider {
        fn id(&self) -> &ProviderId {
            self.0.id()
        }

        fn is_available(&self) -> bool {
            self.0.is_available()
        }

        fn discover(&self) -> Result<Vec<CertificateCandidate>, ProviderError> {
            self.0.discover()
        }

        fn open(
            &mut self,
            selection: Selection<'_>,
            credentials: Credentials,
        ) -> Result<Box<dyn ProviderKey>, ProviderError> {
            let key = self.0.open(selection, credentials)?;
            Ok(Box::new(TestKey(key, self.1.take().unwrap())))
        }
    }

    impl SigningKey for TestKey {
        fn identity(&self) -> &CertificateIdentity {
            self.0.identity()
        }

        fn capabilities(&self) -> &[SigningCapability] {
            self.0.capabilities()
        }

        fn sign(
            &mut self,
            algorithm: SignatureAlgorithm,
            input: SigningInput<'_>,
        ) -> Result<Signature, SigningError> {
            if let Some(receiver) = self.1.expire.take() {
                // The transport expires while a synchronous authorized call
                // is underway. Simulate a provider that still returns success.
                receiver.close();
            }
            let signature = self.0.sign(algorithm, input)?;
            self.1.signed.store(true, Ordering::Release);
            Ok(signature)
        }
    }

    impl ProviderKey for TestKey {
        fn revalidate(&mut self, reference: &IdentityReference) -> Result<(), ProviderError> {
            self.0.revalidate(reference)
        }

        fn close(self: Box<Self>) -> Result<(), ProviderError> {
            self.0.close()?;
            if self.1.fail_cleanup {
                return Err(ProviderError::Cleanup);
            }
            Ok(())
        }
    }

    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path(), EC, false);
    let before = children();
    for (browser, fail_cleanup) in [(false, true), (true, true), (false, false), (true, false)] {
        let signed = Arc::new(AtomicBool::new(false));
        let container = read_bounded(&temp.path().join("identity.p12"), MAX_PKCS12_BYTES).unwrap();
        let provider = KeyStoreProvider::load(
            KeyStoreFormat::Pkcs12,
            &worker(),
            container,
            PASSWORD.into(),
            &|| false,
        )
        .unwrap();
        let candidates = provider.discover().unwrap();
        let candidate = candidates
            .iter()
            .find(|candidate| !candidate.capabilities().is_empty())
            .unwrap();
        let mut registry = Registry::default();
        let (reply, receiver) = async_channel::bounded(1);
        let expire = (browser && !fail_cleanup).then_some(receiver);
        registry
            .register(TestProvider(
                provider,
                Some(Behavior {
                    signed: signed.clone(),
                    fail_cleanup,
                    expire,
                }),
            ))
            .unwrap();
        let prepared = Prepared::open_native(
            ("document".into(), DOCUMENT.to_vec()),
            NativeSource::Pkcs11,
            candidate,
            Credentials::None,
            (Some(EC), Format::cades(ContentMode::Attached)),
            registry,
            &|| false,
        )
        .unwrap();
        let cancelled = AtomicBool::new(false);
        let destination = temp.path().join("failed-cleanup.csig");
        let result = if browser {
            prepared
                .sign_for_browser_if_active(&|| !fail_cleanup && reply.is_closed())
                .map(|_| ())
        } else {
            prepared.sign_and_save(
                &destination,
                if fail_cleanup { &cancelled } else { &signed },
            )
        };
        if fail_cleanup {
            assert!(matches!(
                result,
                Err(Error::Provider(ProviderError::Cleanup))
            ));
        } else {
            assert!(matches!(result, Err(Error::Cancelled)));
        }
        assert!(signed.load(Ordering::Acquire));
        assert!(!destination.exists());
        assert_eq!(children(), before);
    }
}

#[cfg(windows)]
#[test]
fn windows_device_and_pipe_paths_are_rejected_before_opening() {
    for path in [
        r"\\.\pipe\firmica-input",
        r"\\localhost\pipe\firmica-input",
        r"\\?\UNC\localhost\pipe\firmica-input",
        "NUL",
        "C:relative",
    ] {
        assert!(matches!(
            read_bounded(Path::new(path), 1024),
            Err(Error::ReadInput)
        ));
    }
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn batch_signing_signs_multiple_formats_and_closes_worker_before_publication() {
    let temp = tempfile::tempdir().unwrap();
    fixture(temp.path(), EC, false);
    let output_dir = temp.path().join("signed-batch");
    fs::create_dir(&output_dir).unwrap();

    let before = children();
    let selection = KeyStoreSelection::load(
        &worker(),
        &temp.path().join("identity.p12"),
        SecretString::from(PASSWORD),
        FileType::Pkcs12,
        Some(EC),
        &|| false,
    )
    .unwrap();
    let pending = selection
        .prepare_batch(
            vec![
                DocumentInput {
                    name: "contract.pdf".into(),
                    bytes: PDF.to_vec(),
                    format: Format::Pades(PdfOptions::default()),
                    pdf_password: None,
                },
                DocumentInput {
                    name: "contract.pdf".into(),
                    bytes: PDF.to_vec(),
                    format: Format::Pades(PdfOptions::default()),
                    pdf_password: None,
                },
                DocumentInput {
                    name: "invoice.xml".into(),
                    bytes: b"<invoice><total>42</total></invoice>".to_vec(),
                    format: Format::xades(XmlMode::Enveloped),
                    pdf_password: None,
                },
                DocumentInput {
                    name: "notes.bin".into(),
                    bytes: DOCUMENT.to_vec(),
                    format: Format::cades(ContentMode::Attached),
                    pdf_password: None,
                },
            ],
            SecretString::default(),
            Some(EC),
            &|| false,
        )
        .unwrap();
    assert_eq!(pending.reviews().len(), 4);
    assert_eq!(children().difference(&before).count(), 1);

    let saved = pending
        .sign_batch_and_save(&output_dir, &AtomicBool::new(false))
        .unwrap();
    assert_eq!(
        children(),
        before,
        "worker cleanup must complete before batch publication"
    );
    assert_eq!(saved.len(), 4);
    assert_eq!(
        saved[0].file_name().unwrap().to_string_lossy(),
        "contract-signed.pdf"
    );
    assert_eq!(
        saved[1].file_name().unwrap().to_string_lossy(),
        "contract-signed-2.pdf"
    );
    assert_eq!(
        saved[2].file_name().unwrap().to_string_lossy(),
        "invoice-signed.xsig"
    );
    assert_eq!(
        saved[3].file_name().unwrap().to_string_lossy(),
        "notes-signed.csig"
    );

    #[cfg(target_os = "linux")]
    {
        verify_pdf_or_xml(
            temp.path(),
            &Format::Pades(PdfOptions::default()),
            &fs::read(&saved[0]).unwrap(),
        );
        verify_pdf_or_xml(
            temp.path(),
            &Format::Pades(PdfOptions::default()),
            &fs::read(&saved[1]).unwrap(),
        );
        verify_pdf_or_xml(
            temp.path(),
            &Format::xades(XmlMode::Enveloped),
            &fs::read(&saved[2]).unwrap(),
        );
    }

    // Re-running into the same directory must reject before signing and leave no worker alive.
    let second = KeyStoreSelection::load(
        &worker(),
        &temp.path().join("identity.p12"),
        SecretString::from(PASSWORD),
        FileType::Pkcs12,
        Some(EC),
        &|| false,
    )
    .unwrap()
    .prepare_batch(
        vec![
            DocumentInput {
                name: "fresh.bin".into(),
                bytes: DOCUMENT.to_vec(),
                format: Format::cades(ContentMode::Attached),
                pdf_password: None,
            },
            DocumentInput {
                name: "notes.bin".into(),
                bytes: DOCUMENT.to_vec(),
                format: Format::cades(ContentMode::Attached),
                pdf_password: None,
            },
        ],
        SecretString::default(),
        Some(EC),
        &|| false,
    )
    .unwrap();
    assert!(matches!(
        second.sign_batch_and_save(&output_dir, &AtomicBool::new(false)),
        Err(Error::DestinationExists)
    ));
    assert!(!output_dir.join("fresh-signed.csig").exists());
    assert_eq!(children(), before);
}

#[test]
fn save_private_file_writes_privately_and_never_overwrites() {
    let temp = tempfile::tempdir().unwrap();
    let target = temp.path().join("saved.bin");
    save_private_file(&target, DOCUMENT, &AtomicBool::new(false)).unwrap();
    assert_eq!(fs::read(&target).unwrap(), DOCUMENT);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    // Existing file must never be overwritten.
    assert!(matches!(
        save_private_file(&target, b"replacement", &AtomicBool::new(false)),
        Err(Error::DestinationExists)
    ));
    assert_eq!(fs::read(&target).unwrap(), DOCUMENT);
    // Cancelled save must not create the destination.
    let cancelled = temp.path().join("cancelled.bin");
    assert!(matches!(
        save_private_file(&cancelled, DOCUMENT, &AtomicBool::new(true)),
        Err(Error::Cancelled)
    ));
    assert!(!cancelled.exists());
    // Symlink at destination must never be overwritten or followed.
    #[cfg(unix)]
    {
        let link = temp.path().join("link.bin");
        std::os::unix::fs::symlink(temp.path().join("missing-target.bin"), &link).unwrap();
        assert!(matches!(
            save_private_file(&link, DOCUMENT, &AtomicBool::new(false)),
            Err(Error::DestinationExists)
        ));
        assert!(!temp.path().join("missing-target.bin").exists());
    }
}

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn sign_and_save_for_browser_saves_privately_and_closes_worker_before_returning() {
    use base64::Engine;

    let temp = tempfile::tempdir().unwrap();
    let expected_cert = fixture(temp.path(), EC, false);
    let output = temp.path().join("browser-signed.csig");
    let before = children();

    let pending = prepare_pkcs12(
        ("document".into(), DOCUMENT.to_vec()),
        &temp.path().join("identity.p12"),
        SecretString::from(PASSWORD),
        EC,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    let response = pending
        .sign_and_save_for_browser_if_active(&output, &AtomicBool::new(false), &|| false)
        .unwrap()
        .into_wire();
    assert_eq!(
        children(),
        before,
        "worker cleanup must complete before returning or publishing"
    );
    let (cert_b64, sig_b64) = response.split_once('|').unwrap();
    let cert = base64::engine::general_purpose::URL_SAFE
        .decode(cert_b64)
        .unwrap();
    let sig = base64::engine::general_purpose::URL_SAFE
        .decode(sig_b64)
        .unwrap();
    assert_eq!(cert, expected_cert.to_der().unwrap());
    assert_eq!(fs::read(&output).unwrap(), sig);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    // Existing destination must fail before signing and leave no worker running.
    let pending = prepare_pkcs12(
        ("document".into(), DOCUMENT.to_vec()),
        &temp.path().join("identity.p12"),
        SecretString::from(PASSWORD),
        EC,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    assert!(matches!(
        pending.sign_and_save_for_browser_if_active(&output, &AtomicBool::new(false), &|| false),
        Err(Error::DestinationExists)
    ));
    assert_eq!(fs::read(&output).unwrap(), sig);
    assert_eq!(children(), before);

    // Expired browser reply must discard the signature and write nothing.
    let expired_output = temp.path().join("expired.csig");
    let pending = prepare_pkcs12(
        ("document".into(), DOCUMENT.to_vec()),
        &temp.path().join("identity.p12"),
        SecretString::from(PASSWORD),
        EC,
        Format::cades(ContentMode::Attached),
    )
    .unwrap();
    assert!(matches!(
        pending.sign_and_save_for_browser_if_active(
            &expired_output,
            &AtomicBool::new(false),
            &|| true,
        ),
        Err(Error::Cancelled)
    ));
    assert!(!expired_output.exists());
    assert_eq!(children(), before);
}
