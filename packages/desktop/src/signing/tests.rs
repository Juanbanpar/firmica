use super::keystore::{FileType, KeyStoreSelection};
use super::*;
use firmica_providers::{Credentials, Registry, Selection};
use secrecy::SecretString;
#[cfg(target_os = "linux")]
mod java;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod nss;
#[cfg(target_os = "linux")]
mod pkcs12_entries;
#[cfg(target_os = "linux")]
mod pkcs8;
use firmica_signing::format::ContentMode;
use firmica_signing::format::{Format, PdfOptions, XmlMode};

#[test]
#[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
fn pdf_and_xml_use_the_controlled_worker_and_cleanup_before_publication() {
    let pdf = include_bytes!("../../../../crates/pades/tests/fixtures/document.pdf");
    for algorithm in [RSA, EC] {
        let temp = tempfile::tempdir().unwrap();
        fixture(temp.path(), algorithm, false);
        for (format, document) in [
            (Format::Pades(PdfOptions::default()), pdf.as_slice()),
            (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
            (Format::Xades(XmlMode::Enveloping), DOCUMENT),
            (Format::Xades(XmlMode::Detached), DOCUMENT),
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
                .sign_for_browser(&AtomicBool::new(false))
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
                assert!(bytes.starts_with(pdf));
            } else {
                assert!(std::str::from_utf8(&bytes)
                    .unwrap()
                    .contains("<ds:SignatureValue>"));
            }
            #[cfg(target_os = "linux")]
            verify_pdf_or_xml(temp.path(), &format, &bytes);
        }
    }
}

fn verify_pdf_or_xml(directory: &Path, format: &Format, bytes: &[u8]) {
    let verifier = |name| {
        let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
        let path = std::env::var_os("FIRMICA_TEST_SIGNATURE_TOOLS").map_or_else(
            || PathBuf::from(&file),
            |dir| PathBuf::from(dir).join(&file),
        );
        Command::new(path)
    };
    if matches!(format, Format::Pades(_)) {
        fs::write(directory.join("signature.pdf"), bytes).unwrap();
        let output = verifier("pdfsig")
            .env("LC_ALL", "C")
            .env_remove("SOFTHSM2_CONF")
            .current_dir(directory)
            .args(["-nocert", "signature.pdf"])
            .output()
            .expect("Poppler pdfsig is required");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("Signature is Valid"),
            "{stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        );
    } else {
        fs::write(directory.join("signature.xml"), bytes).unwrap();
        let output = verifier("xmlsec1")
            .env_remove("SOFTHSM2_CONF")
            .current_dir(directory)
            .args([
                "--verify",
                "--crypto",
                "openssl",
                "--trusted-pem",
                "certificate.pem",
                "--enabled-reference-uris",
                "empty,same-doc",
                "--id-attr:Id",
                "http://uri.etsi.org/01903/v1.3.2#:SignedProperties",
                "--id-attr:Id",
                "http://www.w3.org/2000/09/xmldsig#:Object",
                "signature.xml",
            ])
            .output()
            .expect("XMLSec is required");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

use firmica_signing::SignatureAlgorithm::{EcdsaP256Sha256 as EC, RsaPkcs1v15Sha256 as RSA};
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkcs12::Pkcs12,
    pkey::PKey,
    rsa::Rsa,
    x509::{
        extension::{BasicConstraints, KeyUsage},
        X509Name, X509,
    },
};
use secrecy::ExposeSecret;
use std::{collections::BTreeSet, fs, process::Command};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::os::unix::fs::{symlink, MetadataExt};

const PASSWORD: &str = "synthetic test only";
const DOCUMENT: &[u8] = b"Frozen local document\x00\xff\r\n";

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
fn publication_is_private_and_never_overwrites_files_or_symlinks() {
    let temp = tempfile::tempdir().unwrap();
    let active = AtomicBool::new(false);
    let target = temp.path().join("result.csig");
    save_new(&target, DOCUMENT, &active).unwrap();
    assert_eq!(fs::read(&target).unwrap(), DOCUMENT);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    assert_eq!(target.metadata().unwrap().mode() & 0o777, 0o600);
    assert!(matches!(
        save_new(&target, b"replacement", &active),
        Err(Error::DestinationExists)
    ));
    assert_eq!(fs::read(&target).unwrap(), DOCUMENT);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    for (name, destination) in [
        ("link", target.clone()),
        ("dangling", temp.path().join("absent")),
    ] {
        let link = temp.path().join(name);
        symlink(&destination, &link).unwrap();
        assert!(matches!(
            save_new(&link, b"replacement", &active),
            Err(Error::DestinationExists)
        ));
        assert_eq!(fs::read_link(&link).unwrap(), destination);
    }
    let cancelled = temp.path().join("cancelled.csig");
    assert!(matches!(
        save_new(&cancelled, DOCUMENT, &AtomicBool::new(true)),
        Err(Error::Cancelled)
    ));
    assert!(!cancelled.exists());
    assert_eq!(
        fs::read_dir(temp.path()).unwrap().count(),
        if cfg!(windows) { 1 } else { 3 },
        "temporary outputs must be removed"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn inherited_acl_access_prevents_signature_publication() {
    let directory = tempfile::tempdir().unwrap();
    assert!(Command::new("/bin/chmod")
        .args(["+a", "everyone allow read,file_inherit,directory_inherit"])
        .arg(directory.path())
        .status()
        .unwrap()
        .success());
    let path = directory.path().join("signature.csig");
    assert!(matches!(
        save_new(&path, DOCUMENT, &AtomicBool::new(false)),
        Err(Error::Save)
    ));
    assert!(!path.exists());
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}

fn synthetic_identity(
    algorithm: SignatureAlgorithm,
    ca: bool,
) -> (PKey<openssl::pkey::Private>, X509) {
    let key = match algorithm {
        RSA => PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap(),
        EC => PKey::from_ec_key(
            EcKey::generate(&EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap()).unwrap(),
        )
        .unwrap(),
    };
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Firmica synthetic desktop")
        .unwrap();
    let name = name.build();
    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&Asn1Integer::from_bn(&BigNum::from_u32(23).unwrap()).unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&key).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(1).unwrap())
        .unwrap();
    builder
        .append_extension(
            KeyUsage::new()
                .critical()
                .digital_signature()
                .build()
                .unwrap(),
        )
        .unwrap();
    let mut constraints = BasicConstraints::new();
    constraints.critical();
    if ca {
        constraints.ca();
    }
    builder
        .append_extension(constraints.build().unwrap())
        .unwrap();
    builder.sign(&key, MessageDigest::sha256()).unwrap();
    (key, builder.build())
}

fn fixture(directory: &Path, algorithm: SignatureAlgorithm, ca: bool) -> X509 {
    let (key, certificate) = synthetic_identity(algorithm, ca);
    let container = Pkcs12::builder()
        .pkey(&key)
        .cert(&certificate)
        .build2(PASSWORD)
        .unwrap()
        .to_der()
        .unwrap();
    fs::write(directory.join("identity.p12"), container).unwrap();
    fs::write(directory.join("document.bin"), DOCUMENT).unwrap();
    fs::write(
        directory.join("certificate.pem"),
        certificate.to_pem().unwrap(),
    )
    .unwrap();
    certificate
}

fn worker() -> PathBuf {
    PathBuf::from(
        std::env::var_os("FIRMICA_TEST_WORKER").expect("set an absolute FIRMICA_TEST_WORKER path"),
    )
}
fn open(
    directory: &Path,
    algorithm: SignatureAlgorithm,
    mode: ContentMode,
) -> Result<Prepared, Error> {
    prepare_pkcs12(
        read_document(&directory.join("document.bin"))?,
        &directory.join("identity.p12"),
        SecretString::from(PASSWORD),
        algorithm,
        mode,
    )
}
fn prepare_pkcs12(
    document: (String, Vec<u8>),
    container: &Path,
    password: SecretString,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
) -> Result<Prepared, Error> {
    let store = KeyStoreSelection::load_from(
        &worker(),
        container,
        password,
        FileType::Pkcs12,
        Some(algorithm),
        &|| false,
    )?;
    store.prepare(
        document,
        SecretString::default(),
        format.into(),
        Some(algorithm),
        &|| false,
    )
}

#[cfg(target_os = "linux")]
fn children() -> BTreeSet<u32> {
    fs::read_dir("/proc/self/task")
        .unwrap()
        .flat_map(|task| {
            fs::read_to_string(task.unwrap().path().join("children"))
                .unwrap_or_default()
                .split_whitespace()
                .map(|pid| pid.parse().unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

#[cfg(target_os = "macos")]
fn children() -> BTreeSet<u32> {
    let output = Command::new("ps")
        .args(["-axo", "pid=,ppid=,comm="])
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let pid = fields.next()?.parse().ok()?;
            let parent: u32 = fields.next()?.parse().ok()?;
            (parent == std::process::id() && line.ends_with("/firmica-key-worker")).then_some(pid)
        })
        .collect()
}

#[cfg(windows)]
fn children() -> BTreeSet<u32> {
    let query = format!(
        "Get-CimInstance Win32_Process -Filter \"ParentProcessId = {} AND Name = 'firmica-key-worker.exe'\" | Select-Object -ExpandProperty ProcessId",
        std::process::id()
    );
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &query])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .map(|pid| pid.parse().unwrap())
        .collect()
}

#[test]
fn worker_discovery_is_beside_the_application_and_rejects_nonfiles() {
    let temp = tempfile::tempdir().unwrap();
    let application = temp.path().join(if cfg!(windows) {
        "firmica.exe"
    } else {
        "firmica"
    });
    fs::write(&application, b"synthetic application").unwrap();
    let worker = temp.path().join(if cfg!(windows) {
        "firmica-key-worker.exe"
    } else {
        "firmica-key-worker"
    });
    assert!(matches!(
        worker_beside(&application),
        Err(Error::MissingWorker)
    ));
    fs::create_dir(&worker).unwrap();
    assert!(matches!(
        worker_beside(&application),
        Err(Error::MissingWorker)
    ));
    fs::remove_dir(&worker).unwrap();
    fs::write(&worker, b"synthetic worker").unwrap();
    assert_eq!(worker_beside(&application).unwrap(), worker);
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            worker_beside(&application),
            Err(Error::MissingWorker)
        ));
        fs::remove_file(&worker).unwrap();
        symlink(&application, &worker).unwrap();
        assert!(matches!(
            worker_beside(&application),
            Err(Error::MissingWorker)
        ));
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
        let session = registry
            .open(Selection::Candidate(candidate), Credentials::None)
            .unwrap();
        let prepared = Prepared::prepare(
            "document".into(),
            DOCUMENT.to_vec(),
            session,
            EC,
            ContentMode::Attached,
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

#[cfg(windows)]
mod windows_store;

#[cfg(target_os = "macos")]
mod macos_keychain;
#[cfg(any(windows, target_os = "macos"))]
mod native_store;
#[cfg(target_os = "linux")]
mod pkcs11;
