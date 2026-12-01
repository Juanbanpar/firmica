//! Blocking local workflow. All calls that read files, import, sign or close a key
//! run outside the UI loop. Browser data must first pass operation-specific decoding.

use firmica_core::signing::{ApprovalError, SigningReview};
use firmica_protocol::signing::SignResponse;
use firmica_providers::SigningSession;
use firmica_signing::format::Format;
use firmica_signing::limits::MAX_CONTENT_BYTES;
use firmica_signing::{SignatureAlgorithm, SigningKey};
use secrecy::{ExposeSecretMut, SecretBox};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs::File;

pub mod keystore;
pub mod native;
pub mod pkcs8;

#[derive(Debug)]
pub enum Error {
    ReadInput,
    InputTooLarge,
    MissingWorker,
    Module(crate::module_config::Error),
    Provider(firmica_providers::Error),
    Approval(ApprovalError),
    Save,
    DestinationExists,
    Cancelled,
    AuthorizationTimedOut,
    Task,
    Response,
}

impl From<firmica_providers::Error> for Error {
    fn from(error: firmica_providers::Error) -> Self {
        use firmica_providers::{Error as ProviderError, WorkerError};
        match error {
            ProviderError::Cancelled | ProviderError::Worker(WorkerError::Cancelled) => {
                Self::Cancelled
            }
            error => Self::Provider(error),
        }
    }
}

/// Resolve only beside the running application, including extracted packages.
/// A trusted installation must protect both executables from modification.
pub fn packaged_worker() -> Result<PathBuf, Error> {
    let application = std::env::current_exe().map_err(|_| Error::MissingWorker)?;
    worker_beside(&application)
}

fn worker_beside(application: &Path) -> Result<PathBuf, Error> {
    let path = application
        .parent()
        .ok_or(Error::MissingWorker)?
        .join(if cfg!(windows) {
            "firmica-key-worker.exe"
        } else {
            "firmica-key-worker"
        });
    let metadata = path.symlink_metadata().map_err(|_| Error::MissingWorker)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(Error::MissingWorker);
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o022 != 0
            || metadata.uid()
                != application
                    .metadata()
                    .map_err(|_| Error::MissingWorker)?
                    .uid()
        {
            return Err(Error::MissingWorker);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::MissingWorker);
        }
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&path)
            .map_err(|_| Error::MissingWorker)?;
        crate::private_fs::ensure_no_acl(&file).map_err(|_| Error::MissingWorker)?;
    }
    Ok(path)
}

/// Opaque, single-use signing session and frozen review. No Clone/Debug implementation.
pub struct Prepared {
    session: Option<SigningSession>,
    review: Option<SigningReview>,
    native_source: Option<native::NativeSource>,
}

impl Prepared {
    fn prepare(
        name: String,
        document: Vec<u8>,
        session: SigningSession,
        algorithm: SignatureAlgorithm,
        format: impl Into<Format>,
    ) -> Result<Self, Error> {
        match SigningReview::prepare(
            name,
            document,
            session.identity(),
            session.capabilities(),
            algorithm,
            format,
        ) {
            Ok(review) => Ok(Self {
                session: Some(session),
                review: Some(review),
                native_source: None,
            }),
            Err(error) => {
                session.close().map_err(Error::Provider)?;
                Err(Error::Approval(error))
            }
        }
    }

    pub fn review(&self) -> &SigningReview {
        self.review.as_ref().expect("live review")
    }

    /// Explicit cancellation confirms cleanup without calling the private key.
    pub fn cancel(mut self) -> Result<(), Error> {
        self.review.take();
        self.session
            .take()
            .expect("live session")
            .close()
            .map_err(Error::Provider)
    }

    /// Called only after explicit UI approval and destination selection. Cleanup
    /// failure takes precedence over signing failure; no output is published then.
    pub fn sign_and_save(self, path: &Path, cancelled: &AtomicBool) -> Result<(), Error> {
        let destination = match path.try_exists() {
            Ok(true) => Err(Error::DestinationExists),
            Err(_) => Err(Error::Save),
            Ok(false) => Ok(()),
        };
        if let Err(error) = destination {
            self.cancel()?;
            return Err(error);
        }
        let (_, signature) = self.sign_bytes(&|| cancelled.load(Ordering::Acquire))?;
        save_new(path, &signature, cancelled)
    }

    /// Releases a bounded protocol response only after signing and confirmed
    /// provider cleanup. The caller must deliver it only to the original live reply.
    #[cfg(test)]
    pub fn sign_for_browser(self, cancelled: &AtomicBool) -> Result<SignResponse, Error> {
        self.sign_for_browser_if_active(&|| cancelled.load(Ordering::Acquire))
    }

    pub fn sign_for_browser_if_active(
        self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SignResponse, Error> {
        let (certificate, signature) = self.sign_bytes(cancelled)?;
        SignResponse::new(&certificate, &signature).map_err(|_| Error::Response)
    }

    fn sign_bytes(mut self, cancelled: &dyn Fn() -> bool) -> Result<(Vec<u8>, Vec<u8>), Error> {
        let native_deadline = self
            .native_source
            .filter(|source| *source != native::NativeSource::Pkcs11)
            .map(|_| std::time::Instant::now() + std::time::Duration::from_secs(120));
        let expired = || native_deadline.is_some_and(|end| std::time::Instant::now() >= end);
        let inactive = || cancelled() || expired();
        let mut session = self.session.take().expect("live session");
        let certificate = session.identity().certificate_der.clone();
        let result = if cancelled() {
            Err(Error::Cancelled)
        } else {
            self.review
                .take()
                .expect("live review")
                .approve()
                .sign(&mut session.cancellable_with(inactive))
                .map_err(Error::Approval)
        };
        session.close_if_active(&inactive)?;
        if cancelled() {
            return Err(Error::Cancelled);
        }
        if expired() {
            return Err(Error::AuthorizationTimedOut);
        }
        Ok((certificate, result?))
    }
}

impl Drop for Prepared {
    fn drop(&mut self) {
        if let Some(session) = self.session.take() {
            // Unmounting a component or abandoning an async task must not perform
            // blocking provider I/O on the UI loop. No signature is published here.
            let _ = std::thread::Builder::new().spawn(move || {
                let _ = session.close();
            });
        }
    }
}

pub(crate) fn read_document(path: &Path) -> Result<(String, Vec<u8>), Error> {
    let mut content = read_bounded(path, MAX_CONTENT_BYTES)?;
    let name = path
        .file_name()
        .ok_or(Error::ReadInput)?
        .to_string_lossy()
        .into_owned();
    Ok((name, std::mem::take(content.expose_secret_mut())))
}

pub(crate) fn read_bounded(path: &Path, limit: usize) -> Result<SecretBox<Vec<u8>>, Error> {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use rustix::fs::{open, Mode, OFlags};
    // O_NONBLOCK lets us reject pipes/devices after open without hanging on a FIFO.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    #[cfg(target_os = "macos")]
    let flags = flags | OFlags::NOFOLLOW;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut file = File::from(open(path, flags, Mode::empty()).map_err(|_| Error::ReadInput)?);
    #[cfg(windows)]
    let mut file = {
        use std::os::windows::fs::OpenOptionsExt;
        use std::path::{Component, Prefix};
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        // Exclude device and named-pipe namespaces before opening: they are not
        // documents and opening a pipe can block before metadata is available.
        let Some(Component::Prefix(prefix)) = path.components().next() else {
            return Err(Error::ReadInput);
        };
        let disk_path = match prefix.kind() {
            Prefix::Disk(_) | Prefix::VerbatimDisk(_) => path.is_absolute(),
            Prefix::UNC(_, share) | Prefix::VerbatimUNC(_, share) => {
                !share.to_string_lossy().eq_ignore_ascii_case("pipe$")
                    && !share.to_string_lossy().eq_ignore_ascii_case("pipe")
            }
            _ => false,
        };
        if !disk_path {
            return Err(Error::ReadInput);
        }
        // Open the entry itself so a file reparse point cannot redirect the read.
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| Error::ReadInput)?
    };
    let metadata = file.metadata().map_err(|_| Error::ReadInput)?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(Error::ReadInput);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Error::ReadInput);
        }
    }
    if metadata.len() > limit as u64 {
        return Err(Error::InputTooLarge);
    }
    // Allocate before reading to avoid reallocations copying encrypted key material.
    let mut bytes = SecretBox::new(Box::new(vec![0; limit + 1]));
    let mut length = 0;
    loop {
        match file.read(&mut bytes.expose_secret_mut()[length..]) {
            Ok(0) => break,
            Ok(read) => length += read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::ReadInput),
        }
        if length > limit {
            return Err(Error::InputTooLarge);
        }
    }
    bytes.expose_secret_mut().truncate(length);
    Ok(bytes)
}

fn save_new(path: &Path, signature: &[u8], cancelled: &AtomicBool) -> Result<(), Error> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|_| Error::Save)?;
    #[cfg(target_os = "macos")]
    crate::private_fs::ensure_no_acl(temporary.as_file()).map_err(|_| Error::Save)?;
    temporary.write_all(signature).map_err(|_| Error::Save)?;
    temporary.as_file().sync_all().map_err(|_| Error::Save)?;
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    // No replacement of files or symlinks. Unix uses mode 0600; Windows
    // inherits the destination directory ACL, so use a trusted directory.
    temporary.persist_noclobber(path).map_err(|error| {
        if error.error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::DestinationExists
        } else {
            Error::Save
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::keystore::{FileType, KeyStoreSelection};
    use super::*;
    use firmica_providers::{Credentials, Registry, Selection};
    use firmica_signing::format::ContentMode;
    use firmica_signing::format::{Format, PdfOptions, XmlMode};
    use secrecy::SecretString;

    #[test]
    #[ignore = "requires FIRMICA_TEST_WORKER; run serially against the built companion"]
    fn pdf_and_xml_use_the_controlled_worker_and_cleanup_before_publication() {
        for algorithm in [RSA, EC] {
            let temp = tempfile::tempdir().unwrap();
            fixture(temp.path(), algorithm, false);
            for (format, document) in [
                (Format::Pades(PdfOptions::default()), PDF),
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
                    assert!(bytes.starts_with(PDF));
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

    const PDF: &[u8] = include_bytes!("../../../tests/fixtures/documents/document.pdf");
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
            std::env::var_os("FIRMICA_TEST_WORKER")
                .expect("set an absolute FIRMICA_TEST_WORKER path"),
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
                (parent == std::process::id() && line.ends_with("/firmica-key-worker"))
                    .then_some(pid)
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
        for (browser, fail_cleanup) in [(false, true), (true, true), (false, false), (true, false)]
        {
            let signed = Arc::new(AtomicBool::new(false));
            let container =
                read_bounded(&temp.path().join("identity.p12"), MAX_PKCS12_BYTES).unwrap();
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
    mod windows_store {
        use super::*;
        use crate::signing::native::NativeSource;
        use base64::{engine::general_purpose::STANDARD, Engine};

        const STORE: NativeSource = NativeSource::WindowsPersonal;

        #[test]
        #[ignore = "creates and removes synthetic keys and certificates in the Windows Current User MY store"]
        fn windows_selection_reviews_and_saves_with_native_keys() {
            for (algorithm, legacy) in [(RSA, false), (EC, false), (RSA, true)] {
                let (mut fixture, der) = CertificateFixture::new(algorithm, legacy);
                let profile = match (algorithm, legacy) {
                    (RSA, true) => "capi-rsa",
                    (RSA, false) => "cng-rsa",
                    (EC, _) => "cng-p256",
                };
                let discovery =
                    crate::signing::native::discover_if_active(STORE, &|| false).unwrap();
                let candidate = discovery
                    .certificates
                    .into_iter()
                    .find(|candidate| candidate.identity().certificate_der == der)
                    .unwrap();
                assert_eq!(
                    discovery.locations[candidate.reference().provider()].source,
                    NativeSource::CurrentUser
                );
                let source = if algorithm == RSA && !legacy {
                    NativeSource::MozillaWithOs
                } else {
                    STORE
                };
                super::native_store::exercise(source, algorithm, profile, &der, || {
                    fixture.remove()
                });
            }
        }

        struct CertificateFixture {
            subject: String,
            active: bool,
        }

        impl CertificateFixture {
            fn new(algorithm: SignatureAlgorithm, legacy: bool) -> (Self, Vec<u8>) {
                let mut random = [0; 16];
                openssl::rand::rand_bytes(&mut random).unwrap();
                let fixture = Self {
                    subject: format!("CN=FirmicaDesktopTest-{:032x}", u128::from_ne_bytes(random)),
                    active: true,
                };
                let output = fixture
                    .powershell(
                        r#"
        $ErrorActionPreference = 'Stop'
        $params = @{
            Subject = $env:FIRMICA_TEST_SUBJECT
            CertStoreLocation = 'Cert:\CurrentUser\My'
            Type = 'Custom'
            Provider = $env:FIRMICA_TEST_PROVIDER
            KeyExportPolicy = 'NonExportable'
            KeyUsage = 'DigitalSignature'
            KeyAlgorithm = $env:FIRMICA_TEST_ALGORITHM
            HashAlgorithm = 'SHA256'
            NotBefore = (Get-Date).AddMinutes(-2)
        }
        if ($env:FIRMICA_TEST_ALGORITHM -eq 'RSA') {
            $params.KeyLength = 2048
        } else {
            $params.CurveExport = 'CurveName'
        }
        if ($env:FIRMICA_TEST_LEGACY -eq 'true') { $params.KeySpec = 'Signature' }
        $cert = New-SelfSignedCertificate @params
        [Console]::WriteLine([Convert]::ToBase64String($cert.RawData))
        "#,
                    )
                    .env(
                        "FIRMICA_TEST_ALGORITHM",
                        if algorithm == RSA {
                            "RSA"
                        } else {
                            "ECDSA_nistP256"
                        },
                    )
                    .env("FIRMICA_TEST_LEGACY", if legacy { "true" } else { "false" })
                    .env(
                        "FIRMICA_TEST_PROVIDER",
                        if legacy {
                            "Microsoft Enhanced RSA and AES Cryptographic Provider"
                        } else {
                            "Microsoft Software Key Storage Provider"
                        },
                    )
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let der = STANDARD
                    .decode(std::str::from_utf8(&output.stdout).unwrap().trim())
                    .unwrap();
                (fixture, der)
            }

            fn powershell(&self, script: &str) -> Command {
                let mut command = Command::new("powershell.exe");
                command.args([
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    script,
                ]);
                command.env("FIRMICA_TEST_SUBJECT", &self.subject);
                command
            }

            fn clean(&self) -> std::io::Result<std::process::Output> {
                self.powershell(
                    r#"
        $ErrorActionPreference = 'Stop'
        Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq $env:FIRMICA_TEST_SUBJECT } |
            ForEach-Object { Remove-Item -Path $_.PSPath -DeleteKey -Confirm:$false }
        "#,
                )
                .output()
            }

            fn remove(&mut self) {
                let output = self.clean().unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                self.active = false;
            }
        }

        impl Drop for CertificateFixture {
            fn drop(&mut self) {
                if self.active {
                    let _ = self.clean();
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    mod macos_keychain {
        use super::*;
        use crate::signing::native::NativeSource;
        use core_foundation::{
            array::{CFArray, CFArrayRef},
            base::TCFType,
        };
        use security_framework::{
            import_export::Pkcs12ImportOptions,
            os::macos::keychain::{CreateOptions, SecKeychain, SecPreferencesDomain},
        };
        use security_framework_sys::base::SecKeychainRef;
        use std::ptr;

        extern "C" {
            fn SecKeychainCopyDomainSearchList(
                domain: SecPreferencesDomain,
                search_list: *mut CFArrayRef,
            ) -> i32;
            fn SecKeychainSetDomainSearchList(
                domain: SecPreferencesDomain,
                search_list: CFArrayRef,
            ) -> i32;
            fn SecKeychainDelete(keychain: SecKeychainRef) -> i32;
        }

        #[test]
        #[ignore = "adds and removes a disposable Keychain from the test account's search list"]
        fn keychain_selection_reviews_and_saves_with_native_keys() {
            // Never display dialogs on a hosted runner. The app does not use this
            // process-global switch.
            let _interaction = SecKeychain::user_interaction_allowed()
                .unwrap()
                .then(|| SecKeychain::disable_user_interaction().unwrap());
            for (algorithm, profile) in [(RSA, "rsa"), (EC, "p256")] {
                let (mut fixture, der) = KeychainFixture::new(algorithm);
                let source = if algorithm == RSA {
                    NativeSource::MozillaWithOs
                } else {
                    NativeSource::Keychain
                };
                super::native_store::exercise(source, algorithm, profile, &der, || {
                    fixture.remove()
                });
            }
        }

        struct KeychainFixture {
            keychain: Option<SecKeychain>,
            _dir: tempfile::TempDir,
        }

        impl KeychainFixture {
            fn new(algorithm: SignatureAlgorithm) -> (Self, Vec<u8>) {
                let dir = tempfile::tempdir().unwrap();
                let keychain = CreateOptions::new()
                    .password(PASSWORD)
                    .create(dir.path().join("firmica-desktop.keychain"))
                    .unwrap();
                let fixture = Self {
                    keychain: Some(keychain),
                    _dir: dir,
                };
                let keychain = fixture.keychain.as_ref().unwrap();
                let (key, certificate) = synthetic_identity(algorithm, false);
                let container = Pkcs12::builder()
                    .pkey(&key)
                    .cert(&certificate)
                    .key_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
                    .cert_algorithm(Nid::PBE_WITHSHA1AND3_KEY_TRIPLEDES_CBC)
                    .mac_md(MessageDigest::sha1())
                    .build2(PASSWORD)
                    .unwrap()
                    .to_der()
                    .unwrap();
                let imported = Pkcs12ImportOptions::new()
                    .passphrase(PASSWORD)
                    .keychain(keychain.clone())
                    .import(&container)
                    .unwrap();
                assert_eq!(imported.len(), 1);

                let mut raw_list = ptr::null();
                // SAFETY: the output is writable and a successful call returns an owned array of keychains.
                assert_eq!(
                    unsafe {
                        SecKeychainCopyDomainSearchList(SecPreferencesDomain::User, &mut raw_list)
                    },
                    0
                );
                assert!(!raw_list.is_null());
                let original = unsafe { CFArray::<SecKeychain>::wrap_under_create_rule(raw_list) };
                let mut list: Vec<SecKeychain> = original
                    .iter()
                    .map(|keychain| (*keychain).clone())
                    .collect();
                list.push(keychain.clone());
                let list = CFArray::from_CFTypes(&list);
                // SAFETY: this array keeps the existing search entries and adds only our disposable keychain.
                assert_eq!(
                    unsafe {
                        SecKeychainSetDomainSearchList(
                            SecPreferencesDomain::User,
                            list.as_concrete_TypeRef(),
                        )
                    },
                    0
                );
                (fixture, certificate.to_der().unwrap())
            }

            fn remove(&mut self) {
                assert_eq!(self.delete(), 0, "temporary Keychain cleanup failed");
            }

            fn delete(&mut self) -> i32 {
                let Some(keychain) = &self.keychain else {
                    return 0;
                };
                // SAFETY: the handle belongs to this fixture. Deletion also removes this keychain
                // from the search list without resetting other entries.
                let status = unsafe { SecKeychainDelete(keychain.as_concrete_TypeRef()) };
                if status == 0 {
                    self.keychain.take();
                }
                status
            }
        }

        impl Drop for KeychainFixture {
            fn drop(&mut self) {
                self.delete();
            }
        }
    }
    #[cfg(any(windows, target_os = "macos"))]
    mod native_store {
        use super::*;
        use crate::signing::native::{discover_if_active, NativeSource};
        use openssl::cms::{CMSOptions, CmsContentInfo};

        pub(super) fn exercise(
            source: NativeSource,
            algorithm: SignatureAlgorithm,
            profile: &str,
            der: &[u8],
            remove: impl FnOnce(),
        ) {
            let discovery = discover_if_active(source, &|| false).unwrap();
            let candidate = discovery
                .certificates
                .into_iter()
                .find(|candidate| candidate.identity().certificate_der == der)
                .expect("synthetic certificate must be listed by its exact DER");
            assert_eq!(candidate.capabilities()[0].algorithm, algorithm);

            let evidence = std::env::var_os("FIRMICA_TEST_NATIVE_SIGNATURES")
                .filter(|path| !path.is_empty())
                .map(|path| {
                    let path = PathBuf::from(path).join(profile);
                    fs::create_dir_all(&path).unwrap();
                    let certificate = X509::from_der(der).unwrap().to_pem().unwrap();
                    fs::write(path.join("certificate.pem"), certificate).unwrap();
                    path
                });

            let directory = tempfile::tempdir().unwrap();
            let input = directory.path().join("document");
            let cancelled = AtomicBool::new(false);
            for (format, document) in [
                (Format::Cades(ContentMode::Attached), DOCUMENT),
                (Format::Pades(PdfOptions::default()), PDF),
                (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
            ] {
                fs::write(&input, document).unwrap();
                let pending = Prepared::open_native(
                    &input,
                    source,
                    &candidate,
                    firmica_providers::Credentials::None,
                    format.clone(),
                )
                .unwrap();
                assert_eq!(
                    pending.native_source(),
                    Some(discovery.locations[candidate.reference().provider()].source)
                );
                assert_eq!(
                    pending.review().certificate().fingerprint(),
                    candidate.fingerprint()
                );
                assert_eq!(pending.review().algorithm(), algorithm);
                assert_eq!(pending.review().format(), &format);
                fs::write(&input, b"changed after review").unwrap();

                let target = directory
                    .path()
                    .join(format!("signature.{}", format.extension()));
                pending.sign_and_save(&target, &cancelled).unwrap();
                let bytes = fs::read(&target).unwrap();
                if let Some(path) = &evidence {
                    fs::write(path.join(target.file_name().unwrap()), &bytes).unwrap();
                }
                match format {
                    Format::Cades(_) => {
                        let mut signature = CmsContentInfo::from_der(&bytes).unwrap();
                        let mut content = Vec::new();
                        signature
                            .verify(
                                None,
                                None,
                                None,
                                Some(&mut content),
                                CMSOptions::NO_SIGNER_CERT_VERIFY,
                            )
                            .unwrap();
                        assert_eq!(content, DOCUMENT);
                    }
                    Format::Pades(_) => assert!(bytes.starts_with(PDF) && bytes.len() > PDF.len()),
                    Format::Xades(_) => assert!(String::from_utf8(bytes)
                        .unwrap()
                        .contains("<ds:SignatureValue>")),
                }
            }

            let cancelled_output = directory.path().join("cancelled.csig");
            let format = Format::Cades(ContentMode::Attached);
            assert!(matches!(
                Prepared::open_native(
                    &input,
                    source,
                    &candidate,
                    firmica_providers::Credentials::None,
                    format.clone()
                )
                .unwrap()
                .sign_and_save(&cancelled_output, &AtomicBool::new(true)),
                Err(Error::Cancelled)
            ));
            assert!(!cancelled_output.exists());
            let pending = Prepared::open_native(
                &input,
                source,
                &candidate,
                firmica_providers::Credentials::None,
                format.clone(),
            )
            .unwrap();
            remove();
            let stale_output = directory.path().join("stale.csig");
            assert!(pending.sign_and_save(&stale_output, &cancelled).is_err());
            assert!(!stale_output.exists());
            assert!(matches!(
                Prepared::open_native(
                    &input,
                    source,
                    &candidate,
                    firmica_providers::Credentials::None,
                    format
                ),
                Err(Error::Provider(firmica_providers::Error::StaleIdentity))
            ));
        }
    }
    #[cfg(target_os = "linux")]
    mod pkcs11 {
        use super::*;
        use crate::signing::native::{register, NativeSource};
        use firmica_providers::{
            pkcs11::Pkcs11Provider, CertificateCandidate, Error as ProviderError, Selection,
            WorkerError,
        };
        use firmica_signing::SigningInput;
        use openssl::{
            asn1::{Asn1Object, Asn1OctetString},
            cms::{CMSOptions, CmsContentInfo},
            pkey::{Private, Public},
            x509::X509Extension,
        };
        use pkcs11_client::{
            object_reference, Attribute, AttributeInfo, AttributeType, Authentication,
            CertificateDocument, KeyKind, ManagementSession, NamedCurve, Pin, Provider,
            PublicKeyRef, SecretText, SessionMode,
        };

        const PIN: &str = "synthetic-user-1234";
        const TOKEN: &str = "pkcs11:token=firmica-signing";
        const DNI_SIGNING: u8 = 1;
        const DNI_AUTHENTICATION: u8 = 6;

        #[test]
        #[ignore = "requires SoftHSM module, softhsm2-util, Poppler and XMLSec on Linux"]
        fn pkcs11_review_sign_and_save_with_nonexportable_keys() {
            let Some(module) = std::env::var_os("FIRMICA_TEST_PKCS11_MODULE").map(PathBuf::from)
            else {
                eprintln!("Set FIRMICA_TEST_PKCS11_MODULE to exercise the SoftHSM desktop test");
                return;
            };
            let temp = tempfile::tempdir().unwrap();
            let store = Store::new(temp.path(), module);
            let issuer = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
            let root = certificate(&issuer, &issuer, 10);
            fs::write(temp.path().join("certificate.pem"), root.to_pem().unwrap()).unwrap();
            store.provision(&issuer);

            let (registry, source) = store.registry();
            let candidates = registry.discover(&source).unwrap();
            let input = temp.path().join("document");
            let no_output = temp.path().join("must-not-exist");
            let cancelled = AtomicBool::new(false);
            let format = Format::Cades(ContentMode::Attached);
            for (id, algorithm, context) in [(1, RSA, Some(PIN)), (2, EC, None)] {
                let candidate = find(&candidates, id);
                assert!(candidate.capabilities().is_empty());
                for (index, (format, document)) in [
                    (format.clone(), DOCUMENT),
                    (Format::Cades(ContentMode::Detached), DOCUMENT),
                    (Format::Pades(PdfOptions::default()), PDF),
                    (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
                ]
                .into_iter()
                .enumerate()
                {
                    fs::write(&input, document).unwrap();
                    let before = children();
                    let pending = store
                        .open(&input, candidate, PIN, context, format.clone())
                        .unwrap();
                    assert_eq!(pending.native_source(), Some(NativeSource::Pkcs11));
                    assert_eq!(
                        pending.review().certificate().fingerprint(),
                        candidate.fingerprint()
                    );
                    assert_eq!(pending.review().algorithm(), algorithm);
                    assert_eq!(*pending.review().format(), format);
                    fs::write(&input, b"changed after review").unwrap();
                    let target = temp
                        .path()
                        .join(format!("signature-{id}-{index}.{}", format.extension()));
                    pending
                        .sign_and_save(&target, &cancelled)
                        .unwrap_or_else(|error| panic!("{algorithm:?} {format:?}: {error:?}"));
                    assert_eq!(children(), before);
                    let bytes = fs::read(target).unwrap();
                    if let Format::Cades(mode) = format {
                        let detached = (mode == ContentMode::Detached).then_some(DOCUMENT);
                        let mut cms = CmsContentInfo::from_der(&bytes).unwrap();
                        let mut verified = Vec::new();
                        cms.verify(
                            None,
                            None,
                            detached,
                            Some(&mut verified),
                            CMSOptions::NO_SIGNER_CERT_VERIFY,
                        )
                        .unwrap();
                        assert_eq!(verified, DOCUMENT);
                    } else {
                        verify_pdf_or_xml(temp.path(), &format, &bytes);
                    }
                }
            }

            let rsa = find(&candidates, 1);
            let raw_rsa = find(&candidates, 5);
            let ec = find(&candidates, 2);
            let authentication_only = find(&candidates, DNI_AUTHENTICATION);
            let before = children();
            assert!(matches!(
                store.open(&input, authentication_only, PIN, None, format.clone()),
                Err(Error::Approval(ApprovalError::CertificateRestricted(restrictions)))
                    if restrictions == [firmica_validation::Restriction::KeyUsage]
            ));
            assert_eq!(children(), before);
            assert!(matches!(
                store.open(&input, rsa, "wrong", None, format.clone()),
                Err(Error::Provider(ProviderError::Worker(
                    WorkerError::TokenAuthentication
                )))
            ));
            assert!(matches!(
                store.open(&input, rsa, PIN, None, format.clone()),
                Err(Error::Provider(ProviderError::Worker(
                    WorkerError::TokenAuthentication
                )))
            ));
            let before = children();
            let wrong_context = || {
                store
                    .open(&input, rsa, PIN, Some("wrong"), format.clone())
                    .unwrap()
            };
            wrong_context().cancel().unwrap();
            assert_eq!(children(), before);
            assert!(wrong_context()
                .sign_and_save(&no_output, &cancelled)
                .is_err());
            assert_eq!(children(), before);

            for id in [3, 4] {
                let result = store.open(&input, find(&candidates, id), PIN, None, format.clone());
                if id == 3 {
                    assert!(matches!(
                        result,
                        Err(Error::Provider(ProviderError::StaleIdentity))
                    ));
                } else {
                    assert!(result
                        .unwrap()
                        .sign_and_save(&no_output, &cancelled)
                        .is_err());
                }
            }
            assert!(!no_output.exists());

            let before = children();
            let pending = store
                .open(&input, rsa, PIN, Some(PIN), format.clone())
                .unwrap();
            let pid = *children().difference(&before).next().unwrap();
            rustix::process::kill_process(
                rustix::process::Pid::from_raw(pid as i32).unwrap(),
                rustix::process::Signal::KILL,
            )
            .unwrap();
            assert!(pending.sign_and_save(&no_output, &cancelled).is_err());
            assert!(!no_output.exists());
            assert_eq!(children(), before);

            // SoftHSM 2.6 includes the leading '-' in the first exclusion name.
            store.configure("slots.mechanisms = CKM_RSA_PKCS\n");
            assert!(matches!(
                store.open(&input, rsa, PIN, Some(PIN), format.clone()),
                Err(Error::Provider(ProviderError::NotSigningIdentity))
            ));
            let (mut registry, _) = store.registry();
            let mut key = registry
                .open(
                    Selection::Candidate(raw_rsa),
                    Credentials::Token {
                        user: PIN.into(),
                        context: None,
                    },
                )
                .unwrap();
            let digest = openssl::sha::sha256(DOCUMENT);
            let signature = key.sign(RSA, SigningInput::Sha256Digest(&digest)).unwrap();
            key.close().unwrap();
            let leaf = X509::from_der(&raw_rsa.identity().certificate_der).unwrap();
            let public = leaf.public_key().unwrap();
            let mut verifier =
                openssl::sign::Verifier::new(MessageDigest::sha256(), &public).unwrap();
            assert!(verifier.verify_oneshot(&signature.value, DOCUMENT).unwrap());

            assert!(matches!(
                store.open(&input, ec, PIN, None, format.clone()),
                Err(Error::Provider(ProviderError::NotSigningIdentity))
            ));
            store.configure("");
            let pending = store
                .open(&input, rsa, PIN, Some(PIN), format.clone())
                .unwrap();
            store.with_session(|session| {
                let locator = std::str::from_utf8(rsa.reference().key())
                    .unwrap()
                    .parse()
                    .unwrap();
                session.delete(&object_reference(locator).unwrap()).unwrap();
            });
            assert!(pending.sign_and_save(&no_output, &cancelled).is_err());
            assert!(!no_output.exists());
            assert!(matches!(
                store.open(&input, rsa, PIN, Some(PIN), format.clone()),
                Err(Error::Provider(ProviderError::StaleIdentity))
            ));
            let removed = Command::new("softhsm2-util")
                .args(["--delete-token", "--token", "firmica-signing"])
                .output()
                .unwrap();
            assert!(removed.status.success());
            assert!(matches!(
                store.open(&input, ec, PIN, None, format),
                Err(Error::Provider(ProviderError::StaleIdentity))
            ));
        }

        fn find(candidates: &[CertificateCandidate], id: u8) -> &CertificateCandidate {
            let id = format!("id=%{id:02X};");
            candidates
                .iter()
                .find(|candidate| {
                    std::str::from_utf8(candidate.reference().key())
                        .unwrap()
                        .contains(&id)
                })
                .unwrap()
        }

        struct Store {
            module: PathBuf,
            config: PathBuf,
            tokens: PathBuf,
        }

        impl Store {
            fn new(directory: &Path, module: PathBuf) -> Self {
                let store = Self {
                    module,
                    config: directory.join("softhsm2.conf"),
                    tokens: directory.join("tokens"),
                };
                fs::create_dir(&store.tokens).unwrap();
                store.configure("");
                // Only this test uses SoftHSM in the desktop test binary.
                std::env::set_var("SOFTHSM2_CONF", &store.config);
                let output = Command::new("softhsm2-util")
                    .args([
                        "--init-token",
                        "--free",
                        "--label",
                        "firmica-signing",
                        "--so-pin",
                        "synthetic-so-1234",
                        "--pin",
                        PIN,
                    ])
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                store
            }

            fn configure(&self, extra: &str) {
                fs::write(
                    &self.config,
                    format!(
                        "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n{extra}",
                        self.tokens.display()
                    ),
                )
                .unwrap();
            }

            fn with_session(&self, f: impl FnOnce(&mut ManagementSession<'_>)) {
                let provider = Provider::load(&self.module).unwrap();
                assert!(provider.info().manufacturer_id().contains("SoftHSM"));
                let pin = SecretText::from(PIN);
                let mut session = provider
                    .management(
                        &TOKEN.parse().unwrap(),
                        SessionMode::ReadWrite,
                        Authentication::User(Pin::Value(&pin)),
                    )
                    .unwrap();
                f(&mut session);
                session.close().unwrap();
                provider.finalize().unwrap();
            }

            fn provision(&self, issuer: &PKey<Private>) {
                self.with_session(|session| {
                    for (id, kind) in [
                        (DNI_SIGNING, KeyKind::Rsa { bits: 2048 }),
                        (2, KeyKind::Ec(NamedCurve::P256)),
                        (4, KeyKind::Rsa { bits: 2048 }),
                        (5, KeyKind::Rsa { bits: 2048 }),
                        (DNI_AUTHENTICATION, KeyKind::Rsa { bits: 2048 }),
                    ] {
                        session
                            .generate_signing_key_pair(kind, &[id], b"synthetic key", id == 1)
                            .unwrap();
                        let reference = object_reference(
                            format!("{TOKEN};id=%{id:02X};type=private")
                                .parse()
                                .unwrap(),
                        )
                        .unwrap();
                        let private_value = match kind {
                            KeyKind::Rsa { .. } => AttributeType::PrivateExponent,
                            _ => AttributeType::Value,
                        };
                        let attributes = session
                            .inspect(
                                &reference,
                                &[
                                    AttributeType::Sensitive,
                                    AttributeType::Extractable,
                                    private_value,
                                ],
                            )
                            .unwrap();
                        assert!(attributes[0]
                            .values
                            .as_ref()
                            .unwrap()
                            .expose_values()
                            .contains(&Attribute::Sensitive(true)));
                        assert!(attributes[1]
                            .values
                            .as_ref()
                            .unwrap()
                            .expose_values()
                            .contains(&Attribute::Extractable(false)));
                        assert!(matches!(attributes[2].status, AttributeInfo::Sensitive));
                    }
                    let public = |session: &mut ManagementSession<'_>, id| -> PKey<Public> {
                        let reference = PublicKeyRef::new(
                            format!("{TOKEN};id=%{id:02X};type=public").parse().unwrap(),
                        )
                        .unwrap();
                        PKey::public_key_from_der(
                            &session.export_classical_public_key(&reference).unwrap(),
                        )
                        .unwrap()
                    };
                    for (id, key) in [
                        (DNI_SIGNING, DNI_SIGNING),
                        (2, 2),
                        (3, 1),
                        (4, 1),
                        (5, 5),
                        (DNI_AUTHENTICATION, DNI_AUTHENTICATION),
                    ] {
                        let leaf = certificate(&public(session, key), issuer, id.into());
                        let leaf = CertificateDocument::from_der(leaf.to_der().unwrap()).unwrap();
                        session
                            .import_certificate(&leaf, &[id], b"same label")
                            .unwrap();
                    }
                });
            }

            fn registry(&self) -> (Registry, firmica_providers::ProviderId) {
                let path = self.module.canonicalize().unwrap();
                let digest = firmica_providers::pkcs11::fingerprint_pkcs11_module(&path).unwrap();
                register(Pkcs11Provider::with_fingerprint(worker(), path, digest).unwrap()).unwrap()
            }

            fn open(
                &self,
                document: &Path,
                candidate: &CertificateCandidate,
                pin: &str,
                context: Option<&str>,
                format: Format,
            ) -> Result<Prepared, Error> {
                let pins = Credentials::Token {
                    user: pin.into(),
                    context: context.map(SecretString::from),
                };
                Prepared::open_native_from_registry(
                    document,
                    NativeSource::Pkcs11,
                    candidate,
                    pins,
                    format,
                    self.registry(),
                )
            }
        }

        fn certificate(
            key: &PKey<impl openssl::pkey::HasPublic>,
            issuer: &PKey<Private>,
            serial: u32,
        ) -> X509 {
            fn name(common: &str) -> X509Name {
                let mut name = X509Name::builder().unwrap();
                name.append_entry_by_nid(Nid::COMMONNAME, common).unwrap();
                name.build()
            }
            let is_root = serial == 10;
            let issuer_name = name("Firmica SoftHSM test root");
            let mut cert = X509::builder().unwrap();
            cert.set_version(2).unwrap();
            cert.set_serial_number(
                &Asn1Integer::from_bn(&BigNum::from_u32(serial).unwrap()).unwrap(),
            )
            .unwrap();
            let leaf_name = name("Firmica SoftHSM test leaf");
            cert.set_subject_name(if is_root { &issuer_name } else { &leaf_name })
                .unwrap();
            cert.set_issuer_name(&issuer_name).unwrap();
            cert.set_pubkey(key).unwrap();
            cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
                .unwrap();
            if is_root {
                cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                    .unwrap();
                cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
                    .unwrap();
            } else {
                let mut usage = KeyUsage::new();
                usage.critical();
                let policy = match u8::try_from(serial).unwrap() {
                    DNI_SIGNING => {
                        usage.non_repudiation();
                        Some("2.16.724.1.2.2.2.3")
                    }
                    DNI_AUTHENTICATION => {
                        usage.digital_signature();
                        Some("2.16.724.1.2.2.2.4")
                    }
                    _ => {
                        usage.digital_signature();
                        None
                    }
                };
                cert.append_extension(usage.build().unwrap()).unwrap();
                if let Some(policy) = policy {
                    use der::Encode;
                    use x509_cert::ext::pkix::{
                        certpolicy::PolicyInformation, CertificatePolicies,
                    };
                    let policies = CertificatePolicies(vec![PolicyInformation {
                        policy_identifier: policy.parse().unwrap(),
                        policy_qualifiers: None,
                    }]);
                    let oid = Asn1Object::from_str("2.5.29.32").unwrap();
                    let contents =
                        Asn1OctetString::new_from_bytes(&policies.to_der().unwrap()).unwrap();
                    cert.append_extension(
                        X509Extension::new_from_der(&oid, false, &contents).unwrap(),
                    )
                    .unwrap();
                }
            }
            cert.sign(issuer, MessageDigest::sha256()).unwrap();
            cert.build()
        }
    }

    #[cfg(target_os = "linux")]
    mod java {
        use super::*;
        use crate::signing::keystore::{FileType, KeyStoreSelection};
        use firmica_providers::keystore::JavaFormat;
        use openssl::cms::{CMSOptions, CmsContentInfo};

        #[test]
        #[ignore = "requires keytool, the built companion worker, Poppler and XMLSec"]
        fn java_store_selection_freezes_file_and_signs_with_separate_entry_password() {
            const STORE_PASSWORD: &str = "synthetic-store-pass";
            const ENTRY_PASSWORD: &str = "synthetic-entry-pass";
            for (format, name, algorithm, key_algorithm) in [
                (JavaFormat::Jks, "JKS", RSA, "RSA"),
                (JavaFormat::Jceks, "JCEKS", EC, "EC"),
            ] {
                let temp = tempfile::tempdir().unwrap();
                let path = temp.path().join("identities.store");
                let mut keytool = Command::new("keytool");
                keytool.args(["-genkeypair", "-keyalg", key_algorithm]);
                if algorithm == EC {
                    keytool.args(["-groupname", "secp256r1"]);
                } else {
                    keytool.args(["-keysize", "2048"]);
                }
                let output = keytool
                    .args([
                        "-alias",
                        "synthetic",
                        "-dname",
                        "CN=Synthetic Java",
                        "-ext",
                        "KU=digitalSignature",
                        "-keypass",
                        ENTRY_PASSWORD,
                        "-storetype",
                        name,
                        "-storepass",
                        STORE_PASSWORD,
                        "-keystore",
                    ])
                    .arg(&path)
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let bytes = fs::read(&path).unwrap();
                let load = |expected, fixed| {
                    KeyStoreSelection::load_from(
                        &worker(),
                        &path,
                        STORE_PASSWORD.into(),
                        FileType::Java(Some(expected)),
                        fixed,
                        &|| false,
                    )
                };
                let other = if format == JavaFormat::Jks {
                    JavaFormat::Jceks
                } else {
                    JavaFormat::Jks
                };
                assert!(load(other, None).is_err());
                let incompatible = if algorithm == RSA { EC } else { RSA };
                let rejected = load(format, Some(incompatible)).unwrap();
                assert!(!rejected.entries[0].eligible);
                rejected.close().unwrap();
                let before = children();
                for (signature_format, document) in [
                    (Format::Cades(ContentMode::Detached), DOCUMENT),
                    (Format::Pades(PdfOptions::default()), PDF),
                    (Format::Xades(XmlMode::Enveloped), b"<doc/>".as_slice()),
                ] {
                    fs::write(&path, &bytes).unwrap();
                    let mut store = load(format, Some(algorithm)).unwrap();
                    assert_eq!(store.entries.len(), 1);
                    assert_eq!(store.entries[0].alias, "synthetic");
                    let certificate = &store.entries[0].candidate.identity().certificate_der;
                    fs::write(
                        temp.path().join("certificate.pem"),
                        X509::from_der(certificate).unwrap().to_pem().unwrap(),
                    )
                    .unwrap();
                    assert!(!store.ready());
                    store.selected = Some(0);
                    assert!(store.ready());
                    fs::write(&path, b"replacement after review selection").unwrap();
                    let pending = store
                        .prepare(
                            ("synthetic browser document".into(), document.to_vec()),
                            ENTRY_PASSWORD.into(),
                            signature_format.clone(),
                            Some(algorithm),
                            &|| false,
                        )
                        .unwrap();
                    assert_eq!(pending.review().algorithm(), algorithm);
                    let response = pending
                        .sign_for_browser(&AtomicBool::new(false))
                        .unwrap()
                        .into_wire();
                    assert_eq!(children(), before);
                    let (_, signature) = response.split_once('|').unwrap();
                    use base64::Engine;
                    let signed = base64::engine::general_purpose::URL_SAFE
                        .decode(signature)
                        .unwrap();
                    if matches!(signature_format, Format::Cades(_)) {
                        let mut cms = CmsContentInfo::from_der(&signed).unwrap();
                        let mut verified = Vec::new();
                        cms.verify(
                            None,
                            None,
                            Some(document),
                            Some(&mut verified),
                            CMSOptions::NO_SIGNER_CERT_VERIFY,
                        )
                        .unwrap();
                        assert_eq!(verified, document);
                    } else {
                        verify_pdf_or_xml(temp.path(), &signature_format, &signed);
                    }
                }
            }
        }
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    mod nss {
        use super::*;
        use crate::signing::native::{register, NativeSource};
        use firmica_providers::nss::NssProvider;
        use openssl::cms::{CMSOptions, CmsContentInfo};

        fn nss_tool(name: &str) -> Command {
            let file = format!("{name}{}", std::env::consts::EXE_SUFFIX);
            let path = std::env::var_os("FIRMICA_TEST_NSS_TOOLS").map_or_else(
                || PathBuf::from(&file),
                |dir| PathBuf::from(dir).join(&file),
            );
            Command::new(path)
        }

        #[test]
        #[ignore = "requires NSS CLI tools, packaged worker, Poppler and XMLSec"]
        fn nss_signs_all_desktop_formats_after_review() {
            for (source, algorithm, locked) in [
                #[cfg(target_os = "linux")]
                (NativeSource::SharedNss, RSA, false),
                #[cfg(not(target_os = "linux"))]
                (NativeSource::Firefox, RSA, false),
                (NativeSource::Firefox, EC, true),
            ] {
                let temp = tempfile::tempdir().unwrap();
                fixture(temp.path(), algorithm, false);
                let database = temp.path().join("perfíl");
                fs::create_dir(&database).unwrap();
                let password = temp.path().join("synthetic-primary-password.txt");
                fs::write(&password, format!("{PASSWORD}\n")).unwrap();

                let mut init = nss_tool("certutil");
                init.current_dir(&database).args(["-N", "-d", "sql:."]);
                let mut import = nss_tool("pk12util");
                import
                    .current_dir(&database)
                    .args(["-d", "sql:.", "-W", PASSWORD, "-i"])
                    .arg(temp.path().join("identity.p12"));
                if locked {
                    init.arg("-f").arg(&password);
                    import.arg("-k").arg(&password);
                } else {
                    init.arg("--empty-password");
                }
                for command in [&mut init, &mut import] {
                    let output = command.output().unwrap();
                    assert!(
                        output.status.success(),
                        "{}",
                        String::from_utf8_lossy(&output.stderr)
                    );
                }

                let setup_registry =
                    || register(NssProvider::new(worker(), database.clone()).unwrap()).unwrap();
                let (registry, id) = setup_registry();
                let mut candidates = registry.discover(&id).unwrap();
                assert_eq!(candidates.len(), 1);
                let candidate = candidates.pop().unwrap();
                let credentials = || {
                    if locked {
                        Credentials::Password(PASSWORD.into())
                    } else {
                        Credentials::None
                    }
                };
                let prepare_browser = |algorithm, cancelled: &dyn Fn() -> bool| {
                    Prepared::open_native_from_registry_if_active(
                        ("Browser document".into(), DOCUMENT.to_vec()),
                        source,
                        &candidate,
                        credentials(),
                        (Some(algorithm), Format::Cades(ContentMode::Detached)),
                        setup_registry().0,
                        cancelled,
                    )
                };
                let mismatched = if algorithm == RSA { EC } else { RSA };
                let before = children();
                assert!(matches!(
                    prepare_browser(mismatched, &|| false),
                    Err(Error::Approval(ApprovalError::UnsupportedAlgorithm))
                ));
                assert!(matches!(
                    prepare_browser(algorithm, &|| true),
                    Err(Error::Cancelled)
                ));
                let (send, receive) = async_channel::bounded::<firmica_core::ReviewOutcome>(1);
                let authorized = prepare_browser(algorithm, &|| send.is_closed()).unwrap();
                receive.close();
                assert!(matches!(
                    authorized.sign_for_browser_if_active(&|| send.is_closed()),
                    Err(Error::Cancelled)
                ));
                let browser = prepare_browser(algorithm, &|| false).unwrap();
                assert_eq!(browser.native_source(), Some(source));
                let response = browser
                    .sign_for_browser(&AtomicBool::new(false))
                    .unwrap()
                    .into_wire();
                let (certificate, signature) = response.split_once('|').unwrap();
                use base64::Engine;
                let decode = |value| {
                    base64::engine::general_purpose::URL_SAFE
                        .decode(value)
                        .unwrap()
                };
                assert_eq!(decode(certificate), candidate.identity().certificate_der);
                let mut cms = CmsContentInfo::from_der(&decode(signature)).unwrap();
                let mut verified = Vec::new();
                cms.verify(
                    None,
                    None,
                    Some(DOCUMENT),
                    Some(&mut verified),
                    CMSOptions::NO_SIGNER_CERT_VERIFY,
                )
                .unwrap();
                assert_eq!(verified, DOCUMENT);
                assert_eq!(children(), before);

                let path = temp.path().join("input");
                for (index, (format, input)) in [
                    (Format::Cades(ContentMode::Detached), DOCUMENT),
                    (Format::Pades(PdfOptions::default()), PDF),
                    (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
                ]
                .into_iter()
                .enumerate()
                {
                    fs::write(&path, input).unwrap();
                    let credential = credentials();
                    let before = children();
                    let prepared = Prepared::open_native_from_registry(
                        &path,
                        source,
                        &candidate,
                        credential,
                        format.clone(),
                        setup_registry(),
                    )
                    .unwrap();
                    assert_eq!(
                        prepared.review().certificate().fingerprint(),
                        candidate.fingerprint()
                    );
                    assert_eq!(prepared.review().algorithm(), algorithm);
                    fs::write(&path, b"modified after review").unwrap();
                    let output = temp.path().join(format!("signed-{index}"));
                    prepared
                        .sign_and_save(&output, &AtomicBool::new(false))
                        .unwrap();
                    assert_eq!(children(), before);
                    let signed = fs::read(output).unwrap();
                    if format == Format::Cades(ContentMode::Detached) {
                        let mut cms = CmsContentInfo::from_der(&signed).unwrap();
                        let mut verified = Vec::new();
                        cms.verify(
                            None,
                            None,
                            Some(input),
                            Some(&mut verified),
                            CMSOptions::NO_SIGNER_CERT_VERIFY,
                        )
                        .unwrap();
                        assert_eq!(verified, input);
                    } else {
                        verify_pdf_or_xml(temp.path(), &format, &signed);
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    mod pkcs12_entries {
        use super::*;
        use crate::signing::keystore::{FileType, KeyStoreSelection};
        use openssl::cms::{CMSOptions, CmsContentInfo};

        mod fixtures {
            include!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../crates/key-worker/tests/support/pkcs12_entries.rs"
            ));
        }
        use fixtures::{Fixtures, ENTRY_PASSWORD, PASSWORD as PFX_PASSWORD};

        #[test]
        #[ignore = "requires OpenJDK, the built companion worker, Poppler and XMLSec"]
        fn pkcs12_entry_selection_binds_review_to_original_key_and_chain() {
            let fixtures = Fixtures::new();
            let temp = tempfile::tempdir().unwrap();
            let pfx = temp.path().join("selected.p12");
            let encoded = fs::read(fixtures.store).unwrap();
            let open = |algorithm| {
                fs::write(&pfx, &encoded).unwrap();
                KeyStoreSelection::load_from(
                    &worker(),
                    &pfx,
                    PFX_PASSWORD.into(),
                    FileType::Pkcs12,
                    algorithm,
                    &|| false,
                )
                .unwrap()
            };
            let mut ambiguous = open(None);
            assert!(!ambiguous.ready());
            ambiguous.selected = ambiguous.entries.iter().position(|entry| !entry.eligible);
            assert!(!ambiguous.ready());
            ambiguous.close().unwrap();
            let before = children();
            for (alias, algorithm, leaf, root, password) in [
                ("rsa", RSA, &fixtures.rsa, &fixtures.rsa_root, ""),
                ("ec", EC, &fixtures.ec, &fixtures.ec_root, ENTRY_PASSWORD),
            ] {
                let leaf_der = leaf.to_der().unwrap();
                let chain = vec![root.to_der().unwrap()];
                fs::write(temp.path().join("certificate.pem"), root.to_pem().unwrap()).unwrap();
                let mut browser = open(Some(algorithm));
                assert!(!browser.ready());
                assert_eq!(
                    browser
                        .entries
                        .iter()
                        .filter(|entry| entry.eligible)
                        .count(),
                    1
                );
                browser.selected = browser.entries.iter().position(|entry| entry.eligible);
                assert!(browser.ready());
                assert_eq!(browser.algorithm(), Some(algorithm));
                let (sender, receiver) = async_channel::bounded::<firmica_core::ReviewOutcome>(1);
                let browser = browser
                    .prepare(
                        ("browser document".into(), DOCUMENT.to_vec()),
                        password.into(),
                        Format::Cades(ContentMode::Detached),
                        Some(algorithm),
                        &|| sender.is_closed(),
                    )
                    .unwrap();
                receiver.close();
                assert!(matches!(
                    browser.sign_for_browser_if_active(&|| sender.is_closed()),
                    Err(Error::Cancelled)
                ));
                assert_eq!(children(), before);

                let mut browser = open(Some(algorithm));
                browser.selected = browser
                    .entries
                    .iter()
                    .position(|entry| entry.alias == alias);
                let browser = browser
                    .prepare(
                        ("browser document".into(), DOCUMENT.to_vec()),
                        password.into(),
                        Format::Cades(ContentMode::Detached),
                        Some(algorithm),
                        &|| false,
                    )
                    .unwrap();
                let wire = browser
                    .sign_for_browser(&AtomicBool::new(false))
                    .unwrap()
                    .into_wire();
                let (cert, signature) = wire.split_once('|').unwrap();
                use base64::{engine::general_purpose::URL_SAFE, Engine};
                assert_eq!(URL_SAFE.decode(cert).unwrap(), leaf_der);
                let mut cms =
                    CmsContentInfo::from_der(&URL_SAFE.decode(signature).unwrap()).unwrap();
                let mut verified = Vec::new();
                cms.verify(
                    None,
                    None,
                    Some(DOCUMENT),
                    Some(&mut verified),
                    CMSOptions::NO_SIGNER_CERT_VERIFY,
                )
                .unwrap();
                assert_eq!(verified, DOCUMENT);
                assert_eq!(children(), before);

                for (n, (format, document)) in [
                    (Format::Cades(ContentMode::Detached), DOCUMENT),
                    (Format::Pades(PdfOptions::default()), PDF),
                    (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
                ]
                .into_iter()
                .enumerate()
                {
                    let mut store = open(None);
                    store.selected = store
                        .entries
                        .iter()
                        .position(|entry| entry.alias == alias && entry.eligible);
                    assert!(store.ready());
                    assert_eq!(store.needs_password(), algorithm == EC);
                    assert_eq!(
                        store.entries[store.selected.unwrap()]
                            .candidate
                            .identity()
                            .additional_certificates,
                        chain
                    );
                    fs::write(&pfx, b"file replaced after loading").unwrap();
                    let prepared = store
                        .prepare(
                            ("local test".into(), document.to_vec()),
                            password.into(),
                            format.clone(),
                            None,
                            &|| false,
                        )
                        .unwrap();
                    assert_eq!(
                        prepared.review().certificate().fingerprint(),
                        &openssl::sha::sha256(&leaf_der)
                    );
                    assert_eq!(prepared.review().algorithm(), algorithm);
                    let destination = temp.path().join(format!("{alias}-{n}"));
                    prepared
                        .sign_and_save(&destination, &AtomicBool::new(false))
                        .unwrap();
                    assert_eq!(children(), before);
                    let signed = fs::read(destination).unwrap();
                    if matches!(format, Format::Cades(_)) {
                        let mut cms = CmsContentInfo::from_der(&signed).unwrap();
                        let mut verified = Vec::new();
                        cms.verify(
                            None,
                            None,
                            Some(document),
                            Some(&mut verified),
                            CMSOptions::NO_SIGNER_CERT_VERIFY,
                        )
                        .unwrap();
                        assert_eq!(verified, document);
                    } else {
                        verify_pdf_or_xml(temp.path(), &format, &signed);
                    }
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    mod pkcs8 {
        use super::*;
        use crate::signing::pkcs8::Pkcs8Paths;
        use openssl::{
            cms::{CMSOptions, CmsContentInfo},
            symm::Cipher,
        };

        #[test]
        #[ignore = "requires the built companion worker, Poppler and XMLSec"]
        fn encrypted_pkcs8_uses_the_existing_review_and_signature_formats() {
            let temp = tempfile::tempdir().unwrap();
            fixture(temp.path(), EC, false);
            let container =
                Pkcs12::from_der(&fs::read(temp.path().join("identity.p12")).unwrap()).unwrap();
            let test_key = container.parse2(PASSWORD).unwrap().pkey.unwrap();
            let encrypted = test_key
                .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), PASSWORD.as_bytes())
                .unwrap();
            let key = temp.path().join("encrypted.pem");
            fs::write(&key, encrypted).unwrap();
            let certificate = temp.path().join("certificate.pem");
            let input = temp.path().join("document");
            let before = children();
            for (index, (format, bytes)) in [
                (Format::Cades(ContentMode::Detached), DOCUMENT),
                (Format::Pades(PdfOptions::default()), PDF),
                (Format::Xades(XmlMode::Enveloped), b"<document/>".as_slice()),
            ]
            .into_iter()
            .enumerate()
            {
                fs::write(&input, bytes).unwrap();
                let pending = Prepared::open_pkcs8_from(
                    &worker(),
                    &input,
                    Pkcs8Paths {
                        key: key.clone(),
                        leaf: certificate.clone(),
                        additional: None,
                    },
                    PASSWORD.into(),
                    format.clone(),
                    &|| false,
                )
                .unwrap();
                assert_eq!(pending.review().algorithm(), EC);
                assert_eq!(pending.review().format(), &format);
                fs::write(&input, b"changed after review").unwrap();
                let output = temp.path().join(format!("signed-{index}"));
                pending
                    .sign_and_save(&output, &AtomicBool::new(false))
                    .unwrap();
                assert_eq!(children(), before);
                let result = fs::read(output).unwrap();
                if matches!(format, Format::Cades(_)) {
                    let mut cms = CmsContentInfo::from_der(&result).unwrap();
                    let mut verified = Vec::new();
                    cms.verify(
                        None,
                        None,
                        Some(bytes),
                        Some(&mut verified),
                        CMSOptions::NO_SIGNER_CERT_VERIFY,
                    )
                    .unwrap();
                    assert_eq!(verified, bytes);
                } else {
                    verify_pdf_or_xml(temp.path(), &format, &result);
                }
            }
        }
    }
}
