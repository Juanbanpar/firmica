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

pub fn read_document(path: &Path) -> Result<(String, Vec<u8>), Error> {
    let mut content = read_bounded(path, MAX_CONTENT_BYTES)?;
    let name = path
        .file_name()
        .ok_or(Error::ReadInput)?
        .to_string_lossy()
        .into_owned();
    Ok((name, std::mem::take(content.expose_secret_mut())))
}

pub fn read_bounded(path: &Path, limit: usize) -> Result<SecretBox<Vec<u8>>, Error> {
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
    use super::*;
    use std::fs;
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    use std::os::unix::fs::{symlink, MetadataExt};
    #[cfg(target_os = "macos")]
    use std::process::Command;

    const DOCUMENT: &[u8] = b"synthetic document";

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
}
