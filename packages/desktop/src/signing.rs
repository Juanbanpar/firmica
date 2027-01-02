//! Blocking local workflow. Calls that read files, import, sign, or close a key
//! run off the main thread. Browser data must first pass operation-specific decoding.

use firmica_core::signing::{ApprovalError, SigningReview};
use firmica_protocol::signing::{BatchItemResult, BatchItemStatus, BatchResponse, SignResponse};
use firmica_providers::SigningSession;
use firmica_signing::format::{Format, SignOperation};
use firmica_signing::limits::MAX_CONTENT_BYTES;
use firmica_signing::{CryptoAgilityPolicy, DigestAlgorithm, SignatureAlgorithm, SigningKey};
use firmica_transport::proxy::ProxyConfig;
use firmica_validation::assess_document_signing;
use secrecy::{ExposeSecretMut, SecretBox};
use std::{
    collections::HashSet,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

/// Maximum number of documents permitted in one local batch signing review.
pub const MAX_BATCH_DOCUMENTS: usize = 20;
/// Maximum combined input size across all documents in one local batch (64 MiB).
pub const MAX_BATCH_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// One owned document and its chosen signature format for local signing.
pub struct DocumentInput {
    pub name: String,
    pub bytes: Vec<u8>,
    pub format: Format,
    pub pdf_password: Option<secrecy::SecretString>,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::fs::File;

pub mod csc;
pub mod keystore;
pub mod native;
pub mod pkcs8;

#[derive(Debug)]
pub enum Error {
    ReadInput,
    InputTooLarge,
    TooManyDocuments,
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
    Timestamp,
}

impl From<firmica_providers::Error> for Error {
    fn from(error: firmica_providers::Error) -> Self {
        match error {
            firmica_providers::Error::Cancelled => Self::Cancelled,
            error => Self::Provider(error),
        }
    }
}

/// Resolve the companion `firmica-key-worker` executable.
///
/// Release builds resolve strictly beside the running application executable.
/// In debug builds only, when running from a Dioxus `target/dx/...` development
/// directory (for example `dx serve --platform desktop`), falls back to the
/// workspace `target/debug/firmica-key-worker` binary under the exact same
/// regular-file, ownership, and permission checks.
pub fn packaged_worker() -> Result<PathBuf, Error> {
    let application = std::env::current_exe().map_err(|_| Error::MissingWorker)?;
    if let Ok(path) = worker_beside(&application) {
        return Ok(path);
    }
    #[cfg(debug_assertions)]
    if let Ok(path) = worker_in_dx_debug_target(&application) {
        return Ok(path);
    }
    Err(Error::MissingWorker)
}

fn worker_filename() -> &'static str {
    if cfg!(windows) {
        "firmica-key-worker.exe"
    } else {
        "firmica-key-worker"
    }
}

fn worker_beside(application: &Path) -> Result<PathBuf, Error> {
    let path = application
        .parent()
        .ok_or(Error::MissingWorker)?
        .join(worker_filename());
    validate_worker_path(application, path)
}

#[cfg(debug_assertions)]
fn worker_in_dx_debug_target(application: &Path) -> Result<PathBuf, Error> {
    // Dioxus `dx serve` / `dx build` places the binary under `<target>/dx/<app>/debug/<os>/app/<bin>`.
    let mut cursor = application.parent();
    while let Some(dir) = cursor {
        if dir.file_name().is_some_and(|name| name == "dx") {
            if let Some(target_root) = dir.parent() {
                let candidate = target_root.join("debug").join(worker_filename());
                return validate_worker_path(application, candidate);
            }
        }
        cursor = dir.parent();
    }
    Err(Error::MissingWorker)
}

fn validate_worker_path(application: &Path, path: PathBuf) -> Result<PathBuf, Error> {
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

/// Select and validate a session's [`SignatureAlgorithm`] under the active
/// [`CryptoAgilityPolicy`].
///
/// For local signing (`explicit == None`), selects the best algorithm permitted by
/// `policy` (respecting `preferred_digest`, `preferred_rsa_padding`, `allowed_algorithms`,
/// and `min_rsa_bits`). For browser requests (`explicit == Some(alg)`), enforces
/// `policy` when `enforce_explicit` is enabled (`crypto.enforce_on_browser = true`).
pub(crate) fn select_session_algorithm(
    session: &SigningSession,
    explicit: Option<SignatureAlgorithm>,
    policy: &CryptoAgilityPolicy,
    enforce_explicit: bool,
) -> Result<SignatureAlgorithm, Error> {
    let rsa_bits = assess_document_signing(
        &session.identity().certificate_der,
        std::time::SystemTime::now(),
    )
    .ok()
    .and_then(|a| a.rsa_modulus_bits());
    match explicit {
        Some(requested) => {
            if enforce_explicit && !policy.permits(requested, rsa_bits) {
                return Err(Error::Approval(ApprovalError::UnsupportedAlgorithm));
            }
            Ok(requested)
        }
        None => policy
            .select_algorithm(session.capabilities(), rsa_bits)
            .ok_or(Error::Approval(ApprovalError::UnsupportedAlgorithm)),
    }
}

/// Unified signing session backend for local providers and remote CSC API v2 QTSPs.
pub(crate) enum SessionBackend {
    Local(SigningSession),
    RemoteCsc(Box<csc::RemoteCscSession>),
}

impl SessionBackend {
    fn identity(&self) -> &firmica_signing::CertificateIdentity {
        match self {
            Self::Local(s) => s.identity(),
            Self::RemoteCsc(r) => r.identity(),
        }
    }

    fn capabilities(&self) -> &[firmica_signing::SigningCapability] {
        match self {
            Self::Local(s) => s.capabilities(),
            Self::RemoteCsc(r) => r.capabilities(),
        }
    }

    fn close(self) -> Result<(), firmica_providers::Error> {
        match self {
            Self::Local(s) => s.close(),
            Self::RemoteCsc(_) => Ok(()),
        }
    }

    fn close_if_active(self, cancelled: &dyn Fn() -> bool) -> Result<(), firmica_providers::Error> {
        match self {
            Self::Local(s) => s.close_if_active(cancelled),
            Self::RemoteCsc(_) => Ok(()),
        }
    }

    fn cancellable_with<'a>(
        &'a mut self,
        cancelled: impl Fn() -> bool + 'a,
    ) -> CancellableBackend<'a, impl Fn() -> bool + 'a> {
        CancellableBackend {
            backend: self,
            cancelled,
        }
    }

    fn remote_csc_info(&self) -> Option<(&str, &str)> {
        match self {
            Self::Local(_) => None,
            Self::RemoteCsc(r) => Some((r.profile_name(), r.base_url())),
        }
    }
}

struct CancellableBackend<'a, F> {
    backend: &'a mut SessionBackend,
    cancelled: F,
}

impl<F: Fn() -> bool> SigningKey for CancellableBackend<'_, F> {
    fn identity(&self) -> &firmica_signing::CertificateIdentity {
        self.backend.identity()
    }

    fn capabilities(&self) -> &[firmica_signing::SigningCapability] {
        self.backend.capabilities()
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: firmica_signing::SigningInput<'_>,
    ) -> Result<firmica_signing::Signature, firmica_signing::SigningError> {
        if (self.cancelled)() {
            return Err(firmica_signing::SigningError::BackendFailure);
        }
        match self.backend {
            SessionBackend::Local(s) => s.cancellable_with(&self.cancelled).sign(algorithm, input),
            SessionBackend::RemoteCsc(r) => r.sign(algorithm, input),
        }
    }
}

/// Opaque, single-use signing session with one or more frozen document reviews.
/// Has no `Clone` or `Debug` implementation.
pub struct Prepared {
    session: Option<SessionBackend>,
    reviews: Vec<SigningReview>,
    native_source: Option<native::NativeSource>,
    tsa_url: Option<String>,
    tsa_digest: DigestAlgorithm,
    signature_level: firmica_core::preferences::SignatureLevel,
    proxy: Option<ProxyConfig>,
}

impl Prepared {
    fn prepare_batch(
        documents: Vec<DocumentInput>,
        session: SigningSession,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self, Error> {
        Self::prepare_batch_with_backend(documents, SessionBackend::Local(session), algorithm)
    }

    pub(crate) fn prepare_batch_with_backend(
        documents: Vec<DocumentInput>,
        session: SessionBackend,
        algorithm: SignatureAlgorithm,
    ) -> Result<Self, Error> {
        if documents.is_empty() {
            session.close().map_err(Error::Provider)?;
            return Err(Error::ReadInput);
        }
        let total_bytes: usize = documents
            .iter()
            .try_fold(0_usize, |acc, doc| acc.checked_add(doc.bytes.len()))
            .unwrap_or(usize::MAX);
        if documents.len() > MAX_BATCH_DOCUMENTS || total_bytes > MAX_BATCH_TOTAL_BYTES {
            session.close().map_err(Error::Provider)?;
            return Err(Error::TooManyDocuments);
        }
        let mut reviews = Vec::with_capacity(documents.len());
        for document in documents {
            match SigningReview::prepare_with_pdf_password(
                document.name,
                document.bytes,
                session.identity(),
                session.capabilities(),
                algorithm,
                document.format,
                document.pdf_password,
            ) {
                Ok(review) => reviews.push(review),
                Err(error) => {
                    session.close().map_err(Error::Provider)?;
                    return Err(Error::Approval(error));
                }
            }
        }
        Ok(Self {
            session: Some(session),
            reviews,
            native_source: None,
            tsa_url: None,
            tsa_digest: DigestAlgorithm::Sha256,
            signature_level: firmica_core::preferences::SignatureLevel::BaselineB,
            proxy: None,
        })
    }

    /// Returns `(provider_name, base_url)` if this session uses a remote CSC API v2 QTSP.
    pub fn remote_csc_info(&self) -> Option<(&str, &str)> {
        self.session
            .as_ref()
            .and_then(SessionBackend::remote_csc_info)
    }

    /// Bind an explicit-consent HTTPS RFC 3161 TSA URL to this review session
    /// before displaying the review screen.
    pub fn with_tsa_url(self, url: Option<String>) -> Result<Self, Error> {
        let cfg = crate::signing_config::load().unwrap_or_default();
        let tsa_digest = cfg.crypto_agility_policy().tsa_digest;
        let proxy = cfg.active_proxy();
        self.with_tsa_options(url, tsa_digest, proxy)
    }

    /// Bind an explicit-consent HTTPS RFC 3161 TSA URL, imprint digest algorithm,
    /// and optional explicit HTTP/HTTPS proxy to this review session.
    pub fn with_tsa_options(
        mut self,
        url: Option<String>,
        tsa_digest: DigestAlgorithm,
        proxy: Option<ProxyConfig>,
    ) -> Result<Self, Error> {
        self.tsa_digest = tsa_digest;
        self.proxy = proxy;
        let Some(raw) = url
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
        else {
            self.tsa_url = None;
            return Ok(self);
        };
        if firmica_transport::tsa::validate_tsa_url(&raw).is_err() {
            self.cancel()?;
            return Err(Error::Timestamp);
        }
        let has_countersign = self.reviews.iter().any(|review| {
            matches!(
                review.format(),
                Format::Cades(options) if options.operation == SignOperation::Countersign
            ) || matches!(
                review.format(),
                Format::Xades(options) if options.operation == SignOperation::Countersign
            )
        });
        if has_countersign {
            self.cancel()?;
            return Err(Error::Timestamp);
        }
        self.tsa_url = Some(raw);
        Ok(self)
    }

    /// Attach an explicit HTTP/HTTPS proxy (used for TSA and remote triphase batch requests).
    pub fn with_proxy(mut self, proxy: Option<ProxyConfig>) -> Self {
        self.proxy = proxy;
        self
    }

    /// Bind the requested AdES conformance level (`B-B`, `B-T`, `B-LT`, `B-LTA`).
    pub fn with_signature_level(
        mut self,
        level: firmica_core::preferences::SignatureLevel,
    ) -> Self {
        self.signature_level = level;
        self
    }

    /// Target AdES conformance level bound to this review session.
    pub fn signature_level(&self) -> firmica_core::preferences::SignatureLevel {
        self.signature_level
    }

    /// Active explicit proxy configuration, if any.
    pub fn proxy(&self) -> Option<ProxyConfig> {
        self.proxy.clone()
    }

    pub fn tsa_url(&self) -> Option<&str> {
        self.tsa_url.as_deref()
    }

    pub fn tsa_digest(&self) -> DigestAlgorithm {
        self.tsa_digest
    }

    pub fn proxy_display(&self) -> Option<String> {
        self.proxy.as_ref().map(ProxyConfig::redacted_url)
    }

    pub fn review(&self) -> &SigningReview {
        self.reviews.first().expect("live review")
    }

    pub fn reviews(&self) -> &[SigningReview] {
        &self.reviews
    }

    /// Explicit cancellation confirms cleanup without calling the private key.
    pub fn cancel(mut self) -> Result<(), Error> {
        self.reviews.clear();
        self.session
            .take()
            .expect("live session")
            .close()
            .map_err(Error::Provider)
    }

    /// Called only after explicit UI approval and destination selection for a single document.
    /// Cleanup failure takes precedence over signing failure; no output is published then.
    pub fn sign_and_save(self, path: &Path, cancelled: &AtomicBool) -> Result<(), Error> {
        if self.reviews.len() != 1 {
            self.cancel()?;
            return Err(Error::Save);
        }
        let destination = match path.try_exists() {
            Ok(true) => Err(Error::DestinationExists),
            Err(_) => Err(Error::Save),
            Ok(false) => Ok(()),
        };
        if let Err(error) = destination {
            self.cancel()?;
            return Err(error);
        }
        let (_, mut signatures) = self.sign_all_bytes(&|| cancelled.load(Ordering::Acquire))?;
        let signature = signatures.pop().ok_or(Error::Save)?;
        save_new(path, &signature, cancelled)
    }

    /// Sign all reviewed documents, confirm worker/provider cleanup, and return the
    /// raw signed bytes without publishing to disk yet. Used when chaining post-signing
    /// B-LT / B-LTA validation data embedding before atomic publication.
    pub fn sign_to_bytes(self, cancelled: &AtomicBool) -> Result<Vec<Vec<u8>>, Error> {
        let (_, signatures) = self.sign_all_bytes(&|| cancelled.load(Ordering::Acquire))?;
        Ok(signatures)
    }

    /// Sign `all_files` into one multi-file ETSI ASiC-E container, confirm worker
    /// cleanup, and return the container bytes without publishing to disk yet.
    pub fn sign_asic_e_multi_file_to_bytes(
        mut self,
        all_files: Vec<(String, Vec<u8>)>,
        cancelled: &AtomicBool,
    ) -> Result<Vec<u8>, Error> {
        if self.reviews.len() != 1 || all_files.is_empty() {
            self.cancel()?;
            return Err(Error::Save);
        }
        let review = self.reviews.pop().expect("single review");
        let Format::Asic(asic_opts) = review.format().clone() else {
            self.cancel()?;
            return Err(Error::Approval(ApprovalError::UnsupportedFormat));
        };
        if firmica_signing::DigestAlgorithm::Sha256.digest(&all_files[0].1)
            != review.document_hash()
        {
            self.cancel()?;
            return Err(Error::Save);
        }
        let algorithm = review.algorithm();

        let inactive = || cancelled.load(Ordering::Acquire);
        let mut session = self.session.take().expect("live session");
        let tsa_endpoint = match self.tsa_url.as_deref() {
            Some(url) => match firmica_transport::tsa::validate_tsa_url(url) {
                Ok(parsed) => Some(parsed),
                Err(_) => {
                    session.close_if_active(&inactive)?;
                    return Err(Error::Timestamp);
                }
            },
            None => None,
        };
        let signed = if inactive() {
            Err(Error::Cancelled)
        } else if let Some(endpoint) = tsa_endpoint.as_ref() {
            match random_tsa_nonce() {
                Ok(nonce) => firmica_core::signing::sign_asic_e_multi_file_with_timestamp(
                    &all_files,
                    &mut session.cancellable_with(inactive),
                    algorithm,
                    asic_opts,
                    self.tsa_digest,
                    nonce,
                    |request_der| {
                        if inactive() {
                            return Err(ApprovalError::TimestampFailed);
                        }
                        firmica_transport::NetClient::for_proxy(self.proxy.clone())
                            .map_err(|_| ApprovalError::TimestampFailed)?
                            .request_timestamp_blocking(endpoint, request_der)
                            .map_err(|_| ApprovalError::TimestampFailed)
                    },
                )
                .map_err(Error::Approval),
                Err(error) => Err(error),
            }
        } else {
            firmica_core::signing::sign_asic_e_multi_file(
                &all_files,
                &mut session.cancellable_with(inactive),
                algorithm,
                asic_opts,
            )
            .map_err(Error::Approval)
        };
        let cleanup = session.close().map_err(Error::Provider);
        cleanup?;
        signed
    }

    /// Sign `all_files` (whose first entry must match the reviewed primary document hash)
    /// into one multi-file ETSI ASiC-E container, confirm worker cleanup before publication,
    /// and save atomically without overwriting existing files.
    pub fn sign_asic_e_multi_file_and_save(
        self,
        all_files: Vec<(String, Vec<u8>)>,
        path: &Path,
        cancelled: &AtomicBool,
    ) -> Result<(), Error> {
        let destination = match path.try_exists() {
            Ok(true) => Err(Error::DestinationExists),
            Err(_) => Err(Error::Save),
            Ok(false) => Ok(()),
        };
        if let Err(error) = destination {
            self.cancel()?;
            return Err(error);
        }
        let container = self.sign_asic_e_multi_file_to_bytes(all_files, cancelled)?;
        save_new(path, &container, cancelled)
    }

    /// Checks whether `path` is free to receive a new output file without
    /// consuming this prepared session (allowing non-destructive Save retries).
    /// Atomic no-clobber checks still run during final publication.
    pub fn check_destination(&self, path: &Path) -> Result<(), Error> {
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(Error::DestinationExists);
        }
        match path.try_exists() {
            Ok(true) => Err(Error::DestinationExists),
            Err(_) => Err(Error::Save),
            Ok(false) => Ok(()),
        }
    }

    /// Checks whether all batch output paths in `directory` are free without
    /// consuming this prepared session.
    pub fn check_batch_destinations(&self, directory: &Path) -> Result<(), Error> {
        let destinations = batch_output_paths(directory, &self.reviews)?;
        for path in &destinations {
            self.check_destination(path)?;
        }
        Ok(())
    }

    /// Sign every reviewed document in the batch, confirm worker/provider cleanup,
    /// and then publish all signed files into `directory` without overwriting any existing file.
    pub fn sign_batch_and_save(
        self,
        directory: &Path,
        cancelled: &AtomicBool,
    ) -> Result<Vec<PathBuf>, Error> {
        let destinations = match batch_output_paths(directory, &self.reviews) {
            Ok(paths) => paths,
            Err(error) => {
                self.cancel()?;
                return Err(error);
            }
        };
        for path in &destinations {
            match path.try_exists() {
                Ok(true) => {
                    self.cancel()?;
                    return Err(Error::DestinationExists);
                }
                Err(_) => {
                    self.cancel()?;
                    return Err(Error::Save);
                }
                Ok(false) => {}
            }
        }
        let (_, signatures) = self.sign_all_bytes(&|| cancelled.load(Ordering::Acquire))?;
        save_all_new(directory, &destinations, &signatures, cancelled)?;
        Ok(destinations)
    }

    /// Releases a bounded protocol response only after signing and confirmed
    /// provider cleanup. The caller must deliver it only to the original live reply.
    pub fn sign_for_browser_if_active(
        self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<SignResponse, Error> {
        if self.reviews.len() != 1 {
            self.cancel()?;
            return Err(Error::Response);
        }
        let (certificate, mut signatures) = self.sign_all_bytes(cancelled)?;
        let signature = signatures.pop().ok_or(Error::Response)?;
        SignResponse::new(&certificate, &signature).map_err(|_| Error::Response)
    }

    /// Sign a reviewed browser document, confirm provider cleanup, save the output
    /// privately to `path` without overwriting existing files or symlinks, and
    /// return the bounded protocol response for `afirma://signandsave`.
    pub fn sign_and_save_for_browser_if_active(
        self,
        path: &Path,
        cancelled: &AtomicBool,
        reply_closed: &dyn Fn() -> bool,
    ) -> Result<SignResponse, Error> {
        if self.reviews.len() != 1 {
            self.cancel()?;
            return Err(Error::Response);
        }
        let destination = match path.try_exists() {
            Ok(true) => Err(Error::DestinationExists),
            Err(_) => Err(Error::Save),
            Ok(false) => Ok(()),
        };
        if let Err(error) = destination {
            self.cancel()?;
            return Err(error);
        }
        let (certificate, mut signatures) =
            self.sign_all_bytes(&|| cancelled.load(Ordering::Acquire) || reply_closed())?;
        let signature = signatures.pop().ok_or(Error::Response)?;
        let response = SignResponse::new(&certificate, &signature).map_err(|_| Error::Response)?;
        if reply_closed() {
            return Err(Error::Cancelled);
        }
        save_new(path, &signature, cancelled)?;
        Ok(response)
    }

    /// Sign every reviewed document in a browser local JSON batch, confirm provider
    /// cleanup before returning any output, and encode the bounded [`BatchResponse`].
    pub fn sign_batch_for_browser_if_active(
        mut self,
        item_ids: Vec<String>,
        stop_on_error: bool,
        need_cert: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<BatchResponse, Error> {
        if self.reviews.is_empty() || self.reviews.len() != item_ids.len() {
            self.cancel()?;
            return Err(Error::Response);
        }
        let native_deadline = self
            .native_source
            .filter(|source| {
                !matches!(
                    source,
                    native::NativeSource::Pkcs11 | native::NativeSource::DniePcsc
                )
            })
            .map(|_| std::time::Instant::now() + std::time::Duration::from_secs(120));
        let expired = || native_deadline.is_some_and(|end| std::time::Instant::now() >= end);
        let inactive = || cancelled() || expired();
        let mut session = self.session.take().expect("live session");
        let certificate = session.identity().certificate_der.clone();
        let reviews = std::mem::take(&mut self.reviews);
        let execution = if cancelled() {
            Err(Error::Cancelled)
        } else {
            let mut results = Vec::with_capacity(reviews.len());
            let mut aborted: Option<Error> = None;
            let mut stopped = false;
            for (id, review) in item_ids.into_iter().zip(reviews) {
                if stopped {
                    results.push(BatchItemResult {
                        id,
                        status: BatchItemStatus::Skipped,
                        signature: None,
                        description: Some("Skipped after earlier error".into()),
                    });
                    continue;
                }
                if inactive() {
                    aborted = Some(if cancelled() {
                        Error::Cancelled
                    } else {
                        Error::AuthorizationTimedOut
                    });
                    break;
                }
                match review
                    .approve()
                    .sign(&mut session.cancellable_with(inactive))
                {
                    Ok(signed) => results.push(BatchItemResult {
                        id,
                        status: BatchItemStatus::DoneAndSaved,
                        signature: Some(signed),
                        description: None,
                    }),
                    Err(_) => {
                        results.push(BatchItemResult {
                            id,
                            status: BatchItemStatus::ErrorPost,
                            signature: None,
                            description: Some("Signing failed".into()),
                        });
                        if stop_on_error {
                            stopped = true;
                        }
                    }
                }
            }
            match aborted {
                Some(error) => Err(error),
                None => Ok(results),
            }
        };
        let cleanup = session.close().map_err(Error::Provider);
        cleanup?;
        let results = execution?;
        if cancelled() {
            return Err(Error::Cancelled);
        }
        BatchResponse::new(&results, need_cert.then_some(certificate.as_slice()))
            .map_err(|_| Error::Response)
    }

    /// Execute a browser remote server-assisted triphase batch (`batchpresignerurl` /
    /// `batchpostsignerurl`), confirm provider cleanup before returning any output,
    /// and encode the bounded [`BatchResponse`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_remote_triphase_batch_for_browser_if_active(
        mut self,
        format: firmica_protocol::signing::RemoteBatchFormat,
        raw_batch: Vec<u8>,
        presigner_url: String,
        postsigner_url: String,
        algorithm: SignatureAlgorithm,
        need_cert: bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<BatchResponse, Error> {
        let native_deadline = self
            .native_source
            .filter(|source| {
                !matches!(
                    source,
                    native::NativeSource::Pkcs11 | native::NativeSource::DniePcsc
                )
            })
            .map(|_| std::time::Instant::now() + std::time::Duration::from_secs(120));
        let expired = || native_deadline.is_some_and(|end| std::time::Instant::now() >= end);
        let inactive = || cancelled() || expired();

        let mut session = self.session.take().expect("live session");
        let certificate = session.identity().certificate_der.clone();
        let net_format = match format {
            firmica_protocol::signing::RemoteBatchFormat::Json => {
                firmica_net::TriphaseBatchFormat::Json
            }
            firmica_protocol::signing::RemoteBatchFormat::Xml => {
                firmica_net::TriphaseBatchFormat::Xml
            }
        };
        let client = firmica_net::TriphaseBatchClient::new(self.proxy.clone());
        let execution = if cancelled() {
            Err(Error::Cancelled)
        } else {
            client
                .execute_remote_batch_blocking(
                    net_format,
                    &raw_batch,
                    &presigner_url,
                    &postsigner_url,
                    algorithm,
                    &mut session.cancellable_with(inactive),
                    &inactive,
                )
                .map_err(|err| match err {
                    firmica_net::TriphaseError::Cancelled => Error::Cancelled,
                    _ => Error::Response,
                })
        };
        let cleanup = session.close().map_err(Error::Provider);
        cleanup?;
        let raw_result = execution?;
        if cancelled() {
            return Err(Error::Cancelled);
        }
        BatchResponse::from_raw_triphase(&raw_result, need_cert.then_some(certificate.as_slice()))
            .map_err(|_| Error::Response)
    }

    fn sign_all_bytes(
        mut self,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(Vec<u8>, Vec<Vec<u8>>), Error> {
        let native_deadline = self
            .native_source
            .filter(|source| {
                !matches!(
                    source,
                    native::NativeSource::Pkcs11 | native::NativeSource::DniePcsc
                )
            })
            .map(|_| std::time::Instant::now() + std::time::Duration::from_secs(120));
        let expired = || native_deadline.is_some_and(|end| std::time::Instant::now() >= end);
        let inactive = || cancelled() || expired();
        let mut session = self.session.take().expect("live session");
        let certificate = session.identity().certificate_der.clone();
        let reviews = std::mem::take(&mut self.reviews);
        let tsa_endpoint = match self.tsa_url.as_deref() {
            Some(url) => match firmica_transport::tsa::validate_tsa_url(url) {
                Ok(parsed) => Some(parsed),
                Err(_) => {
                    session.close_if_active(&inactive)?;
                    return Err(Error::Timestamp);
                }
            },
            None => None,
        };
        let tsa_client = match tsa_endpoint.as_ref() {
            Some(_) => match firmica_transport::NetClient::for_proxy(self.proxy.clone()) {
                Ok(client) => Some(client),
                Err(_) => {
                    session.close_if_active(&inactive)?;
                    return Err(Error::Timestamp);
                }
            },
            None => None,
        };
        let result = if cancelled() {
            Err(Error::Cancelled)
        } else {
            let mut outputs = Vec::with_capacity(reviews.len());
            let mut signing_error = None;
            for review in reviews {
                if inactive() {
                    signing_error = Some(if cancelled() {
                        Error::Cancelled
                    } else {
                        Error::AuthorizationTimedOut
                    });
                    break;
                }
                let signed = if let (Some(endpoint), Some(client)) =
                    (tsa_endpoint.as_ref(), tsa_client.as_ref())
                {
                    match random_tsa_nonce() {
                        Ok(nonce) => review.approve().sign_with_timestamp(
                            &mut session.cancellable_with(inactive),
                            self.tsa_digest,
                            nonce,
                            |request_der| {
                                if inactive() {
                                    return Err(ApprovalError::TimestampFailed);
                                }
                                client
                                    .request_timestamp_blocking(endpoint, request_der)
                                    .map_err(|_| ApprovalError::TimestampFailed)
                            },
                        ),
                        Err(error) => {
                            signing_error = Some(error);
                            break;
                        }
                    }
                } else {
                    review
                        .approve()
                        .sign(&mut session.cancellable_with(inactive))
                };
                match signed {
                    Ok(signed) => outputs.push(signed),
                    Err(ApprovalError::TimestampFailed) => {
                        signing_error = Some(Error::Timestamp);
                        break;
                    }
                    Err(error) => {
                        signing_error = Some(Error::Approval(error));
                        break;
                    }
                }
            }
            match signing_error {
                Some(error) => Err(error),
                None => Ok(outputs),
            }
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

fn random_tsa_nonce() -> Result<u64, Error> {
    let mut buf = [0u8; 8];
    for _ in 0..8 {
        openssl::rand::rand_bytes(&mut buf).map_err(|_| Error::Timestamp)?;
        let value = u64::from_be_bytes(buf);
        if value != 0 {
            return Ok(value);
        }
    }
    Err(Error::Timestamp)
}

/// Append an explicit-consent RFC 3161 PDF Document Timestamp (`/Type /DocTimeStamp`,
/// `/SubFilter /ETSI.RFC3161`) to `pdf_bytes` and save privately to `destination`
/// without overwriting existing files or symlinks.
///
/// Only the SHA-256 digest of the PDF byte range is sent to `tsa_url` (never PDF bytes).
/// Returns the stamped PDF bytes on success so the caller can hand them directly to Verify.
pub fn timestamp_pdf_and_save(
    pdf_bytes: &[u8],
    tsa_url: &str,
    destination: &Path,
    cancelled: &AtomicBool,
) -> Result<Vec<u8>, Error> {
    if std::fs::symlink_metadata(destination).is_ok() {
        return Err(Error::DestinationExists);
    }
    match destination.try_exists() {
        Ok(true) => return Err(Error::DestinationExists),
        Err(_) => return Err(Error::Save),
        Ok(false) => {}
    }
    let endpoint =
        firmica_transport::tsa::validate_tsa_url(tsa_url.trim()).map_err(|_| Error::Timestamp)?;
    let cfg = crate::signing_config::load().unwrap_or_default();
    let tsa_digest = cfg.crypto_agility_policy().tsa_digest;
    let proxy = cfg.active_proxy();
    let nonce = random_tsa_nonce()?;
    let stamped =
        firmica_core::signing::timestamp_pdf(pdf_bytes, tsa_digest, nonce, None, |request_der| {
            if cancelled.load(Ordering::Acquire) {
                return Err(ApprovalError::TimestampFailed);
            }
            firmica_transport::NetClient::for_proxy(proxy.clone())
                .map_err(|_| ApprovalError::TimestampFailed)?
                .request_timestamp_blocking(&endpoint, request_der)
                .map_err(|_| ApprovalError::TimestampFailed)
        })
        .map_err(|error| match error {
            ApprovalError::TimestampFailed => Error::Timestamp,
            other => Error::Approval(other),
        })?;
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    save_private_file(destination, &stamped, cancelled)?;
    Ok(stamped)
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

/// Resolve non-colliding batch output paths in `directory` using the user's configured
/// filename template and collision policy (`auto_increment` or `fail`).
pub fn resolve_batch_output_paths(
    directory: &Path,
    reviews: &[SigningReview],
    cfg: &crate::signing_config::SigningConfig,
) -> Result<Vec<PathBuf>, Error> {
    if !std::fs::metadata(directory)
        .map_err(|_| Error::Save)?
        .is_dir()
    {
        return Err(Error::Save);
    }
    let mut used = HashSet::with_capacity(reviews.len());
    let mut paths = Vec::with_capacity(reviews.len());
    for review in reviews {
        let base = cfg.suggested_output_filename(review.document_name(), review.format());
        let initial = cfg.resolve_non_colliding_path(&directory.join(&base));
        let mut candidate_name = initial
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&base)
            .to_owned();
        let (stem, ext) = match candidate_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s.to_owned(), Some(e.to_owned())),
            _ => (candidate_name.clone(), None),
        };
        let mut counter = 2_usize;
        while !used.insert(candidate_name.to_ascii_lowercase()) {
            candidate_name = match &ext {
                Some(e) => format!("{stem}-{counter}.{e}"),
                None => format!("{stem}-{counter}"),
            };
            counter += 1;
        }
        paths.push(directory.join(candidate_name));
    }
    Ok(paths)
}

/// Atomically publish a batch of signed buffers to `destinations` in `directory`
/// without overwriting any existing file or symlink.
pub fn save_batch_private_files(
    directory: &Path,
    destinations: &[PathBuf],
    signatures: &[Vec<u8>],
    cancelled: &AtomicBool,
) -> Result<(), Error> {
    save_all_new(directory, destinations, signatures, cancelled)
}

fn batch_output_paths(directory: &Path, reviews: &[SigningReview]) -> Result<Vec<PathBuf>, Error> {
    if !std::fs::metadata(directory)
        .map_err(|_| Error::Save)?
        .is_dir()
    {
        return Err(Error::Save);
    }
    let mut used = HashSet::with_capacity(reviews.len());
    let mut paths = Vec::with_capacity(reviews.len());
    for review in reviews {
        let extension = review.format().extension();
        let base = firmica_signing::format::signed_filename(review.document_name(), extension);
        let suffix = format!(".{extension}");
        let stem = base.strip_suffix(&suffix).unwrap_or(&base);
        let mut candidate = base.clone();
        let mut counter = 2_usize;
        while !used.insert(candidate.to_ascii_lowercase()) {
            candidate = format!("{stem}-{counter}{suffix}");
            counter += 1;
        }
        paths.push(directory.join(candidate));
    }
    Ok(paths)
}

fn save_all_new(
    directory: &Path,
    destinations: &[PathBuf],
    signatures: &[Vec<u8>],
    cancelled: &AtomicBool,
) -> Result<(), Error> {
    if destinations.len() != signatures.len() {
        return Err(Error::Save);
    }
    let mut staged = Vec::with_capacity(destinations.len());
    for (path, signature) in destinations.iter().zip(signatures) {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        let mut temporary = tempfile::NamedTempFile::new_in(directory).map_err(|_| Error::Save)?;
        #[cfg(target_os = "macos")]
        crate::private_fs::ensure_no_acl(temporary.as_file()).map_err(|_| Error::Save)?;
        temporary.write_all(signature).map_err(|_| Error::Save)?;
        temporary.as_file().sync_all().map_err(|_| Error::Save)?;
        staged.push((temporary, path));
    }
    if cancelled.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    for (temporary, path) in staged {
        temporary.persist_noclobber(path).map_err(|error| {
            if error.error.kind() == std::io::ErrorKind::AlreadyExists {
                Error::DestinationExists
            } else {
                Error::Save
            }
        })?;
    }
    Ok(())
}

/// Publish reviewed bytes to a new private file (`0600` on Unix) without
/// overwriting existing files or symlinks.
pub fn save_private_file(path: &Path, bytes: &[u8], cancelled: &AtomicBool) -> Result<(), Error> {
    match path.try_exists() {
        Ok(true) => return Err(Error::DestinationExists),
        Err(_) => return Err(Error::Save),
        Ok(false) => {}
    }
    save_new(path, bytes, cancelled)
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

    #[cfg(debug_assertions)]
    #[test]
    fn dx_debug_worker_lookup_resolves_target_debug_worker_with_same_checks() {
        let temp = tempfile::tempdir().unwrap();
        let app_dir = temp.path().join("target/dx/firmica/debug/linux/app");
        let debug_dir = temp.path().join("target/debug");
        fs::create_dir_all(&app_dir).unwrap();
        fs::create_dir_all(&debug_dir).unwrap();
        let application = app_dir.join(if cfg!(windows) {
            "firmica.exe"
        } else {
            "firmica"
        });
        fs::write(&application, b"synthetic dx application").unwrap();
        assert!(matches!(
            worker_in_dx_debug_target(&application),
            Err(Error::MissingWorker)
        ));
        let worker = debug_dir.join(worker_filename());
        fs::write(&worker, b"synthetic debug worker").unwrap();
        assert_eq!(worker_in_dx_debug_target(&application).unwrap(), worker);
    }

    #[test]
    fn batch_publication_is_private_disambiguates_names_and_honors_cancellation() {
        let temp = tempfile::tempdir().unwrap();
        let active = AtomicBool::new(false);
        let first = temp.path().join("doc-signed.pdf");
        let second = temp.path().join("doc-signed-2.pdf");
        save_all_new(
            temp.path(),
            &[first.clone(), second.clone()],
            &[b"first".to_vec(), b"second".to_vec()],
            &active,
        )
        .unwrap();
        assert_eq!(fs::read(&first).unwrap(), b"first");
        assert_eq!(fs::read(&second).unwrap(), b"second");
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            assert_eq!(first.metadata().unwrap().mode() & 0o777, 0o600);
            assert_eq!(second.metadata().unwrap().mode() & 0o777, 0o600);
        }

        // Cancelled batch leaves no new files or leftover temporaries.
        let c1 = temp.path().join("cancelled-1.csig");
        let c2 = temp.path().join("cancelled-2.csig");
        assert!(matches!(
            save_all_new(
                temp.path(),
                &[c1.clone(), c2.clone()],
                &[b"a".to_vec(), b"b".to_vec()],
                &AtomicBool::new(true),
            ),
            Err(Error::Cancelled)
        ));
        assert!(!c1.exists() && !c2.exists());
        assert_eq!(fs::read_dir(temp.path()).unwrap().count(), 2);
    }
}
