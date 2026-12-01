//! Resource-controlled PKCS#12 and PKCS#11 signing in a separate native process.
//!
//! Linux workers set a 256 MiB address-space limit, a cumulative five-second CPU
//! limit and non-dumpable status before reading credentials. Parent pipe I/O uses
//! nonblocking descriptors with operation-specific absolute deadlines. These are
//! resource controls, not a filesystem/network sandbox or a trust decision.
//! Windows starts workers suspended, assigns a kill-on-close job with 256 MiB
//! committed-memory, five-second user CPU and one-process limits, then resumes.
//! Owned pipe I/O threads have the same operation deadlines; failure terminates
//! and reaps the worker before releasing IPC buffers. Cleanup has a separate
//! ten-second deadline. Windows requests WER no-heap/no-UI reporting; privileged
//! dumps and machine LocalDumps policies are outside this guarantee.
//! macOS installs CPU/core limits and denies debugger attachment before reading
//! credentials. A parent watchdog samples physical footprint every 50 ms and kills
//! workers above 256 MiB, including while idle. This threshold permits brief
//! overshoot; it is not a hard allocation cap. Native crash reports and privileged
//! inspection remain outside this guarantee.
//! Other platforms fail closed; no in-process fallback is used.
//!
//! The worker keeps the unlocked private key until explicit close or abandonment.
//! Only public identity metadata and verified signatures return over anonymous
//! pipes. Passwords/containers are never command arguments or temporary files.
//! Rust-owned IPC buffers are cleared on drop; native OpenSSL copies, swap and
//! privileged process inspection remain subject to the host's protections.
//!
//! Operations block. Call outside the UI loop. Obtain consent and apply certificate
//! policy separately, then **close successfully before publishing any signature**.

#![deny(unsafe_code)]
#![deny(missing_docs)]

use firmica_certificates::{CertificateError, MAX_PKCS12_BYTES};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::{path::Path, time::Duration};

#[cfg(all(test, any(target_os = "linux", windows)))]
#[path = "../tests/support/mod.rs"]
mod test_support;

#[cfg(all(test, target_os = "linux"))]
mod lifecycle_tests;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod deadline;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod java;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod keystore;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod nss;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod pbe;
mod pkcs11;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[allow(unsafe_code)]
mod pkcs12_bags;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod pkcs8;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod process;
#[cfg(windows)]
#[allow(unsafe_code)]
#[path = "windows.rs"]
mod process;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod wire;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use keystore::{
    JavaCertificate, JavaFormat, JavaStore, KeyStore, KeyStoreEntry, KeyStoreFormat,
    MAX_JAVA_STORE_BYTES,
};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use nss::{discover_nss, NssCertificate};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use pkcs11::fingerprint_pkcs11_module;
pub use pkcs11::{
    discover_pkcs11, discover_pkcs11_if_active, discover_pkcs11_with_fingerprint,
    Pkcs11Certificate, Pkcs11Pins, Pkcs11Token,
};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use pkcs8::{
    Pkcs8Certificates, MAX_PKCS8_CHAIN_BYTES, MAX_PKCS8_KEY_BYTES, MAX_PKCS8_LEAF_BYTES,
};

/// In-memory parser entry points for the repository fuzz targets.
#[cfg(all(
    feature = "fuzzing",
    any(target_os = "linux", target_os = "macos", windows)
))]
#[doc(hidden)]
pub mod fuzzing {
    pub use super::wire::accepts_frame;

    /// Parses a Java keystore body using a synthetic integrity trailer.
    pub fn java_keystore(bytes: &[u8]) -> bool {
        super::java::store::accepts_body(bytes)
    }

    /// Parses PKCS#12 SafeBags and associates identities without performing KDFs.
    pub fn pkcs12_safes(bytes: &[u8]) -> bool {
        super::pkcs12_bags::accepts_safes(bytes)
    }

    /// Checks the encrypted PKCS#8 envelope and protection parameters without decrypting.
    pub fn encrypted_pkcs8(bytes: &[u8]) -> bool {
        super::pkcs8::accepts_encrypted(bytes)
    }
}

/// Maximum UTF-8 password length accepted before launching a worker.
pub const MAX_PASSWORD_BYTES: usize = 4096;
/// Maximum message length sent through [`SigningKey::sign`] (1 MiB).
/// Larger messages can use the fixed-size SHA-256 digest input.
pub const MAX_SIGNING_INPUT_BYTES: usize = 1024 * 1024;
pub use firmica_signing::limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES};
/// Hard Linux address-space limit for each worker (256 MiB).
pub const MAX_ADDRESS_SPACE_BYTES: u64 = 256 * 1024 * 1024;
/// Windows per-worker committed-memory limit (256 MiB), not virtual address space.
pub const MAX_COMMITTED_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// macOS supervised physical-footprint threshold (256 MiB); brief overshoot is possible.
pub const MAX_PHYSICAL_FOOTPRINT_BYTES: u64 = 256 * 1024 * 1024;
/// Hard cumulative CPU-time limit, not per operation (Windows: user-mode time only).
pub const MAX_CPU_SECONDS: u64 = 5;
/// Deadline for starting the worker, non-interactive work and checked close.
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum wait for a combined PKCS#11 authentication or signing call.
pub const TOKEN_INTERACTION_TIMEOUT: Duration = Duration::from_secs(120);
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
const TERMINATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Static failures without credentials, file paths, certificate data or native stacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum WorkerError {
    /// No tested native resource-control implementation exists for this platform.
    #[error("controlled key import is unavailable on this platform")]
    UnsupportedPlatform,
    /// The executable path is not absolute or input exceeds the documented limits.
    #[error("invalid key-worker input")]
    InvalidInput,
    /// Native PKCS#12 import rejected the selected container.
    #[error(transparent)]
    Import(#[from] CertificateError),
    /// A deadline expired. The worker is terminated and must not be reused.
    #[error("the key worker exceeded its operation deadline")]
    TimedOut,
    /// The operation was cancelled. Any worker started by it has been reaped.
    #[error("the key-worker operation was cancelled")]
    Cancelled,
    /// Startup, I/O or process termination failed; the reason is not inferred.
    #[error("the key worker is unavailable")]
    Unavailable,
    /// An unexpected, malformed or oversized IPC response was received.
    #[error("invalid key-worker response")]
    Protocol,
    /// Process cleanup could not be confirmed. Do not publish previous results.
    #[error("key-worker cleanup could not be confirmed")]
    CleanupFailed,
    /// The token could not authenticate with the supplied credentials.
    #[error("PKCS#11 authentication failed")]
    TokenAuthentication,
    /// The selected certificate or token object changed or disappeared.
    #[error("the selected PKCS#11 identity is unavailable or ambiguous")]
    TokenIdentity,
    /// The selected token key has no supported signing capability.
    #[error("the selected PKCS#11 identity cannot sign")]
    TokenUnsupported,
    /// The module differs from the locally authorized binary.
    #[error("the configured PKCS#11 module has changed")]
    TokenModuleChanged,
    /// The primary password did not unlock the selected NSS software database.
    #[error("NSS primary password authentication failed")]
    NssAuthentication,
    /// The selected NSS database or certificate changed or has no matching key.
    #[error("the selected NSS identity is unavailable")]
    NssIdentity,
    /// A compatible NSS runtime could not be loaded or initialized.
    #[error("NSS 3.98 or later is unavailable in the supported runtime locations")]
    NssRuntime,
}

/// A signing-key proxy with no private-key export operation, `Clone` or `Debug`.
///
/// Dropping an unclosed proxy terminates/reaps its worker on a best-effort basis.
/// Use [`Self::close`] to detect cleanup failures before publishing results.
pub struct WorkerKey {
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    process: Option<process::Process>,
    failure: Option<WorkerError>,
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    work_timeout: Duration,
}

impl WorkerKey {
    /// Import a caller-selected local container in a trusted worker executable.
    ///
    /// `executable` must be an absolute path to the packaged `firmica-key-worker`
    /// binary from this build; its ownership/integrity is the caller's responsibility.
    /// Input ownership is transferred so the container/password are cleared on drop.
    /// This does not clear copies retained by callers or validate certificate policy.
    ///
    /// # Errors
    /// Rejects unsupported platforms, invalid size/password/path, import failures,
    /// missing worker, oversized public identity, malformed IPC and deadlines.
    ///
    /// ```no_run
    /// use firmica_key_worker::WorkerKey;
    /// use firmica_signing::{CertificateIdentity, SigningKey};
    /// use secrecy::{SecretBox, SecretString};
    /// use std::path::Path;
    ///
    /// fn inspect_selected_container(
    ///     executable: &Path, container: SecretBox<Vec<u8>>, password: SecretString,
    /// ) -> Result<CertificateIdentity, Box<dyn std::error::Error>> {
    ///     let key = WorkerKey::import(executable, container, password)?;
    ///     let identity = key.identity().clone();
    ///     key.close()?;
    ///     Ok(identity)
    /// }
    /// ```
    pub fn import(
        executable: &Path,
        container: SecretBox<Vec<u8>>,
        password: SecretString,
    ) -> Result<Self, WorkerError> {
        Self::import_if_active(executable, container, password, &|| false)
    }

    /// Import while observing a caller-supplied cancellation check.
    ///
    /// # Errors
    /// Also reports cancellation or failure to reap the cancelled worker.
    pub fn import_if_active(
        executable: &Path,
        container: SecretBox<Vec<u8>>,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        if !cfg!(any(target_os = "linux", target_os = "macos", windows)) {
            return Err(WorkerError::UnsupportedPlatform);
        }
        if !executable.is_absolute()
            || container.expose_secret().is_empty()
            || container.expose_secret().len() > MAX_PKCS12_BYTES
            || password.expose_secret().len() > MAX_PASSWORD_BYTES
            || password.expose_secret().contains('\0')
        {
            return Err(WorkerError::InvalidInput);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let frame = wire::import_request(container.expose_secret(), password.expose_secret())?;
            drop(container);
            drop(password);
            Self::connect(
                || process::Process::spawn(executable),
                frame,
                OPERATION_TIMEOUT,
                cancelled,
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        unreachable!()
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn connect(
        spawn: impl FnOnce() -> Result<process::Process, WorkerError>,
        frame: SecretBox<Vec<u8>>,
        work_timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        use deadline::Deadline;
        let startup = Deadline::new(OPERATION_TIMEOUT, cancelled);
        startup.remaining()?;
        let mut process = spawn()?;
        let result = (|| {
            if process.receive(startup)?.expose_secret() != wire::HELLO {
                return Err(WorkerError::Protocol);
            }
            process.send(&frame, Deadline::new(OPERATION_TIMEOUT, cancelled))?;
            drop(frame);
            wire::decode_identity(
                process
                    .receive(Deadline::new(work_timeout, cancelled))?
                    .expose_secret(),
            )
        })();
        match result {
            Ok((identity, capabilities)) => Ok(Self {
                identity,
                capabilities,
                process: Some(process),
                failure: None,
                work_timeout,
            }),
            Err(error) => Err(process.abort(error)),
        }
    }

    /// Destroy the worker's key, confirm its acknowledgement and successful exit.
    ///
    /// # Errors
    /// Returns the prior worker failure if the session was invalidated; otherwise
    /// reports protocol, deadline, exit or cleanup failure. Any error blocks result
    /// publication. Dropping the proxy is not an equivalent success acknowledgement.
    pub fn close(self) -> Result<(), WorkerError> {
        self.close_if_active(&|| false)
    }

    /// Confirm clean shutdown, or terminate and reap the worker on cancellation.
    ///
    /// # Errors
    /// A cancelled or failed close withholds all previous output.
    pub fn close_if_active(self, cancelled: &dyn Fn() -> bool) -> Result<(), WorkerError> {
        if let Some(error) = self.failure {
            return Err(error);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let mut this = self;
            let mut process = this.process.take().ok_or(WorkerError::Unavailable)?;
            let deadline = deadline::Deadline::new(OPERATION_TIMEOUT, cancelled);
            let result = (|| {
                process.send(&SecretBox::new(Box::new(vec![wire::CLOSE])), deadline)?;
                let reply = process.receive(deadline)?;
                if reply.expose_secret() != &[wire::CLOSED] {
                    return Err(wire::pkcs11::decode_error(reply.expose_secret())
                        .unwrap_or(WorkerError::Protocol));
                }
                process.finish(deadline)
            })();
            match result {
                Ok(()) => Ok(()),
                Err(error) => Err(process.abort(error)),
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = cancelled;
            Err(WorkerError::UnsupportedPlatform)
        }
    }
}

impl SigningKey for WorkerKey {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }
    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        self.sign_if_active(algorithm, input, &|| false)
    }
}

impl WorkerKey {
    /// Request a signature while observing cancellation. A cancellation during
    /// IPC terminates and reaps the worker. Hardware already running may finish.
    ///
    /// # Errors
    /// Returns a signing error on cancellation, unsupported input or worker
    /// failure. Call `close` to confirm cleanup before publishing a result.
    pub fn sign_if_active(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Signature, SigningError> {
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: input.kind(),
        }) || matches!(input, SigningInput::Message(bytes) if bytes.len() > MAX_SIGNING_INPUT_BYTES)
        {
            return Err(SigningError::UnsupportedOperation);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            let process = self.process.as_mut().ok_or(SigningError::BackendFailure)?;
            let result = (|| {
                process.send(
                    &wire::sign_request(algorithm, input)?,
                    deadline::Deadline::new(OPERATION_TIMEOUT, cancelled),
                )?;
                let work = deadline::Deadline::new(self.work_timeout, cancelled);
                wire::decode_signature(process.receive(work)?.expose_secret(), algorithm)
            })();
            match result {
                Ok(signature) => Ok(signature),
                Err(error) => {
                    self.failure = Some(self.process.take().expect("active worker").abort(error));
                    Err(SigningError::BackendFailure)
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = cancelled;
            Err(SigningError::UnsupportedOperation)
        }
    }
}

/// Run the worker's stdio protocol; only call from a dedicated child-process entry point.
///
/// Linux installs resource controls and non-dumpable status. Windows verifies
/// its parent-installed job limits and requests WER no-heap/no-UI reporting.
/// macOS installs CPU/core limits and denies debugger attachment.
/// All complete before reading credentials. Do not call from the application process or UI.
///
/// # Errors
/// Fails closed on other platforms or if controls cannot be installed, and rejects
/// malformed/oversized commands. EOF destroys any imported key. No diagnostics are
/// written to stdout/stderr. The binary exits nonzero on protocol/system failures.
pub fn serve() -> Result<(), WorkerError> {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        wire::serve()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Err(WorkerError::UnsupportedPlatform)
    }
}
