#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use crate::{deadline::Deadline, process, wire, Pkcs8Certificates, OPERATION_TIMEOUT};
use crate::{WorkerError, MAX_SIGNING_INPUT_BYTES};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use secrecy::{ExposeSecret, SecretBox, SecretString};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use std::{path::Path, time::Duration};

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod nss;
pub(crate) mod pkcs11;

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
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    fn connect(
        spawn: impl FnOnce() -> Result<process::Process, WorkerError>,
        frame: SecretBox<Vec<u8>>,
        work_timeout: Duration,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        let mut process = start(spawn, cancelled)?;
        let result = (|| {
            process.send(&frame, Deadline::new(OPERATION_TIMEOUT, cancelled))?;
            drop(frame);
            wire::decode_identity(
                process
                    .receive(Deadline::new(work_timeout, cancelled))?
                    .expose_secret(),
            )
        })();
        match result {
            Ok((identity, capabilities)) => Ok(Self::from_open_process(
                identity,
                capabilities,
                process,
                work_timeout,
            )),
            Err(error) => Err(process.abort(error)),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    pub(crate) fn from_open_process(
        identity: CertificateIdentity,
        capabilities: Vec<SigningCapability>,
        process: process::Process,
        work_timeout: Duration,
    ) -> Self {
        Self {
            identity,
            capabilities,
            process: Some(process),
            failure: None,
            work_timeout,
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
            let deadline = Deadline::new(OPERATION_TIMEOUT, cancelled);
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
                    Deadline::new(OPERATION_TIMEOUT, cancelled),
                )?;
                let work = Deadline::new(self.work_timeout, cancelled);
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

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl WorkerKey {
    /// Import an encrypted PKCS#8 key with the explicitly paired certificate.
    /// The worker validates the public-key association without signing a probe.
    ///
    /// # Errors
    /// Rejects malformed or unsupported protection, an invalid password, a key
    /// mismatch, oversized inputs and worker failures.
    pub fn import_pkcs8(
        executable: &Path,
        encrypted: SecretBox<Vec<u8>>,
        certificates: Pkcs8Certificates,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput);
        }
        let request = wire::pkcs8::request(
            encrypted.expose_secret(),
            &certificates,
            password.expose_secret(),
        )?;
        drop(encrypted);
        drop(password);
        Self::connect(
            || crate::process::Process::spawn(executable),
            request,
            OPERATION_TIMEOUT,
            cancelled,
        )
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn start(
    spawn: impl FnOnce() -> Result<process::Process, WorkerError>,
    cancelled: &dyn Fn() -> bool,
) -> Result<process::Process, WorkerError> {
    let startup = Deadline::new(OPERATION_TIMEOUT, cancelled);
    startup.remaining()?;
    let mut process = spawn()?;
    match process.receive(startup) {
        Ok(reply) if reply.expose_secret().as_slice() == wire::HELLO => Ok(process),
        Ok(_) => Err(process.abort(WorkerError::Protocol)),
        Err(error) => Err(process.abort(error)),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn discover<T>(
    spawn: impl FnOnce() -> Result<process::Process, WorkerError>,
    request: wire::Frame,
    cancelled: &dyn Fn() -> bool,
    decode: impl FnOnce(&[u8]) -> Result<T, WorkerError>,
) -> Result<T, WorkerError> {
    let mut process = start(spawn, cancelled)?;
    let result = (|| {
        let deadline = Deadline::new(OPERATION_TIMEOUT, cancelled);
        process.send(&request, deadline)?;
        let reply = process.receive(deadline)?;
        process.finish(Deadline::new(OPERATION_TIMEOUT, cancelled))?;
        decode(reply.expose_secret())
    })();
    result.map_err(|error| process.abort(error))
}

#[cfg(all(test, target_os = "linux"))]
mod lifecycle_tests {
    use super::*;
    use crate::{discover_pkcs11, Pkcs11Pins};
    use std::{
        fs,
        path::{Path, PathBuf},
        time::Instant,
    };

    const MODULE: &str = "/test-module";
    const CERTIFICATE: &str = "pkcs11:serial=123;id=%01;type=cert";
    const ALGORITHM: SignatureAlgorithm = SignatureAlgorithm::RsaPkcs1v15Sha256;

    fn pins() -> Pkcs11Pins {
        Pkcs11Pins {
            user: "synthetic-only".into(),
            context: None,
        }
    }

    fn fixture(mode: &str) -> (tempfile::TempDir, PathBuf) {
        let executable = crate::test_support::worker_fixture();
        let directory = tempfile::tempdir_in(executable.parent().unwrap()).unwrap();
        let worker = directory.path().join(mode);
        fs::hard_link(executable, &worker).unwrap();
        (directory, worker)
    }

    fn assert_reaped(worker: &Path) {
        let pid = fs::read_to_string(worker.with_extension("pid")).unwrap();
        assert!(!Path::new("/proc").join(pid).exists());
    }

    #[test]
    fn token_authentication_may_finish_after_the_software_deadline() {
        let (_directory, worker) = fixture("token-slow");
        let start = Instant::now();
        WorkerKey::open_pkcs11(
            &worker,
            Path::new(MODULE),
            None,
            CERTIFICATE,
            pins(),
            &|| false,
        )
        .unwrap()
        .close()
        .unwrap();
        assert!(start.elapsed() > OPERATION_TIMEOUT);
        assert_reaped(&worker);
    }

    #[test]
    fn stalled_token_authentication_times_out_and_reaps_the_worker() {
        let (_directory, worker) = fixture("token-open");
        let request =
            wire::pkcs11::open_request(Path::new(MODULE), None, CERTIFICATE, &pins()).unwrap();
        assert_eq!(
            WorkerKey::connect(
                || crate::process::Process::spawn(&worker),
                request,
                Duration::from_millis(250),
                &|| false,
            )
            .err(),
            Some(WorkerError::TimedOut)
        );
        assert!(worker.with_extension("waiting").exists());
        assert_reaped(&worker);
    }

    #[test]
    fn cancellation_reaps_worker_during_discovery_authentication_signing_and_close() {
        for mode in ["token-discovery", "token-open", "token-sign", "token-close"] {
            let (_directory, worker) = fixture(mode);
            let waiting = worker.with_extension("waiting");
            let cancelled = || waiting.exists();
            let start = Instant::now();
            let module = Path::new(MODULE);
            let error = match mode {
                "token-discovery" => discover_pkcs11(&worker, module, None, &cancelled).err(),
                "token-open" => {
                    WorkerKey::open_pkcs11(&worker, module, None, CERTIFICATE, pins(), &cancelled)
                        .err()
                }
                _ => {
                    let mut key =
                        WorkerKey::open_pkcs11(&worker, module, None, CERTIFICATE, pins(), &|| {
                            false
                        })
                        .unwrap();
                    let result =
                        key.sign_if_active(ALGORITHM, SigningInput::Message(b"test"), &cancelled);
                    assert_eq!(result.is_err(), mode == "token-sign");
                    key.close_if_active(&cancelled).err()
                }
            };
            assert_eq!(error, Some(WorkerError::Cancelled));
            assert!(start.elapsed() < OPERATION_TIMEOUT);
            assert_reaped(&worker);
        }
    }
}
