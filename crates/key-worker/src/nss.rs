use crate::{
    deadline::Deadline, process::Process, wire, WorkerError, WorkerKey, OPERATION_TIMEOUT,
};
use firmica_signing::SignatureAlgorithm;
use secrecy::{ExposeSecret, SecretString};
use std::path::Path;

#[allow(unsafe_code)]
pub(crate) mod native;
mod profile;
#[allow(unsafe_code)]
mod runtime;

/// The public identity and availability reported by a read-only NSS database.
pub struct NssCertificate {
    /// Opaque reference binding the certificate to the opened database files and directory.
    pub locator: [u8; 48],
    /// Exact certificate bytes.
    pub der: Vec<u8>,
    /// Candidate signing algorithm inferred from the public key.
    pub algorithm: SignatureAlgorithm,
    /// Does the database require authentication before checking for the matching key?
    pub locked: bool,
    /// Does the database contain a matching key visible without authentication?
    pub has_key: bool,
}

/// Discover public software certificates in one locally selected NSS SQL database.
///
/// No authentication is attempted. Only the internal NSS software slot is opened.
/// # Errors
/// Fails on inaccessible databases, missing NSS, cancellation or worker failure.
pub fn discover_nss(
    executable: &Path,
    database: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<NssCertificate>, WorkerError> {
    if cancelled() {
        return Err(WorkerError::Cancelled);
    }
    if !executable.is_absolute() {
        return Err(WorkerError::InvalidInput);
    }
    let request = wire::nss::discovery(database)?;
    let mut process = Process::spawn_nss(executable)?;
    let result = (|| {
        if process
            .receive(Deadline::new(OPERATION_TIMEOUT, cancelled))?
            .expose_secret()
            != wire::HELLO
        {
            return Err(WorkerError::Protocol);
        }
        let deadline = Deadline::new(OPERATION_TIMEOUT, cancelled);
        process.send(&request, deadline)?;
        let reply = process.receive(deadline)?;
        process.finish(Deadline::new(OPERATION_TIMEOUT, cancelled))?;
        wire::nss::decode_reply(reply.expose_secret())
    })();
    result.map_err(|error| process.abort(error))
}

impl WorkerKey {
    /// Open a locally selected NSS software identity for one signature.
    ///
    /// The password travels through the worker pipe. Call [Self::close] and check
    /// cleanup before publishing output.
    /// # Errors
    /// Fails for an incorrect password, a stale identity or a worker failure.
    pub fn open_nss(
        executable: &Path,
        database: &Path,
        locator: &[u8; 48],
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput);
        }
        let request = wire::nss::open(database, locator, password.expose_secret())?;
        drop(password);
        Self::connect(
            || Process::spawn_nss(executable),
            request,
            OPERATION_TIMEOUT,
            cancelled,
        )
    }
}
