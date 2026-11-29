use crate::{
    deadline::Deadline, process::Process, wire, WorkerError, WorkerKey, OPERATION_TIMEOUT,
};
use firmica_signing::{CertificateIdentity, SignatureAlgorithm};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::path::Path;

mod protection;
pub(crate) mod store;

pub(crate) use store::{MAX_ALIAS_BYTES, MAX_ENTRIES};

/// Maximum encrypted Java keystore size accepted by the controlled worker.
pub const MAX_JAVA_STORE_BYTES: usize = 8 * 1024 * 1024;

/// Format authenticated by the key worker. JKS and CaseExactJKS share a format.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JavaFormat {
    /// JKS or CaseExactJKS. Aliases are kept with their original case.
    Jks,
    /// SunJCE JCEKS with private-key and certificate entries.
    Jceks,
}

/// Public metadata for one entry of an authenticated Java keystore.
pub struct JavaCertificate {
    /// Store-local index. Only use it with the worker that reported the entry.
    pub index: u8,
    /// Alias from the authenticated store, with original case preserved.
    pub alias: String,
    /// Exact public leaf certificate and additional certificates.
    pub identity: CertificateIdentity,
    /// Candidate algorithm if a supported private-key entry exists for the leaf.
    pub algorithm: Option<SignatureAlgorithm>,
}

/// An authenticated, immutable Java keystore held by a controlled child process.
/// Dropping it aborts the worker on a best-effort basis.
pub struct JavaStore {
    process: Process,
    format: JavaFormat,
    certificates: Vec<JavaCertificate>,
}

impl JavaStore {
    /// Send a selected encrypted file to the packaged worker and verify its
    /// integrity password. Discovery only reads public certificates and aliases.
    ///
    /// # Errors
    /// Rejects malformed or unsupported entries, failed integrity and worker failures.
    pub fn load(
        executable: &Path,
        container: SecretBox<Vec<u8>>,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput);
        }
        let request = wire::java::load(container.expose_secret(), password.expose_secret())?;
        drop(container);
        drop(password);
        let startup = Deadline::new(OPERATION_TIMEOUT, cancelled);
        startup.remaining()?;
        let mut process = Process::spawn(executable)?;
        let result = (|| {
            if process.receive(startup)?.expose_secret() != wire::HELLO {
                return Err(WorkerError::Protocol);
            }
            let deadline = Deadline::new(OPERATION_TIMEOUT, cancelled);
            process.send(&request, deadline)?;
            drop(request);
            wire::java::decode_certificates(process.receive(deadline)?.expose_secret())
        })();
        match result {
            Ok((format, certificates)) => Ok(Self {
                process,
                format,
                certificates,
            }),
            Err(error) => Err(process.abort(error)),
        }
    }

    /// Detected keystore format.
    pub fn format(&self) -> JavaFormat {
        self.format
    }

    /// Public identities from this authenticated snapshot.
    pub fn certificates(&self) -> &[JavaCertificate] {
        &self.certificates
    }

    /// Unlock the selected entry. Consumes the discovery state and returns a
    /// normal key proxy. Check [WorkerKey::close] before publishing a signature.
    ///
    /// # Errors
    /// Rejects an unknown entry, bad password, unmatched certificate or worker failure.
    pub fn unlock(
        mut self,
        index: u8,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<WorkerKey, WorkerError> {
        let outcome = (|| {
            let selected = self
                .certificates
                .iter()
                .find(|certificate| certificate.index == index && certificate.algorithm.is_some())
                .ok_or(WorkerError::Import(
                    firmica_certificates::CertificateError::MissingIdentity,
                ))?;
            let request = wire::java::unlock(index, password.expose_secret())?;
            drop(password);
            let deadline = Deadline::new(OPERATION_TIMEOUT, cancelled);
            self.process.send(&request, deadline)?;
            drop(request);
            let reply = self.process.receive(deadline)?;
            let (identity, capabilities) = wire::decode_identity(reply.expose_secret())?;
            if selected.identity != identity
                || capabilities
                    .iter()
                    .any(|capability| Some(capability.algorithm) != selected.algorithm)
            {
                return Err(WorkerError::Protocol);
            }
            Ok((identity, capabilities))
        })();
        match outcome {
            Ok((identity, capabilities)) => Ok(WorkerKey {
                identity,
                capabilities,
                process: Some(self.process),
                failure: None,
                work_timeout: OPERATION_TIMEOUT,
            }),
            Err(error) => Err(self.process.abort(error)),
        }
    }

    /// Close an authenticated snapshot without unlocking or signing with a key.
    ///
    /// # Errors
    /// Reports an unconfirmed worker exit.
    pub fn close(mut self) -> Result<(), WorkerError> {
        let result = (|| {
            let deadline = Deadline::new(OPERATION_TIMEOUT, &|| false);
            self.process
                .send(&SecretBox::new(Box::new(vec![wire::CLOSE])), deadline)?;
            if self.process.receive(deadline)?.expose_secret().as_slice() != [wire::CLOSED] {
                return Err(WorkerError::Protocol);
            }
            self.process.finish(deadline)
        })();
        result.map_err(|error| self.process.abort(error))
    }
}
