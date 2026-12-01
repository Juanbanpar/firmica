use crate::WorkerError;
use secrecy::SecretString;
use std::path::Path;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) mod signing;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod module_file;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use module_file::fingerprint_pkcs11_module;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn verify_module(
    path: &Path,
    expected: Option<[u8; 32]>,
) -> Result<Option<std::fs::File>, WorkerError> {
    expected
        .map(|expected| {
            let (fingerprint, file) = module_file::fingerprint_and_file(path)?;
            if fingerprint != expected {
                return Err(WorkerError::TokenModuleChanged);
            }
            Ok(file)
        })
        .transpose()
}

/// Explicit PKCS#11 authentication input. Never used for passive discovery.
pub struct Pkcs11Pins {
    /// Token USER PIN. Empty selects the token's protected authentication path.
    pub user: SecretString,
    /// Separate per-signature PIN for an always-authenticate key using host PINs.
    pub context: Option<SecretString>,
}

impl crate::WorkerKey {
    /// Open metadata and usable capabilities for an explicitly selected token certificate.
    ///
    /// Only the packaged worker loads the explicitly trusted module. The certificate URI
    /// must have a nonempty binary object ID. The worker resolves a unique private key
    /// with that ID and performs no signing probe. Call `close` after signing or
    /// cancellation and check its result before publishing any signature.
    ///
    /// # Errors
    /// Fails for invalid paths or locators, unavailable or ambiguous objects, authentication
    /// or policy failures, or worker IPC and cleanup errors.
    pub fn open_pkcs11(
        executable: &Path,
        module: &Path,
        certificate: &str,
        pins: Pkcs11Pins,
    ) -> Result<Self, WorkerError> {
        Self::open_pkcs11_if_active(executable, module, certificate, pins, &|| false)
    }

    /// Open an authenticated token session while observing cancellation.
    ///
    /// # Errors
    /// Also reports cancellation or failure to reap the cancelled worker.
    pub fn open_pkcs11_if_active(
        executable: &Path,
        module: &Path,
        certificate: &str,
        pins: Pkcs11Pins,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        Self::open_pkcs11_with_fingerprint(executable, module, None, certificate, pins, cancelled)
    }

    /// Open a module, checking its approved fingerprint in the controlled worker.
    ///
    /// # Errors
    /// Includes module replacement, authentication, cancellation and worker failures.
    pub fn open_pkcs11_with_fingerprint(
        executable: &Path,
        module: &Path,
        fingerprint: Option<[u8; 32]>,
        certificate: &str,
        pins: Pkcs11Pins,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            if !executable.is_absolute() {
                return Err(WorkerError::InvalidInput);
            }
            let frame = crate::wire::pkcs11::open_request(module, fingerprint, certificate, &pins)?;
            drop(pins);
            Self::connect(
                || crate::process::Process::spawn(executable),
                frame,
                crate::TOKEN_INTERACTION_TIMEOUT,
                cancelled,
            )
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = (executable, module, fingerprint, certificate, pins);
            Err(WorkerError::UnsupportedPlatform)
        }
    }
}

/// A publicly visible, persistent X.509 certificate reported by a PKCS#11 token.
#[derive(Eq, PartialEq)]
pub struct Pkcs11Certificate {
    /// Object URI scoped to its token, without query attributes or credentials.
    pub uri: String,
    /// Exact bytes reported by the token for this certificate.
    pub der: Vec<u8>,
}

/// An initialized PKCS#11 token and its publicly visible certificates.
#[derive(Eq, PartialEq)]
pub struct Pkcs11Token {
    /// Token URI based on its identity metadata, without a slot ID or credentials.
    pub uri: String,
    /// Persistent public X.509 objects seen without logging in.
    pub certificates: Vec<Pkcs11Certificate>,
}

/// Inspect an explicitly trusted local PKCS#11 module in a controlled child.
///
/// Both paths must be absolute, and the module path must be UTF-8. Use the
/// packaged worker from the same build and a trusted module from local
/// configuration. Never derive the
/// module path from an invocation or an object URI. Enumeration uses read-only
/// sessions, requires no PIN and performs no signing operation. A certificate's
/// presence establishes neither access to a matching key nor certificate trust.
/// Discovery with no initialized tokens succeeds with an empty list.
///
/// # Errors
/// Fails on unsupported platforms, invalid paths, module or token errors,
/// ambiguous selectors, oversized replies, or a worker failure. The child
/// must close its sessions, finalize the module and exit successfully before
/// discovery results are returned.
pub fn discover_pkcs11(executable: &Path, module: &Path) -> Result<Vec<Pkcs11Token>, WorkerError> {
    discover_pkcs11_if_active(executable, module, &|| false)
}

/// Discover public token certificates while observing cancellation.
///
/// # Errors
/// Also reports cancellation or failure to reap the cancelled worker.
pub fn discover_pkcs11_if_active(
    executable: &Path,
    module: &Path,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<Pkcs11Token>, WorkerError> {
    discover_pkcs11_with_fingerprint(executable, module, None, cancelled)
}

/// Discover a module, checking its approved fingerprint in the controlled worker.
///
/// # Errors
/// Includes module replacement, cancellation and worker failures.
pub fn discover_pkcs11_with_fingerprint(
    executable: &Path,
    module: &Path,
    fingerprint: Option<[u8; 32]>,
    cancelled: &dyn Fn() -> bool,
) -> Result<Vec<Pkcs11Token>, WorkerError> {
    if cancelled() {
        return Err(WorkerError::Cancelled);
    }
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    {
        use crate::{deadline::Deadline, process::Process, wire, OPERATION_TIMEOUT};
        use secrecy::ExposeSecret;

        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput);
        }
        let request = wire::pkcs11::request(module, fingerprint)?;
        let startup = Deadline::new(OPERATION_TIMEOUT, cancelled);
        let mut process = Process::spawn(executable)?;
        let result = (|| {
            if process.receive(startup)?.expose_secret() != wire::HELLO {
                return Err(WorkerError::Protocol);
            }
            let deadline = Deadline::new(OPERATION_TIMEOUT, cancelled);
            process.send(&request, deadline)?;
            let reply = process.receive(deadline)?;
            process.finish(Deadline::new(OPERATION_TIMEOUT, cancelled))?;
            wire::pkcs11::decode_reply(reply.expose_secret())
        })();
        match result {
            Ok(tokens) => Ok(tokens),
            Err(error) => Err(process.abort(error)),
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        let _ = (executable, module, fingerprint);
        Err(WorkerError::UnsupportedPlatform)
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn discover(
    module: &Path,
    max_tokens: usize,
    mut remaining_certificates: usize,
) -> Result<Vec<Pkcs11Token>, WorkerError> {
    use pkcs11_client::{
        object_locator, object_reference, Attribute, AttributeRead, AttributeType, Authentication,
        CertificateDocument, ObjectClass, Provider, SessionMode,
    };

    fn is_public_certificate(attributes: &[AttributeRead]) -> bool {
        let mut values = attributes
            .iter()
            .filter_map(|attribute| attribute.values.as_ref())
            .flat_map(|values| values.expose_values());
        values
            .clone()
            .any(|value| *value == Attribute::Class(ObjectClass::CERTIFICATE))
            && values.any(|value| *value == Attribute::Private(false))
    }

    let provider = Provider::load(module).map_err(|_| WorkerError::Unavailable)?;
    let outcome = (|| {
        let tokens = provider.tokens().map_err(|_| WorkerError::Unavailable)?;
        let mut result = Vec::new();
        for token in tokens.iter().filter(|token| token.info.token_initialized()) {
            if result.len() == max_tokens {
                return Err(WorkerError::Protocol);
            }
            let uri = token.uri().map_err(|_| WorkerError::Unavailable)?;
            let mut session = provider
                .management(&uri, SessionMode::ReadOnly, Authentication::None)
                .map_err(|_| WorkerError::Unavailable)?;
            let certificates = (|| {
                let objects = session
                    .objects(&[
                        AttributeType::Class,
                        AttributeType::Private,
                        AttributeType::Id,
                        AttributeType::Label,
                    ])
                    .map_err(|_| WorkerError::Unavailable)?;
                let mut certificates = Vec::new();
                for attributes in objects
                    .iter()
                    .filter(|object| is_public_certificate(object))
                {
                    let Some(locator) =
                        object_locator(&uri, attributes).map_err(|_| WorkerError::Unavailable)?
                    else {
                        continue;
                    };
                    remaining_certificates = remaining_certificates
                        .checked_sub(1)
                        .ok_or(WorkerError::Protocol)?;
                    let uri = locator.to_string();
                    let object = object_reference(locator).map_err(|_| WorkerError::Unavailable)?;
                    let der = session
                        .export_public(&object)
                        .map_err(|_| WorkerError::Unavailable)?;
                    if der.is_empty() || der.len() > crate::MAX_CERTIFICATE_BYTES {
                        return Err(WorkerError::Protocol);
                    }
                    if let Ok(certificate) = CertificateDocument::from_der(der) {
                        certificates.push(Pkcs11Certificate {
                            uri,
                            der: certificate.der().to_vec(),
                        });
                    }
                }
                Ok(certificates)
            })();
            session.close().map_err(|_| WorkerError::CleanupFailed)?;
            result.push(Pkcs11Token {
                uri: uri.to_string(),
                certificates: certificates?,
            });
        }
        Ok(result)
    })();
    provider
        .finalize()
        .map_err(|_| WorkerError::CleanupFailed)?;
    outcome
}
