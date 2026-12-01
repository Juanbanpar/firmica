use crate::{Pkcs11Certificate, Pkcs11Token, WorkerError};
use std::path::Path;

pub(crate) mod signing;

mod module_file;
pub use module_file::fingerprint_pkcs11_module;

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
