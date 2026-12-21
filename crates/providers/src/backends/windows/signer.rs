use super::{
    key,
    provider::reference,
    store::{Context, KeyInfo, Source},
};
use crate::{CertificateCandidate, Error, IdentityReference, ProviderKey};
use firmica_certificates::{signature_algorithm, verify_digest_signature};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use openssl::x509::X509;

pub(super) struct Profile {
    algorithm: SignatureAlgorithm,
    width: usize,
    cng: bool,
}

impl Profile {
    pub(super) fn from_der(der: &[u8], cng: bool) -> Result<(X509, Self), Error> {
        let certificate = X509::from_der(der).map_err(|_| Error::NotSigningIdentity)?;
        let public_key = certificate
            .public_key()
            .map_err(|_| Error::NotSigningIdentity)?;
        let algorithm = signature_algorithm(&public_key).map_err(|_| Error::NotSigningIdentity)?;
        let width = match algorithm {
            SignatureAlgorithm::RsaPkcs1v15Sha256
            | SignatureAlgorithm::RsaPkcs1v15Sha384
            | SignatureAlgorithm::RsaPkcs1v15Sha512
            | SignatureAlgorithm::RsaPssSha256
            | SignatureAlgorithm::RsaPssSha384
            | SignatureAlgorithm::RsaPssSha512 => public_key.size(),
            SignatureAlgorithm::EcdsaP256Sha256 if cng => 64,
            SignatureAlgorithm::EcdsaP384Sha384 if cng => 96,
            SignatureAlgorithm::EcdsaP521Sha512 if cng => 132,
            _ => return Err(Error::NotSigningIdentity),
        };
        Ok((
            certificate,
            Self {
                algorithm,
                width,
                cng,
            },
        ))
    }

    pub(super) fn capabilities(&self) -> Vec<SigningCapability> {
        if self.algorithm.is_rsa() && !self.cng {
            SigningCapability::for_key_algorithms(SignatureAlgorithm::supported_rsa_pkcs1v15_only())
        } else {
            SigningCapability::for_key_algorithms(self.algorithm.supported_sha2_for_key())
        }
    }
}

fn with_selected<T>(
    source: &Source,
    selected: &CertificateCandidate,
    action: impl FnOnce(&Context, KeyInfo) -> Result<T, Error>,
) -> Result<T, Error> {
    source.read(|store| {
        let mut selected_context = None;
        store.enumerate(|context| {
            let Some(der) = context.der() else {
                return Ok(());
            };
            if der != selected.identity().certificate_der {
                return Ok(());
            }
            let Some(info) = context.key_info()? else {
                return Ok(());
            };
            let expected = selected.reference();
            if &reference(expected.provider(), der, Some(&info)) != expected {
                return Ok(());
            }
            if selected_context.is_some() {
                return Err(Error::AmbiguousIdentity);
            }
            selected_context = Some((context.duplicate()?, info));
            Ok(())
        })?;
        let (context, info) = selected_context.ok_or(Error::StaleIdentity)?;
        let result = action(&context, info);
        context.close()?;
        result
    })
}

pub(super) struct WindowsKey {
    source: Source,
    selection: CertificateCandidate,
    certificate: X509,
    capabilities: Vec<SigningCapability>,
    profile: Profile,
    cleanup_failed: bool,
}

impl WindowsKey {
    pub(super) fn open(source: &Source, selection: &CertificateCandidate) -> Result<Self, Error> {
        let (certificate, profile) = with_selected(source, selection, |_, info| {
            Profile::from_der(&selection.identity().certificate_der, info.cng)
        })?;
        Ok(Self {
            source: source.clone(),
            selection: selection.clone(),
            certificate,
            capabilities: profile.capabilities(),
            profile,
            cleanup_failed: false,
        })
    }
}

impl SigningKey for WindowsKey {
    fn identity(&self) -> &CertificateIdentity {
        self.selection.identity()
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

impl ProviderKey for WindowsKey {
    fn revalidate(&mut self, reference: &IdentityReference) -> Result<(), Error> {
        if self.selection.reference() != reference {
            return Err(Error::StaleIdentity);
        }
        let result = with_selected(&self.source, &self.selection, |_, _| Ok(()));
        self.cleanup_failed |= result == Err(Error::Cleanup);
        result
    }

    fn sign_if_active(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Signature, SigningError> {
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: input.kind(),
        }) {
            return Err(SigningError::UnsupportedOperation);
        }
        if self.cleanup_failed || cancelled() {
            return Err(SigningError::BackendFailure);
        }
        let digest = input.digest_for(algorithm)?;
        let signature = with_selected(&self.source, &self.selection, |context, info| {
            key::sign(
                context,
                algorithm,
                &digest,
                self.profile.width,
                info.cng,
                cancelled,
            )
        });
        self.cleanup_failed |= matches!(&signature, Err(Error::Cleanup));
        let value = signature.map_err(|_| SigningError::BackendFailure)?;
        verify_digest_signature(&self.certificate, algorithm, &digest, &value)?;
        Ok(Signature { algorithm, value })
    }

    fn close(self: Box<Self>) -> Result<(), Error> {
        if self.cleanup_failed {
            return Err(Error::Cleanup);
        }
        Ok(())
    }
}
