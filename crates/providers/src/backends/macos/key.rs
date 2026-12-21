use super::native::{self, certificate_der};
use crate::{CertificateCandidate, Error, IdentityReference, ProviderKey};
use firmica_certificates::{signature_algorithm, verify_digest_signature};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use openssl::{bn::BigNumContext, ec::PointConversionForm, x509::X509};
use security_framework::{
    identity::SecIdentity,
    key::{Algorithm, SecKey},
    os::macos::keychain::SecKeychain,
};

pub(super) fn profile(der: &[u8]) -> Result<(X509, SignatureAlgorithm), Error> {
    let certificate = X509::from_der(der).map_err(|_| Error::NotSigningIdentity)?;
    let key = certificate
        .public_key()
        .map_err(|_| Error::NotSigningIdentity)?;
    let algorithm = signature_algorithm(&key).map_err(|_| Error::NotSigningIdentity)?;
    if algorithm.is_eddsa() || algorithm.is_dsa() {
        return Err(Error::NotSigningIdentity);
    }
    Ok((certificate, algorithm))
}

pub(super) fn native_algorithm(algorithm: SignatureAlgorithm) -> Option<Algorithm> {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => Some(Algorithm::RSASignatureDigestPKCS1v15SHA256),
        SignatureAlgorithm::RsaPkcs1v15Sha384 => Some(Algorithm::RSASignatureDigestPKCS1v15SHA384),
        SignatureAlgorithm::RsaPkcs1v15Sha512 => Some(Algorithm::RSASignatureDigestPKCS1v15SHA512),
        SignatureAlgorithm::RsaPssSha256 => Some(Algorithm::RSASignatureDigestPSSSHA256),
        SignatureAlgorithm::RsaPssSha384 => Some(Algorithm::RSASignatureDigestPSSSHA384),
        SignatureAlgorithm::RsaPssSha512 => Some(Algorithm::RSASignatureDigestPSSSHA512),
        SignatureAlgorithm::EcdsaP256Sha256 => Some(Algorithm::ECDSASignatureDigestX962SHA256),
        SignatureAlgorithm::EcdsaP384Sha384 => Some(Algorithm::ECDSASignatureDigestX962SHA384),
        SignatureAlgorithm::EcdsaP521Sha512 => Some(Algorithm::ECDSASignatureDigestX962SHA512),
        _ => None,
    }
}

/// Probe `SecKeyIsAlgorithmSupported` so CryptoTokenKit smartcards / tokens lacking RSASSA-PSS
/// only advertise algorithms they actually support (allowing clean fallback to PKCS#1 v1.5).
pub(super) fn capabilities_for_identity(
    algorithm: SignatureAlgorithm,
    identity: &SecIdentity,
) -> Vec<SigningCapability> {
    let Ok(key) = identity.private_key() else {
        return SigningCapability::for_key_algorithms(algorithm.supported_sha2_for_key());
    };
    let supported: Vec<SignatureAlgorithm> = SignatureAlgorithm::supported_sha2_for_key(algorithm)
        .iter()
        .copied()
        .filter(|&alg| native_algorithm(alg).is_some_and(|na| native::supports_signing(&key, na)))
        .collect();
    if supported.is_empty() {
        SigningCapability::for_key_algorithms(algorithm.supported_sha2_for_key())
    } else {
        SigningCapability::for_key_algorithms(&supported)
    }
}

pub(super) struct KeychainKey {
    keychains: Vec<SecKeychain>,
    candidate: CertificateCandidate,
    certificate: X509,
    algorithm: SignatureAlgorithm,
    capabilities: Vec<SigningCapability>,
}

impl KeychainKey {
    pub(super) fn open(
        keychains: &[SecKeychain],
        candidate: &CertificateCandidate,
    ) -> Result<Self, Error> {
        let (certificate, algorithm) = profile(&candidate.identity().certificate_der)?;
        let mut key = Self {
            keychains: keychains.to_vec(),
            candidate: candidate.clone(),
            certificate,
            algorithm,
            capabilities: SigningCapability::for_key(algorithm),
        };
        let identity = key.resolve()?;
        key.capabilities = capabilities_for_identity(algorithm, &identity);
        Ok(key)
    }

    fn resolve(&self) -> Result<SecIdentity, Error> {
        let mut items = native::identities(&self.keychains)?
            .into_iter()
            .filter(|item| item.reference == self.candidate.reference().key());
        let item = items.next().ok_or(Error::StaleIdentity)?;
        if items.next().is_some() {
            return Err(Error::AmbiguousIdentity);
        }
        if certificate_der(&item.identity)? != self.identity().certificate_der {
            return Err(Error::StaleIdentity);
        }
        Ok(item.identity)
    }

    fn matches_public_key(&self, key: &SecKey) -> Result<bool, SigningError> {
        let actual = key
            .public_key()
            .and_then(|public_key| public_key.external_representation())
            .ok_or(SigningError::BackendFailure)?;
        let expected = (|| {
            let key = self.certificate.public_key()?;
            if self.algorithm.is_rsa() {
                key.rsa()?.public_key_to_der_pkcs1()
            } else {
                let key = key.ec_key()?;
                let mut context = BigNumContext::new()?;
                key.public_key().to_bytes(
                    key.group(),
                    PointConversionForm::UNCOMPRESSED,
                    &mut context,
                )
            }
        })()
        .map_err(|_| SigningError::BackendFailure)?;
        Ok(actual.bytes() == expected)
    }
}

impl SigningKey for KeychainKey {
    fn identity(&self) -> &CertificateIdentity {
        self.candidate.identity()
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

impl ProviderKey for KeychainKey {
    fn revalidate(&mut self, reference: &IdentityReference) -> Result<(), Error> {
        if reference != self.candidate.reference() {
            return Err(Error::StaleIdentity);
        }
        self.resolve().map(drop)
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
        if cancelled() {
            return Err(SigningError::BackendFailure);
        }
        let digest = input.digest_for(algorithm)?;
        let identity = self.resolve().map_err(|_| SigningError::BackendFailure)?;
        if cancelled() {
            return Err(SigningError::BackendFailure);
        }
        let key = identity
            .private_key()
            .map_err(|_| SigningError::BackendFailure)?;
        let Some(native_alg) = native_algorithm(algorithm) else {
            return Err(SigningError::UnsupportedOperation);
        };
        if !native::supports_signing(&key, native_alg) {
            return Err(SigningError::UnsupportedOperation);
        }
        if !self.matches_public_key(&key)? || cancelled() {
            return Err(SigningError::BackendFailure);
        }
        let value = key
            .create_signature(native_alg, &digest)
            .map_err(|_| SigningError::BackendFailure)?;
        drop(key);
        drop(identity);
        verify_digest_signature(&self.certificate, algorithm, &digest, &value)?;
        Ok(Signature { algorithm, value })
    }

    fn close(self: Box<Self>) -> Result<(), Error> {
        // Each operation owns and releases its SecIdentity and SecKey references.
        Ok(())
    }
}
