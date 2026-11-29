use crate::{digest, signature_algorithm, verify_sha256_signature, CertificateError};
use firmica_signing::{
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use openssl::{
    md::Md,
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
    rsa::Padding,
    x509::X509,
};

/// An OpenSSL-owned software key matched to its signing certificate.
pub struct SoftwareKey {
    key: PKey<Private>,
    certificate: X509,
    identity: CertificateIdentity,
    capabilities: [SigningCapability; 2],
}

impl SoftwareKey {
    /// Import decrypted PKCS#8 inside the controlled worker. The caller owns and
    /// clears the plaintext input immediately afterwards.
    ///
    /// # Errors
    /// Rejects invalid PKCS#8, invalid leaf DER, a key/certificate mismatch or
    /// an unsupported key. The caller bounds and validates additional certificates.
    pub fn from_pkcs8(
        private_key_der: &[u8],
        identity: CertificateIdentity,
    ) -> Result<Self, CertificateError> {
        let key = PKey::private_key_from_pkcs8(private_key_der)
            .map_err(|_| CertificateError::InvalidContainer)?;
        Self::with_certificate(key, identity)
    }

    /// Bind an OpenSSL-owned private key to explicit certificate bytes.
    ///
    /// # Errors
    /// Rejects malformed leaf DER, a mismatch or an unsupported signing profile.
    pub fn with_certificate(
        key: PKey<Private>,
        identity: CertificateIdentity,
    ) -> Result<Self, CertificateError> {
        let certificate = X509::from_der(&identity.certificate_der)
            .map_err(|_| CertificateError::InvalidContainer)?;
        if certificate
            .to_der()
            .map_err(|_| CertificateError::BackendFailure)?
            != identity.certificate_der
        {
            return Err(CertificateError::InvalidContainer);
        }
        Self::from_parts(key, certificate, identity.additional_certificates)
    }

    pub(crate) fn from_parts(
        key: PKey<Private>,
        certificate: X509,
        additional_certificates: Vec<Vec<u8>>,
    ) -> Result<Self, CertificateError> {
        let public = certificate
            .public_key()
            .map_err(|_| CertificateError::BackendFailure)?;
        if !key.public_eq(&public) {
            return Err(CertificateError::KeyMismatch);
        }
        let algorithm = signature_algorithm(&public)?;
        let identity = CertificateIdentity {
            certificate_der: certificate
                .to_der()
                .map_err(|_| CertificateError::BackendFailure)?,
            additional_certificates,
        };
        Ok(Self {
            key,
            certificate,
            identity,
            capabilities: [InputKind::Message, InputKind::Sha256Digest]
                .map(|input| SigningCapability { algorithm, input }),
        })
    }
}

impl SigningKey for SoftwareKey {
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
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: input.kind(),
        }) {
            return Err(SigningError::UnsupportedOperation);
        }
        let digest = digest(input);
        let produce = || {
            let mut context = PkeyCtx::new(&self.key)?;
            context.sign_init()?;
            context.set_signature_md(Md::sha256())?;
            if algorithm == SignatureAlgorithm::RsaPkcs1v15Sha256 {
                context.set_rsa_padding(Padding::PKCS1)?;
            }
            let mut signature = Vec::new();
            context.sign_to_vec(&digest, &mut signature)?;
            Ok::<_, openssl::error::ErrorStack>(signature)
        };
        let value = produce().map_err(|_| SigningError::BackendFailure)?;
        verify_sha256_signature(&self.certificate, algorithm, &digest, &value)?;
        Ok(Signature { algorithm, value })
    }
}
