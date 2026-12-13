use crate::{
    openssl_md, signature_algorithm, verify_digest_signature, verify_ed25519_signature,
    CertificateError,
};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use openssl::{
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
    rsa::Padding,
    sign::{RsaPssSaltlen, Signer},
    x509::X509,
};

/// An OpenSSL-owned software key matched to its signing certificate.
pub struct SoftwareKey {
    key: PKey<Private>,
    certificate: X509,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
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
            .map_err(|_| CertificateError::InvalidEncoding)?;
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
            .map_err(|_| CertificateError::InvalidEncoding)?;
        if certificate
            .to_der()
            .map_err(|_| CertificateError::BackendFailure)?
            != identity.certificate_der
        {
            return Err(CertificateError::InvalidEncoding);
        }
        let public = certificate
            .public_key()
            .map_err(|_| CertificateError::BackendFailure)?;
        if !key.public_eq(&public) {
            return Err(CertificateError::KeyMismatch);
        }
        let algorithm = signature_algorithm(&public)?;
        Ok(Self {
            key,
            certificate,
            identity,
            capabilities: SigningCapability::for_key(algorithm),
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
        if algorithm.is_ed25519() {
            let SigningInput::Message(message) = input else {
                return Err(SigningError::UnsupportedOperation);
            };
            let produce = || {
                let mut signer = Signer::new_without_digest(&self.key)?;
                signer.sign_oneshot_to_vec(message)
            };
            let value = produce().map_err(|_| SigningError::BackendFailure)?;
            verify_ed25519_signature(&self.certificate, algorithm, message, &value)?;
            return Ok(Signature { algorithm, value });
        }
        let digest = input.digest_for(algorithm)?;
        let produce = || {
            let mut context = PkeyCtx::new(&self.key)?;
            context.sign_init()?;
            let md = openssl_md(algorithm.digest());
            context.set_signature_md(md)?;
            if algorithm.is_rsa_pss() {
                context.set_rsa_padding(Padding::PKCS1_PSS)?;
                context.set_rsa_mgf1_md(md)?;
                context.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            } else if algorithm.is_rsa() {
                context.set_rsa_padding(Padding::PKCS1)?;
            }
            let mut signature = Vec::new();
            context.sign_to_vec(&digest, &mut signature)?;
            Ok::<_, openssl::error::ErrorStack>(signature)
        };
        let value = produce().map_err(|_| SigningError::BackendFailure)?;
        verify_digest_signature(&self.certificate, algorithm, &digest, &value)?;
        Ok(Signature { algorithm, value })
    }
}
