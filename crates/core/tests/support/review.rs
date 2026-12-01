use firmica_signing::{
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};

pub const EC: SignatureAlgorithm = SignatureAlgorithm::EcdsaP256Sha256;
// Public, self-signed P-256 certificate with CA:FALSE, digitalSignature and
// documentSigning EKU. The fixture contains no private key.
pub const CERTIFICATE: &[u8] =
    include_bytes!("../../../../tests/fixtures/certificates/document-signer.der");

pub struct CountingKey {
    pub identity: CertificateIdentity,
    pub capabilities: Vec<SigningCapability>,
    pub calls: usize,
}

impl CountingKey {
    pub fn new() -> Self {
        Self {
            identity: CertificateIdentity {
                certificate_der: CERTIFICATE.to_vec(),
                additional_certificates: Vec::new(),
            },
            capabilities: vec![SigningCapability {
                algorithm: EC,
                input: InputKind::Message,
            }],
            calls: 0,
        }
    }
}

impl SigningKey for CountingKey {
    fn identity(&self) -> &CertificateIdentity {
        &self.identity
    }
    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }
    fn sign(
        &mut self,
        _: SignatureAlgorithm,
        _: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        self.calls += 1;
        Err(SigningError::BackendFailure)
    }
}
