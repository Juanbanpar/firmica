//! Remote QES / AdES [`SigningKey`] backed by **CSC API v2.0.0.2** & ETSI TS 119 432.
//!
//! Wraps a [`CscClient`] (or any [`CscHashSigner`] transport) behind
//! [`firmica_signing::SigningKey`] with strict **SCAL2** digest-binding verification and
//! leaf-certificate signature verification before returning output. Because it implements
//! `SigningKey`, all Firmica signing formats (CAdES, PAdES, XAdES, ASiC, JAdES, CB-AdES)
//! work transparently against remote Qualified Trust Service Providers (QTSPs).

use crate::{
    blocking::block_on_safe,
    csc::{
        digest_algorithm_to_csc_oid, signature_algorithm_to_csc_oid, CscClient, CscError,
        CscSignHashRequest, CscSignatureActivation,
    },
};
use der::Decode;
use firmica_signing::{
    ecdsa_encoding::normalize_ecdsa_signature_to_der,
    verification::{check_signature, Integrity},
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use secrecy::{ExposeSecret, SecretString};
use std::time::SystemTime;
use x509_cert::Certificate;

/// Synchronous hash-signing transport abstraction for CSC API v2 `/csc/v2/signatures/signHash`.
///
/// Production callers use [`BlockingCscHashSigner`]; tests can inject an in-memory mock RSSP.
pub trait CscHashSigner: Send {
    /// Invoke CSC API v2 `/csc/v2/signatures/signHash` and return the raw signature bytes
    /// for the single requested hash.
    fn sign_hash(&mut self, request: CscSignHashRequest) -> Result<Vec<u8>, CscError>;
}

/// Blocking [`CscHashSigner`] backed by an SSRF-hardened [`CscClient`].
///
/// Safe to invoke from plain synchronous threads, `tokio::task::spawn_blocking`, or
/// active Tokio runtimes without panicking.
pub struct BlockingCscHashSigner {
    client: CscClient,
    access_token: SecretString,
}

impl BlockingCscHashSigner {
    /// Construct a blocking CSC hash signer with a validated [`CscClient`] and OAuth2 bearer token.
    pub fn new(client: CscClient, access_token: SecretString) -> Self {
        Self {
            client,
            access_token,
        }
    }
}

impl CscHashSigner for BlockingCscHashSigner {
    fn sign_hash(&mut self, request: CscSignHashRequest) -> Result<Vec<u8>, CscError> {
        let resp = block_on_safe(self.client.sign_hash(&self.access_token, &request), || {
            CscError::Connection
        })?;
        resp.signatures
            .into_iter()
            .next()
            .ok_or(CscError::InvalidResponse)
    }
}

/// Remote CSC API v2.0.0.2 signing key implementing [`firmica_signing::SigningKey`] with
/// mandatory **SCAL2** digest binding and post-sign cryptographic verification.
pub struct RemoteCscSigningKey<S: CscHashSigner> {
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    activation: CscSignatureActivation,
    signer: S,
    /// Optional clock override for deterministic expiration tests.
    now_override: Option<SystemTime>,
}

impl<S: CscHashSigner> RemoteCscSigningKey<S> {
    /// Construct a remote CSC signing key bound to a verified leaf certificate identity,
    /// advertised capabilities, and a SCAL2 [`CscSignatureActivation`].
    pub fn new(
        identity: CertificateIdentity,
        algorithms: &[SignatureAlgorithm],
        activation: CscSignatureActivation,
        signer: S,
    ) -> Result<Self, SigningError> {
        if !identity.within_limits() {
            return Err(SigningError::UnsupportedOperation);
        }
        Certificate::from_der(&identity.certificate_der)
            .map_err(|_| SigningError::UnsupportedOperation)?;
        let capabilities = SigningCapability::message_only_for_key_algorithms(algorithms);
        Ok(Self {
            identity,
            capabilities,
            activation,
            signer,
            now_override: None,
        })
    }

    /// Override the evaluation clock (useful for testing SAD expiration boundaries).
    pub fn with_clock(mut self, now: SystemTime) -> Self {
        self.now_override = Some(now);
        self
    }

    /// Access the bound SCAL2 activation metadata (SAD remains redacted).
    pub fn activation(&self) -> &CscSignatureActivation {
        &self.activation
    }
}

impl<S: CscHashSigner> SigningKey for RemoteCscSigningKey<S> {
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
        let cap = SigningCapability {
            algorithm,
            input: input.kind(),
        };
        if !self.capabilities.contains(&cap) {
            return Err(SigningError::UnsupportedOperation);
        }

        let SigningInput::Message(msg) = input else {
            return Err(SigningError::UnsupportedOperation);
        };
        let digest = algorithm.digest().digest(msg);
        let hash_oid = digest_algorithm_to_csc_oid(algorithm.digest())
            .map_err(|_| SigningError::UnsupportedOperation)?;
        let sign_algo_oid = signature_algorithm_to_csc_oid(algorithm)
            .map_err(|_| SigningError::UnsupportedOperation)?;

        // SCAL2 sole-control enforcement: refuse any digest that was not explicitly bound
        // into the user-authorized SAD or whose SAD has expired.
        let now = self
            .now_override
            .unwrap_or_else(firmica_validation::current_time);
        self.activation
            .verify_scal2_binding(hash_oid, &digest, now)
            .map_err(|_| SigningError::BackendFailure)?;

        let req = CscSignHashRequest {
            credential_id: self.activation.credential_id.clone(),
            sad: SecretString::from(self.activation.sad.expose_secret().to_string()),
            hashes: vec![digest],
            hash_algorithm_oid: hash_oid.to_string(),
            sign_algo_oid: sign_algo_oid.to_string(),
            sign_algo_params: None,
        };
        let raw_sig = self
            .signer
            .sign_hash(req)
            .map_err(|_| SigningError::BackendFailure)?;

        // Verify the QTSP-returned signature against our leaf certificate before returning
        // (SigningKey invariant). If raw_sig is IEEE P1363 ECDSA (r||s), convert to DER.
        let cert = Certificate::from_der(&self.identity.certificate_der)
            .map_err(|_| SigningError::BackendFailure)?;
        let normalized_sig = normalize_ecdsa_signature_to_der(algorithm, &raw_sig)?;

        if check_signature(&cert, algorithm, msg, &normalized_sig, false).status != Integrity::Valid
        {
            return Err(SigningError::InvalidSignature);
        }

        Ok(Signature {
            algorithm,
            value: normalized_sig,
        })
    }
}
