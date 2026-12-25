//! Remote CSC API v2.0.0.2 signing bridge for [`super::Prepared`].
//!
//! Translates an authenticated in-memory [`CscRemoteCredential`] + explicit user consent
//! into a [`firmica_signing::SigningKey`] backed by [`RemoteCscSigningKey`] and
//! [`BlockingCscHashSigner`], enforcing SCAL2 digest binding and post-sign certificate
//! verification for every Firmica format (PAdES, CAdES, XAdES, ASiC, JAdES, CB-AdES).

use crate::{
    csc_session::{clone_secret, CscRemoteCredential},
    signing::{DocumentInput, Error, Prepared, SessionBackend},
};
use firmica_core::signing::ApprovalError;
use firmica_net::{
    digest_algorithm_to_csc_oid, CscAuthorizeRequest, CscClient, CscSignatureActivation,
};
use firmica_providers::csc::{BlockingCscHashSigner, RemoteCscSigningKey};
use firmica_signing::{
    CertificateIdentity, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use firmica_transport::proxy::ProxyConfig;
use firmica_validation::assess_document_signing;
use secrecy::SecretString;
use std::time::SystemTime;

/// Per-operation CSC signing credentials collected strictly in memory before signing.
pub struct CscSigningAuth {
    /// Short-lived OAuth 2.0 bearer access token from [`crate::csc_session::ActiveCscSession`].
    pub access_token: SecretString,
    /// Optional explicit credential PIN (redacted, cleared after use).
    pub pin: Option<SecretString>,
    /// Optional explicit one-time password (redacted, cleared after use).
    pub otp: Option<SecretString>,
    /// Optional pre-authorized SCAL2 SAD token (e.g. from external OAuth2 RAR).
    pub preauthorized_sad: Option<SecretString>,
}

/// Blocking remote CSC API v2 signing session bound to one reviewed credential.
pub(crate) struct RemoteCscSession {
    client: CscClient,
    access_token: SecretString,
    credential_id: String,
    profile_name: String,
    base_url: String,
    identity: CertificateIdentity,
    algorithms: Vec<SignatureAlgorithm>,
    capabilities: Vec<SigningCapability>,
    pin: Option<SecretString>,
    otp: Option<SecretString>,
    preauthorized_sad: Option<SecretString>,
    description: String,
}

impl RemoteCscSession {
    /// Display name of the remote QTSP profile.
    pub(crate) fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Validated public `https://` base URL of the remote QTSP.
    pub(crate) fn base_url(&self) -> &str {
        &self.base_url
    }
}

impl SigningKey for RemoteCscSession {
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

        let now = SystemTime::now();
        let activation = if let Some(ref pre_sad) = self.preauthorized_sad {
            CscSignatureActivation::new(
                self.credential_id.clone(),
                clone_secret(pre_sad),
                hash_oid,
                vec![digest],
                now,
                300,
            )
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| SigningError::BackendFailure)?;
            let auth_req = CscAuthorizeRequest {
                credential_id: self.credential_id.clone(),
                num_signatures: 1,
                hashes: vec![digest.clone()],
                hash_algorithm_oid: hash_oid.to_owned(),
                pin: self.pin.as_ref().map(clone_secret),
                otp: self.otp.as_ref().map(clone_secret),
                description: Some(self.description.clone()),
            };
            let auth_resp = rt
                .block_on(
                    self.client
                        .credentials_authorize(&self.access_token, &auth_req),
                )
                .map_err(|_| SigningError::BackendFailure)?;
            CscSignatureActivation::new(
                self.credential_id.clone(),
                auth_resp.sad,
                hash_oid,
                vec![digest],
                now,
                auth_resp.expires_in.max(1),
            )
        };

        let signer =
            BlockingCscHashSigner::new(self.client.clone(), clone_secret(&self.access_token));
        let mut remote_key =
            RemoteCscSigningKey::new(self.identity.clone(), &self.algorithms, activation, signer)?;
        remote_key.sign(algorithm, input)
    }
}

impl Prepared {
    /// Prepare a local signing batch against an authenticated remote CSC API v2 QTSP credential.
    pub fn open_csc_batch(
        documents: Vec<DocumentInput>,
        credential: CscRemoteCredential,
        auth: CscSigningAuth,
        proxy: Option<ProxyConfig>,
    ) -> Result<Self, Error> {
        let client = CscClient::new(&credential.base_url, proxy)
            .map_err(|_| Error::Provider(firmica_providers::Error::Unavailable))?;

        let identity = CertificateIdentity {
            certificate_der: credential.certificate_der.clone(),
            additional_certificates: credential.additional_certificates_der.clone(),
        };
        if !identity.within_limits() {
            return Err(Error::Approval(ApprovalError::InputTooLarge));
        }

        let capabilities =
            SigningCapability::message_only_for_key_algorithms(&credential.algorithms);
        let cfg = crate::signing_config::load().unwrap_or_default();
        let policy = cfg.crypto_agility_policy();
        let rsa_bits = assess_document_signing(&identity.certificate_der, SystemTime::now())
            .ok()
            .and_then(|a| a.rsa_modulus_bits());
        let algorithm = policy
            .select_algorithm(&capabilities, rsa_bits)
            .ok_or(Error::Approval(ApprovalError::UnsupportedAlgorithm))?;

        let description = match documents.as_slice() {
            [single] => format!("Firmica remote signature: {}", single.name),
            many => format!("Firmica remote signature ({} documents)", many.len()),
        };

        let remote = RemoteCscSession {
            client,
            access_token: auth.access_token,
            credential_id: credential.credential_id,
            profile_name: credential.profile_name,
            base_url: credential.base_url,
            identity,
            algorithms: credential.algorithms,
            capabilities,
            pin: auth.pin,
            otp: auth.otp,
            preauthorized_sad: auth.preauthorized_sad,
            description,
        };

        Self::prepare_batch_with_backend(
            documents,
            SessionBackend::RemoteCsc(Box::new(remote)),
            algorithm,
        )
    }
}
