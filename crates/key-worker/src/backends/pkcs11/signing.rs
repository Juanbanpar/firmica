use crate::WorkerError;
use firmica_certificates::{ecdsa_fixed_to_der, verify_digest_signature};
use firmica_signing::{
    CertificateIdentity, DigestAlgorithm as FirmicaDigest, InputKind, Signature,
    SignatureAlgorithm, SigningCapability, SigningError, SigningInput, SigningKey,
};
use openssl::x509::X509;
use pkcs11_client::{
    object_reference, token_uri, Authentication, Certificate, DigestAlgorithm, ErrorKind,
    HashingPolicy, KeyKind, ManagementSession, NamedCurve, ObjectRef, Pin, Pkcs11Uri,
    PrivateKeyRef, Provider, PssParameters, SecretText, SessionMode, SignInput, SignRequest,
    SignatureAlgorithm as Mechanism, SigningPolicy,
};
use std::path::Path;

pub(crate) fn with_key<T>(
    module: &Path,
    locator: &str,
    user: SecretText,
    context: Option<SecretText>,
    operation: impl FnOnce(TokenKey<'_, '_>) -> Result<T, WorkerError>,
) -> Result<T, WorkerError> {
    let (token, key, reference) = certificate_references(locator)?;

    let provider = Provider::load(module).map_err(|_| WorkerError::Unavailable)?;
    let outcome = (|| {
        let mut session = provider
            .management(&token, SessionMode::ReadOnly, Authentication::None)
            .map_err(metadata_error)?;
        let result = (|| {
            let protected_path = user.expose_secret().is_empty();
            let login = if protected_path {
                Pin::ProtectedPath
            } else {
                Pin::Value(&user)
            };
            let authenticated = session.authenticate(Authentication::User(login));
            drop(user);
            authenticated.map_err(|_| WorkerError::TokenAuthentication)?;
            operation(TokenKey::open(
                &mut session,
                reference,
                key,
                context,
                protected_path,
            )?)
        })();
        session.close().map_err(|_| WorkerError::CleanupFailed)?;
        result
    })();
    provider
        .finalize()
        .map_err(|_| WorkerError::CleanupFailed)?;
    outcome
}

pub(crate) fn certificate_references(
    locator: &str,
) -> Result<(Pkcs11Uri, PrivateKeyRef, ObjectRef), WorkerError> {
    let uri: Pkcs11Uri = locator.parse().map_err(|_| WorkerError::TokenIdentity)?;
    let id = uri
        .path_attribute("id")
        .filter(|id| !id.is_empty())
        .ok_or(WorkerError::TokenIdentity)?
        .to_vec();
    if uri.path_attribute("type") != Some(b"cert") || uri.query_names().next().is_some() {
        return Err(WorkerError::TokenIdentity);
    }
    let token = token_uri(uri).map_err(|_| WorkerError::TokenIdentity)?;
    let mut key_uri = Pkcs11Uri::builder();
    for (name, value) in token
        .path_attributes()
        .chain([("id", id.as_slice()), ("type", b"private")])
    {
        key_uri = key_uri
            .path_attribute(name, value)
            .map_err(|_| WorkerError::TokenIdentity)?;
    }
    let key = PrivateKeyRef::new(key_uri.build().map_err(|_| WorkerError::TokenIdentity)?)
        .map_err(|_| WorkerError::TokenIdentity)?;
    let reference = object_reference(locator.parse().map_err(|_| WorkerError::TokenIdentity)?)
        .map_err(|_| WorkerError::TokenIdentity)?;
    Ok((token, key, reference))
}

fn metadata_error(error: pkcs11_client::Error) -> WorkerError {
    match error.kind() {
        ErrorKind::Selection => WorkerError::TokenIdentity,
        ErrorKind::Policy => WorkerError::TokenUnsupported,
        _ => WorkerError::Unavailable,
    }
}

pub(crate) struct TokenKey<'a, 'module> {
    session: &'a mut ManagementSession<'module>,
    reference: ObjectRef,
    key: PrivateKeyRef,
    x509: X509,
    identity: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
    context: Option<SecretText>,
    context_path: bool,
    policy: SigningPolicy,
}

impl<'a, 'module> TokenKey<'a, 'module> {
    fn open(
        session: &'a mut ManagementSession<'module>,
        reference: ObjectRef,
        key: PrivateKeyRef,
        context: Option<SecretText>,
        protected_path: bool,
    ) -> Result<Self, WorkerError> {
        let der = session.export_public(&reference).map_err(metadata_error)?;
        if der.len() > crate::MAX_CERTIFICATE_BYTES {
            return Err(WorkerError::TokenUnsupported);
        }
        let x509 = X509::from_der(&der).map_err(|_| WorkerError::TokenUnsupported)?;
        let certificate = Certificate::from_der(der).map_err(|_| WorkerError::TokenUnsupported)?;
        let (default_algorithm, mechanisms, curves) = match certificate.key_kind() {
            KeyKind::Rsa { bits } if (2048..=8192).contains(&bits) => (
                SignatureAlgorithm::RsaPkcs1v15Sha256,
                vec![Mechanism::RsaPkcs1, Mechanism::RsaPss],
                Vec::new(),
            ),
            KeyKind::Ec(NamedCurve::P256) => (
                SignatureAlgorithm::EcdsaP256Sha256,
                vec![Mechanism::Ecdsa],
                vec![NamedCurve::P256],
            ),
            KeyKind::Ec(NamedCurve::P384) => (
                SignatureAlgorithm::EcdsaP384Sha384,
                vec![Mechanism::Ecdsa],
                vec![NamedCurve::P384],
            ),
            KeyKind::Ec(NamedCurve::P521) => (
                SignatureAlgorithm::EcdsaP521Sha512,
                vec![Mechanism::Ecdsa],
                vec![NamedCurve::P521],
            ),
            _ => return Err(WorkerError::TokenUnsupported),
        };
        let to_pkcs11_digest = |digest: FirmicaDigest| match digest {
            FirmicaDigest::Sha256 => Some(DigestAlgorithm::Sha256),
            FirmicaDigest::Sha384 => Some(DigestAlgorithm::Sha384),
            FirmicaDigest::Sha512 => Some(DigestAlgorithm::Sha512),
            _ => None,
        };
        let mechanism_for = |alg: SignatureAlgorithm| -> Mechanism {
            if alg.is_rsa_pss() {
                Mechanism::RsaPss
            } else if alg.is_rsa() {
                Mechanism::RsaPkcs1
            } else {
                Mechanism::Ecdsa
            }
        };
        let mut digests = Vec::new();
        for alg in default_algorithm.supported_for_key() {
            if let Some(d) = to_pkcs11_digest(alg.digest()) {
                if !digests.contains(&d) {
                    digests.push(d);
                }
            }
        }
        let mut policy = SigningPolicy {
            hashing: HashingPolicy::AllowSoftware,
            algorithms: mechanisms,
            curves,
            digests,
            ..SigningPolicy::default()
        };
        let options = session
            .signing_options(&key, &policy)
            .map_err(metadata_error)?;
        if options.choices.is_empty() {
            return Err(WorkerError::TokenUnsupported);
        }
        let context_path = options.always_authenticate && context.is_none() && protected_path;
        if options.always_authenticate && context.is_none() && !context_path {
            return Err(WorkerError::TokenAuthentication);
        }
        let context = context.filter(|_| options.always_authenticate);
        let mut capabilities = Vec::new();
        for &algorithm in default_algorithm.supported_for_key() {
            let Some(p11_digest) = to_pkcs11_digest(algorithm.digest()) else {
                continue;
            };
            let mut single = SigningPolicy {
                hashing: if options.always_authenticate {
                    // The client interleaves context login with its multipart signing API.
                    // Raw RSA and ECDSA mechanisms require single-part signing.
                    HashingPolicy::TokenOnly
                } else {
                    HashingPolicy::AllowSoftware
                },
                algorithms: vec![mechanism_for(algorithm)],
                curves: policy.curves.clone(),
                digests: vec![p11_digest],
                ..SigningPolicy::default()
            };
            if session
                .signing_options(&key, &single)
                .map_err(metadata_error)?
                .choices
                .is_empty()
            {
                continue;
            }
            capabilities.push(SigningCapability {
                algorithm,
                input: InputKind::Message,
            });
            if !options.always_authenticate {
                // A software-only message plan selects the same raw mechanism as an explicit digest.
                single.hashing = HashingPolicy::SoftwareOnly;
                if !session
                    .signing_options(&key, &single)
                    .map_err(metadata_error)?
                    .choices
                    .is_empty()
                {
                    capabilities.push(SigningCapability {
                        algorithm,
                        input: algorithm.digest_input_kind(),
                    });
                }
            }
        }
        if capabilities.is_empty() {
            return Err(WorkerError::TokenUnsupported);
        }
        if options.always_authenticate {
            policy.hashing = HashingPolicy::TokenOnly;
        }
        let identity = CertificateIdentity {
            certificate_der: certificate.der().to_vec(),
            additional_certificates: Vec::new(),
        };
        Ok(Self {
            session,
            reference,
            key,
            x509,
            identity,
            capabilities,
            context,
            context_path,
            policy,
        })
    }
}

impl SigningKey for TokenKey<'_, '_> {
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
        let current = self
            .session
            .export_public(&self.reference)
            .map_err(|_| SigningError::BackendFailure)?;
        if current != self.identity.certificate_der {
            return Err(SigningError::BackendFailure);
        }
        let pkcs11_digest = match algorithm.digest() {
            FirmicaDigest::Sha256 => DigestAlgorithm::Sha256,
            FirmicaDigest::Sha384 => DigestAlgorithm::Sha384,
            FirmicaDigest::Sha512 => DigestAlgorithm::Sha512,
            _ => return Err(SigningError::UnsupportedOperation),
        };
        let request = SignRequest {
            algorithm: if algorithm.is_rsa_pss() {
                Mechanism::RsaPss
            } else if algorithm.is_rsa() {
                Mechanism::RsaPkcs1
            } else {
                Mechanism::Ecdsa
            },
            digest: pkcs11_digest,
            input: match input {
                SigningInput::Message(bytes) => SignInput::Message(bytes),
                SigningInput::Sha256Digest(bytes) => SignInput::Digest(bytes),
                SigningInput::Sha384Digest(bytes) => SignInput::Digest(bytes),
                SigningInput::Sha512Digest(bytes) => SignInput::Digest(bytes),
                _ => return Err(SigningError::UnsupportedOperation),
            },
            pss: algorithm.is_rsa_pss().then_some(PssParameters {
                mgf_digest: pkcs11_digest,
                salt_len: algorithm.digest().digest_len(),
            }),
        };
        let pin = if self.context_path {
            Some(Pin::ProtectedPath)
        } else {
            self.context.as_ref().map(Pin::Value)
        };
        let digest = input.digest_for(algorithm)?;
        let signature = self.session.sign(&self.key, &request, &self.policy, pin);
        let mut value = signature.map_err(|_| SigningError::BackendFailure)?;
        if let Some(coord_len) = algorithm.ecdsa_coord_len() {
            value = ecdsa_fixed_to_der(&value, coord_len)?;
        }
        // Verify with OpenSSL directly (pkcs11-client 0.1.1 left-pads P-521 digests to 66
        // bytes, which ecdsa >= 0.17.1 right-shifts by 7 bits per FIPS 186-5).
        verify_digest_signature(&self.x509, algorithm, &digest, &value)?;
        Ok(Signature { algorithm, value })
    }
}
