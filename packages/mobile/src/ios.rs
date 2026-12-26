//! iOS signing identities imported and stored with Security.framework.

mod keychain;
pub use keychain::{Keychain, KeychainError, StoredSigningIdentity};
#[cfg(feature = "mobile")]
pub mod documents;
#[cfg(feature = "mobile")]
pub mod nfc;

use core_foundation::{
    base::{CFType, TCFType},
    dictionary::CFDictionary,
    number::CFNumber,
    string::CFString,
};
use firmica_signing::{
    limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES},
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningError,
    SigningInput, SigningKey,
};
use secrecy::{ExposeSecret, SecretString};
use security_framework::{
    certificate::SecCertificate,
    identity::SecIdentity,
    import_export::{ImportedIdentity, Pkcs12ImportOptions},
    key::{Algorithm, SecKey},
};
use security_framework_sys::{
    certificate::SecCertificateCopyKey,
    item::{
        kSecAttrKeySizeInBits, kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyTypeRSA,
    },
};
use x509_cert::{
    der::{asn1::ObjectIdentifier, Decode},
    Certificate,
};

/// Maximum size of a PKCS#12 document accepted by the iOS provider.
pub const MAX_PKCS12_BYTES: usize = 8 * 1024 * 1024;
const MAX_IDENTITIES: usize = 64;

/// Failure to load eligible identities from a user-selected container.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ImportError {
    /// The container is empty, too large, or contains too many identities.
    #[error("PKCS#12 input exceeds the supported limits")]
    InputLimit,
    /// Security.framework rejected the container or password.
    #[error("could not import the PKCS#12 container")]
    Rejected,
    /// The container yielded no supported RSA or P-256 certificate identity.
    #[error("no supported signing identity in the PKCS#12 container")]
    NoSigningIdentity,
}

/// A transient native identity and the public certificate bytes used for signing review.
///
/// Import and signing can block. Keep the identity in a signing session on the native
/// side and use the shared Firmica review to authorize each document signature.
pub struct ImportedSigningIdentity {
    native: SecIdentity,
    certificate: CertificateIdentity,
    capabilities: Vec<SigningCapability>,
}

/// Read signing identities from a PKCS#12 container selected by the user.
///
/// Firmica does not write the container, password, or identity to the app's Keychain in
/// this operation. The returned identities own their Security.framework references.
///
/// # Errors
///
/// Rejects input beyond the provider limits, containers rejected by Security.framework,
/// and containers without a supported signing identity.
pub fn import_pkcs12(
    bytes: &[u8],
    password: &SecretString,
) -> Result<Vec<ImportedSigningIdentity>, ImportError> {
    if bytes.is_empty() || bytes.len() > MAX_PKCS12_BYTES {
        return Err(ImportError::InputLimit);
    }

    let imported = Pkcs12ImportOptions::new()
        .passphrase(password.expose_secret())
        .import(bytes)
        .map_err(|_| ImportError::Rejected)?;
    if imported.len() > MAX_IDENTITIES {
        return Err(ImportError::InputLimit);
    }

    let identities: Vec<_> = imported.into_iter().filter_map(signing_identity).collect();
    if identities.is_empty() {
        return Err(ImportError::NoSigningIdentity);
    }
    Ok(identities)
}

fn signing_identity(imported: ImportedIdentity) -> Option<ImportedSigningIdentity> {
    let native = imported.identity?;
    let leaf = native.certificate().ok()?;
    let certificate_der = leaf.to_der();
    let chain = imported.cert_chain.unwrap_or_default();
    if certificate_der.is_empty()
        || certificate_der.len() > MAX_CERTIFICATE_BYTES
        || chain.len() > MAX_CERTIFICATES
    {
        return None;
    }

    let algorithm = signing_algorithm(&certificate_key(&leaf)?, &certificate_der)?;
    let additional_certificates: Vec<_> = chain
        .iter()
        .map(SecCertificate::to_der)
        .filter(|der| der != &certificate_der)
        .collect();
    if additional_certificates.len() >= MAX_CERTIFICATES
        || additional_certificates
            .iter()
            .any(|der| der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES)
    {
        return None;
    }

    Some(ImportedSigningIdentity {
        native,
        certificate: CertificateIdentity {
            certificate_der,
            additional_certificates,
        },
        capabilities: SigningCapability::message_only_for_key(algorithm),
    })
}

fn certificate_key(certificate: &SecCertificate) -> Option<SecKey> {
    // SecCertificateCopyKey extracts the key without starting a trust evaluation.
    // Its non-null result is retained under Core Foundation's Copy Rule.
    let key = unsafe { SecCertificateCopyKey(certificate.as_concrete_TypeRef()) };
    (!key.is_null()).then(|| unsafe { SecKey::wrap_under_create_rule(key) })
}

fn signing_algorithm(key: &SecKey, certificate: &[u8]) -> Option<SignatureAlgorithm> {
    let raw_attributes = key.attributes();
    // Security.framework returns a dictionary with CFString keys and CFType values.
    let attributes: CFDictionary<CFString, CFType> =
        unsafe { CFDictionary::wrap_under_get_rule(raw_attributes.as_concrete_TypeRef()) };
    // Security.framework owns these initialized attribute constants.
    let key_type = unsafe { CFString::wrap_under_get_rule(kSecAttrKeyType) };
    let key_size = unsafe { CFString::wrap_under_get_rule(kSecAttrKeySizeInBits) };
    let rsa = unsafe { CFString::wrap_under_get_rule(kSecAttrKeyTypeRSA) };
    let ec = unsafe { CFString::wrap_under_get_rule(kSecAttrKeyTypeECSECPrimeRandom) };
    let key_type = attributes.find(&key_type)?.downcast::<CFString>()?;
    let bits = attributes
        .find(&key_size)?
        .downcast::<CFNumber>()?
        .to_i64()?;

    if key_type == rsa && (2048..=8192).contains(&bits) {
        Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
    } else if key_type == ec && matches!(bits, 256 | 384 | 521) {
        const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
        const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
        const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
        const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
        let certificate = Certificate::from_der(certificate).ok()?;
        let public_key = certificate.tbs_certificate.subject_public_key_info;
        let parameters = public_key.algorithm.parameters?;
        if public_key.algorithm.oid != EC_PUBLIC_KEY {
            return None;
        }
        match (bits, parameters.decode_as::<ObjectIdentifier>().ok()?) {
            (256, P256) => Some(SignatureAlgorithm::EcdsaP256Sha256),
            (384, P384) => Some(SignatureAlgorithm::EcdsaP384Sha384),
            (521, P521) => Some(SignatureAlgorithm::EcdsaP521Sha512),
            _ => None,
        }
    } else {
        None
    }
}

fn native_algorithm(algorithm: SignatureAlgorithm) -> Result<Algorithm, SigningError> {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => Ok(Algorithm::RSASignatureMessagePKCS1v15SHA256),
        SignatureAlgorithm::RsaPkcs1v15Sha384 => Ok(Algorithm::RSASignatureMessagePKCS1v15SHA384),
        SignatureAlgorithm::RsaPkcs1v15Sha512 => Ok(Algorithm::RSASignatureMessagePKCS1v15SHA512),
        SignatureAlgorithm::RsaPssSha256 => Ok(Algorithm::RSASignatureMessagePSSSHA256),
        SignatureAlgorithm::RsaPssSha384 => Ok(Algorithm::RSASignatureMessagePSSSHA384),
        SignatureAlgorithm::RsaPssSha512 => Ok(Algorithm::RSASignatureMessagePSSSHA512),
        SignatureAlgorithm::EcdsaP256Sha256 => Ok(Algorithm::ECDSASignatureMessageX962SHA256),
        SignatureAlgorithm::EcdsaP384Sha384 => Ok(Algorithm::ECDSASignatureMessageX962SHA384),
        SignatureAlgorithm::EcdsaP521Sha512 => Ok(Algorithm::ECDSASignatureMessageX962SHA512),
        _ => Err(SigningError::UnsupportedOperation),
    }
}

impl SigningKey for ImportedSigningIdentity {
    fn identity(&self) -> &CertificateIdentity {
        &self.certificate
    }

    fn capabilities(&self) -> &[SigningCapability] {
        &self.capabilities
    }

    fn sign(
        &mut self,
        algorithm: SignatureAlgorithm,
        input: SigningInput<'_>,
    ) -> Result<Signature, SigningError> {
        let SigningInput::Message(message) = input else {
            return Err(SigningError::UnsupportedOperation);
        };
        if !self.capabilities.contains(&SigningCapability {
            algorithm,
            input: InputKind::Message,
        }) || message.len() > MAX_CONTENT_BYTES
        {
            return Err(SigningError::UnsupportedOperation);
        }

        let leaf = self
            .native
            .certificate()
            .map_err(|_| SigningError::BackendFailure)?;
        if leaf.to_der() != self.certificate.certificate_der {
            return Err(SigningError::InvalidSignature);
        }
        let public_key = certificate_key(&leaf).ok_or(SigningError::BackendFailure)?;
        let key = self
            .native
            .private_key()
            .map_err(|_| SigningError::BackendFailure)?;
        sign_and_verify(&key, &public_key, algorithm, message)
    }
}

fn sign_and_verify(
    key: &SecKey,
    public_key: &SecKey,
    algorithm: SignatureAlgorithm,
    message: &[u8],
) -> Result<Signature, SigningError> {
    let native_algorithm = native_algorithm(algorithm)?;
    let value = key
        .create_signature(native_algorithm, message)
        .map_err(|_| SigningError::BackendFailure)?;
    if !public_key
        .verify_signature(native_algorithm, message, &value)
        .unwrap_or(false)
    {
        return Err(SigningError::InvalidSignature);
    }

    Ok(Signature { algorithm, value })
}

/// Exercise Keychain storage and signature staging in a debug Simulator build.
///
/// This test entry point uses only synthetic credentials and a fresh Simulator.
#[cfg(all(target_abi = "sim", debug_assertions, feature = "ios-simulator-checks"))]
#[doc(hidden)]
pub fn run_simulator_checks(output: &std::path::Path) {
    // Keep both results even if the simulator rejects one of the native operations.
    let signing = std::panic::catch_unwind(|| documents::tests::sign_and_stage(output));
    let keychain = std::panic::catch_unwind(keychain::tests::keychain_round_trip);
    let _ = std::fs::write(
        output.join("result.tmp"),
        format!(
            "signing={}\nkeychain={}\n",
            signing.is_ok(),
            keychain.is_ok()
        ),
    )
    .and_then(|()| std::fs::rename(output.join("result.tmp"), output.join("result.txt")));
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA: &[u8] = include_bytes!("../tests/fixtures/ios-rsa.p12");
    const P256: &[u8] = include_bytes!("../tests/fixtures/ios-p256.p12");

    #[test]
    fn rejects_empty_oversized_and_incorrect_password_inputs() {
        let password = SecretString::from("wrong-password");
        assert!(matches!(
            import_pkcs12(&[], &password),
            Err(ImportError::InputLimit)
        ));
        assert!(matches!(
            import_pkcs12(&vec![0; MAX_PKCS12_BYTES + 1], &password),
            Err(ImportError::InputLimit)
        ));
        assert!(matches!(
            import_pkcs12(RSA, &password),
            Err(ImportError::Rejected)
        ));
    }

    #[test]
    fn imported_rsa_and_p256_sign_for_the_selected_leaf() {
        for (bytes, algorithm) in [
            (RSA, SignatureAlgorithm::RsaPkcs1v15Sha256),
            (P256, SignatureAlgorithm::EcdsaP256Sha256),
        ] {
            let password = SecretString::from("firmica-test");
            let mut imported = import_pkcs12(bytes, &password).unwrap();
            assert_eq!(imported.len(), 1);
            let key = &mut imported[0];
            assert_eq!(
                key.capabilities(),
                SigningCapability::message_only_for_key(algorithm).as_slice()
            );
            assert!(matches!(
                key.sign(algorithm, SigningInput::Sha256Digest(&[0; 32])),
                Err(SigningError::UnsupportedOperation)
            ));
            let message = b"synthetic iOS document signing input";
            let signature = key.sign(algorithm, SigningInput::Message(message)).unwrap();
            let leaf = SecCertificate::from_der(&key.identity().certificate_der).unwrap();
            let public_key = certificate_key(&leaf).unwrap();
            assert!(public_key
                .verify_signature(
                    native_algorithm(algorithm).unwrap(),
                    message,
                    &signature.value
                )
                .unwrap());
            assert!(!public_key
                .verify_signature(
                    native_algorithm(algorithm).unwrap(),
                    b"modified",
                    &signature.value
                )
                .unwrap_or(false));
        }
    }
}
