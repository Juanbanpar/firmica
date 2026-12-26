//! Transport-agnostic contactless NFC Spanish DNIe 3.0 / 4.0 signing coordinator
//! shared by Android (`IsoDep`), iOS (`CoreNFC`), and host integration tests.

use firmica_dnie::{
    discover_on_transport, open_signing_key_on_transport, ApduTransport, CardProtocol,
    DiscoveryResult, DnieError,
};
use firmica_signing::{
    CertificateIdentity, SignatureAlgorithm, SigningCapability, SigningInput, SigningKey,
};
use secrecy::SecretString;
use sha2_11::{Digest, Sha256};
use thiserror::Error;
use x509_cert::{
    der::{asn1::ObjectIdentifier, Decode},
    Certificate,
};

const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// One publicly visible certificate discovered on a contactless Spanish DNIe over NFC.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NfcDnieCertificate {
    /// PKCS#15 certificate label (`CertAutenticacion`, `CertFirma`).
    pub label: String,
    /// Card private-key reference (`PrKDF.keyReference`).
    pub key_ref: u8,
    /// Whether the card requires per-signature PIN verification (`userConsent > 0`).
    pub requires_consent: bool,
    /// Uncompressed X.509 DER certificate bytes.
    pub der: Vec<u8>,
    /// SHA-256 fingerprint of [`Self::der`] used to revalidate identity on re-tap.
    pub cert_sha256: [u8; 32],
    /// Remaining PIN retries reported non-destructively by the card, when available.
    pub pin_retries_left: Option<u8>,
    /// Supported signing capabilities derived from the certificate's public key.
    pub capabilities: Vec<SigningCapability>,
    /// Default signature algorithm for this certificate's key type.
    pub default_algorithm: SignatureAlgorithm,
}

impl NfcDnieCertificate {
    /// Build a [`CertificateIdentity`] for Firmica signing review.
    pub fn identity(&self) -> CertificateIdentity {
        CertificateIdentity {
            certificate_der: self.der.clone(),
            additional_certificates: Vec::new(),
        }
    }

    /// Human-readable holder display name (`CN` or subject DN, falling back to PKCS#15 label).
    pub fn holder_display(&self) -> String {
        firmica_validation::assess_document_signing(&self.der, std::time::SystemTime::now())
            .ok()
            .and_then(|a| {
                a.subject_name()
                    .filter(|s| !s.is_empty())
                    .or_else(|| (!a.subject().is_empty()).then_some(a.subject()))
                    .map(ToOwned::to_owned)
            })
            .unwrap_or_else(|| self.label.clone())
    }

    /// Human-readable issuer and validity summary for certificate pickers.
    pub fn summary_line(&self, es: bool) -> String {
        let Ok(assessment) =
            firmica_validation::assess_document_signing(&self.der, std::time::SystemTime::now())
        else {
            return self.label.clone();
        };
        let issuer = assessment
            .issuer_name()
            .filter(|s| !s.is_empty())
            .unwrap_or("DNIe");
        let valid_until = x509_cert::der::DateTime::from_system_time(assessment.not_after())
            .map(|dt| {
                if es {
                    format!(
                        "válido hasta {:02}/{:02}/{:04}",
                        dt.day(),
                        dt.month(),
                        dt.year()
                    )
                } else {
                    format!(
                        "valid until {:04}-{:02}-{:02}",
                        dt.year(),
                        dt.month(),
                        dt.day()
                    )
                }
            })
            .unwrap_or_default();
        if valid_until.is_empty() {
            format!("{} · {issuer}", self.label)
        } else {
            format!("{} · {issuer} · {valid_until}", self.label)
        }
    }
}

/// Errors from mobile contactless NFC Spanish DNIe discovery or signing.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
pub enum NfcDnieError {
    /// NFC hardware is disabled or unsupported on this device (e.g., iOS Simulator).
    #[error("NFC reader is unavailable on this device")]
    Unavailable,
    /// User cancelled the NFC tap or signing prompt.
    #[error("NFC operation was cancelled")]
    Cancelled,
    /// The card was lifted or lost RF contact before the operation completed.
    #[error("DNIe lost NFC contact — hold the card steady and try again")]
    TagLost,
    /// The 6-digit CAN is invalid or rejected during PACE mutual authentication.
    #[error("6-digit DNIe CAN is incorrect")]
    CanIncorrect,
    /// The DNIe PIN was rejected; `retries_left` reports remaining attempts when known.
    #[error("DNIe PIN is incorrect")]
    PinIncorrect {
        /// Remaining PIN attempts (`63 CX`), when reported by the card.
        retries_left: Option<u8>,
    },
    /// The DNIe PIN is blocked (`69 83`) and requires PUK unblock.
    #[error("DNIe PIN is locked")]
    PinLocked,
    /// No usable signing certificates were found on the tapped card.
    #[error("no signing certificates found on the tapped DNIe")]
    NoCertificates,
    /// Protocol or signing failure.
    #[error("NFC DNIe signing operation failed")]
    SigningFailed,
}

impl From<DnieError> for NfcDnieError {
    fn from(err: DnieError) -> Self {
        match err {
            DnieError::TokenRemoved => Self::TagLost,
            DnieError::TokenCanIncorrect => Self::CanIncorrect,
            DnieError::TokenPinIncorrect { retries_left } => Self::PinIncorrect { retries_left },
            DnieError::TokenPinLocked => Self::PinLocked,
            DnieError::Unavailable => Self::Unavailable,
            _ => Self::SigningFailed,
        }
    }
}

/// Validate that a user-entered contactless DNIe CAN is exactly 6 ASCII digits.
pub fn validate_can(raw: &str) -> Result<SecretString, NfcDnieError> {
    let trimmed = raw.trim();
    if trimmed.len() == 6 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        Ok(SecretString::from(trimmed.to_owned()))
    } else {
        Err(NfcDnieError::CanIncorrect)
    }
}

/// Discover DNIe certificates over an active contactless NFC [`ApduTransport`] using `can`.
pub fn discover_dnie_on_transport<T: ApduTransport>(
    transport: T,
    can: &SecretString,
) -> Result<Vec<NfcDnieCertificate>, NfcDnieError> {
    let mut result = DiscoveryResult::default();
    discover_on_transport("NFC DNIe", transport, Some(can), &mut result)?;
    let card = result
        .cards
        .into_iter()
        .find(|c| c.protocol == CardProtocol::DnieNfcPace || !c.certificates.is_empty())
        .ok_or(NfcDnieError::NoCertificates)?;

    let mut certs = Vec::new();
    for entry in card.certificates {
        let Some((default_algorithm, capabilities)) = cert_capabilities(&entry.der) else {
            continue;
        };
        let cert_sha256: [u8; 32] = Sha256::digest(&entry.der).into();
        certs.push(NfcDnieCertificate {
            label: entry.label,
            key_ref: entry.key_ref,
            requires_consent: entry.requires_consent,
            der: entry.der,
            cert_sha256,
            pin_retries_left: card.pin_retries_left,
            capabilities,
            default_algorithm,
        });
    }
    if certs.is_empty() {
        return Err(NfcDnieError::NoCertificates);
    }
    Ok(certs)
}

/// Re-establish PACE Secure Messaging on a freshly tapped DNIe, verify the exact certificate
/// SHA-256 fingerprint and user PIN, and sign an already-approved review payload via `sign_fn`.
pub fn with_nfc_signing_key<T, R, F>(
    transport: T,
    cert: &NfcDnieCertificate,
    can: SecretString,
    pin: SecretString,
    sign_fn: F,
) -> Result<R, NfcDnieError>
where
    T: ApduTransport,
    F: FnOnce(&mut dyn SigningKey) -> Result<R, firmica_signing::SigningError>,
{
    let mut key =
        open_signing_key_on_transport(transport, &cert.cert_sha256, cert.key_ref, pin, Some(can))?;
    sign_fn(&mut key).map_err(|_| NfcDnieError::SigningFailed)
}

/// Sign a single raw message or digest using an opened NFC DNIe transport (helper for tests).
pub fn sign_input_on_transport<T: ApduTransport>(
    transport: T,
    cert: &NfcDnieCertificate,
    can: SecretString,
    pin: SecretString,
    algorithm: SignatureAlgorithm,
    input: SigningInput<'_>,
) -> Result<Vec<u8>, NfcDnieError> {
    with_nfc_signing_key(transport, cert, can, pin, |key| {
        key.sign(algorithm, input).map(|sig| sig.value)
    })
}

fn cert_capabilities(cert_der: &[u8]) -> Option<(SignatureAlgorithm, Vec<SigningCapability>)> {
    let cert = Certificate::from_der(cert_der).ok()?;
    let oid = cert.tbs_certificate.subject_public_key_info.algorithm.oid;
    if oid == RSA_OID {
        let algs = [
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SignatureAlgorithm::RsaPkcs1v15Sha384,
            SignatureAlgorithm::RsaPkcs1v15Sha512,
            SignatureAlgorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPssSha384,
            SignatureAlgorithm::RsaPssSha512,
        ];
        return Some((
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SigningCapability::for_key_algorithms(&algs),
        ));
    }
    if oid == EC_OID {
        let curve = cert
            .tbs_certificate
            .subject_public_key_info
            .algorithm
            .parameters
            .as_ref()?
            .decode_as::<ObjectIdentifier>()
            .ok()?;
        let alg = if curve == P256_OID {
            SignatureAlgorithm::EcdsaP256Sha256
        } else if curve == P384_OID {
            SignatureAlgorithm::EcdsaP384Sha384
        } else if curve == P521_OID {
            SignatureAlgorithm::EcdsaP521Sha512
        } else {
            return None;
        };
        return Some((alg, SigningCapability::for_key_algorithms(&[alg])));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_six_digit_can_strictly() {
        assert!(validate_can("123456").is_ok());
        assert!(validate_can(" 000042 ").is_ok());
        assert_eq!(
            validate_can("12345").unwrap_err(),
            NfcDnieError::CanIncorrect
        );
        assert_eq!(
            validate_can("1234567").unwrap_err(),
            NfcDnieError::CanIncorrect
        );
        assert_eq!(
            validate_can("12345A").unwrap_err(),
            NfcDnieError::CanIncorrect
        );
    }
}
