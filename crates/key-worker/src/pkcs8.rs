use crate::{
    wire, WorkerError, WorkerKey, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, OPERATION_TIMEOUT,
};
use der::{
    asn1::{AnyRef, ObjectIdentifier, OctetStringRef},
    Decode, Sequence, Tag, Tagged,
};
use firmica_certificates::{CertificateError, SoftwareKey};
use firmica_signing::CertificateIdentity;
use openssl::{pkey::PKey, x509::X509};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::{borrow::Cow, path::Path};

/// Maximum size of an encrypted PKCS#8 key file, including PEM armor.
pub const MAX_PKCS8_KEY_BYTES: usize = 128 * 1024;
/// Maximum size of a separately selected DER or PEM leaf certificate.
pub const MAX_PKCS8_LEAF_BYTES: usize = 2 * MAX_CERTIFICATE_BYTES;
/// Maximum size of additional certificates before PEM decoding.
pub const MAX_PKCS8_CHAIN_BYTES: usize = (MAX_CERTIFICATES - 1) * MAX_PKCS8_LEAF_BYTES;

/// Explicitly selected public certificate files for an encrypted PKCS#8 key.
pub struct Pkcs8Certificates {
    /// A single PEM or DER leaf certificate.
    pub leaf: Vec<u8>,
    /// A PEM certificate bundle or one DER certificate. May be empty.
    pub additional: Vec<u8>,
}

impl WorkerKey {
    /// Import an encrypted PKCS#8 key with the explicitly paired certificate.
    /// The worker validates the public-key association without signing a probe.
    ///
    /// # Errors
    /// Rejects malformed or unsupported protection, an invalid password, a key
    /// mismatch, oversized inputs and worker failures.
    pub fn import_pkcs8(
        executable: &Path,
        encrypted: SecretBox<Vec<u8>>,
        certificates: Pkcs8Certificates,
        password: SecretString,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput);
        }
        let request = wire::pkcs8::request(
            encrypted.expose_secret(),
            &certificates,
            password.expose_secret(),
        )?;
        drop(encrypted);
        drop(password);
        Self::connect(
            || crate::process::Process::spawn(executable),
            request,
            OPERATION_TIMEOUT,
            cancelled,
        )
    }
}

const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const AES128: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
const AES192: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
const AES256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const HMAC_SHA: [ObjectIdentifier; 5] = [
    ObjectIdentifier::new_unwrap("1.2.840.113549.2.7"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.2.8"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.2.9"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.2.10"),
    ObjectIdentifier::new_unwrap("1.2.840.113549.2.11"),
];
const MAX_PBKDF2_ITERATIONS: u32 = 1_000_000;

#[derive(Sequence)]
struct Algorithm<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

#[derive(Sequence)]
struct Encrypted<'a> {
    algorithm: Algorithm<'a>,
    ciphertext: OctetStringRef<'a>,
}

#[derive(Sequence)]
struct Pbes2<'a> {
    derivation: Algorithm<'a>,
    cipher: Algorithm<'a>,
}

#[derive(Sequence)]
struct Pbkdf2<'a> {
    salt: OctetStringRef<'a>,
    iterations: u32,
    key_length: Option<u16>,
    prf: Option<Algorithm<'a>>,
}

fn validate_protection(der: &[u8]) -> Result<(), der::Error> {
    let enc = Encrypted::from_der(der)?;
    if enc.algorithm.oid != PBES2
        || enc.ciphertext.as_bytes().is_empty()
        || !enc.ciphertext.as_bytes().len().is_multiple_of(16)
    {
        return Err(Tag::Sequence.value_error());
    }
    let pbes2: Pbes2<'_> = enc
        .algorithm
        .parameters
        .ok_or_else(|| Tag::Sequence.value_error())?
        .decode_as()?;
    if pbes2.derivation.oid != PBKDF2 {
        return Err(Tag::Sequence.value_error());
    }
    let params: Pbkdf2<'_> = pbes2
        .derivation
        .parameters
        .ok_or_else(|| Tag::Sequence.value_error())?
        .decode_as()?;
    let expected_key_length = match pbes2.cipher.oid {
        AES128 => 16,
        AES192 => 24,
        AES256 => 32,
        _ => return Err(Tag::Sequence.value_error()),
    };
    let iv: OctetStringRef<'_> = pbes2
        .cipher
        .parameters
        .ok_or_else(|| Tag::OctetString.value_error())?
        .decode_as()?;
    if !(8..=64).contains(&params.salt.as_bytes().len())
        || !(1..=MAX_PBKDF2_ITERATIONS).contains(&params.iterations)
        || params
            .key_length
            .is_some_and(|length| length != expected_key_length)
        || iv.as_bytes().len() != 16
        || params.prf.is_some_and(|prf| {
            !HMAC_SHA.contains(&prf.oid)
                || prf
                    .parameters
                    .is_some_and(|value| value.tag() != Tag::Null || !value.value().is_empty())
        })
    {
        return Err(Tag::Sequence.value_error());
    }
    Ok(())
}

fn pem_or_der<'a>(bytes: &'a [u8], expected: &str) -> Result<Cow<'a, [u8]>, CertificateError> {
    if bytes.first() == Some(&0x30) {
        return Ok(Cow::Borrowed(bytes));
    }
    let (label, der) = pem_rfc7468::decode_vec(bytes.trim_ascii())
        .map_err(|_| CertificateError::InvalidContainer)?;
    if label != expected {
        return Err(CertificateError::InvalidContainer);
    }
    Ok(Cow::Owned(der))
}

fn certificate(bytes: &[u8]) -> Result<Vec<u8>, CertificateError> {
    const LABEL: &str = "CERTIFICATE";
    let der = pem_or_der(bytes, LABEL)?;
    if der.len() > MAX_CERTIFICATE_BYTES {
        return Err(CertificateError::InvalidContainer);
    }
    let parsed = X509::from_der(&der).map_err(|_| CertificateError::InvalidContainer)?;
    if parsed
        .to_der()
        .map_err(|_| CertificateError::InvalidContainer)?
        != der.as_ref()
    {
        return Err(CertificateError::InvalidContainer);
    }
    Ok(der.into_owned())
}

fn additional_certificates(mut bytes: &[u8]) -> Result<Vec<Vec<u8>>, CertificateError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.first() == Some(&0x30) {
        return Ok(vec![certificate(bytes)?]);
    }
    let mut certificates = Vec::new();
    const BEGIN: &[u8] = b"-----BEGIN CERTIFICATE-----";
    const END: &[u8] = b"-----END CERTIFICATE-----";
    bytes = bytes.trim_ascii();
    if bytes.is_empty() {
        return Err(CertificateError::InvalidContainer);
    }
    while !bytes.is_empty() {
        if certificates.len() == MAX_CERTIFICATES - 1 || !bytes.starts_with(BEGIN) {
            return Err(CertificateError::InvalidContainer);
        }
        let end = bytes
            .windows(END.len())
            .position(|window| window == END)
            .ok_or(CertificateError::InvalidContainer)?
            + END.len();
        let (block, remaining) = bytes.split_at(end);
        certificates.push(certificate(block)?);
        bytes = remaining.trim_ascii();
    }
    Ok(certificates)
}

pub(crate) fn import(
    encrypted: &[u8],
    leaf: &[u8],
    additional: &[u8],
    password: &str,
) -> Result<SoftwareKey, CertificateError> {
    let der = pem_or_der(encrypted, "ENCRYPTED PRIVATE KEY")?;
    validate_protection(&der).map_err(|_| CertificateError::InvalidContainer)?;
    let identity = CertificateIdentity {
        certificate_der: certificate(leaf)?,
        additional_certificates: additional_certificates(additional)?,
    };
    let key = PKey::private_key_from_pkcs8_passphrase(&der, password.as_bytes())
        .map_err(|_| CertificateError::UnlockFailed)?;
    SoftwareKey::with_certificate(key, identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Encode;

    fn protected(iterations: u32) -> Vec<u8> {
        let derive = Pbkdf2 {
            salt: OctetStringRef::new(b"test salt").unwrap(),
            iterations,
            key_length: Some(32),
            prf: None,
        }
        .to_der()
        .unwrap();
        let params = Pbes2 {
            derivation: Algorithm {
                oid: PBKDF2,
                parameters: Some(AnyRef::from_der(&derive).unwrap()),
            },
            cipher: Algorithm {
                oid: AES256,
                parameters: Some(AnyRef::new(Tag::OctetString, &[1; 16]).unwrap()),
            },
        }
        .to_der()
        .unwrap();
        Encrypted {
            algorithm: Algorithm {
                oid: PBES2,
                parameters: Some(AnyRef::from_der(&params).unwrap()),
            },
            ciphertext: OctetStringRef::new(&[0; 16]).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    #[test]
    fn rejects_unbounded_kdf_parameters_before_openssl_import() {
        assert!(validate_protection(&protected(0)).is_err());
        assert!(validate_protection(&protected(MAX_PBKDF2_ITERATIONS)).is_ok());
        assert!(validate_protection(&protected(MAX_PBKDF2_ITERATIONS + 1)).is_err());
    }
}
