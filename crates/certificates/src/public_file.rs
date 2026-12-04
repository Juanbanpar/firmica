//! Bounded inspection of public X.509 and PKCS#7 certificate files.

use crate::CertificateError;
use firmica_signing::limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES};
use openssl::{pkcs7::Pkcs7, x509::X509};

/// Maximum encoded size accepted for public certificate inspection.
pub const MAX_PUBLIC_CERTIFICATE_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Decode a single DER/PEM X.509 certificate or a DER/PEM PKCS#7 certificate
/// collection. Returned DER bytes describe certificates only. This function
/// does not establish chain trust, validate signatures, or access private keys.
///
/// # Errors
/// Rejects invalid, empty, oversized and unsupported inputs.
pub fn inspect_public_certificates(bytes: &[u8]) -> Result<Vec<Vec<u8>>, CertificateError> {
    if bytes.is_empty() || bytes.len() > MAX_PUBLIC_CERTIFICATE_FILE_BYTES {
        return Err(CertificateError::InvalidEncoding);
    }

    if bytes.first() == Some(&0x30) {
        if let Ok(cert) = X509::from_der(bytes) {
            let der = cert
                .to_der()
                .map_err(|_| CertificateError::InvalidEncoding)?;
            if der == bytes && der.len() <= MAX_CERTIFICATE_BYTES {
                return Ok(vec![der]);
            }
            return Err(CertificateError::InvalidEncoding);
        }
        return collection(bytes);
    }
    let (label, content) = pem_rfc7468::decode_vec(bytes.trim_ascii())
        .map_err(|_| CertificateError::InvalidEncoding)?;
    match label {
        "CERTIFICATE" => {
            if content.len() > MAX_CERTIFICATE_BYTES {
                return Err(CertificateError::InvalidEncoding);
            }
            let certificate =
                X509::from_der(&content).map_err(|_| CertificateError::InvalidEncoding)?;
            if certificate
                .to_der()
                .map_err(|_| CertificateError::InvalidEncoding)?
                != content
            {
                return Err(CertificateError::InvalidEncoding);
            }
            Ok(vec![content])
        }
        "PKCS7" => collection(&content),
        _ => Err(CertificateError::InvalidEncoding),
    }
}

fn collection(bytes: &[u8]) -> Result<Vec<Vec<u8>>, CertificateError> {
    let message = Pkcs7::from_der(bytes).map_err(|_| CertificateError::InvalidEncoding)?;
    if message
        .to_der()
        .map_err(|_| CertificateError::InvalidEncoding)?
        != bytes
    {
        return Err(CertificateError::InvalidEncoding);
    }
    let certificates = message
        .signed()
        .and_then(|message| message.certificates())
        .filter(|stack| !stack.is_empty())
        .ok_or(CertificateError::EmptyCertificateSet)?;
    if certificates.len() > MAX_CERTIFICATES {
        return Err(CertificateError::InvalidEncoding);
    }
    certificates
        .iter()
        .map(|certificate| {
            let encoded = certificate
                .to_der()
                .map_err(|_| CertificateError::InvalidEncoding)?;
            if encoded.len() > MAX_CERTIFICATE_BYTES {
                return Err(CertificateError::InvalidEncoding);
            }
            Ok(encoded)
        })
        .collect()
}
