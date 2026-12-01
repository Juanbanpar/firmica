use super::{
    fields::{put, Decoder},
    frame::{frame, Frame},
    pkcs11,
};
use crate::{WorkerError, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_SIGNING_INPUT_BYTES};
use firmica_certificates::CertificateError;
use firmica_signing::{
    CertificateIdentity, InputKind, Signature, SignatureAlgorithm, SigningCapability, SigningInput,
};
use secrecy::ExposeSecretMut;

pub(crate) const CLOSE: u8 = 3;
pub(crate) const CLOSED: u8 = 4;
pub(crate) const SIGN: u8 = 2;
pub(crate) const IDENTITY: u8 = 5;
pub(crate) const SIGNATURE: u8 = 6;
pub(crate) const IMPORT_ERROR: u8 = 7;
pub(crate) const SIGNING_ERROR: u8 = 8;
const MAX_SIGNATURE_BYTES: usize = 64 * 1024;
pub(crate) fn sign_request(
    algorithm: SignatureAlgorithm,
    input: SigningInput<'_>,
) -> Result<Frame, WorkerError> {
    let payload = match input {
        SigningInput::Message(bytes) => bytes,
        SigningInput::Sha256Digest(bytes) => bytes,
    };
    let mut bytes = Vec::with_capacity(7 + payload.len());
    bytes.extend([SIGN, algorithm_code(algorithm), input_code(input.kind())]);
    let mut bytes = frame(bytes);
    put(bytes.expose_secret_mut(), payload)?;
    Ok(bytes)
}

pub(super) fn algorithm_code(algorithm: SignatureAlgorithm) -> u8 {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => 1,
        SignatureAlgorithm::EcdsaP256Sha256 => 2,
    }
}
pub(super) fn decode_algorithm(code: u8) -> Result<SignatureAlgorithm, WorkerError> {
    match code {
        1 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha256),
        2 => Ok(SignatureAlgorithm::EcdsaP256Sha256),
        _ => Err(WorkerError::Protocol),
    }
}
fn input_code(input: InputKind) -> u8 {
    match input {
        InputKind::Message => 1,
        InputKind::Sha256Digest => 2,
    }
}
fn decode_input(code: u8) -> Result<InputKind, WorkerError> {
    match code {
        1 => Ok(InputKind::Message),
        2 => Ok(InputKind::Sha256Digest),
        _ => Err(WorkerError::Protocol),
    }
}

pub(crate) fn encode_identity(
    identity: &CertificateIdentity,
    capabilities: &[SigningCapability],
) -> Result<Frame, WorkerError> {
    if identity.additional_certificates.len() >= MAX_CERTIFICATES {
        return Err(WorkerError::Protocol);
    }
    let mut bytes = vec![IDENTITY, (identity.additional_certificates.len() + 1) as u8];
    for certificate in
        std::iter::once(&identity.certificate_der).chain(&identity.additional_certificates)
    {
        if certificate.is_empty() || certificate.len() > MAX_CERTIFICATE_BYTES {
            return Err(WorkerError::Protocol);
        }
        put(&mut bytes, certificate)?;
    }
    bytes.push(capabilities.len() as u8);
    for capability in capabilities {
        bytes.extend([
            algorithm_code(capability.algorithm),
            input_code(capability.input),
        ]);
    }
    Ok(frame(bytes))
}

pub(crate) fn decode_identity(
    encoded: &[u8],
) -> Result<(CertificateIdentity, Vec<SigningCapability>), WorkerError> {
    let mut decoder = Decoder(encoded);
    match decoder.byte()? {
        IMPORT_ERROR => {
            let error = decode_import_error(decoder.byte()?)?;
            decoder.end()?;
            return Err(WorkerError::Import(error));
        }
        pkcs11::DISCOVERY_ERROR => {
            return Err(pkcs11::decode_error(encoded).unwrap_or(WorkerError::Protocol));
        }
        IDENTITY => (),
        _ => return Err(WorkerError::Protocol),
    }
    let identity = decode_certificate_identity(&mut decoder)?;
    let count = decoder.byte()?;
    if count == 0 || count > 4 {
        return Err(WorkerError::Protocol);
    }
    let mut capabilities = Vec::with_capacity(count.into());
    for _ in 0..count {
        let capability = SigningCapability {
            algorithm: decode_algorithm(decoder.byte()?)?,
            input: decode_input(decoder.byte()?)?,
        };
        if capabilities.contains(&capability) {
            return Err(WorkerError::Protocol);
        }
        capabilities.push(capability);
    }
    decoder.end()?;
    Ok((identity, capabilities))
}

pub(super) fn decode_certificate_identity(
    decoder: &mut Decoder<'_>,
) -> Result<CertificateIdentity, WorkerError> {
    let count = usize::from(decoder.byte()?);
    if count == 0 || count > MAX_CERTIFICATES {
        return Err(WorkerError::Protocol);
    }
    let mut certificates = Vec::with_capacity(count);
    for _ in 0..count {
        let certificate = decoder.blob(MAX_CERTIFICATE_BYTES)?;
        if certificate.is_empty() {
            return Err(WorkerError::Protocol);
        }
        certificates.push(certificate.to_vec());
    }
    Ok(CertificateIdentity {
        certificate_der: certificates.remove(0),
        additional_certificates: certificates,
    })
}

pub(crate) fn decode_signature(
    encoded: &[u8],
    requested: SignatureAlgorithm,
) -> Result<Signature, WorkerError> {
    let mut decoder = Decoder(encoded);
    match decoder.byte()? {
        SIGNATURE => (),
        SIGNING_ERROR => {
            decoder.end()?;
            return Err(WorkerError::Unavailable);
        }
        pkcs11::DISCOVERY_ERROR => {
            return Err(pkcs11::decode_error(encoded).unwrap_or(WorkerError::Protocol));
        }
        _ => return Err(WorkerError::Protocol),
    }
    let algorithm = decode_algorithm(decoder.byte()?)?;
    let value = decoder.blob(MAX_SIGNATURE_BYTES)?;
    if algorithm != requested || value.is_empty() {
        return Err(WorkerError::Protocol);
    }
    decoder.end()?;
    Ok(Signature {
        algorithm,
        value: value.to_vec(),
    })
}

fn import_error_code(error: CertificateError) -> u8 {
    match error {
        CertificateError::InvalidContainer => 1,
        CertificateError::InvalidPassword => 2,
        CertificateError::UnlockFailed => 3,
        CertificateError::MissingIdentity => 4,
        CertificateError::KeyMismatch => 5,
        CertificateError::UnsupportedKey => 6,
        CertificateError::BackendFailure => 7,
    }
}
pub(super) fn decode_import_error(code: u8) -> Result<CertificateError, WorkerError> {
    match code {
        1 => Ok(CertificateError::InvalidContainer),
        2 => Ok(CertificateError::InvalidPassword),
        3 => Ok(CertificateError::UnlockFailed),
        4 => Ok(CertificateError::MissingIdentity),
        5 => Ok(CertificateError::KeyMismatch),
        6 => Ok(CertificateError::UnsupportedKey),
        7 => Ok(CertificateError::BackendFailure),
        _ => Err(WorkerError::Protocol),
    }
}

pub(crate) fn decode_sign_request(
    bytes: &[u8],
) -> Result<(SignatureAlgorithm, SigningInput<'_>), WorkerError> {
    let mut decoder = Decoder(bytes);
    if decoder.byte()? != SIGN {
        return Err(WorkerError::Protocol);
    }
    let algorithm = decode_algorithm(decoder.byte()?)?;
    let kind = decode_input(decoder.byte()?)?;
    let message = decoder.blob(MAX_SIGNING_INPUT_BYTES)?;
    decoder.end()?;
    let input = match kind {
        InputKind::Message => SigningInput::Message(message),
        InputKind::Sha256Digest => {
            SigningInput::Sha256Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
    };
    Ok((algorithm, input))
}

pub(crate) fn encode_import_error(error: CertificateError) -> [u8; 2] {
    [IMPORT_ERROR, import_error_code(error)]
}

pub(crate) fn encode_signature(signature: &Signature) -> Result<Frame, WorkerError> {
    if signature.value.is_empty() || signature.value.len() > MAX_SIGNATURE_BYTES {
        return Err(WorkerError::Protocol);
    }
    let mut response = frame(vec![SIGNATURE, algorithm_code(signature.algorithm)]);
    put(response.expose_secret_mut(), &signature.value)?;
    Ok(response)
}

#[cfg(feature = "fuzzing")]
pub(crate) fn accepts_signature(payload: &[u8]) -> bool {
    payload
        .get(1)
        .copied()
        .and_then(|byte| decode_algorithm(byte).ok())
        .is_some_and(|algorithm| decode_signature(payload, algorithm).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_malformed_and_trailing_signing_replies() {
        for input in [
            &[IDENTITY, 0][..],
            &[IDENTITY, 33][..],
            &[IMPORT_ERROR, 255][..],
            &[IMPORT_ERROR, 1, 0][..],
        ] {
            assert_eq!(decode_identity(input).err(), Some(WorkerError::Protocol));
        }
        assert!(decode_signature(
            &[SIGNATURE, 2, 0, 0, 0, 1, 9],
            SignatureAlgorithm::RsaPkcs1v15Sha256
        )
        .is_err());
        assert!(decode_signature(
            &[SIGNATURE, 1, 0, 0, 0, 1, 9, 0],
            SignatureAlgorithm::RsaPkcs1v15Sha256
        )
        .is_err());
    }
}
