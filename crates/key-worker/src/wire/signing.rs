use super::{
    fields::{put, Decoder},
    frame::{frame, Frame},
    pkcs11,
};
use crate::ImportError;
use crate::{WorkerError, MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_SIGNING_INPUT_BYTES};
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
        SigningInput::Sha1Digest(bytes) => bytes,
        SigningInput::Sha256Digest(bytes) => bytes,
        SigningInput::Sha384Digest(bytes) => bytes,
        SigningInput::Sha512Digest(bytes) => bytes,
        SigningInput::Sha3_256Digest(bytes) => bytes,
        SigningInput::Sha3_384Digest(bytes) => bytes,
        SigningInput::Sha3_512Digest(bytes) => bytes,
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
        SignatureAlgorithm::RsaPkcs1v15Sha384 => 3,
        SignatureAlgorithm::RsaPkcs1v15Sha512 => 4,
        SignatureAlgorithm::EcdsaP384Sha384 => 5,
        SignatureAlgorithm::RsaPssSha256 => 6,
        SignatureAlgorithm::RsaPssSha384 => 7,
        SignatureAlgorithm::RsaPssSha512 => 8,
        SignatureAlgorithm::EcdsaP521Sha512 => 9,
        SignatureAlgorithm::Ed25519 => 10,
        SignatureAlgorithm::RsaPkcs1v15Sha1 => 11,
        SignatureAlgorithm::RsaPkcs1v15Sha3_256 => 12,
        SignatureAlgorithm::RsaPkcs1v15Sha3_384 => 13,
        SignatureAlgorithm::RsaPkcs1v15Sha3_512 => 14,
        SignatureAlgorithm::RsaPssSha3_256 => 15,
        SignatureAlgorithm::RsaPssSha3_384 => 16,
        SignatureAlgorithm::RsaPssSha3_512 => 17,
        SignatureAlgorithm::EcdsaP256Sha1 => 18,
        SignatureAlgorithm::EcdsaP256Sha3_256 => 19,
        SignatureAlgorithm::EcdsaP384Sha3_384 => 20,
        SignatureAlgorithm::EcdsaP521Sha3_512 => 21,
        SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => 22,
        SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => 23,
        SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => 24,
        SignatureAlgorithm::Ed448 => 25,
        SignatureAlgorithm::DsaSha1 => 26,
        SignatureAlgorithm::DsaSha256 => 27,
        SignatureAlgorithm::MlDsa44 => 28,
        SignatureAlgorithm::MlDsa65 => 29,
        SignatureAlgorithm::MlDsa87 => 30,
        SignatureAlgorithm::SlhDsaSha2_128s => 31,
        SignatureAlgorithm::SlhDsaSha2_128f => 32,
        SignatureAlgorithm::SlhDsaSha2_192s => 33,
        SignatureAlgorithm::SlhDsaSha2_192f => 34,
        SignatureAlgorithm::SlhDsaSha2_256s => 35,
        SignatureAlgorithm::SlhDsaSha2_256f => 36,
        SignatureAlgorithm::SlhDsaShake128s => 37,
        SignatureAlgorithm::SlhDsaShake128f => 38,
        SignatureAlgorithm::SlhDsaShake192s => 39,
        SignatureAlgorithm::SlhDsaShake192f => 40,
        SignatureAlgorithm::SlhDsaShake256s => 41,
        SignatureAlgorithm::SlhDsaShake256f => 42,
    }
}
pub(super) fn decode_algorithm(code: u8) -> Result<SignatureAlgorithm, WorkerError> {
    match code {
        1 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha256),
        2 => Ok(SignatureAlgorithm::EcdsaP256Sha256),
        3 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha384),
        4 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha512),
        5 => Ok(SignatureAlgorithm::EcdsaP384Sha384),
        6 => Ok(SignatureAlgorithm::RsaPssSha256),
        7 => Ok(SignatureAlgorithm::RsaPssSha384),
        8 => Ok(SignatureAlgorithm::RsaPssSha512),
        9 => Ok(SignatureAlgorithm::EcdsaP521Sha512),
        10 => Ok(SignatureAlgorithm::Ed25519),
        11 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha1),
        12 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha3_256),
        13 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha3_384),
        14 => Ok(SignatureAlgorithm::RsaPkcs1v15Sha3_512),
        15 => Ok(SignatureAlgorithm::RsaPssSha3_256),
        16 => Ok(SignatureAlgorithm::RsaPssSha3_384),
        17 => Ok(SignatureAlgorithm::RsaPssSha3_512),
        18 => Ok(SignatureAlgorithm::EcdsaP256Sha1),
        19 => Ok(SignatureAlgorithm::EcdsaP256Sha3_256),
        20 => Ok(SignatureAlgorithm::EcdsaP384Sha3_384),
        21 => Ok(SignatureAlgorithm::EcdsaP521Sha3_512),
        22 => Ok(SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256),
        23 => Ok(SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384),
        24 => Ok(SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512),
        25 => Ok(SignatureAlgorithm::Ed448),
        26 => Ok(SignatureAlgorithm::DsaSha1),
        27 => Ok(SignatureAlgorithm::DsaSha256),
        28 => Ok(SignatureAlgorithm::MlDsa44),
        29 => Ok(SignatureAlgorithm::MlDsa65),
        30 => Ok(SignatureAlgorithm::MlDsa87),
        31 => Ok(SignatureAlgorithm::SlhDsaSha2_128s),
        32 => Ok(SignatureAlgorithm::SlhDsaSha2_128f),
        33 => Ok(SignatureAlgorithm::SlhDsaSha2_192s),
        34 => Ok(SignatureAlgorithm::SlhDsaSha2_192f),
        35 => Ok(SignatureAlgorithm::SlhDsaSha2_256s),
        36 => Ok(SignatureAlgorithm::SlhDsaSha2_256f),
        37 => Ok(SignatureAlgorithm::SlhDsaShake128s),
        38 => Ok(SignatureAlgorithm::SlhDsaShake128f),
        39 => Ok(SignatureAlgorithm::SlhDsaShake192s),
        40 => Ok(SignatureAlgorithm::SlhDsaShake192f),
        41 => Ok(SignatureAlgorithm::SlhDsaShake256s),
        42 => Ok(SignatureAlgorithm::SlhDsaShake256f),
        _ => Err(WorkerError::Protocol),
    }
}
fn input_code(input: InputKind) -> u8 {
    match input {
        InputKind::Message => 1,
        InputKind::Sha256Digest => 2,
        InputKind::Sha384Digest => 3,
        InputKind::Sha512Digest => 4,
        InputKind::Sha1Digest => 5,
        InputKind::Sha3_256Digest => 6,
        InputKind::Sha3_384Digest => 7,
        InputKind::Sha3_512Digest => 8,
        _ => 0,
    }
}
fn decode_input(code: u8) -> Result<InputKind, WorkerError> {
    match code {
        1 => Ok(InputKind::Message),
        2 => Ok(InputKind::Sha256Digest),
        3 => Ok(InputKind::Sha384Digest),
        4 => Ok(InputKind::Sha512Digest),
        5 => Ok(InputKind::Sha1Digest),
        6 => Ok(InputKind::Sha3_256Digest),
        7 => Ok(InputKind::Sha3_384Digest),
        8 => Ok(InputKind::Sha3_512Digest),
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
    if count == 0 || count > 24 {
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

#[cfg(feature = "keystore")]
fn import_error_code(error: ImportError) -> u8 {
    match error {
        ImportError::InvalidContainer => 1,
        ImportError::InvalidPassword => 2,
        ImportError::UnlockFailed => 3,
        ImportError::MissingIdentity => 4,
        ImportError::KeyMismatch => 5,
        ImportError::UnsupportedKey => 6,
        ImportError::BackendFailure => 7,
    }
}
pub(super) fn decode_import_error(code: u8) -> Result<ImportError, WorkerError> {
    match code {
        1 => Ok(ImportError::InvalidContainer),
        2 => Ok(ImportError::InvalidPassword),
        3 => Ok(ImportError::UnlockFailed),
        4 => Ok(ImportError::MissingIdentity),
        5 => Ok(ImportError::KeyMismatch),
        6 => Ok(ImportError::UnsupportedKey),
        7 => Ok(ImportError::BackendFailure),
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
        InputKind::Sha1Digest => {
            SigningInput::Sha1Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
        InputKind::Sha256Digest => {
            SigningInput::Sha256Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
        InputKind::Sha384Digest => {
            SigningInput::Sha384Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
        InputKind::Sha512Digest => {
            SigningInput::Sha512Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
        InputKind::Sha3_256Digest => {
            SigningInput::Sha3_256Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
        InputKind::Sha3_384Digest => {
            SigningInput::Sha3_384Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
        InputKind::Sha3_512Digest => {
            SigningInput::Sha3_512Digest(message.try_into().map_err(|_| WorkerError::Protocol)?)
        }
        _ => return Err(WorkerError::Protocol),
    };
    Ok((algorithm, input))
}

#[cfg(feature = "keystore")]
pub(crate) fn encode_import_error(error: ImportError) -> [u8; 2] {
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
