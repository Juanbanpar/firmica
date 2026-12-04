use crate::{DATA, MAX_CONTENT_BYTES};
use cms::{
    cert::CertificateChoices,
    content_info::ContentInfo,
    signed_data::{SignedData, SignerIdentifier, SignerInfo},
};
use der::{
    asn1::{ObjectIdentifier, OctetString},
    Decode, Encode, Reader, Sequence, SliceReader,
};
use firmica_signing::{
    verification::{check_signature, Integrity, SignatureCheck},
    SignatureAlgorithm,
};
use sha2::{Digest, Sha256};
use x509_cert::{ext::pkix::SubjectKeyIdentifier, Certificate};

const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");

/// Result of inspecting a CMS SignedData container.
#[derive(Debug)]
pub enum Verification {
    /// Select the original document to complete verification.
    NeedsOriginal,
    /// Integrity results for all signature records.
    Signatures(Vec<SignatureCheck>),
}

/// Failure to read a supported CMS container.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VerificationError {
    /// Malformed DER, or an invalid detached PDF value.
    #[error("invalid CMS signature container")]
    Invalid,
    /// Unsupported content type, size or digest.
    #[error("unsupported CMS signature container")]
    Unsupported,
}

/// Verify attached or detached CMS locally. Detached content must be the exact original bytes.
/// The checks cover SHA-256, RSA PKCS#1 v1.5 and ECDSA P-256. No certificate trust is inferred.
pub fn verify(encoded: &[u8], original: Option<&[u8]>) -> Result<Verification, VerificationError> {
    let data = decode(encoded, false)?;
    let digest = match &data.encap_content_info.econtent {
        Some(content) => {
            let bytes = content
                .decode_as::<der::asn1::OctetStringRef<'_>>()
                .map_err(|_| VerificationError::Invalid)?;
            Sha256::digest(bytes.as_bytes())
        }
        None => {
            let Some(original) = original else {
                return Ok(Verification::NeedsOriginal);
            };
            if original.len() > MAX_CONTENT_BYTES {
                return Err(VerificationError::Unsupported);
            }
            Sha256::digest(original)
        }
    };
    Ok(Verification::Signatures(check(&data, digest.into(), false)))
}

/// Verify detached CMS from a PDF's hexadecimal Contents slot against its ByteRange digest.
/// Zero padding after the DER value is permitted. ETSI signatures require a certificate binding.
pub fn verify_pdf_digest(
    contents: &[u8],
    digest: [u8; 32],
    etsi: bool,
) -> Result<Vec<SignatureCheck>, VerificationError> {
    let data = decode(contents, true)?;
    if data.encap_content_info.econtent.is_some() || data.signer_infos.0.len() != 1 {
        return Err(VerificationError::Invalid);
    }
    Ok(check(&data, digest, etsi))
}

fn decode(encoded: &[u8], padded: bool) -> Result<SignedData, VerificationError> {
    if encoded.len() > MAX_CONTENT_BYTES + 5 * 1024 * 1024 {
        return Err(VerificationError::Unsupported);
    }
    let mut reader = SliceReader::new(encoded).map_err(|_| VerificationError::Invalid)?;
    let content = ContentInfo::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    let remaining =
        &encoded[usize::try_from(reader.position()).map_err(|_| VerificationError::Invalid)?..];
    if !(remaining.is_empty() || padded && remaining.iter().all(|byte| *byte == 0)) {
        return Err(VerificationError::Invalid);
    }
    if content.content_type != SIGNED_DATA {
        return Err(VerificationError::Unsupported);
    }
    let data: SignedData = content
        .content
        .decode_as()
        .map_err(|_| VerificationError::Invalid)?;
    if data.encap_content_info.econtent_type != DATA || data.signer_infos.0.len() > 32 {
        return Err(VerificationError::Unsupported);
    }
    if data.signer_infos.0.is_empty() {
        return Err(VerificationError::Invalid);
    }
    Ok(data)
}

fn check(data: &SignedData, digest: [u8; 32], etsi: bool) -> Vec<SignatureCheck> {
    data.signer_infos
        .0
        .iter()
        .map(|signer| check_signer(data, signer, digest, etsi).unwrap_or_else(Into::into))
        .collect()
}

fn check_signer(
    data: &SignedData,
    signer: &SignerInfo,
    digest: [u8; 32],
    etsi: bool,
) -> Result<SignatureCheck, Integrity> {
    if signer.digest_alg.oid != SHA256
        || !data
            .digest_algorithms
            .iter()
            .any(|algorithm| algorithm.oid == SHA256)
        || signer
            .digest_alg
            .parameters
            .as_ref()
            .is_some_and(|p| !p.is_null())
    {
        return Err(Integrity::Unsupported);
    }
    let algorithm = match signer.signature_algorithm.oid.to_string().as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.11"
            if signer
                .signature_algorithm
                .parameters
                .as_ref()
                .is_none_or(|p| p.is_null()) =>
        {
            SignatureAlgorithm::RsaPkcs1v15Sha256
        }
        "1.2.840.10045.4.3.2" if signer.signature_algorithm.parameters.is_none() => {
            SignatureAlgorithm::EcdsaP256Sha256
        }
        _ => return Err(Integrity::Unsupported),
    };
    let attrs = signer.signed_attrs.as_ref().ok_or(Integrity::Unsupported)?;
    let attribute = |oid| {
        let mut matches = attrs.iter().filter(|a| a.oid == oid);
        match (matches.next(), matches.next()) {
            (None, _) => Ok(None),
            (Some(attr), None) if attr.values.len() == 1 => Ok(attr.values.get(0)),
            _ => Err(Integrity::Invalid),
        }
    };
    let content_type =
        attribute(CONTENT_TYPE)?.and_then(|v| v.decode_as::<ObjectIdentifier>().ok());
    let message_digest = attribute(MESSAGE_DIGEST)?.and_then(|v| v.decode_as::<OctetString>().ok());
    if content_type != Some(DATA)
        || message_digest.as_ref().map(OctetString::as_bytes) != Some(&digest)
    {
        return Err(Integrity::Invalid);
    }

    let mut certificates = data
        .certificates
        .iter()
        .flat_map(|set| set.0.iter())
        .filter_map(|cert| {
            let CertificateChoices::Certificate(cert) = cert else {
                return None;
            };
            matches_certificate(&signer.sid, cert).then_some(cert)
        });
    let certificate = certificates.next().ok_or(Integrity::Unsupported)?;
    if certificates.next().is_some() {
        return Err(Integrity::Invalid);
    }
    match attribute(SIGNING_CERTIFICATE_V2)? {
        Some(value) => {
            let binding = value
                .decode_as::<CertificateBinding>()
                .map_err(|_| Integrity::Unsupported)?;
            let first = binding.certs.first().ok_or(Integrity::Invalid)?;
            let encoded = certificate.to_der().map_err(|_| Integrity::Invalid)?;
            if first.hash.as_bytes() != Sha256::digest(encoded).as_slice() {
                return Err(Integrity::Invalid);
            }
        }
        None if etsi => return Err(Integrity::Unsupported),
        None => (),
    }
    let signed = attrs.to_der().map_err(|_| Integrity::Invalid)?;
    Ok(check_signature(
        certificate,
        algorithm,
        &signed,
        signer.signature.as_bytes(),
        false,
    ))
}

fn matches_certificate(sid: &SignerIdentifier, cert: &Certificate) -> bool {
    let tbs = &cert.tbs_certificate;
    match sid {
        SignerIdentifier::IssuerAndSerialNumber(id) => {
            id.issuer == tbs.issuer && id.serial_number == tbs.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(id) => tbs
            .get::<SubjectKeyIdentifier>()
            .ok()
            .flatten()
            .is_some_and(|(_, ski)| ski == *id),
    }
}

// SHA-256 is the default. Other ESS hash algorithms are outside the supported profile.
#[derive(Sequence)]
struct CertificateReference {
    hash: OctetString,
    issuer_serial: Option<der::Any>,
}

#[derive(Sequence)]
struct CertificateBinding {
    certs: Vec<CertificateReference>,
    policies: Option<der::Any>,
}
