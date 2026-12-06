use crate::{
    attributes::signed_attributes, CadesError, ContentMode, DATA, ECDSA_SHA256, ECDSA_SHA384,
    MAX_CONTENT_BYTES, RSA_ENCRYPTION, SHA256, SHA384, SHA512, SIGNED_DATA,
};
use cms::{
    cert::{CertificateChoices, IssuerAndSerialNumber},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{
        CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo,
        SignerInfos,
    },
};
use der::{
    asn1::{OctetString, SetOfVec},
    Any, Decode, Encode,
};
use firmica_signing::{
    format::SignaturePolicy, DigestAlgorithm, SignatureAlgorithm, SigningCapability, SigningError,
    SigningKey,
};
use std::time::SystemTime;
use x509_cert::{spki::AlgorithmIdentifierOwned, Certificate};

const MAX_SIGNATURE_BYTES: usize = 64 * 1024;

/// Explicit choices for one signing operation; no algorithm or clock defaults.
#[derive(Clone, Debug)]
pub struct SigningOptions {
    /// Required algorithm, as advertised by the selected key.
    pub algorithm: SignatureAlgorithm,
    /// Embed or omit the content.
    pub mode: ContentMode,
    /// Claimed time, truncated to whole seconds. Supported range is 1970 through 9999.
    /// Uses UTCTime through 2049 and GeneralizedTime from 2050, per RFC 5652 §11.3.
    pub signing_time: SystemTime,
    /// Optional explicit signature policy (`id-aa-ets-sigPolicyId`).
    pub policy: Option<SignaturePolicy>,
    /// Optional claimed signer roles (`id-aa-ets-signerAttr`).
    pub claimed_roles: Vec<String>,
}

/// Encode a CAdES signature, invoking the key exactly once after validating inputs.
///
/// Signs the DER **SET OF** attributes (RFC 5652 §5.4), never the context-specific
/// field encoding. Prefers the provider's message operation; otherwise supplies the
/// matching digest. No document normalization, file access or network access occurs.
/// Includes the leaf and all distinct supplied additional certificates, without
/// claiming that they form a trusted chain. The leaf is bound by its full DER hash.
///
/// # Errors
/// Input limits, invalid certificates/time and unsupported capabilities are rejected
/// before invoking the key. Provider and encoding failures return no output. The
/// provider contract requires verification against the selected certificate; this
/// function also rejects an empty, over-64-KiB or incorrectly labelled signature.
pub fn sign(
    key: &mut dyn SigningKey,
    content: &[u8],
    options: SigningOptions,
) -> Result<Vec<u8>, CadesError> {
    if content.len() > MAX_CONTENT_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let digest = options.algorithm.digest().digest(content);
    encode(
        key,
        content,
        &digest,
        options.algorithm,
        options.mode,
        Some(options.signing_time),
        options.policy.as_ref(),
        &options.claimed_roles,
    )
}

/// Encode the detached CMS value for a PDF signature's ByteRange digest.
///
/// Omits the CMS signing-time attribute, as required by ETSI EN 319 142-1 §6.3;
/// the PDF signature dictionary must supply `/M` instead. This is a format-layer
/// interface, not authorization to sign a caller-provided digest. The PDF encoder
/// must compute the digest itself from the reviewed document and incremental update.
/// Certificate limits, provider verification and errors are the same as [`sign`].
pub fn sign_pdf_digest(
    key: &mut dyn SigningKey,
    digest: &[u8],
    algorithm: SignatureAlgorithm,
) -> Result<Vec<u8>, CadesError> {
    sign_pdf_digest_with_options(key, digest, algorithm, None, &[])
}

/// Encode the detached CMS value for a PDF signature's ByteRange digest with optional
/// signature policy and claimed signer roles.
pub fn sign_pdf_digest_with_options(
    key: &mut dyn SigningKey,
    digest: &[u8],
    algorithm: SignatureAlgorithm,
    policy: Option<&SignaturePolicy>,
    claimed_roles: &[String],
) -> Result<Vec<u8>, CadesError> {
    if digest.len() != algorithm.digest().digest_len() {
        return Err(SigningError::UnsupportedOperation.into());
    }
    encode(
        key,
        &[],
        digest,
        algorithm,
        ContentMode::Detached,
        None,
        policy,
        claimed_roles,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode(
    key: &mut dyn SigningKey,
    content: &[u8],
    content_digest: &[u8],
    algorithm: SignatureAlgorithm,
    mode: ContentMode,
    signing_time: Option<SystemTime>,
    policy: Option<&SignaturePolicy>,
    claimed_roles: &[String],
) -> Result<Vec<u8>, CadesError> {
    let identity = key.identity();
    if !identity.within_limits() {
        return Err(CadesError::InputTooLarge);
    }
    let input_kind = SigningCapability::preferred_input(key.capabilities(), algorithm)
        .ok_or(SigningError::UnsupportedOperation)?;
    let leaf = decode_certificate(&identity.certificate_der)?;
    let sid = SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
        issuer: leaf.tbs_certificate.issuer.clone(),
        serial_number: leaf.tbs_certificate.serial_number.clone(),
    });
    let mut certificates = vec![CertificateChoices::Certificate(leaf)];
    for encoded in &identity.additional_certificates {
        let certificate = CertificateChoices::Certificate(decode_certificate(encoded)?);
        if !certificates.contains(&certificate) {
            certificates.push(certificate);
        }
    }
    let certificates = Some(CertificateSet::try_from(certificates)?);
    let attrs = signed_attributes(
        &identity.certificate_der,
        content_digest,
        signing_time,
        policy,
        claimed_roles,
    )?;
    let signed_bytes = attrs.to_der()?;
    // Prepare the potentially large content encoding before touching the private key.
    let econtent = match mode {
        ContentMode::Attached => Some(Any::encode_from(&OctetString::new(content)?)?),
        ContentMode::Detached => None,
    };
    let signature = input_kind.sign_message(key, algorithm, &signed_bytes)?;
    if signature.algorithm != algorithm
        || signature.value.is_empty()
        || signature.value.len() > MAX_SIGNATURE_BYTES
    {
        return Err(SigningError::InvalidSignature.into());
    }
    let digest_algorithm = AlgorithmIdentifierOwned {
        oid: match algorithm.digest() {
            DigestAlgorithm::Sha256 => SHA256,
            DigestAlgorithm::Sha384 => SHA384,
            DigestAlgorithm::Sha512 => SHA512,
        },
        parameters: None,
    };
    let signature_algorithm = match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256
        | SignatureAlgorithm::RsaPkcs1v15Sha384
        | SignatureAlgorithm::RsaPkcs1v15Sha512 => AlgorithmIdentifierOwned {
            oid: RSA_ENCRYPTION,
            parameters: Some(Any::null()),
        },
        SignatureAlgorithm::EcdsaP256Sha256 => AlgorithmIdentifierOwned {
            oid: ECDSA_SHA256,
            parameters: None,
        },
        SignatureAlgorithm::EcdsaP384Sha384 => AlgorithmIdentifierOwned {
            oid: ECDSA_SHA384,
            parameters: None,
        },
    };
    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![digest_algorithm.clone()])?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: DATA,
            econtent,
        },
        certificates,
        crls: None,
        signer_infos: SignerInfos::try_from(vec![SignerInfo {
            version: CmsVersion::V1,
            sid,
            digest_alg: digest_algorithm,
            signed_attrs: Some(attrs),
            signature_algorithm,
            signature: OctetString::new(signature.value)?,
            unsigned_attrs: None,
        }])?,
    };
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&signed_data)?,
    }
    .to_der()?)
}

fn decode_certificate(encoded: &[u8]) -> Result<Certificate, CadesError> {
    let certificate = Certificate::from_der(encoded).map_err(|_| CadesError::InvalidCertificate)?;
    if certificate
        .to_der()
        .map_err(|_| CadesError::InvalidCertificate)?
        != encoded
    {
        return Err(CadesError::InvalidCertificate);
    }
    Ok(certificate)
}
