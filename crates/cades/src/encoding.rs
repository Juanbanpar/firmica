use crate::{
    attributes::{countersignature_attribute, signed_attributes},
    CadesError, ContentMode, COUNTERSIGNATURE, DATA, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512,
    ED25519, MAX_CONTENT_BYTES, MGF1, RSASSA_PSS, RSA_ENCRYPTION, SIGNED_DATA,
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
    asn1::{OctetString, OctetStringRef, SetOfVec},
    Any, Decode, Encode, Reader, Sequence, SliceReader,
};
use firmica_signing::{
    format::{CountersignTarget, SignaturePolicy, SignatureProductionPlace},
    SignatureAlgorithm, SigningCapability, SigningError, SigningKey,
};
use std::time::SystemTime;
use x509_cert::{spki::AlgorithmIdentifierOwned, Certificate};

const MAX_SIGNATURE_BYTES: usize = 64 * 1024;
const MAX_EXISTING_CMS_BYTES: usize = MAX_CONTENT_BYTES + 5 * 1024 * 1024;
const MAX_COSIGNERS: usize = 32;
const MAX_COUNTERSIGN_TARGETS: usize = 16;
const MAX_COUNTERSIGN_DEPTH: usize = 8;
const MAX_MERGED_CERTIFICATES: usize = 64;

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
    sign_with_location(key, content, options, None)
}

/// Encode a CAdES signature with an optional ETSI EN 319 122-1 §5.2.5
/// `id-aa-ets-signerLocation` (`1.2.840.113549.1.9.16.2.17`) signed attribute.
pub fn sign_with_location(
    key: &mut dyn SigningKey,
    content: &[u8],
    options: SigningOptions,
    production_place: Option<&SignatureProductionPlace>,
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
        production_place,
    )
}

/// Validate an existing attached CMS `SignedData` container before cosigning.
///
/// Rejects malformed DER, detached containers without encapsulated content,
/// oversized payloads, or containers already at the signer count bound.
pub fn preflight_cosign(existing: &[u8]) -> Result<(), CadesError> {
    let data = parse_existing_signed_data(existing)?;
    if data.signer_infos.0.len() >= MAX_COSIGNERS {
        return Err(CadesError::InputTooLarge);
    }
    let content = extract_attached_content(&data)?;
    if content.len() > MAX_CONTENT_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    Ok(())
}

/// Add a parallel CAdES cosignature (`SignerInfo`) to an existing attached CMS `SignedData`.
///
/// Computes the content digest from the existing encapsulated `id-data` payload,
/// invokes the key once, merges the new digest algorithm and signer certificates,
/// and re-encodes canonical DER `ContentInfo`.
pub fn cosign(
    key: &mut dyn SigningKey,
    existing: &[u8],
    options: SigningOptions,
) -> Result<Vec<u8>, CadesError> {
    cosign_with_signature_value(key, existing, options).map(|(cms, _)| cms)
}

/// Add a parallel CAdES cosignature and also return the exact raw signature bytes
/// of the newly added `SignerInfo`.
///
/// Returning the exact signature value allows callers upgrading to CAdES-T to bind
/// an RFC 3161 timestamp to the newly added `SignerInfo` even after canonical DER
/// `SET OF SignerInfo` sorting reorders elements.
pub fn cosign_with_signature_value(
    key: &mut dyn SigningKey,
    existing: &[u8],
    options: SigningOptions,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    let mut data = parse_existing_signed_data(existing)?;
    if data.signer_infos.0.len() >= MAX_COSIGNERS {
        return Err(CadesError::InputTooLarge);
    }
    let content = extract_attached_content(&data)?;
    if content.len() > MAX_CONTENT_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let content_digest = options.algorithm.digest().digest(&content);
    let (signer_info, digest_algorithm, new_certs) = build_signer_info(
        key,
        &content_digest,
        options.algorithm,
        Some(options.signing_time),
        options.policy.as_ref(),
        &options.claimed_roles,
        None,
        true,
    )?;
    let new_signature_value = signer_info.signature.as_bytes().to_vec();
    merge_digest_algorithm(&mut data, digest_algorithm)?;
    merge_certificates(&mut data, new_certs)?;
    let mut infos: Vec<SignerInfo> = data.signer_infos.0.iter().cloned().collect();
    infos.push(signer_info);
    data.signer_infos = SignerInfos::try_from(infos)?;
    let der = ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&data)?,
    }
    .to_der()?;
    Ok((der, new_signature_value))
}

/// Validate an existing CMS `SignedData` container before countersigning.
///
/// Works on both attached and detached CMS containers (RFC 5652 §11.4).
pub fn preflight_countersign(existing: &[u8]) -> Result<(), CadesError> {
    let data = parse_existing_signed_data(existing)?;
    let count =
        count_countersign_targets(data.signer_infos.0.as_slice(), CountersignTarget::Leafs, 0)?;
    if count == 0 || count > MAX_COUNTERSIGN_TARGETS {
        return Err(CadesError::InputTooLarge);
    }
    Ok(())
}

/// Add RFC 5652 §11.4 `id-countersignature` unsigned attributes over leaf `SignerInfo`
/// nodes in an existing attached or detached CMS `SignedData` container.
///
/// Equivalent to [`countersign_with_target`] with [`CountersignTarget::Leafs`].
pub fn countersign(
    key: &mut dyn SigningKey,
    existing: &[u8],
    options: SigningOptions,
) -> Result<Vec<u8>, CadesError> {
    countersign_with_target(key, existing, options, CountersignTarget::Leafs)
}

/// Add RFC 5652 §11.4 `id-countersignature` unsigned attributes over either leaf
/// signatures ([`CountersignTarget::Leafs`]) or every node in the signature tree
/// ([`CountersignTarget::Tree`]) in an existing attached or detached CMS `SignedData`.
///
/// Omits `content-type` from each countersignature's `signedAttrs` per RFC 5652 §11.4,
/// binds the leaf certificate via `SigningCertificateV2`, and merges the countersigner's
/// digest algorithm and certificates into `SignedData`.
pub fn countersign_with_target(
    key: &mut dyn SigningKey,
    existing: &[u8],
    options: SigningOptions,
    target: CountersignTarget,
) -> Result<Vec<u8>, CadesError> {
    let mut data = parse_existing_signed_data(existing)?;
    let total_targets = count_countersign_targets(data.signer_infos.0.as_slice(), target, 0)?;
    if total_targets == 0 || total_targets > MAX_COUNTERSIGN_TARGETS {
        return Err(CadesError::InputTooLarge);
    }
    let mut infos: Vec<SignerInfo> = data.signer_infos.0.iter().cloned().collect();
    let mut merged_digest_alg = None;
    let mut merged_certs = Vec::new();
    for info in &mut infos {
        apply_countersign_tree(
            key,
            info,
            &options,
            target,
            0,
            &mut merged_digest_alg,
            &mut merged_certs,
        )?;
    }
    if let Some(digest_alg) = merged_digest_alg {
        merge_digest_algorithm(&mut data, digest_alg)?;
    }
    merge_certificates(&mut data, merged_certs)?;
    data.signer_infos = SignerInfos::try_from(infos)?;
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&data)?,
    }
    .to_der()?)
}

fn count_countersign_targets(
    infos: &[SignerInfo],
    target: CountersignTarget,
    depth: usize,
) -> Result<usize, CadesError> {
    if depth >= MAX_COUNTERSIGN_DEPTH {
        return Err(CadesError::InputTooLarge);
    }
    let mut total = 0usize;
    for info in infos {
        if info.signature.as_bytes().is_empty() {
            return Err(CadesError::InvalidExistingSignature);
        }
        let mut children = Vec::new();
        if let Some(unsigned) = &info.unsigned_attrs {
            for attr in unsigned.iter().filter(|a| a.oid == COUNTERSIGNATURE) {
                for value in attr.values.iter() {
                    let child = value
                        .decode_as::<SignerInfo>()
                        .map_err(|_| CadesError::InvalidExistingSignature)?;
                    children.push(child);
                }
            }
        }
        if children.is_empty() {
            total = total.saturating_add(1);
        } else {
            total = total.saturating_add(count_countersign_targets(&children, target, depth + 1)?);
            if target == CountersignTarget::Tree {
                total = total.saturating_add(1);
            }
        }
        if total > MAX_COUNTERSIGN_TARGETS {
            return Err(CadesError::InputTooLarge);
        }
    }
    Ok(total)
}

fn apply_countersign_tree(
    key: &mut dyn SigningKey,
    node: &mut SignerInfo,
    options: &SigningOptions,
    target: CountersignTarget,
    depth: usize,
    merged_digest_alg: &mut Option<AlgorithmIdentifierOwned>,
    merged_certs: &mut Vec<CertificateChoices>,
) -> Result<(), CadesError> {
    if depth >= MAX_COUNTERSIGN_DEPTH {
        return Err(CadesError::InputTooLarge);
    }
    let mut unsigned: Vec<x509_cert::attr::Attribute> = node
        .unsigned_attrs
        .as_ref()
        .map(|attrs| attrs.iter().cloned().collect())
        .unwrap_or_default();
    let mut had_children = false;
    for attr in unsigned.iter_mut().filter(|a| a.oid == COUNTERSIGNATURE) {
        if attr.values.is_empty() {
            continue;
        }
        had_children = true;
        let mut updated_values = Vec::with_capacity(attr.values.len());
        for value in attr.values.iter() {
            let mut child = value
                .decode_as::<SignerInfo>()
                .map_err(|_| CadesError::InvalidExistingSignature)?;
            apply_countersign_tree(
                key,
                &mut child,
                options,
                target,
                depth + 1,
                merged_digest_alg,
                merged_certs,
            )?;
            updated_values.push(Any::encode_from(&child)?);
        }
        attr.values = SetOfVec::try_from(updated_values)?;
    }
    if !had_children || target == CountersignTarget::Tree {
        let sig_digest = options.algorithm.digest().digest(node.signature.as_bytes());
        let (counter_si, digest_algorithm, new_certs) = build_signer_info(
            key,
            &sig_digest,
            options.algorithm,
            Some(options.signing_time),
            options.policy.as_ref(),
            &options.claimed_roles,
            None,
            false,
        )?;
        *merged_digest_alg = Some(digest_algorithm);
        if merged_certs.is_empty() {
            *merged_certs = new_certs;
        }
        if let Some(existing_attr) = unsigned.iter_mut().find(|a| a.oid == COUNTERSIGNATURE) {
            let mut values: Vec<Any> = existing_attr.values.iter().cloned().collect();
            values.push(Any::encode_from(&counter_si)?);
            existing_attr.values = SetOfVec::try_from(values)?;
        } else {
            unsigned.push(countersignature_attribute(&counter_si)?);
        }
    }
    if !unsigned.is_empty() {
        node.unsigned_attrs = Some(SetOfVec::try_from(unsigned)?);
    }
    Ok(())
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
        None,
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
    production_place: Option<&SignatureProductionPlace>,
) -> Result<Vec<u8>, CadesError> {
    // Prepare the potentially large content encoding before touching the private key.
    let econtent = match mode {
        ContentMode::Attached => Some(Any::encode_from(&OctetString::new(content)?)?),
        ContentMode::Detached => None,
    };
    let (signer_info, digest_algorithm, certificates) = build_signer_info(
        key,
        content_digest,
        algorithm,
        signing_time,
        policy,
        claimed_roles,
        production_place,
        true,
    )?;
    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::try_from(vec![digest_algorithm])?,
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: DATA,
            econtent,
        },
        certificates: Some(CertificateSet::try_from(certificates)?),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![signer_info])?,
    };
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&signed_data)?,
    }
    .to_der()?)
}

#[allow(clippy::too_many_arguments)]
fn build_signer_info(
    key: &mut dyn SigningKey,
    content_digest: &[u8],
    algorithm: SignatureAlgorithm,
    signing_time: Option<SystemTime>,
    policy: Option<&SignaturePolicy>,
    claimed_roles: &[String],
    production_place: Option<&SignatureProductionPlace>,
    include_content_type: bool,
) -> Result<
    (
        SignerInfo,
        AlgorithmIdentifierOwned,
        Vec<CertificateChoices>,
    ),
    CadesError,
> {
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
    let attrs = signed_attributes(
        &identity.certificate_der,
        content_digest,
        signing_time,
        policy,
        claimed_roles,
        production_place,
        include_content_type,
    )?;
    let signed_bytes = attrs.to_der()?;
    let signature = input_kind.sign_message(key, algorithm, &signed_bytes)?;
    if signature.algorithm != algorithm
        || signature.value.is_empty()
        || signature.value.len() > MAX_SIGNATURE_BYTES
    {
        return Err(SigningError::InvalidSignature.into());
    }
    let digest_algorithm = AlgorithmIdentifierOwned {
        oid: crate::digest_to_oid(algorithm.digest()),
        parameters: None,
    };
    let signature_algorithm =
        match algorithm {
            SignatureAlgorithm::RsaPkcs1v15Sha1
            | SignatureAlgorithm::RsaPkcs1v15Sha256
            | SignatureAlgorithm::RsaPkcs1v15Sha384
            | SignatureAlgorithm::RsaPkcs1v15Sha512
            | SignatureAlgorithm::RsaPkcs1v15Sha3_256
            | SignatureAlgorithm::RsaPkcs1v15Sha3_384
            | SignatureAlgorithm::RsaPkcs1v15Sha3_512 => AlgorithmIdentifierOwned {
                oid: RSA_ENCRYPTION,
                parameters: Some(Any::null()),
            },
            SignatureAlgorithm::RsaPssSha256
            | SignatureAlgorithm::RsaPssSha384
            | SignatureAlgorithm::RsaPssSha512
            | SignatureAlgorithm::RsaPssSha3_256
            | SignatureAlgorithm::RsaPssSha3_384
            | SignatureAlgorithm::RsaPssSha3_512 => {
                let pss_params = RsaSsaPssParams {
                    hash_algorithm: Some(digest_algorithm.clone()),
                    mask_gen_algorithm: Some(AlgorithmIdentifierOwned {
                        oid: MGF1,
                        parameters: Some(Any::encode_from(&digest_algorithm)?),
                    }),
                    salt_length: Some(algorithm.digest().digest_len() as u32),
                };
                AlgorithmIdentifierOwned {
                    oid: RSASSA_PSS,
                    parameters: Some(Any::encode_from(&pss_params)?),
                }
            }
            SignatureAlgorithm::EcdsaP256Sha1 => AlgorithmIdentifierOwned {
                oid: crate::ECDSA_SHA1,
                parameters: None,
            },
            SignatureAlgorithm::EcdsaP256Sha256
            | SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256 => AlgorithmIdentifierOwned {
                oid: ECDSA_SHA256,
                parameters: None,
            },
            SignatureAlgorithm::EcdsaP384Sha384
            | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384 => AlgorithmIdentifierOwned {
                oid: ECDSA_SHA384,
                parameters: None,
            },
            SignatureAlgorithm::EcdsaP521Sha512
            | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512 => AlgorithmIdentifierOwned {
                oid: ECDSA_SHA512,
                parameters: None,
            },
            SignatureAlgorithm::EcdsaP256Sha3_256 => AlgorithmIdentifierOwned {
                oid: crate::ECDSA_SHA3_256,
                parameters: None,
            },
            SignatureAlgorithm::EcdsaP384Sha3_384 => AlgorithmIdentifierOwned {
                oid: crate::ECDSA_SHA3_384,
                parameters: None,
            },
            SignatureAlgorithm::EcdsaP521Sha3_512 => AlgorithmIdentifierOwned {
                oid: crate::ECDSA_SHA3_512,
                parameters: None,
            },
            SignatureAlgorithm::Ed25519 => AlgorithmIdentifierOwned {
                oid: ED25519,
                parameters: None,
            },
            SignatureAlgorithm::Ed448 => AlgorithmIdentifierOwned {
                oid: crate::ED448,
                parameters: None,
            },
            SignatureAlgorithm::DsaSha1 => AlgorithmIdentifierOwned {
                oid: crate::DSA_SHA1,
                parameters: None,
            },
            SignatureAlgorithm::DsaSha256 => AlgorithmIdentifierOwned {
                oid: crate::DSA_SHA256,
                parameters: None,
            },
        };
    let signer_info = SignerInfo {
        version: CmsVersion::V1,
        sid,
        digest_alg: digest_algorithm.clone(),
        signed_attrs: Some(attrs),
        signature_algorithm,
        signature: OctetString::new(signature.value)?,
        unsigned_attrs: None,
    };
    Ok((signer_info, digest_algorithm, certificates))
}

fn parse_existing_signed_data(existing: &[u8]) -> Result<SignedData, CadesError> {
    if existing.len() > MAX_EXISTING_CMS_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let mut reader =
        SliceReader::new(existing).map_err(|_| CadesError::InvalidExistingSignature)?;
    let content =
        ContentInfo::decode(&mut reader).map_err(|_| CadesError::InvalidExistingSignature)?;
    let pos =
        usize::try_from(reader.position()).map_err(|_| CadesError::InvalidExistingSignature)?;
    if pos != existing.len() || content.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let data: SignedData = content
        .content
        .decode_as()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    if data.encap_content_info.econtent_type != DATA || data.signer_infos.0.is_empty() {
        return Err(CadesError::InvalidExistingSignature);
    }
    Ok(data)
}

fn extract_attached_content(data: &SignedData) -> Result<Vec<u8>, CadesError> {
    let econtent = data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let bytes = econtent
        .decode_as::<OctetStringRef<'_>>()
        .map_err(|_| CadesError::InvalidExistingSignature)?
        .as_bytes()
        .to_vec();
    Ok(bytes)
}

fn merge_digest_algorithm(
    data: &mut SignedData,
    digest_algorithm: AlgorithmIdentifierOwned,
) -> Result<(), CadesError> {
    if !data
        .digest_algorithms
        .iter()
        .any(|existing| existing.oid == digest_algorithm.oid)
    {
        let mut algs: Vec<AlgorithmIdentifierOwned> =
            data.digest_algorithms.iter().cloned().collect();
        algs.push(digest_algorithm);
        data.digest_algorithms = SetOfVec::try_from(algs)?;
    }
    Ok(())
}

fn merge_certificates(
    data: &mut SignedData,
    new_certs: Vec<CertificateChoices>,
) -> Result<(), CadesError> {
    let mut certs: Vec<CertificateChoices> = data
        .certificates
        .as_ref()
        .map(|set| set.0.iter().cloned().collect())
        .unwrap_or_default();
    for cert in new_certs {
        if !certs.contains(&cert) {
            if certs.len() >= MAX_MERGED_CERTIFICATES {
                return Err(CadesError::InputTooLarge);
            }
            certs.push(cert);
        }
    }
    if !certs.is_empty() {
        data.certificates = Some(CertificateSet::try_from(certs)?);
    }
    Ok(())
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

/// RFC 4055 §3.1 `RSASSA-PSS-params` (omits `trailerField` because DER forbids encoding DEFAULT `1`).
#[derive(Sequence)]
struct RsaSsaPssParams {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    hash_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    mask_gen_algorithm: Option<AlgorithmIdentifierOwned>,
    #[asn1(context_specific = "2", tag_mode = "EXPLICIT", optional = "true")]
    salt_length: Option<u32>,
}
