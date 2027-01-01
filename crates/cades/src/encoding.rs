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
    format::{
        CadesContentHints, CommitmentType, CountersignTarget, SignaturePolicy,
        SignatureProductionPlace, SignerIdentifierMode, SpDocSpecification, SpUserNotice,
    },
    DigestAlgorithm, SignatureAlgorithm, SigningCapability, SigningError, SigningKey,
};
use std::time::SystemTime;
use x509_cert::{ext::pkix::SubjectKeyIdentifier, spki::AlgorithmIdentifierOwned, Certificate};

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

/// Optional extended ETSI EN 319 122-1 §5.2 signed attributes and CMS encoding knobs.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CadesExtendedOptions {
    /// Optional claimed signing production place (`id-aa-ets-signerLocation`).
    pub production_place: Option<SignatureProductionPlace>,
    /// Optional commitment type indications (`id-aa-ets-commitmentType`).
    pub commitments: Vec<CommitmentType>,
    /// Optional pre-verified RFC 3161 content timestamp tokens (`id-aa-ets-contentTimestamp`).
    pub content_timestamps: Vec<Vec<u8>>,
    /// Optional content hints (`id-aa-ets-contentHints`).
    pub content_hints: Option<CadesContentHints>,
    /// Optional opaque content identifier (`id-aa-ets-contentIdentifier`).
    pub content_identifier: Option<Vec<u8>>,
    /// Optional content MIME type (`id-aa-ets-mimeType`).
    pub mime_type: Option<String>,
    /// Optional DER-encoded X.509 Attribute Certificates (`SignerAttributesV2.certifiedAttributesV2`).
    pub certified_attributes_der: Vec<Vec<u8>>,
    /// Optional DER-encoded signed assertions (`SignerAttributesV2.signedAssertions`).
    pub signed_assertions_der: Vec<Vec<u8>>,
    /// Optional `SPUserNotice` qualifier appended to `id-aa-ets-sigPolicyId`.
    pub policy_user_notice: Option<SpUserNotice>,
    /// Optional `SPDocSpecification` qualifier appended to `id-aa-ets-sigPolicyId`.
    pub policy_doc_spec: Option<SpDocSpecification>,
    /// When `true`, encodes the ETSI EN 319 122-1 §5.2.9 zero-hash (`0x00`) policy convention.
    pub policy_zero_hash: bool,
    /// Optional digest algorithm for `ESSCertIDv2`; defaults to SHA-256 (omitted per RFC 5035 §4).
    pub signing_certificate_digest: Option<DigestAlgorithm>,
    /// When `true`, includes `issuerSerial` inside `ESSCertIDv2`.
    pub include_issuer_serial_in_ess_cert_id: bool,
    /// CMS `SignerIdentifier` mode (`IssuerAndSerialNumber` or `SubjectKeyIdentifier`).
    pub signer_identifier: SignerIdentifierMode,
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
    sign_with_extended_options(key, content, options, &CadesExtendedOptions::default())
}

/// Encode a CAdES signature with an optional ETSI EN 319 122-1 §5.2.5
/// `id-aa-ets-signerLocation` (`1.2.840.113549.1.9.16.2.17`) signed attribute.
pub fn sign_with_location(
    key: &mut dyn SigningKey,
    content: &[u8],
    options: SigningOptions,
    production_place: Option<&SignatureProductionPlace>,
) -> Result<Vec<u8>, CadesError> {
    let ext = CadesExtendedOptions {
        production_place: production_place.cloned(),
        ..Default::default()
    };
    sign_with_extended_options(key, content, options, &ext)
}

/// Encode a CAdES signature with full ETSI EN 319 122-1 §5.2 extended signed attributes.
pub fn sign_with_extended_options(
    key: &mut dyn SigningKey,
    content: &[u8],
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<Vec<u8>, CadesError> {
    if content.len() > MAX_CONTENT_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    // Verify any supplied content timestamps against the exact signed content bytes before signing.
    for tst_der in &ext.content_timestamps {
        if crate::timestamp::verify_timestamp_token(tst_der, &[content]).status
            != firmica_signing::verification::Integrity::Valid
        {
            return Err(CadesError::InvalidExistingSignature);
        }
    }
    let digest = options.algorithm.cms_digest().digest(content);
    encode(
        key,
        content,
        &digest,
        options.algorithm,
        options.mode,
        Some(options.signing_time),
        options.policy.as_ref(),
        &options.claimed_roles,
        ext,
    )
}

/// Stream-hash an arbitrarily large detached document from `reader` in 64 KiB chunks
/// (O(1) memory, lifting the 16 MiB in-memory `MAX_CONTENT_BYTES` limit) and encode
/// a detached CAdES CMS `SignedData` container.
///
/// When `max_bytes` is `Some(limit)`, fails closed with [`CadesError::InputTooLarge`]
/// if the stream exceeds `limit` bytes.
pub fn sign_detached_reader<R: std::io::Read>(
    key: &mut dyn SigningKey,
    reader: &mut R,
    options: SigningOptions,
    ext: &CadesExtendedOptions,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>, CadesError> {
    // Preflight certificate limits and algorithm support before hashing a large stream.
    if !key.identity().within_limits() {
        return Err(CadesError::InputTooLarge);
    }
    if SigningCapability::preferred_input(key.capabilities(), options.algorithm).is_none() {
        return Err(SigningError::UnsupportedOperation.into());
    }
    let digest_alg = options.algorithm.cms_digest();
    let (digest, _total) = digest_alg
        .digest_reader(reader, max_bytes)
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::InvalidData => CadesError::InputTooLarge,
            _ => CadesError::Encoding,
        })?;
    sign_detached_digest(key, &digest, options, ext)
}

/// Encode a **detached** CAdES signature directly from a pre-computed content digest
/// (`DigestDocument` workflow, e.g. large-file or server-side digest signing without raw bytes).
///
/// The caller must supply the exact digest computed with `options.algorithm.digest()`.
pub fn sign_detached_digest(
    key: &mut dyn SigningKey,
    content_digest: &[u8],
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<Vec<u8>, CadesError> {
    let expected_alg = options.algorithm.cms_digest();
    if content_digest.len() != expected_alg.digest_len() {
        return Err(SigningError::UnsupportedOperation.into());
    }
    for tst_der in &ext.content_timestamps {
        if crate::timestamp::verify_timestamp_token_digest(tst_der, expected_alg, content_digest)
            .status
            != firmica_signing::verification::Integrity::Valid
        {
            return Err(CadesError::InvalidExistingSignature);
        }
    }
    encode(
        key,
        &[],
        content_digest,
        options.algorithm,
        ContentMode::Detached,
        Some(options.signing_time),
        options.policy.as_ref(),
        &options.claimed_roles,
        ext,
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
    cosign_inner(
        key,
        existing,
        None,
        options,
        &CadesExtendedOptions::default(),
    )
}

/// Add a parallel CAdES cosignature (`SignerInfo`) to an existing **detached** CMS `SignedData`
/// using the exact external `original` document bytes.
pub fn cosign_detached(
    key: &mut dyn SigningKey,
    existing: &[u8],
    original: &[u8],
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<Vec<u8>, CadesError> {
    cosign_detached_with_signature_value(key, existing, original, options, ext).map(|(cms, _)| cms)
}

/// Detached variant of [`cosign_with_signature_value`], returning both the updated CMS DER
/// and the raw signature value of the newly appended `SignerInfo`.
pub fn cosign_detached_with_signature_value(
    key: &mut dyn SigningKey,
    existing: &[u8],
    original: &[u8],
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    cosign_inner(key, existing, Some(original), options, ext)
}

/// Stream-hash an arbitrarily large detached original document from `reader` in 64 KiB
/// chunks (O(1) RAM, lifting the 16 MiB in-memory bound) and append a parallel CAdES
/// cosignature (`SignerInfo`) to an existing detached CMS `SignedData`.
///
/// Validates the existing CMS structure, signer count, and key capability *before*
/// reading from `reader`. Returns `(updated_cms_der, new_signer_signature_value)` so
/// callers can optionally attach an RFC 3161 timestamp (`-T`) to the newly added signer.
pub fn cosign_detached_reader<R: std::io::Read>(
    key: &mut dyn SigningKey,
    existing: &[u8],
    reader: &mut R,
    options: SigningOptions,
    ext: &CadesExtendedOptions,
    max_bytes: Option<u64>,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    if !key.identity().within_limits() {
        return Err(CadesError::InputTooLarge);
    }
    if SigningCapability::preferred_input(key.capabilities(), options.algorithm).is_none() {
        return Err(SigningError::UnsupportedOperation.into());
    }
    let mut data = parse_existing_signed_data(existing)?;
    if data.signer_infos.0.len() >= MAX_COSIGNERS {
        return Err(CadesError::InputTooLarge);
    }
    if data.encap_content_info.econtent.is_some() {
        return Err(CadesError::InvalidExistingSignature);
    }
    let digest_alg = options.algorithm.cms_digest();
    let (digest, _total) = digest_alg
        .digest_reader(reader, max_bytes)
        .map_err(|err| match err.kind() {
            std::io::ErrorKind::InvalidData => CadesError::InputTooLarge,
            _ => CadesError::Encoding,
        })?;
    verify_ext_content_timestamps(&ext.content_timestamps, digest_alg, &digest)?;
    append_cosigner(key, &mut data, &digest, options, ext)
}

/// Append a parallel CAdES cosignature (`SignerInfo`) to an existing **detached** CMS
/// `SignedData` using a pre-computed content digest matching `options.algorithm.cms_digest()`.
pub fn cosign_detached_digest(
    key: &mut dyn SigningKey,
    existing: &[u8],
    content_digest: &[u8],
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    let expected_alg = options.algorithm.cms_digest();
    if content_digest.len() != expected_alg.digest_len() {
        return Err(SigningError::UnsupportedOperation.into());
    }
    verify_ext_content_timestamps(&ext.content_timestamps, expected_alg, content_digest)?;
    let mut data = parse_existing_signed_data(existing)?;
    if data.signer_infos.0.len() >= MAX_COSIGNERS {
        return Err(CadesError::InputTooLarge);
    }
    if data.encap_content_info.econtent.is_some() {
        return Err(CadesError::InvalidExistingSignature);
    }
    append_cosigner(key, &mut data, content_digest, options, ext)
}

/// Variant of [`cosign_with_signature_value`] accepting [`CadesExtendedOptions`]
/// (e.g. `production_place`, `commitments`, `content_timestamps`).
pub fn cosign_with_ext(
    key: &mut dyn SigningKey,
    existing: &[u8],
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    cosign_inner(key, existing, None, options, ext)
}

fn verify_ext_content_timestamps(
    content_timestamps: &[Vec<u8>],
    digest_alg: DigestAlgorithm,
    content_digest: &[u8],
) -> Result<(), CadesError> {
    for tst_der in content_timestamps {
        if crate::timestamp::verify_timestamp_token_digest(tst_der, digest_alg, content_digest)
            .status
            != firmica_signing::verification::Integrity::Valid
        {
            return Err(CadesError::InvalidExistingSignature);
        }
    }
    Ok(())
}

fn cosign_inner(
    key: &mut dyn SigningKey,
    existing: &[u8],
    detached_original: Option<&[u8]>,
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    let mut data = parse_existing_signed_data(existing)?;
    if data.signer_infos.0.len() >= MAX_COSIGNERS {
        return Err(CadesError::InputTooLarge);
    }
    let digest_alg = options.algorithm.cms_digest();
    let (raw_content, content_digest) = match (&data.encap_content_info.econtent, detached_original)
    {
        (Some(_), None) => {
            let content = extract_attached_content(&data)?;
            if content.len() > MAX_CONTENT_BYTES {
                return Err(CadesError::InputTooLarge);
            }
            (content, digest_alg.digest(content))
        }
        (None, Some(orig)) => {
            if orig.len() > MAX_CONTENT_BYTES {
                return Err(CadesError::InputTooLarge);
            }
            (orig, digest_alg.digest(orig))
        }
        (Some(_), Some(_)) | (None, None) => return Err(CadesError::InvalidExistingSignature),
    };
    for tst_der in &ext.content_timestamps {
        if crate::timestamp::verify_timestamp_token(tst_der, &[raw_content]).status
            != firmica_signing::verification::Integrity::Valid
        {
            return Err(CadesError::InvalidExistingSignature);
        }
    }
    append_cosigner(key, &mut data, &content_digest, options, ext)
}

fn append_cosigner(
    key: &mut dyn SigningKey,
    data: &mut SignedData,
    content_digest: &[u8],
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    let (signer_info, digest_algorithm, new_certs) = build_signer_info(
        key,
        content_digest,
        options.algorithm,
        Some(options.signing_time),
        options.policy.as_ref(),
        &options.claimed_roles,
        ext,
        true,
    )?;
    if signer_info.version == CmsVersion::V3 && (data.version as u8) < (CmsVersion::V3 as u8) {
        data.version = CmsVersion::V3;
    }
    let new_signature_value = signer_info.signature.as_bytes().to_vec();
    merge_digest_algorithm(data, digest_algorithm)?;
    merge_certificates(data, new_certs)?;
    let mut infos: Vec<SignerInfo> = data.signer_infos.0.iter().cloned().collect();
    infos.push(signer_info);
    data.signer_infos = SignerInfos::try_from(infos)?;
    let der = crate::rfc5652::encode_signed_data_content_info(data)?;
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

/// Add an RFC 5652 §11.4 `id-countersignature` unsigned attribute targeting a single
/// top-level `SignerInfo` selected by 0-based `target_signer_index`.
pub fn countersign_signer(
    key: &mut dyn SigningKey,
    existing: &[u8],
    target_signer_index: usize,
    options: SigningOptions,
    ext: &CadesExtendedOptions,
) -> Result<(Vec<u8>, Vec<u8>), CadesError> {
    if !ext.content_timestamps.is_empty() {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut data = parse_existing_signed_data(existing)?;
    let mut infos: Vec<SignerInfo> = data.signer_infos.0.iter().cloned().collect();
    let target = infos
        .get_mut(target_signer_index)
        .ok_or(CadesError::InvalidExistingSignature)?;
    if target.signature.as_bytes().is_empty() {
        return Err(CadesError::InvalidExistingSignature);
    }
    let sig_digest = options
        .algorithm
        .cms_digest()
        .digest(target.signature.as_bytes());
    let (counter_si, digest_algorithm, new_certs) = build_signer_info(
        key,
        &sig_digest,
        options.algorithm,
        Some(options.signing_time),
        options.policy.as_ref(),
        &options.claimed_roles,
        ext,
        false,
    )?;
    let counter_sig_bytes = counter_si.signature.as_bytes().to_vec();
    let mut unsigned: Vec<x509_cert::attr::Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|attrs| attrs.iter().cloned().collect())
        .unwrap_or_default();
    if let Some(existing_attr) = unsigned.iter_mut().find(|a| a.oid == COUNTERSIGNATURE) {
        let mut values: Vec<Any> = existing_attr.values.iter().cloned().collect();
        values.push(Any::encode_from(&counter_si)?);
        existing_attr.values = SetOfVec::try_from(values)?;
    } else {
        unsigned.push(countersignature_attribute(&counter_si)?);
    }
    target.unsigned_attrs = Some(SetOfVec::try_from(unsigned)?);
    merge_digest_algorithm(&mut data, digest_algorithm)?;
    merge_certificates(&mut data, new_certs)?;
    data.signer_infos = SignerInfos::try_from(infos)?;
    let der = crate::rfc5652::encode_signed_data_content_info(&data)?;
    Ok((der, counter_sig_bytes))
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
    countersign_with_signature_values(key, existing, options, target).map(|(cms, _)| cms)
}

/// Variant of [`countersign_with_target`] that also returns the raw signature bytes of
/// every newly created countersignature `SignerInfo`, allowing callers to timestamp each
/// new countersignature via [`crate::add_timestamp_token_for_signature`].
pub fn countersign_with_signature_values(
    key: &mut dyn SigningKey,
    existing: &[u8],
    options: SigningOptions,
    target: CountersignTarget,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), CadesError> {
    countersign_with_ext(
        key,
        existing,
        options,
        target,
        &CadesExtendedOptions::default(),
    )
}

/// Variant of [`countersign_with_signature_values`] accepting [`CadesExtendedOptions`]
/// (e.g. `production_place`, `commitments`).
pub fn countersign_with_ext(
    key: &mut dyn SigningKey,
    existing: &[u8],
    options: SigningOptions,
    target: CountersignTarget,
    ext: &CadesExtendedOptions,
) -> Result<(Vec<u8>, Vec<Vec<u8>>), CadesError> {
    if !ext.content_timestamps.is_empty() {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut data = parse_existing_signed_data(existing)?;
    let total_targets = count_countersign_targets(data.signer_infos.0.as_slice(), target, 0)?;
    if total_targets == 0 || total_targets > MAX_COUNTERSIGN_TARGETS {
        return Err(CadesError::InputTooLarge);
    }
    let mut infos: Vec<SignerInfo> = data.signer_infos.0.iter().cloned().collect();
    let mut merged_digest_alg = None;
    let mut merged_certs = Vec::new();
    let mut added_sigs = Vec::new();
    for info in &mut infos {
        apply_countersign_tree(
            key,
            info,
            &options,
            ext,
            target,
            0,
            &mut merged_digest_alg,
            &mut merged_certs,
            &mut added_sigs,
        )?;
    }
    if let Some(digest_alg) = merged_digest_alg {
        merge_digest_algorithm(&mut data, digest_alg)?;
    }
    merge_certificates(&mut data, merged_certs)?;
    data.signer_infos = SignerInfos::try_from(infos)?;
    let der = crate::rfc5652::encode_signed_data_content_info(&data)?;
    Ok((der, added_sigs))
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

#[allow(clippy::too_many_arguments)]
fn apply_countersign_tree(
    key: &mut dyn SigningKey,
    node: &mut SignerInfo,
    options: &SigningOptions,
    ext: &CadesExtendedOptions,
    target: CountersignTarget,
    depth: usize,
    merged_digest_alg: &mut Option<AlgorithmIdentifierOwned>,
    merged_certs: &mut Vec<CertificateChoices>,
    added_sigs: &mut Vec<Vec<u8>>,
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
                ext,
                target,
                depth + 1,
                merged_digest_alg,
                merged_certs,
                added_sigs,
            )?;
            updated_values.push(Any::encode_from(&child)?);
        }
        attr.values = SetOfVec::try_from(updated_values)?;
    }
    if !had_children || target == CountersignTarget::Tree {
        let sig_digest = options
            .algorithm
            .cms_digest()
            .digest(node.signature.as_bytes());
        let (counter_si, digest_algorithm, new_certs) = build_signer_info(
            key,
            &sig_digest,
            options.algorithm,
            Some(options.signing_time),
            options.policy.as_ref(),
            &options.claimed_roles,
            ext,
            false,
        )?;
        added_sigs.push(counter_si.signature.as_bytes().to_vec());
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
    sign_pdf_digest_extended(
        key,
        digest,
        algorithm,
        policy,
        claimed_roles,
        &CadesExtendedOptions::default(),
    )
}

/// Encode the detached CMS value for a PDF signature's ByteRange digest with full
/// [`CadesExtendedOptions`] (commitments, production place, etc.).
pub fn sign_pdf_digest_extended(
    key: &mut dyn SigningKey,
    digest: &[u8],
    algorithm: SignatureAlgorithm,
    policy: Option<&SignaturePolicy>,
    claimed_roles: &[String],
    ext: &CadesExtendedOptions,
) -> Result<Vec<u8>, CadesError> {
    let digest_alg = algorithm.cms_digest();
    if digest.len() != digest_alg.digest_len() {
        return Err(SigningError::UnsupportedOperation.into());
    }
    verify_ext_content_timestamps(&ext.content_timestamps, digest_alg, digest)?;
    encode(
        key,
        &[],
        digest,
        algorithm,
        ContentMode::Detached,
        None,
        policy,
        claimed_roles,
        ext,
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
    ext: &CadesExtendedOptions,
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
        ext,
        true,
    )?;
    let sd_version = if signer_info.version == CmsVersion::V3 {
        CmsVersion::V3
    } else {
        CmsVersion::V1
    };
    let signed_data = SignedData {
        version: sd_version,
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
    ext: &CadesExtendedOptions,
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
    let (signer_version, sid) = match ext.signer_identifier {
        SignerIdentifierMode::IssuerAndSerialNumber => (
            CmsVersion::V1,
            SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
                issuer: leaf.tbs_certificate.issuer.clone(),
                serial_number: leaf.tbs_certificate.serial_number.clone(),
            }),
        ),
        SignerIdentifierMode::SubjectKeyIdentifier => {
            let ski = leaf
                .tbs_certificate
                .get::<SubjectKeyIdentifier>()
                .map_err(|_| CadesError::InvalidCertificate)?
                .ok_or(CadesError::InvalidCertificate)?
                .1;
            (CmsVersion::V3, SignerIdentifier::SubjectKeyIdentifier(ski))
        }
    };
    let attrs = signed_attributes(
        &leaf,
        &identity.certificate_der,
        content_digest,
        signing_time,
        policy,
        claimed_roles,
        ext,
        include_content_type,
    )?;
    let mut certificates = vec![CertificateChoices::Certificate(leaf)];
    for encoded in &identity.additional_certificates {
        let certificate = CertificateChoices::Certificate(decode_certificate(encoded)?);
        if !certificates.contains(&certificate) {
            certificates.push(certificate);
        }
    }
    let signed_bytes = attrs.to_der()?;
    let signature = input_kind.sign_message(key, algorithm, &signed_bytes)?;
    if signature.algorithm != algorithm
        || signature.value.is_empty()
        || signature.value.len() > MAX_SIGNATURE_BYTES
    {
        return Err(SigningError::InvalidSignature.into());
    }
    // RFC 8419 §3.1: Ed448 uses id-shake256 (2.16.840.1.101.3.4.2.12, parameters absent)
    // with 512-bit (64-byte) output; verifier also accepts RFC 8702 id-shake256-len (512).
    let digest_algorithm = AlgorithmIdentifierOwned {
        oid: crate::digest_to_oid(algorithm.cms_digest()),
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
            pqc if pqc.is_pqc() => AlgorithmIdentifierOwned {
                oid: firmica_signing::pqc::pqc_oid(pqc)
                    .ok_or(SigningError::UnsupportedOperation)?,
                parameters: None,
            },
            _ => return Err(SigningError::UnsupportedOperation.into()),
        };
    let signer_info = SignerInfo {
        version: signer_version,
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
    let data: SignedData = crate::rfc5652::decode_signed_data_any(&content.content)
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    if data.encap_content_info.econtent_type != DATA || data.signer_infos.0.is_empty() {
        return Err(CadesError::InvalidExistingSignature);
    }
    Ok(data)
}

fn extract_attached_content(data: &SignedData) -> Result<&[u8], CadesError> {
    let econtent = data
        .encap_content_info
        .econtent
        .as_ref()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let bytes = econtent
        .decode_as::<OctetStringRef<'_>>()
        .map_err(|_| CadesError::InvalidExistingSignature)?
        .as_bytes();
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
