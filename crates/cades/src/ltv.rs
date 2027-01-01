//! CAdES-B-LT / B-LTA validation data (`SignedData.certificates` / `SignedData.crls`)
//! and `id-aa-ets-archiveTimestampV3` (`0.4.0.1733.2.4`) with `id-aa-ATSHashIndex-v3`
//! (`0.4.0.19122.1.5`) per ETSI EN 319 122-1 §5.4–§5.5.

use crate::{
    ber::normalize_ber_to_der,
    legacy::inspect_legacy_signer_attributes,
    timestamp::{
        extract_tst_hash_algorithm, verify_all_cades_timestamps, verify_all_content_timestamps,
        verify_timestamp_token,
    },
    CadesError, VerificationError, DATA, ID_AA_ATS_HASH_INDEX_V1, ID_AA_ATS_HASH_INDEX_V2,
    ID_AA_ATS_HASH_INDEX_V3, ID_AA_ETS_ARCHIVE_TIMESTAMP_V3, ID_AA_ETS_SIG_POLICY_STORE,
    ID_CT_TST_INFO, ID_RI_OCSP_RESPONSE, MAX_CONTENT_BYTES, SIGNED_DATA,
};
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    revocation::{OtherRevocationInfoFormat, RevocationInfoChoice, RevocationInfoChoices},
    signed_data::{
        CertificateSet, DigestAlgorithmIdentifiers, SignedData, SignerInfo, SignerInfos,
        UnsignedAttributes,
    },
};
use der::{
    asn1::{ContextSpecificRef, ObjectIdentifier, OctetString, OctetStringRef, SetOfVec},
    Any, Decode, Encode, Reader, Sequence, SliceReader, Tag, TagMode, TagNumber, Tagged,
};
use firmica_signing::{
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use x509_cert::{
    attr::Attribute, crl::CertificateList, spki::AlgorithmIdentifierOwned, Certificate,
};

const MAX_LTV_ITEMS: usize = 32;
const MAX_LTV_BYTES: usize = 8 * 1024 * 1024;
const MAX_EXISTING_CMS_BYTES: usize = MAX_CONTENT_BYTES + 10 * 1024 * 1024;

/// Validation-related DER material to embed into a CAdES `SignedData` container for B-LT/B-LTA.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CadesValidationData {
    /// Additional DER X.509 certificates to merge into `SignedData.certificates`.
    pub certificates: Vec<Vec<u8>>,
    /// DER RFC 5280 CRLs (`CertificateList`) to merge into `SignedData.crls`.
    pub crls: Vec<Vec<u8>>,
    /// DER RFC 6960 OCSP responses to merge into `SignedData.crls` via `id-ri-ocsp-response`.
    pub ocsps: Vec<Vec<u8>>,
}

/// Offline summary of CAdES-B-LT / B-LTA validation data and archive timestamps.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CadesLtvSummary {
    /// Total X.509 certificates stored in `SignedData.certificates` (and legacy `certValues`).
    pub certificate_count: usize,
    /// Number of RFC 5280 CRLs stored in `SignedData.crls` (and legacy `revocationValues`).
    pub crl_count: usize,
    /// Number of RFC 6960 OCSP responses stored in `SignedData.crls` (and legacy `revocationValues`).
    pub ocsp_count: usize,
    /// Offline cryptographic checks of any `archiveTimestampV3` and legacy `archiveTimestampV2` attributes.
    pub archive_timestamps: Vec<TimestampCheck>,
}

/// Per-`SignerInfo` categorized timestamp checks extracted from a CAdES container.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CadesSignerTimestamps {
    /// All verified `id-aa-ets-contentTimestamp` (`1.2.840.113549.1.9.16.2.20`) tokens.
    pub content_timestamps: Vec<TimestampCheck>,
    /// All verified `id-aa-signatureTimeStampToken` (`1.2.840.113549.1.9.16.2.14`) tokens.
    pub signature_timestamps: Vec<TimestampCheck>,
    /// All verified legacy CAdES-X Type 1 (`escTimeStamp`) and Type 2 (`certCRLTimestamp`) tokens.
    pub legacy_x_timestamps: Vec<TimestampCheck>,
    /// All verified `archiveTimestampV3` and legacy `archiveTimestampV2` tokens.
    pub archive_timestamps: Vec<TimestampCheck>,
}

/// Content placed inside ETSI EN 319 122-1 §5.3.2 `id-aa-ets-sigPolicyStore` (`0.4.0.19122.1.3`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CadesPolicyStoreInput {
    /// Raw policy document bytes (`spDocument.sigPolicyEncoded OCTET STRING`).
    PolicyDocument(Vec<u8>),
    /// Local reference URI (`spDocument.sigPolicyLocalURI IA5String`).
    LocalUri(String),
}

/// ETSI EN 319 122-1 §5.5.2.2 `ATSHashIndexV3` (`0.4.0.19122.1.5`).
#[derive(Sequence)]
struct AtsHashIndexV3 {
    hash_ind_algorithm: AlgorithmIdentifierOwned,
    certificates_hash_index: Vec<OctetString>,
    crls_hash_index: Vec<OctetString>,
    unsigned_attrs_hash_index: Vec<OctetString>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AtsHashIndexVersion {
    V1,
    V2,
    V3,
}

struct ParsedAtsHashIndex {
    version: AtsHashIndexVersion,
    digest_alg: DigestAlgorithm,
    cert_hashes: Vec<Vec<u8>>,
    crl_hashes: Vec<Vec<u8>>,
    unsigned_attr_hashes: Vec<Vec<u8>>,
    raw_value_der: Vec<u8>,
}

/// Merge DER certificates, CRLs, and OCSP responses into `SignedData.certificates` and
/// `SignedData.crls` to upgrade a CAdES-B-T signature to **CAdES-B-LT** (ETSI EN 319 122-1 §5.4).
pub fn add_validation_data(
    cades_der: &[u8],
    data: &CadesValidationData,
) -> Result<Vec<u8>, CadesError> {
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(CadesError::InvalidPolicy);
    }
    if data.certificates.len() > MAX_LTV_ITEMS
        || data.crls.len() > MAX_LTV_ITEMS
        || data.ocsps.len() > MAX_LTV_ITEMS
    {
        return Err(CadesError::InputTooLarge);
    }
    let mut total_added = 0usize;
    for blob in data
        .certificates
        .iter()
        .chain(&data.crls)
        .chain(&data.ocsps)
    {
        total_added = total_added.saturating_add(blob.len());
        if blob.is_empty() || total_added > MAX_LTV_BYTES {
            return Err(CadesError::InputTooLarge);
        }
    }

    let mut sd = decode_signed_data(cades_der)?;

    if !data.certificates.is_empty() {
        let mut certs: Vec<CertificateChoices> = sd
            .certificates
            .as_ref()
            .map(|s| s.0.iter().cloned().collect())
            .unwrap_or_default();
        for raw in &data.certificates {
            let cert = Certificate::from_der(raw).map_err(|_| CadesError::InvalidCertificate)?;
            if cert.to_der().map_err(|_| CadesError::InvalidCertificate)? != *raw {
                return Err(CadesError::InvalidCertificate);
            }
            let choice = CertificateChoices::Certificate(cert);
            if !certs.contains(&choice) {
                certs.push(choice);
            }
        }
        sd.certificates = Some(CertificateSet::try_from(certs)?);
    }

    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        let mut crls: Vec<RevocationInfoChoice> = sd
            .crls
            .as_ref()
            .map(|s| s.0.iter().cloned().collect())
            .unwrap_or_default();
        for raw_crl in &data.crls {
            let crl =
                CertificateList::from_der(raw_crl).map_err(|_| CadesError::InvalidCertificate)?;
            let choice = RevocationInfoChoice::Crl(crl);
            if !crls.contains(&choice) {
                crls.push(choice);
            }
        }
        let mut added_other = false;
        for raw_ocsp in &data.ocsps {
            validate_der_sequence(raw_ocsp)?;
            let other = RevocationInfoChoice::Other(OtherRevocationInfoFormat {
                other_format: AlgorithmIdentifierOwned {
                    oid: ID_RI_OCSP_RESPONSE,
                    parameters: None,
                },
                other: Any::from_der(raw_ocsp).map_err(|_| CadesError::InvalidCertificate)?,
            });
            if !crls.contains(&other) {
                crls.push(other);
                added_other = true;
            }
        }
        if added_other && (sd.version as u8) < (CmsVersion::V4 as u8) {
            // RFC 5652 §5.1: version MUST be 4 when RevocationInfoChoice::Other is present.
            sd.version = CmsVersion::V4;
        }
        sd.crls = Some(RevocationInfoChoices::try_from(crls)?);
    }

    crate::rfc5652::encode_signed_data_content_info(&sd)
}

/// Build the deterministic ETSI EN 319 122-1 §5.5.3 `archive-time-stamp-v3` message
/// imprint input covering:
/// 1. `DER(SignedData.encapContentInfo.eContentType)`
/// 2. `H(eContent)` using `digest_alg`
/// 3. Individual DER fields of the last `SignerInfo` (`version`, `sid`, `digestAlgorithm`,
///    `signedAttrs` `[0] IMPLICIT`, `signatureAlgorithm`, `signature`) without outer
///    `SEQUENCE` tag or `unsignedAttrs`
/// 4. `DER(ATSHashIndexV3)` covering `SignedData.certificates`, `SignedData.crls`, and
///    existing `SignerInfo.unsignedAttrs` (`DER(attrType) || DER(attrValue)` per §5.5.2.2)
///
/// Pass `original` for detached CAdES containers; for attached containers pass `None`.
pub fn build_archive_timestamp_v3_input(
    cades_der: &[u8],
    original: Option<&[u8]>,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, CadesError> {
    let sd = decode_signed_data(cades_der)?;
    let last_idx = sd
        .signer_infos
        .0
        .len()
        .checked_sub(1)
        .ok_or(CadesError::InvalidExistingSignature)?;
    build_archive_timestamp_v3_input_for_signer(cades_der, original, last_idx, digest_alg)
}

/// Per-signer variant of [`build_archive_timestamp_v3_input`] targeting the top-level
/// `SignerInfo` at 0-based `signer_index`.
pub fn build_archive_timestamp_v3_input_for_signer(
    cades_der: &[u8],
    original: Option<&[u8]>,
    signer_index: usize,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, CadesError> {
    let sd = decode_signed_data(cades_der)?;
    let target = sd
        .signer_infos
        .0
        .get(signer_index)
        .ok_or(CadesError::InvalidExistingSignature)?;
    let ats_hash_index_der = build_ats_hash_index_v3_der(&sd, target, digest_alg)?;
    archive_imprint_bytes(&sd, target, original, digest_alg, &ats_hash_index_der)
}

/// Attach a verified RFC 3161 `TimeStampToken` as an ETSI EN 319 122-1 §5.5.3
/// `id-aa-ets-archiveTimestampV3` (`0.4.0.1733.2.4`) unsigned attribute to upgrade
/// CAdES-B-LT to **CAdES-B-LTA**.
///
/// When `token_der` does not already carry an `ats-hash-index*` attribute inside its
/// own `SignerInfo.unsignedAttrs`, embeds the deterministic `id-aa-ATSHashIndex-v3`
/// (`0.4.0.19122.1.5`) attribute inside the `TimeStampToken`'s `SignerInfo.unsignedAttrs`
/// per ETSI EN 319 122-1 §5.5.2, and ensures the archive timestamp's digest algorithm
/// appears in `SignedData.digestAlgorithms` per §5.5.3.
pub fn add_archive_timestamp_v3(cades_der: &[u8], token_der: &[u8]) -> Result<Vec<u8>, CadesError> {
    let sd = decode_signed_data(cades_der)?;
    let last_idx = sd
        .signer_infos
        .0
        .len()
        .checked_sub(1)
        .ok_or(CadesError::InvalidExistingSignature)?;
    add_archive_timestamp_v3_for_signer(cades_der, last_idx, token_der)
}

/// Per-signer variant of [`add_archive_timestamp_v3`] attaching the archive timestamp
/// to the top-level `SignerInfo` at 0-based `signer_index`.
pub fn add_archive_timestamp_v3_for_signer(
    cades_der: &[u8],
    signer_index: usize,
    token_der: &[u8],
) -> Result<Vec<u8>, CadesError> {
    if token_der.is_empty() || token_der.len() > crate::MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let mut sd = decode_signed_data(cades_der)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let target = infos
        .get_mut(signer_index)
        .ok_or(CadesError::InvalidExistingSignature)?;

    let tst_digest_alg =
        extract_tst_hash_algorithm(token_der).ok_or(CadesError::InvalidExistingSignature)?;
    let enriched_token_der =
        ensure_token_carries_ats_hash_index_v3(token_der, &sd, target, tst_digest_alg)?;
    let token_any =
        Any::from_der(&enriched_token_der).map_err(|_| CadesError::InvalidExistingSignature)?;

    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|attrs| attrs.iter().cloned().collect())
        .unwrap_or_default();
    unsigned.push(Attribute {
        oid: ID_AA_ETS_ARCHIVE_TIMESTAMP_V3,
        values: SetOfVec::try_from(vec![token_any])?,
    });
    target.unsigned_attrs = Some(UnsignedAttributes::try_from(unsigned)?);
    sd.signer_infos = SignerInfos::try_from(infos)?;

    // ETSI EN 319 122-1 §5.5.3: include the archive timestamp digest algorithm in SignedData.digestAlgorithms.
    let alg_id = AlgorithmIdentifierOwned {
        oid: digest_oid(tst_digest_alg),
        parameters: None,
    };
    let mut digest_algs: Vec<AlgorithmIdentifierOwned> =
        sd.digest_algorithms.iter().cloned().collect();
    if !digest_algs
        .iter()
        .any(|existing| existing.oid == alg_id.oid)
    {
        digest_algs.push(alg_id);
        sd.digest_algorithms = DigestAlgorithmIdentifiers::try_from(digest_algs)?;
    }

    crate::rfc5652::encode_signed_data_content_info(&sd)
}

/// Embed an ETSI EN 319 122-1 §5.3.2 `id-aa-ets-sigPolicyStore` (`0.4.0.19122.1.3`)
/// unsigned attribute into the target `SignerInfo` (or last signer when `target_signer_index` is `None`).
pub fn add_signature_policy_store(
    cades_der: &[u8],
    sp_doc_spec_id: &str,
    input: &CadesPolicyStoreInput,
    target_signer_index: Option<usize>,
) -> Result<Vec<u8>, CadesError> {
    let trimmed_spec = sp_doc_spec_id.trim();
    if trimmed_spec.is_empty()
        || trimmed_spec.len() > 512
        || trimmed_spec.chars().any(char::is_control)
    {
        return Err(CadesError::InvalidPolicy);
    }
    let spec_any = if let Ok(oid) = ObjectIdentifier::new(trimmed_spec) {
        Any::encode_from(&oid)?
    } else {
        let utf8 =
            der::asn1::Utf8StringRef::new(trimmed_spec).map_err(|_| CadesError::InvalidPolicy)?;
        Any::encode_from(&utf8)?
    };
    let doc_any = match input {
        CadesPolicyStoreInput::PolicyDocument(bytes) => {
            if bytes.is_empty() || bytes.len() > 4 * 1024 * 1024 {
                return Err(CadesError::InputTooLarge);
            }
            Any::encode_from(&OctetString::new(bytes.as_slice())?)?
        }
        CadesPolicyStoreInput::LocalUri(uri) => {
            let trimmed = uri.trim();
            if trimmed.is_empty() || trimmed.len() > 512 || !trimmed.is_ascii() {
                return Err(CadesError::InvalidPolicy);
            }
            let ia5 = der::asn1::Ia5String::new(trimmed).map_err(|_| CadesError::InvalidPolicy)?;
            Any::encode_from(&ia5)?
        }
    };

    #[derive(Sequence)]
    struct SignaturePolicyStoreAsn1 {
        sp_doc_spec: Any,
        sp_document: Any,
    }

    let store_any = Any::encode_from(&SignaturePolicyStoreAsn1 {
        sp_doc_spec: spec_any,
        sp_document: doc_any,
    })?;

    let mut sd = decode_signed_data(cades_der)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let idx = target_signer_index.unwrap_or_else(|| infos.len().saturating_sub(1));
    let target = infos
        .get_mut(idx)
        .ok_or(CadesError::InvalidExistingSignature)?;
    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|a| a.iter().cloned().collect())
        .unwrap_or_default();
    unsigned.push(Attribute {
        oid: ID_AA_ETS_SIG_POLICY_STORE,
        values: SetOfVec::try_from(vec![store_any])?,
    });
    target.unsigned_attrs = Some(UnsignedAttributes::try_from(unsigned)?);
    sd.signer_infos = SignerInfos::try_from(infos)?;
    crate::rfc5652::encode_signed_data_content_info(&sd)
}

/// Extract all per-`SignerInfo` timestamps (content, signature, legacy CAdES-X, and archive v2/v3)
/// from a CAdES container.
pub fn extract_all_timestamps(
    cades_der: &[u8],
    original: Option<&[u8]>,
) -> Result<Vec<CadesSignerTimestamps>, VerificationError> {
    let sd = decode_signed_data(cades_der).map_err(|_| VerificationError::Invalid)?;
    let content_opt: Option<Vec<u8>> = match &sd.encap_content_info.econtent {
        Some(ec) => ec
            .decode_as::<OctetStringRef<'_>>()
            .ok()
            .map(|o| o.as_bytes().to_vec()),
        None => original.map(|o| o.to_vec()),
    };

    let mut out = Vec::with_capacity(sd.signer_infos.0.len());
    let mut dummy_data = CadesValidationData::default();
    for signer in sd.signer_infos.0.iter() {
        let content_timestamps = content_opt
            .as_deref()
            .map(|c| verify_all_content_timestamps(signer, c))
            .unwrap_or_default();
        let signature_timestamps = verify_all_cades_timestamps(signer);
        let legacy = inspect_legacy_signer_attributes(&sd, signer, original, &mut dummy_data);
        let mut archive_timestamps = Vec::new();
        if let Some(unsigned) = &signer.unsigned_attrs {
            for (attr_idx, attr) in unsigned.iter().enumerate() {
                if attr.oid != ID_AA_ETS_ARCHIVE_TIMESTAMP_V3 {
                    continue;
                }
                for (val_idx, val) in attr.values.iter().enumerate() {
                    let Ok(token_der) = val.to_der() else {
                        archive_timestamps.push(Integrity::Invalid.into());
                        continue;
                    };
                    archive_timestamps.push(verify_archive_timestamp_v3(
                        &sd, signer, original, attr_idx, val_idx, &token_der,
                    ));
                }
            }
        }
        archive_timestamps.extend(legacy.archive_v2_timestamps);
        out.push(CadesSignerTimestamps {
            content_timestamps,
            signature_timestamps,
            legacy_x_timestamps: legacy.cades_x_timestamps,
            archive_timestamps,
        });
    }
    Ok(out)
}

/// Inspect a CAdES container's embedded LTV validation data (`certificates`, `crls`, OCSP)
/// and offline-verify any `id-aa-ets-archiveTimestampV3` tokens per ETSI EN 319 122-1 §5.5.
pub fn inspect_ltv(
    cades_der: &[u8],
    original: Option<&[u8]>,
) -> Result<CadesLtvSummary, VerificationError> {
    let (data, per_signer) = extract_validation_data_per_signer(cades_der, original)?;
    let archive_timestamps = per_signer.into_iter().flatten().collect();
    Ok(CadesLtvSummary {
        certificate_count: data.certificates.len(),
        crl_count: data.crls.len(),
        ocsp_count: data.ocsps.len(),
        archive_timestamps,
    })
}

/// Extract embedded DER certificates, CRLs, OCSP responses, and verified
/// `id-aa-ets-archiveTimestampV3` checks from a CAdES `SignedData` container.
pub fn extract_validation_data(
    cades_der: &[u8],
    original: Option<&[u8]>,
) -> Result<(CadesValidationData, Vec<TimestampCheck>), VerificationError> {
    let (data, per_signer) = extract_validation_data_per_signer(cades_der, original)?;
    let flat = per_signer.into_iter().flatten().collect();
    Ok((data, flat))
}

/// Extract embedded validation data and per-`SignerInfo` verified
/// `id-aa-ets-archiveTimestampV3` checks so multi-signer CAdES containers attribute
/// each archive timestamp solely to the `SignerInfo` that carries it.
pub fn extract_validation_data_per_signer(
    cades_der: &[u8],
    original: Option<&[u8]>,
) -> Result<(CadesValidationData, Vec<Vec<TimestampCheck>>), VerificationError> {
    let sd = decode_signed_data(cades_der).map_err(|_| VerificationError::Invalid)?;
    let mut data = CadesValidationData::default();
    if let Some(certs) = &sd.certificates {
        for choice in certs.0.iter() {
            if let CertificateChoices::Certificate(cert) = choice {
                if let Ok(der) = cert.to_der() {
                    if !data.certificates.contains(&der) {
                        data.certificates.push(der);
                    }
                }
            }
        }
    }
    if let Some(crls) = &sd.crls {
        for item in crls.0.iter() {
            match item {
                RevocationInfoChoice::Crl(crl) => {
                    if let Ok(der) = crl.to_der() {
                        if !data.crls.contains(&der) {
                            data.crls.push(der);
                        }
                    }
                }
                RevocationInfoChoice::Other(other)
                    if other.other_format.oid == ID_RI_OCSP_RESPONSE =>
                {
                    if let Ok(der) = other.other.to_der() {
                        if !data.ocsps.contains(&der) {
                            data.ocsps.push(der);
                        }
                    }
                }
                RevocationInfoChoice::Other(_) => {}
            }
        }
    }

    let mut per_signer_archive_timestamps = Vec::with_capacity(sd.signer_infos.0.len());
    for signer in sd.signer_infos.0.iter() {
        let mut signer_ats = Vec::new();
        let legacy = inspect_legacy_signer_attributes(&sd, signer, original, &mut data);
        if let Some(unsigned) = &signer.unsigned_attrs {
            for (attr_idx, attr) in unsigned.iter().enumerate() {
                if attr.oid != ID_AA_ETS_ARCHIVE_TIMESTAMP_V3 {
                    continue;
                }
                for (val_idx, val) in attr.values.iter().enumerate() {
                    let Ok(token_der) = val.to_der() else {
                        signer_ats.push(Integrity::Invalid.into());
                        continue;
                    };
                    signer_ats.push(verify_archive_timestamp_v3(
                        &sd, signer, original, attr_idx, val_idx, &token_der,
                    ));
                }
            }
        }
        signer_ats.extend(legacy.archive_v2_timestamps);
        per_signer_archive_timestamps.push(signer_ats);
    }

    Ok((data, per_signer_archive_timestamps))
}

fn verify_archive_timestamp_v3(
    sd: &SignedData,
    signer: &SignerInfo,
    original: Option<&[u8]>,
    this_attr_idx: usize,
    this_val_idx: usize,
    token_der: &[u8],
) -> TimestampCheck {
    let Some(parsed) = extract_ats_hash_index_from_token(token_der) else {
        return Integrity::Invalid.into();
    };
    if !verify_ats_hash_index_members(sd, signer, this_attr_idx, this_val_idx, &parsed) {
        return Integrity::Invalid.into();
    }
    let Ok(imprint) = archive_imprint_bytes(
        sd,
        signer,
        original,
        parsed.digest_alg,
        &parsed.raw_value_der,
    ) else {
        return Integrity::Invalid.into();
    };
    verify_timestamp_token(token_der, &[&imprint])
}

fn ensure_token_carries_ats_hash_index_v3(
    token_der: &[u8],
    sd: &SignedData,
    target_signer: &SignerInfo,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, CadesError> {
    let content =
        ContentInfo::from_der(token_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if content.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut tst_sd: SignedData = crate::rfc5652::decode_signed_data_any(&content.content)
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    if tst_sd.encap_content_info.econtent_type != ID_CT_TST_INFO || tst_sd.signer_infos.0.len() != 1
    {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut tst_infos: Vec<SignerInfo> = tst_sd.signer_infos.0.iter().cloned().collect();
    let tst_signer = &mut tst_infos[0];
    let already_present = tst_signer.unsigned_attrs.as_ref().is_some_and(|attrs| {
        attrs.iter().any(|a| {
            a.oid == ID_AA_ATS_HASH_INDEX_V3
                || a.oid == ID_AA_ATS_HASH_INDEX_V2
                || a.oid == ID_AA_ATS_HASH_INDEX_V1
        })
    });
    if already_present {
        return Ok(token_der.to_vec());
    }
    let ats_index_der = build_ats_hash_index_v3_der(sd, target_signer, digest_alg)?;
    let ats_index_any =
        Any::from_der(&ats_index_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut tst_unsigned: Vec<Attribute> = tst_signer
        .unsigned_attrs
        .as_ref()
        .map(|attrs| attrs.iter().cloned().collect())
        .unwrap_or_default();
    tst_unsigned.push(Attribute {
        oid: ID_AA_ATS_HASH_INDEX_V3,
        values: SetOfVec::try_from(vec![ats_index_any])?,
    });
    tst_signer.unsigned_attrs = Some(UnsignedAttributes::try_from(tst_unsigned)?);
    tst_sd.signer_infos = SignerInfos::try_from(tst_infos)?;
    crate::rfc5652::encode_signed_data_content_info(&tst_sd)
}

fn build_ats_hash_index_v3_der(
    sd: &SignedData,
    signer: &SignerInfo,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, CadesError> {
    let mut certs_hashes = Vec::new();
    if let Some(certs) = &sd.certificates {
        for c in certs.0.iter() {
            certs_hashes.push(OctetString::new(digest_alg.digest(&c.to_der()?))?);
        }
    }
    let mut crls_hashes = Vec::new();
    if let Some(crls) = &sd.crls {
        for r in crls.0.iter() {
            let der_bytes = crate::rfc5652::revocation_info_choice_to_der(r)?;
            crls_hashes.push(OctetString::new(digest_alg.digest(&der_bytes))?);
        }
    }
    let mut unsigned_hashes = Vec::new();
    if let Some(unsigned) = &signer.unsigned_attrs {
        // ETSI EN 319 122-1 §5.5.2.2: each entry in unsignedAttrValuesHashIndex is the
        // hash of `DER(Attribute.attrType) || DER(attrValue)` for every existing unsigned
        // attribute value in SignerInfo.unsignedAttrs.
        for attr in unsigned.iter() {
            let oid_der = attr.oid.to_der()?;
            for val in attr.values.iter() {
                let val_der = val.to_der()?;
                let digest = digest_alg.digest_slices(&[&oid_der, &val_der]);
                unsigned_hashes.push(OctetString::new(digest)?);
            }
        }
    }
    Ok(AtsHashIndexV3 {
        hash_ind_algorithm: AlgorithmIdentifierOwned {
            oid: digest_oid(digest_alg),
            parameters: None,
        },
        certificates_hash_index: certs_hashes,
        crls_hash_index: crls_hashes,
        unsigned_attrs_hash_index: unsigned_hashes,
    }
    .to_der()?)
}

fn extract_ats_hash_index_from_token(token_der: &[u8]) -> Option<ParsedAtsHashIndex> {
    let content = ContentInfo::from_der(token_der).ok()?;
    if content.content_type != SIGNED_DATA {
        return None;
    }
    let tst_sd: SignedData = crate::rfc5652::decode_signed_data_any(&content.content).ok()?;
    if tst_sd.encap_content_info.econtent_type != ID_CT_TST_INFO || tst_sd.signer_infos.0.len() != 1
    {
        return None;
    }
    let unsigned = tst_sd.signer_infos.0.get(0)?.unsigned_attrs.as_ref()?;
    let (version, attr) = unsigned.iter().find_map(|a| {
        if a.oid == ID_AA_ATS_HASH_INDEX_V3 {
            Some((AtsHashIndexVersion::V3, a))
        } else if a.oid == ID_AA_ATS_HASH_INDEX_V2 {
            Some((AtsHashIndexVersion::V2, a))
        } else if a.oid == ID_AA_ATS_HASH_INDEX_V1 {
            Some((AtsHashIndexVersion::V1, a))
        } else {
            None
        }
    })?;
    if attr.values.len() != 1 {
        return None;
    }
    let raw_value_der = attr.values.get(0)?.to_der().ok()?;
    let mut reader = SliceReader::new(&raw_value_der).ok()?;
    let parsed = reader
        .sequence(|seq| {
            // hashIndAlgorithm is DEFAULT SHA-256 in v1 (optional) and required in v2/v3.
            let next_tag = seq.peek_tag()?;
            if next_tag != Tag::Sequence {
                return Err(der::ErrorKind::TagUnexpected {
                    expected: Some(Tag::Sequence),
                    actual: next_tag,
                }
                .into());
            }
            // Distinguish AlgorithmIdentifier SEQUENCE { OID, ... } from
            // certificatesHashIndex SEQUENCE OF OCTET STRING.
            let first_elem = Any::decode(seq)?;
            if let Ok(alg_id) = first_elem.decode_as::<AlgorithmIdentifierOwned>() {
                let alg = oid_to_digest(alg_id.oid).ok_or(der::ErrorKind::Value {
                    tag: Tag::ObjectIdentifier,
                })?;
                let cert_hashes = decode_octet_string_seq(seq)?;
                let crl_hashes = decode_octet_string_seq(seq)?;
                let unsigned_attr_hashes = decode_octet_string_seq(seq)?;
                return Ok((alg, cert_hashes, crl_hashes, unsigned_attr_hashes));
            }
            if version != AtsHashIndexVersion::V1 {
                return Err(der::ErrorKind::Value { tag: Tag::Sequence }.into());
            }
            let cert_hashes = decode_octet_string_seq_from_any(&first_elem)?;
            let crl_hashes = decode_octet_string_seq(seq)?;
            let unsigned_attr_hashes = decode_octet_string_seq(seq)?;
            Ok((
                DigestAlgorithm::Sha256,
                cert_hashes,
                crl_hashes,
                unsigned_attr_hashes,
            ))
        })
        .ok()?;
    if !reader.is_finished() {
        return None;
    }
    Some(ParsedAtsHashIndex {
        version,
        digest_alg: parsed.0,
        cert_hashes: parsed.1,
        crl_hashes: parsed.2,
        unsigned_attr_hashes: parsed.3,
        raw_value_der,
    })
}

fn decode_octet_string_seq<'a, R: Reader<'a>>(reader: &mut R) -> der::Result<Vec<Vec<u8>>> {
    reader.sequence(|seq| {
        let mut out = Vec::new();
        while !seq.is_finished() {
            let item = OctetString::decode(seq)?;
            out.push(item.as_bytes().to_vec());
        }
        Ok(out)
    })
}

fn decode_octet_string_seq_from_any(any: &Any) -> der::Result<Vec<Vec<u8>>> {
    let der = any.to_der()?;
    let mut reader = SliceReader::new(&der)?;
    let res = decode_octet_string_seq(&mut reader)?;
    if !reader.is_finished() {
        return Err(der::ErrorKind::TrailingData {
            decoded: reader.position(),
            remaining: reader.remaining_len(),
        }
        .into());
    }
    Ok(res)
}

fn verify_ats_hash_index_members(
    sd: &SignedData,
    signer: &SignerInfo,
    this_attr_idx: usize,
    this_val_idx: usize,
    parsed: &ParsedAtsHashIndex,
) -> bool {
    // 1. Every hash in certificatesHashIndex must match a CertificateChoices in SignedData.certificates.
    let available_cert_hashes: Vec<Vec<u8>> = sd
        .certificates
        .as_ref()
        .map(|certs| {
            certs
                .0
                .iter()
                .filter_map(|c| c.to_der().ok().map(|b| parsed.digest_alg.digest(&b)))
                .collect()
        })
        .unwrap_or_default();
    for expected in &parsed.cert_hashes {
        if !available_cert_hashes.contains(expected) {
            return false;
        }
    }

    // 2. Every hash in crlsHashIndex must match a RevocationInfoChoice in SignedData.crls.
    let available_crl_hashes: Vec<Vec<u8>> = sd
        .crls
        .as_ref()
        .map(|crls| {
            crls.0
                .iter()
                .filter_map(|r| {
                    crate::rfc5652::revocation_info_choice_to_der(r)
                        .ok()
                        .map(|b| parsed.digest_alg.digest(&b))
                })
                .collect()
        })
        .unwrap_or_default();
    for expected in &parsed.crl_hashes {
        if !available_crl_hashes.contains(expected) {
            return false;
        }
    }

    // 3. Every hash in unsignedAttrsHashIndex must match an unsigned attribute in SignerInfo
    //    (excluding this archive-time-stamp-v3 token itself).
    let mut available_unsigned_hashes = Vec::new();
    if let Some(unsigned) = &signer.unsigned_attrs {
        for (idx, attr) in unsigned.iter().enumerate() {
            match parsed.version {
                AtsHashIndexVersion::V3 => {
                    let Ok(oid_der) = attr.oid.to_der() else {
                        continue;
                    };
                    for (val_idx, val) in attr.values.iter().enumerate() {
                        if idx == this_attr_idx && val_idx == this_val_idx {
                            continue;
                        }
                        if let Ok(val_der) = val.to_der() {
                            available_unsigned_hashes
                                .push(parsed.digest_alg.digest_slices(&[&oid_der, &val_der]));
                        }
                    }
                }
                AtsHashIndexVersion::V1 | AtsHashIndexVersion::V2 => {
                    if idx == this_attr_idx {
                        continue;
                    }
                    if let Ok(attr_der) = attr.to_der() {
                        available_unsigned_hashes.push(parsed.digest_alg.digest(&attr_der));
                    }
                }
            }
        }
    }
    for expected in &parsed.unsigned_attr_hashes {
        if !available_unsigned_hashes.contains(expected) {
            return false;
        }
    }
    true
}

/// ETSI EN 319 122-1 §5.5.3 `archive-time-stamp-v3` message imprint input:
/// 1. `DER(SignedData.encapContentInfo.eContentType)`
/// 2. `H(eContent)` (raw digest octets using `digest_alg`)
/// 3. Individual DER encodings of `SignerInfo` fields `version`, `sid`, `digestAlgorithm`,
///    `signedAttrs` (`[0] IMPLICIT`), `signatureAlgorithm`, `signature`
/// 4. `DER(ATSHashIndex)` value
fn archive_imprint_bytes(
    sd: &SignedData,
    signer: &SignerInfo,
    original: Option<&[u8]>,
    digest_alg: DigestAlgorithm,
    ats_hash_index_der: &[u8],
) -> Result<Vec<u8>, CadesError> {
    let content_bytes: Vec<u8> = match &sd.encap_content_info.econtent {
        Some(econtent) => econtent
            .decode_as::<OctetStringRef<'_>>()
            .map_err(|_| CadesError::InvalidExistingSignature)?
            .as_bytes()
            .to_vec(),
        None => original
            .ok_or(CadesError::InvalidExistingSignature)?
            .to_vec(),
    };

    let econtent_type_der = sd.encap_content_info.econtent_type.to_der()?;
    let content_digest = digest_alg.digest(&content_bytes);
    let version_der = signer.version.to_der()?;
    let sid_der = signer.sid.to_der()?;
    let digest_alg_der = signer.digest_alg.to_der()?;
    let signed_attrs_der = match &signer.signed_attrs {
        Some(attrs) => ContextSpecificRef {
            tag_number: TagNumber::N0,
            tag_mode: TagMode::Implicit,
            value: attrs,
        }
        .to_der()?,
        None => Vec::new(),
    };
    let sig_alg_der = signer.signature_algorithm.to_der()?;
    let sig_der = signer.signature.to_der()?;

    let mut out = Vec::with_capacity(
        econtent_type_der.len()
            + content_digest.len()
            + version_der.len()
            + sid_der.len()
            + digest_alg_der.len()
            + signed_attrs_der.len()
            + sig_alg_der.len()
            + sig_der.len()
            + ats_hash_index_der.len(),
    );
    out.extend_from_slice(&econtent_type_der);
    out.extend_from_slice(&content_digest);
    out.extend_from_slice(&version_der);
    out.extend_from_slice(&sid_der);
    out.extend_from_slice(&digest_alg_der);
    out.extend_from_slice(&signed_attrs_der);
    out.extend_from_slice(&sig_alg_der);
    out.extend_from_slice(&sig_der);
    out.extend_from_slice(ats_hash_index_der);
    Ok(out)
}

fn digest_oid(alg: DigestAlgorithm) -> ObjectIdentifier {
    crate::digest_to_oid(alg)
}

fn oid_to_digest(oid: ObjectIdentifier) -> Option<DigestAlgorithm> {
    crate::oid_to_digest(oid)
}

pub(crate) fn decode_signed_data(bytes: &[u8]) -> Result<SignedData, CadesError> {
    if bytes.len() > MAX_EXISTING_CMS_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let normalized;
    let effective = match SliceReader::new(bytes).ok().and_then(|mut r| {
        let _ = ContentInfo::decode(&mut r).ok()?;
        r.is_finished().then_some(())
    }) {
        Some(()) => bytes,
        None => {
            normalized = normalize_ber_to_der(bytes, MAX_EXISTING_CMS_BYTES, false)
                .ok_or(CadesError::InvalidExistingSignature)?;
            normalized.as_slice()
        }
    };
    let mut reader =
        SliceReader::new(effective).map_err(|_| CadesError::InvalidExistingSignature)?;
    let content =
        ContentInfo::decode(&mut reader).map_err(|_| CadesError::InvalidExistingSignature)?;
    if !reader.is_finished() || content.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let sd: SignedData = crate::rfc5652::decode_signed_data_any(&content.content)
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    if (sd.encap_content_info.econtent_type != DATA
        && sd.encap_content_info.econtent_type != ID_CT_TST_INFO)
        || sd.signer_infos.0.is_empty()
    {
        return Err(CadesError::InvalidExistingSignature);
    }
    Ok(sd)
}

/// Lightweight certificate-only extraction from a CAdES `SignedData` container
/// (`SignedData.certificates` plus any legacy CAdES-XL `certValues`), skipping
/// timestamp and Evidence Record verification.
pub fn extract_embedded_certificates(cades_der: &[u8]) -> Result<Vec<Vec<u8>>, VerificationError> {
    let sd = decode_signed_data(cades_der).map_err(|_| VerificationError::Unsupported)?;
    let mut certs = Vec::new();
    if let Some(cert_set) = &sd.certificates {
        for choice in cert_set.0.iter() {
            if let CertificateChoices::Certificate(cert) = choice {
                if let Ok(der) = cert.to_der() {
                    if !certs.contains(&der) {
                        certs.push(der);
                    }
                }
            }
        }
    }
    for signer in sd.signer_infos.0.iter() {
        crate::legacy::extract_legacy_cert_values(signer, &mut certs);
    }
    Ok(certs)
}

fn validate_der_sequence(bytes: &[u8]) -> Result<(), CadesError> {
    let mut reader = SliceReader::new(bytes).map_err(|_| CadesError::InvalidCertificate)?;
    let any = Any::decode(&mut reader).map_err(|_| CadesError::InvalidCertificate)?;
    if any.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(CadesError::InvalidCertificate);
    }
    Ok(())
}
