//! CAdES-B-LT / B-LTA validation data (`SignedData.certificates` / `SignedData.crls`)
//! and `id-aa-ets-archiveTimestampV3` (`0.4.0.1733.2.4`) per ETSI EN 319 122-1 §5.4–§5.5.

use crate::{
    timestamp::verify_timestamp_token, CadesError, VerificationError, DATA,
    ID_AA_ETS_ARCHIVE_TIMESTAMP_V3, ID_RI_OCSP_RESPONSE, MAX_CONTENT_BYTES, SHA256, SHA384, SHA512,
    SIGNED_DATA,
};
use cms::{
    cert::CertificateChoices,
    content_info::{CmsVersion, ContentInfo},
    revocation::{OtherRevocationInfoFormat, RevocationInfoChoice, RevocationInfoChoices},
    signed_data::{CertificateSet, SignedData, SignerInfo, SignerInfos, UnsignedAttributes},
};
use der::{
    asn1::{OctetString, OctetStringRef, SetOfVec},
    Any, Decode, Encode, Reader, Sequence, SliceReader, Tag, Tagged,
};
use firmica_signing::{verification::TimestampCheck, DigestAlgorithm};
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
    /// Total X.509 certificates stored in `SignedData.certificates`.
    pub certificate_count: usize,
    /// Number of RFC 5280 CRLs stored in `SignedData.crls`.
    pub crl_count: usize,
    /// Number of RFC 6960 OCSP responses (`id-ri-ocsp-response`) stored in `SignedData.crls`.
    pub ocsp_count: usize,
    /// Offline cryptographic checks of any `id-aa-ets-archiveTimestampV3` attributes.
    pub archive_timestamps: Vec<TimestampCheck>,
}

/// ETSI EN 319 122-1 §5.5.2.2 `ATSHashIndexV3` (`0.4.0.19122.1.5`).
#[derive(Sequence)]
struct AtsHashIndexV3 {
    hash_ind_algorithm: AlgorithmIdentifierOwned,
    certificates_hash_index: Vec<OctetString>,
    crls_hash_index: Vec<OctetString>,
    unsigned_attrs_hash_index: Vec<OctetString>,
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

    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&sd)?,
    }
    .to_der()?)
}

/// Build the deterministic ETSI EN 319 122-1 §5.5.2.2 archive timestamp imprint input
/// covering encapsulated content, the last `SignerInfo`, and `ATSHashIndexV3` over
/// `certificates`, `crls`, and existing `unsignedAttrs`.
///
/// Pass `original` for detached CAdES containers; for attached containers pass `None`.
pub fn build_archive_timestamp_v3_input(
    cades_der: &[u8],
    original: Option<&[u8]>,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, CadesError> {
    let sd = decode_signed_data(cades_der)?;
    let last = sd
        .signer_infos
        .0
        .iter()
        .last()
        .ok_or(CadesError::InvalidExistingSignature)?;
    archive_imprint_bytes(&sd, last, original, digest_alg, None)
}

/// Attach a verified RFC 3161 `TimeStampToken` as an ETSI EN 319 122-1 §5.5.2
/// `id-aa-ets-archiveTimestampV3` (`0.4.0.1733.2.4`) unsigned attribute to upgrade
/// CAdES-B-LT to **CAdES-B-LTA**.
pub fn add_archive_timestamp_v3(cades_der: &[u8], token_der: &[u8]) -> Result<Vec<u8>, CadesError> {
    if token_der.is_empty() || token_der.len() > crate::MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let token_any = Any::from_der(token_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut sd = decode_signed_data(cades_der)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let target = infos
        .last_mut()
        .ok_or(CadesError::InvalidExistingSignature)?;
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
    Ok(ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::encode_from(&sd)?,
    }
    .to_der()?)
}

/// Inspect a CAdES container's embedded LTV validation data (`certificates`, `crls`, OCSP)
/// and offline-verify any `id-aa-ets-archiveTimestampV3` tokens.
pub fn inspect_ltv(
    cades_der: &[u8],
    original: Option<&[u8]>,
) -> Result<CadesLtvSummary, VerificationError> {
    let sd = decode_signed_data(cades_der).map_err(|_| VerificationError::Invalid)?;
    let certificate_count = sd.certificates.as_ref().map_or(0, |c| c.0.len());
    let mut crl_count = 0;
    let mut ocsp_count = 0;
    if let Some(crls) = &sd.crls {
        for item in crls.0.iter() {
            match item {
                RevocationInfoChoice::Crl(_) => crl_count += 1,
                RevocationInfoChoice::Other(other)
                    if other.other_format.oid == ID_RI_OCSP_RESPONSE =>
                {
                    ocsp_count += 1;
                }
                RevocationInfoChoice::Other(_) => {}
            }
        }
    }

    let mut archive_timestamps = Vec::new();
    for signer in sd.signer_infos.0.iter() {
        let Some(unsigned) = &signer.unsigned_attrs else {
            continue;
        };
        for (attr_idx, attr) in unsigned.iter().enumerate() {
            if attr.oid != ID_AA_ETS_ARCHIVE_TIMESTAMP_V3 {
                continue;
            }
            for val in attr.values.iter() {
                let Ok(token_der) = val.to_der() else {
                    archive_timestamps
                        .push(firmica_signing::verification::Integrity::Invalid.into());
                    continue;
                };
                // Try verifying against SHA-256, SHA-384, and SHA-512 archive imprints (excluding this attr).
                let mut best = None;
                for alg in [
                    DigestAlgorithm::Sha256,
                    DigestAlgorithm::Sha384,
                    DigestAlgorithm::Sha512,
                ] {
                    if let Ok(imprint) =
                        archive_imprint_bytes(&sd, signer, original, alg, Some(attr_idx))
                    {
                        let checked = verify_timestamp_token(&token_der, &[&imprint]);
                        if checked.status == firmica_signing::verification::Integrity::Valid {
                            best = Some(checked);
                            break;
                        }
                        if best.is_none() {
                            best = Some(checked);
                        }
                    }
                }
                archive_timestamps.push(
                    best.unwrap_or_else(|| {
                        firmica_signing::verification::Integrity::Invalid.into()
                    }),
                );
            }
        }
    }

    Ok(CadesLtvSummary {
        certificate_count,
        crl_count,
        ocsp_count,
        archive_timestamps,
    })
}

fn archive_imprint_bytes(
    sd: &SignedData,
    signer: &SignerInfo,
    original: Option<&[u8]>,
    digest_alg: DigestAlgorithm,
    exclude_unsigned_attr_idx: Option<usize>,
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
    let content_digest = digest_alg.digest(&content_bytes);

    let mut certs_hashes = Vec::new();
    if let Some(certs) = &sd.certificates {
        for c in certs.0.iter() {
            certs_hashes.push(OctetString::new(digest_alg.digest(&c.to_der()?))?);
        }
    }
    let mut crls_hashes = Vec::new();
    if let Some(crls) = &sd.crls {
        for r in crls.0.iter() {
            crls_hashes.push(OctetString::new(digest_alg.digest(&r.to_der()?))?);
        }
    }
    let mut unsigned_hashes = Vec::new();
    if let Some(unsigned) = &signer.unsigned_attrs {
        for (idx, attr) in unsigned.iter().enumerate() {
            if Some(idx) == exclude_unsigned_attr_idx {
                continue;
            }
            if attr.oid == ID_AA_ETS_ARCHIVE_TIMESTAMP_V3 && exclude_unsigned_attr_idx.is_none() {
                continue;
            }
            unsigned_hashes.push(OctetString::new(digest_alg.digest(&attr.to_der()?))?);
        }
    }
    let oid = match digest_alg {
        DigestAlgorithm::Sha256 => SHA256,
        DigestAlgorithm::Sha384 => SHA384,
        DigestAlgorithm::Sha512 => SHA512,
    };
    let index_der = AtsHashIndexV3 {
        hash_ind_algorithm: AlgorithmIdentifierOwned {
            oid,
            parameters: None,
        },
        certificates_hash_index: certs_hashes,
        crls_hash_index: crls_hashes,
        unsigned_attrs_hash_index: unsigned_hashes,
    }
    .to_der()?;

    let mut stripped_signer = signer.clone();
    stripped_signer.unsigned_attrs = None;
    let signer_der = stripped_signer.to_der()?;

    let mut out = Vec::with_capacity(content_digest.len() + signer_der.len() + index_der.len());
    out.extend_from_slice(&content_digest);
    out.extend_from_slice(&signer_der);
    out.extend_from_slice(&index_der);
    Ok(out)
}

fn decode_signed_data(bytes: &[u8]) -> Result<SignedData, CadesError> {
    if bytes.len() > MAX_EXISTING_CMS_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let mut reader = SliceReader::new(bytes).map_err(|_| CadesError::InvalidExistingSignature)?;
    let content =
        ContentInfo::decode(&mut reader).map_err(|_| CadesError::InvalidExistingSignature)?;
    if !reader.is_finished() || content.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let sd: SignedData = content
        .content
        .decode_as()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    if sd.encap_content_info.econtent_type != DATA || sd.signer_infos.0.is_empty() {
        return Err(CadesError::InvalidExistingSignature);
    }
    Ok(sd)
}

fn validate_der_sequence(bytes: &[u8]) -> Result<(), CadesError> {
    let mut reader = SliceReader::new(bytes).map_err(|_| CadesError::InvalidCertificate)?;
    let any = Any::decode(&mut reader).map_err(|_| CadesError::InvalidCertificate)?;
    if any.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(CadesError::InvalidCertificate);
    }
    Ok(())
}
