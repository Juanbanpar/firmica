//! Legacy ETSI TS 101 733 CAdES (`-C`, `-X`, `-XL`, `-A v2`) verification and strictly opt-in creation.
//!
//! Modern signatures MUST use CAdES Baseline Profiles (ETSI EN 319 122-1: B-B, B-T, B-LT, B-LTA).
//! This module supports:
//! - Full offline verification & validation-data extraction of legacy attributes:
//!   `id-aa-ets-certificateRefs` (`...21`), `id-aa-ets-revocationRefs` (`...22`),
//!   `id-aa-ets-certValues` (`...23`), `id-aa-ets-revocationValues` (`...24`),
//!   `id-aa-ets-escTimeStamp` (`...25`, CAdES-X Type 1),
//!   `id-aa-ets-certCRLTimestamp` (`...26`, CAdES-X Type 2),
//!   `id-aa-ets-attrCertificateRefs` (`...44`), `id-aa-ets-attrRevocationRefs` (`...45`),
//!   and `id-aa-ets-archiveTimestampV2` (`...48`, CAdES-A v2).
//! - Explicitly opt-in legacy creation helpers (`add_legacy_cades_c_refs`,
//!   `build_legacy_cades_x_timestamp_input`, `add_legacy_cades_x_timestamp`,
//!   `add_legacy_cades_xl_values`, `build_legacy_archive_timestamp_v2_input`,
//!   `add_legacy_archive_timestamp_v2`).

use crate::{
    ltv::{decode_signed_data, CadesValidationData},
    timestamp::verify_timestamp_token,
    CadesError, ID_AA_ETS_ARCHIVE_TIMESTAMP_V2, ID_AA_ETS_ATTR_CERTIFICATE_REFS,
    ID_AA_ETS_ATTR_REVOCATION_REFS, ID_AA_ETS_CERTIFICATE_REFS, ID_AA_ETS_CERT_CRL_TIMESTAMP,
    ID_AA_ETS_CERT_VALUES, ID_AA_ETS_ESC_TIMESTAMP, ID_AA_ETS_REVOCATION_REFS,
    ID_AA_ETS_REVOCATION_VALUES, ID_AA_SIGNATURE_TIMESTAMP_TOKEN,
};
use cms::signed_data::{SignedData, SignerInfo, SignerInfos, UnsignedAttributes};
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

const ID_PKIX_OCSP_BASIC: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1.1");

/// Summary of legacy ETSI TS 101 733 attributes inspected on a single `SignerInfo`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LegacyCadesInfo {
    /// Number of certificate references in `id-aa-ets-certificateRefs`.
    pub certificate_refs_count: usize,
    /// Number of revocation references in `id-aa-ets-revocationRefs`.
    pub revocation_refs_count: usize,
    /// Number of attribute certificate references in `id-aa-ets-attrCertificateRefs`.
    pub attr_certificate_refs_count: usize,
    /// Number of attribute revocation references in `id-aa-ets-attrRevocationRefs`.
    pub attr_revocation_refs_count: usize,
    /// Verified CAdES-X Type 1 (`escTimeStamp`) and Type 2 (`certCRLTimestamp`) tokens.
    pub cades_x_timestamps: Vec<TimestampCheck>,
    /// Verified legacy CAdES-A v2 (`archiveTimestampV2`) tokens.
    pub archive_v2_timestamps: Vec<TimestampCheck>,
}

#[derive(Sequence)]
struct OtherHashAlgAndValue {
    hash_algorithm: AlgorithmIdentifierOwned,
    hash_value: OctetString,
}

#[derive(Sequence)]
struct OtherCertId {
    other_cert_hash: OtherHashAlgAndValue,
}

#[derive(Sequence)]
struct CrlValidatedId {
    crl_hash: OtherHashAlgAndValue,
}

#[derive(Sequence)]
struct CrlListId {
    crls: Vec<CrlValidatedId>,
}

#[derive(Sequence)]
struct OcspIdentifier {
    ocsp_responder_id: Any,
    produced_at: der::asn1::GeneralizedTime,
}

#[derive(Sequence)]
struct OcspResponsesId {
    ocsp_identifier: OcspIdentifier,
    ocsp_rep_hash: Option<OtherHashAlgAndValue>,
}

#[derive(Sequence)]
struct OcspListId {
    ocsp_responses: Vec<OcspResponsesId>,
}

#[derive(Sequence)]
struct CrlOcspRef {
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    crlids: Option<CrlListId>,
    #[asn1(context_specific = "1", tag_mode = "EXPLICIT", optional = "true")]
    ocspids: Option<OcspListId>,
}

/// Extract only legacy `id-aa-ets-certValues` certificates from a `SignerInfo`
/// without verifying any timestamps.
pub(crate) fn extract_legacy_cert_values(signer: &SignerInfo, out_certs: &mut Vec<Vec<u8>>) {
    let Some(unsigned) = &signer.unsigned_attrs else {
        return;
    };
    for attr in unsigned.iter() {
        if attr.oid == ID_AA_ETS_CERT_VALUES {
            for val in attr.values.iter() {
                extract_cert_values(val, out_certs);
            }
        }
    }
}

/// Extract validation data (`certValues`, `revocationValues`) and verify legacy
/// CAdES-C / CAdES-X / CAdES-XL / CAdES-A v2 attributes on one `SignerInfo`.
pub(crate) fn inspect_legacy_signer_attributes(
    sd: &SignedData,
    signer: &SignerInfo,
    original: Option<&[u8]>,
    out_data: &mut CadesValidationData,
) -> LegacyCadesInfo {
    let mut info = LegacyCadesInfo::default();
    let Some(unsigned) = &signer.unsigned_attrs else {
        return info;
    };

    for (attr_idx, attr) in unsigned.iter().enumerate() {
        if attr.oid == ID_AA_ETS_CERT_VALUES {
            for val in attr.values.iter() {
                extract_cert_values(val, &mut out_data.certificates);
            }
        } else if attr.oid == ID_AA_ETS_REVOCATION_VALUES {
            for val in attr.values.iter() {
                extract_revocation_values(val, &mut out_data.crls, &mut out_data.ocsps);
            }
        } else if attr.oid == ID_AA_ETS_CERTIFICATE_REFS {
            for val in attr.values.iter() {
                info.certificate_refs_count += count_sequence_items(val);
            }
        } else if attr.oid == ID_AA_ETS_REVOCATION_REFS {
            for val in attr.values.iter() {
                info.revocation_refs_count += count_sequence_items(val);
            }
        } else if attr.oid == ID_AA_ETS_ATTR_CERTIFICATE_REFS {
            for val in attr.values.iter() {
                info.attr_certificate_refs_count += count_sequence_items(val);
            }
        } else if attr.oid == ID_AA_ETS_ATTR_REVOCATION_REFS {
            for val in attr.values.iter() {
                info.attr_revocation_refs_count += count_sequence_items(val);
            }
        } else if attr.oid == ID_AA_ETS_ESC_TIMESTAMP {
            for val in attr.values.iter() {
                let check = verify_cades_x_timestamp(signer, val, true);
                info.cades_x_timestamps.push(check);
            }
        } else if attr.oid == ID_AA_ETS_CERT_CRL_TIMESTAMP {
            for val in attr.values.iter() {
                let check = verify_cades_x_timestamp(signer, val, false);
                info.cades_x_timestamps.push(check);
            }
        } else if attr.oid == ID_AA_ETS_ARCHIVE_TIMESTAMP_V2 {
            for val in attr.values.iter() {
                let check = verify_archive_timestamp_v2(sd, signer, original, attr_idx, val);
                info.archive_v2_timestamps.push(check);
            }
        }
    }

    info
}

fn count_sequence_items(val: &Any) -> usize {
    if val.tag() != Tag::Sequence {
        return 0;
    }
    let Ok(mut reader) = SliceReader::new(val.value()) else {
        return 0;
    };
    let mut count = 0usize;
    while !reader.is_finished() && count < 128 {
        if Any::decode(&mut reader).is_err() {
            break;
        }
        count += 1;
    }
    count
}

fn extract_cert_values(val: &Any, out_certs: &mut Vec<Vec<u8>>) {
    if val.tag() != Tag::Sequence {
        return;
    }
    let Ok(mut reader) = SliceReader::new(val.value()) else {
        return;
    };
    while !reader.is_finished() && out_certs.len() < 128 {
        let Ok(cert) = Certificate::decode(&mut reader) else {
            break;
        };
        if let Ok(der) = cert.to_der() {
            if !out_certs.contains(&der) {
                out_certs.push(der);
            }
        }
    }
}

fn extract_revocation_values(val: &Any, out_crls: &mut Vec<Vec<u8>>, out_ocsps: &mut Vec<Vec<u8>>) {
    if val.tag() != Tag::Sequence {
        return;
    }
    let Ok(mut reader) = SliceReader::new(val.value()) else {
        return;
    };
    while !reader.is_finished() {
        let Ok(field) = Any::decode(&mut reader) else {
            break;
        };
        match field.tag() {
            // [0] EXPLICIT SEQUENCE OF CertificateList
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number == TagNumber::N0 => {
                if let Ok(seq) = Any::from_der(field.value()) {
                    if seq.tag() == Tag::Sequence {
                        if let Ok(mut seq_r) = SliceReader::new(seq.value()) {
                            while !seq_r.is_finished() && out_crls.len() < 128 {
                                let Ok(crl) = CertificateList::decode(&mut seq_r) else {
                                    break;
                                };
                                if let Ok(der) = crl.to_der() {
                                    if !out_crls.contains(&der) {
                                        out_crls.push(der);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // [1] EXPLICIT SEQUENCE OF BasicOCSPResponse
            Tag::ContextSpecific {
                number,
                constructed: true,
            } if number == TagNumber::N1 => {
                if let Ok(seq) = Any::from_der(field.value()) {
                    if seq.tag() == Tag::Sequence {
                        if let Ok(mut seq_r) = SliceReader::new(seq.value()) {
                            while !seq_r.is_finished() && out_ocsps.len() < 128 {
                                let Ok(item) = Any::decode(&mut seq_r) else {
                                    break;
                                };
                                if let Ok(raw) = item.to_der() {
                                    // Wrap BasicOCSPResponse into full RFC 6960 OCSPResponse if needed.
                                    let ocsp_resp = wrap_basic_ocsp_if_needed(&raw);
                                    if !out_ocsps.contains(&ocsp_resp) {
                                        out_ocsps.push(ocsp_resp);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

/// If `raw` is a `BasicOCSPResponse` (starts with SEQUENCE { tbsResponseData SEQUENCE ... }),
/// wrap it in an RFC 6960 `OCSPResponse` (`responseStatus = successful(0)` + `id-pkix-ocsp-basic`).
/// If it is already an `OCSPResponse` (first element ENUMERATED), return it unchanged.
fn wrap_basic_ocsp_if_needed(raw: &[u8]) -> Vec<u8> {
    if let Ok(outer) = Any::from_der(raw) {
        if outer.tag() == Tag::Sequence {
            if let Ok(mut r) = SliceReader::new(outer.value()) {
                if let Ok(first) = Any::decode(&mut r) {
                    if first.tag() == Tag::Enumerated {
                        return raw.to_vec();
                    }
                }
            }
        }
    }
    let Ok(oid_der) = ID_PKIX_OCSP_BASIC.to_der() else {
        return raw.to_vec();
    };
    let Ok(oct_der) = OctetString::new(raw).and_then(|o| o.to_der()) else {
        return raw.to_vec();
    };
    let mut rb_body = Vec::with_capacity(oid_der.len() + oct_der.len());
    rb_body.extend_from_slice(&oid_der);
    rb_body.extend_from_slice(&oct_der);
    let rb_seq = wrap_tlv(0x30, &rb_body);
    let tagged_rb = wrap_tlv(0xA0, &rb_seq);
    let mut resp_body = Vec::with_capacity(3 + tagged_rb.len());
    resp_body.extend_from_slice(&[0x0A, 0x01, 0x00]); // ENUMERATED 0 (successful)
    resp_body.extend_from_slice(&tagged_rb);
    wrap_tlv(0x30, &resp_body)
}

/// Extract the raw `BasicOCSPResponse` DER from an RFC 6960 `OCSPResponse` (or pass through if already BasicOCSPResponse).
fn unwrap_basic_ocsp(raw: &[u8]) -> Result<Vec<u8>, CadesError> {
    let outer = Any::from_der(raw).map_err(|_| CadesError::InvalidCertificate)?;
    if outer.tag() != Tag::Sequence {
        return Err(CadesError::InvalidCertificate);
    }
    let mut r = SliceReader::new(outer.value()).map_err(|_| CadesError::InvalidCertificate)?;
    let first = Any::decode(&mut r).map_err(|_| CadesError::InvalidCertificate)?;
    if first.tag() != Tag::Enumerated {
        // Already a BasicOCSPResponse
        return Ok(raw.to_vec());
    }
    let tagged = Any::decode(&mut r).map_err(|_| CadesError::InvalidCertificate)?;
    if tagged.tag()
        != (Tag::ContextSpecific {
            number: TagNumber::N0,
            constructed: true,
        })
    {
        return Err(CadesError::InvalidCertificate);
    }
    let rb = Any::from_der(tagged.value()).map_err(|_| CadesError::InvalidCertificate)?;
    if rb.tag() != Tag::Sequence {
        return Err(CadesError::InvalidCertificate);
    }
    let mut rb_r = SliceReader::new(rb.value()).map_err(|_| CadesError::InvalidCertificate)?;
    let oid = ObjectIdentifier::decode(&mut rb_r).map_err(|_| CadesError::InvalidCertificate)?;
    if oid != ID_PKIX_OCSP_BASIC {
        return Err(CadesError::InvalidCertificate);
    }
    let oct = OctetString::decode(&mut rb_r).map_err(|_| CadesError::InvalidCertificate)?;
    Ok(oct.as_bytes().to_vec())
}

fn cades_x_imprint_bytes(signer: &SignerInfo, type1: bool) -> Result<Vec<u8>, CadesError> {
    let unsigned = signer
        .unsigned_attrs
        .as_ref()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let mut out = Vec::new();
    if type1 {
        // ETSI TS 101 733 §6.3.5 (CAdES-X Type 1 `escTimeStamp`):
        // signature.value || DER(signature-time-stamp attr) || DER(certificate-refs attr) || DER(revocation-refs attr)
        out.extend_from_slice(signer.signature.as_bytes());
        for attr in unsigned
            .iter()
            .filter(|a| a.oid == ID_AA_SIGNATURE_TIMESTAMP_TOKEN)
        {
            out.extend_from_slice(&attr.to_der()?);
        }
    }
    // Both Type 1 and Type 2 include complete-certificate-references and complete-revocation-references
    // (plus optional attribute-certificate-references / attribute-revocation-references).
    let mut saw_ref = false;
    for oid in [
        ID_AA_ETS_CERTIFICATE_REFS,
        ID_AA_ETS_REVOCATION_REFS,
        ID_AA_ETS_ATTR_CERTIFICATE_REFS,
        ID_AA_ETS_ATTR_REVOCATION_REFS,
    ] {
        for attr in unsigned.iter().filter(|a| a.oid == oid) {
            out.extend_from_slice(&attr.to_der()?);
            saw_ref = true;
        }
    }
    if !saw_ref {
        return Err(CadesError::InvalidExistingSignature);
    }
    Ok(out)
}

fn verify_cades_x_timestamp(signer: &SignerInfo, val: &Any, type1: bool) -> TimestampCheck {
    let Ok(token_der) = val.to_der() else {
        return Integrity::Invalid.into();
    };
    let Ok(imprint) = cades_x_imprint_bytes(signer, type1) else {
        return Integrity::Invalid.into();
    };
    verify_timestamp_token(&token_der, &[&imprint])
}

/// Build ETSI TS 101 733 §6.4.1 `archive-time-stamp-v2` message imprint input.
///
/// When `tagged_sets` is `false` (TS 101 733 v2.2.1 canonical form), `certificates` and `crls`
/// are concatenated as their inner DER content octets; when `true` (v1.7.4 compatibility form),
/// `[0]`/`[1]` context tags are included.
fn archive_v2_imprint_bytes(
    sd: &SignedData,
    signer: &SignerInfo,
    original: Option<&[u8]>,
    stop_before_attr_idx: Option<usize>,
    tagged_sets: bool,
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

    let mut out = Vec::with_capacity(content_bytes.len() + 2048);
    out.extend_from_slice(&content_bytes);

    if let Some(certs) = &sd.certificates {
        if tagged_sets {
            let tagged = ContextSpecificRef {
                tag_number: TagNumber::N0,
                tag_mode: TagMode::Implicit,
                value: certs,
            }
            .to_der()?;
            out.extend_from_slice(&tagged);
        } else {
            for c in certs.0.iter() {
                out.extend_from_slice(&c.to_der()?);
            }
        }
    }
    if let Some(crls) = &sd.crls {
        if tagged_sets {
            let tagged = ContextSpecificRef {
                tag_number: TagNumber::N1,
                tag_mode: TagMode::Implicit,
                value: crls,
            }
            .to_der()?;
            out.extend_from_slice(&tagged);
        } else {
            for r in crls.0.iter() {
                out.extend_from_slice(&r.to_der()?);
            }
        }
    }

    // SignerInfo fields: version, sid, digestAlgorithm, signedAttrs, signatureAlgorithm, signature,
    // and unsignedAttrs strictly preceding this archive-time-stamp-v2.
    out.extend_from_slice(&signer.version.to_der()?);
    out.extend_from_slice(&signer.sid.to_der()?);
    out.extend_from_slice(&signer.digest_alg.to_der()?);
    if let Some(attrs) = &signer.signed_attrs {
        let tagged = ContextSpecificRef {
            tag_number: TagNumber::N0,
            tag_mode: TagMode::Implicit,
            value: attrs,
        }
        .to_der()?;
        out.extend_from_slice(&tagged);
    }
    out.extend_from_slice(&signer.signature_algorithm.to_der()?);
    out.extend_from_slice(&signer.signature.to_der()?);
    if let Some(unsigned) = &signer.unsigned_attrs {
        let limit = stop_before_attr_idx.unwrap_or(unsigned.len());
        let prior: Vec<Attribute> = unsigned.iter().take(limit).cloned().collect();
        if !prior.is_empty() {
            let set = UnsignedAttributes::try_from(prior)?;
            let tagged = ContextSpecificRef {
                tag_number: TagNumber::N1,
                tag_mode: TagMode::Implicit,
                value: &set,
            }
            .to_der()?;
            out.extend_from_slice(&tagged);
        }
    }
    Ok(out)
}

fn verify_archive_timestamp_v2(
    sd: &SignedData,
    signer: &SignerInfo,
    original: Option<&[u8]>,
    attr_idx: usize,
    val: &Any,
) -> TimestampCheck {
    let Ok(token_der) = val.to_der() else {
        return Integrity::Invalid.into();
    };
    if let Ok(imprint) = archive_v2_imprint_bytes(sd, signer, original, Some(attr_idx), false) {
        let check = verify_timestamp_token(&token_der, &[&imprint]);
        if check.status == Integrity::Valid {
            return check;
        }
    }
    if let Ok(imprint) = archive_v2_imprint_bytes(sd, signer, original, Some(attr_idx), true) {
        return verify_timestamp_token(&token_der, &[&imprint]);
    }
    Integrity::Invalid.into()
}

/// **Strictly opt-in legacy CAdES-C** (ETSI TS 101 733 §6.2.1–§6.2.2): embed
/// `id-aa-ets-certificateRefs` (`...21`) and `id-aa-ets-revocationRefs` (`...22`)
/// into the last `SignerInfo`'s `unsignedAttrs`.
///
/// Modern workflows should use [`crate::add_validation_data`] (CAdES-B-LT) instead.
pub fn add_legacy_cades_c_refs(
    cades_der: &[u8],
    data: &CadesValidationData,
    digest_alg: DigestAlgorithm,
) -> Result<Vec<u8>, CadesError> {
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(CadesError::InvalidPolicy);
    }
    let mut sd = decode_signed_data(cades_der)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let target = infos
        .last_mut()
        .ok_or(CadesError::InvalidExistingSignature)?;

    let alg_id = AlgorithmIdentifierOwned {
        oid: crate::digest_to_oid(digest_alg),
        parameters: None,
    };

    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|a| a.iter().cloned().collect())
        .unwrap_or_default();

    if !data.certificates.is_empty() {
        let mut refs = Vec::with_capacity(data.certificates.len());
        for cert_der in &data.certificates {
            Certificate::from_der(cert_der).map_err(|_| CadesError::InvalidCertificate)?;
            refs.push(OtherCertId {
                other_cert_hash: OtherHashAlgAndValue {
                    hash_algorithm: alg_id.clone(),
                    hash_value: OctetString::new(digest_alg.digest(cert_der))?,
                },
            });
        }
        unsigned.push(Attribute {
            oid: ID_AA_ETS_CERTIFICATE_REFS,
            values: SetOfVec::try_from(vec![Any::encode_from(&refs)?])?,
        });
    }

    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        let mut crl_validated = Vec::new();
        for crl_der in &data.crls {
            CertificateList::from_der(crl_der).map_err(|_| CadesError::InvalidCertificate)?;
            crl_validated.push(CrlValidatedId {
                crl_hash: OtherHashAlgAndValue {
                    hash_algorithm: alg_id.clone(),
                    hash_value: OctetString::new(digest_alg.digest(crl_der))?,
                },
            });
        }
        let mut ocsp_ids = Vec::new();
        for ocsp_der in &data.ocsps {
            let basic = unwrap_basic_ocsp(ocsp_der)?;
            let (responder_id, produced_at) = extract_basic_ocsp_id_fields(&basic)?;
            ocsp_ids.push(OcspResponsesId {
                ocsp_identifier: OcspIdentifier {
                    ocsp_responder_id: responder_id,
                    produced_at,
                },
                ocsp_rep_hash: Some(OtherHashAlgAndValue {
                    hash_algorithm: alg_id.clone(),
                    hash_value: OctetString::new(digest_alg.digest(&basic))?,
                }),
            });
        }
        let entry = CrlOcspRef {
            crlids: (!crl_validated.is_empty()).then_some(CrlListId {
                crls: crl_validated,
            }),
            ocspids: (!ocsp_ids.is_empty()).then_some(OcspListId {
                ocsp_responses: ocsp_ids,
            }),
        };
        unsigned.push(Attribute {
            oid: ID_AA_ETS_REVOCATION_REFS,
            values: SetOfVec::try_from(vec![Any::encode_from(&vec![entry])?])?,
        });
    }

    target.unsigned_attrs = Some(UnsignedAttributes::try_from(unsigned)?);
    sd.signer_infos = SignerInfos::try_from(infos)?;
    crate::rfc5652::encode_signed_data_content_info(&sd)
}

fn extract_basic_ocsp_id_fields(
    basic_der: &[u8],
) -> Result<(Any, der::asn1::GeneralizedTime), CadesError> {
    let outer = Any::from_der(basic_der).map_err(|_| CadesError::InvalidCertificate)?;
    if outer.tag() != Tag::Sequence {
        return Err(CadesError::InvalidCertificate);
    }
    let mut r = SliceReader::new(outer.value()).map_err(|_| CadesError::InvalidCertificate)?;
    let tbs = Any::decode(&mut r).map_err(|_| CadesError::InvalidCertificate)?;
    if tbs.tag() != Tag::Sequence {
        return Err(CadesError::InvalidCertificate);
    }
    let mut tbs_r = SliceReader::new(tbs.value()).map_err(|_| CadesError::InvalidCertificate)?;
    let mut next = Any::decode(&mut tbs_r).map_err(|_| CadesError::InvalidCertificate)?;
    // Optional [0] EXPLICIT version
    if next.tag()
        == (Tag::ContextSpecific {
            number: TagNumber::N0,
            constructed: true,
        })
    {
        next = Any::decode(&mut tbs_r).map_err(|_| CadesError::InvalidCertificate)?;
    }
    let responder_id = next;
    let produced_at = der::asn1::GeneralizedTime::decode(&mut tbs_r)
        .map_err(|_| CadesError::InvalidCertificate)?;
    Ok((responder_id, produced_at))
}

/// **Strictly opt-in legacy CAdES-X** (ETSI TS 101 733 §6.3.5 / §6.3.6): compute the
/// message imprint input for `escTimeStamp` (`type1 = true`) or `certCRLTimestamp`
/// (`type1 = false`) over the last `SignerInfo`.
pub fn build_legacy_cades_x_timestamp_input(
    cades_der: &[u8],
    type1: bool,
) -> Result<Vec<u8>, CadesError> {
    let sd = decode_signed_data(cades_der)?;
    let last = sd
        .signer_infos
        .0
        .iter()
        .last()
        .ok_or(CadesError::InvalidExistingSignature)?;
    cades_x_imprint_bytes(last, type1)
}

/// **Strictly opt-in legacy CAdES-X**: attach a verified RFC 3161 `TimeStampToken` as
/// `id-aa-ets-escTimeStamp` (`type1 = true`) or `id-aa-ets-certCRLTimestamp` (`type1 = false`).
pub fn add_legacy_cades_x_timestamp(
    cades_der: &[u8],
    token_der: &[u8],
    type1: bool,
) -> Result<Vec<u8>, CadesError> {
    if token_der.is_empty() || token_der.len() > crate::MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let mut sd = decode_signed_data(cades_der)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let target = infos
        .last_mut()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let imprint = cades_x_imprint_bytes(target, type1)?;
    if verify_timestamp_token(token_der, &[&imprint]).status != Integrity::Valid {
        return Err(CadesError::InvalidExistingSignature);
    }
    let token_any = Any::from_der(token_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|a| a.iter().cloned().collect())
        .unwrap_or_default();
    unsigned.push(Attribute {
        oid: if type1 {
            ID_AA_ETS_ESC_TIMESTAMP
        } else {
            ID_AA_ETS_CERT_CRL_TIMESTAMP
        },
        values: SetOfVec::try_from(vec![token_any])?,
    });
    target.unsigned_attrs = Some(UnsignedAttributes::try_from(unsigned)?);
    sd.signer_infos = SignerInfos::try_from(infos)?;
    crate::rfc5652::encode_signed_data_content_info(&sd)
}

/// **Strictly opt-in legacy CAdES-XL** (ETSI TS 101 733 §6.3.3–§6.3.4): embed
/// `id-aa-ets-certValues` (`...23`) and `id-aa-ets-revocationValues` (`...24`)
/// into the last `SignerInfo`'s `unsignedAttrs`.
pub fn add_legacy_cades_xl_values(
    cades_der: &[u8],
    data: &CadesValidationData,
) -> Result<Vec<u8>, CadesError> {
    if data.certificates.is_empty() && data.crls.is_empty() && data.ocsps.is_empty() {
        return Err(CadesError::InvalidPolicy);
    }
    let mut sd = decode_signed_data(cades_der)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let target = infos
        .last_mut()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|a| a.iter().cloned().collect())
        .unwrap_or_default();

    if !data.certificates.is_empty() {
        let mut cert_body = Vec::new();
        for cert_der in &data.certificates {
            let parsed =
                Certificate::from_der(cert_der).map_err(|_| CadesError::InvalidCertificate)?;
            cert_body.extend_from_slice(&parsed.to_der()?);
        }
        let cert_vals = Any::from_der(&wrap_tlv(0x30, &cert_body))?;
        unsigned.push(Attribute {
            oid: ID_AA_ETS_CERT_VALUES,
            values: SetOfVec::try_from(vec![cert_vals])?,
        });
    }

    if !data.crls.is_empty() || !data.ocsps.is_empty() {
        let mut rev_body = Vec::new();
        if !data.crls.is_empty() {
            let mut crls_inner = Vec::new();
            for crl_der in &data.crls {
                let parsed = CertificateList::from_der(crl_der)
                    .map_err(|_| CadesError::InvalidCertificate)?;
                crls_inner.extend_from_slice(&parsed.to_der()?);
            }
            let seq = wrap_tlv(0x30, &crls_inner);
            rev_body.extend_from_slice(&wrap_tlv(0xA0, &seq));
        }
        if !data.ocsps.is_empty() {
            let mut ocsps_inner = Vec::new();
            for ocsp_der in &data.ocsps {
                let basic = unwrap_basic_ocsp(ocsp_der)?;
                ocsps_inner.extend_from_slice(&basic);
            }
            let seq = wrap_tlv(0x30, &ocsps_inner);
            rev_body.extend_from_slice(&wrap_tlv(0xA1, &seq));
        }
        let rev_vals = Any::from_der(&wrap_tlv(0x30, &rev_body))?;
        unsigned.push(Attribute {
            oid: ID_AA_ETS_REVOCATION_VALUES,
            values: SetOfVec::try_from(vec![rev_vals])?,
        });
    }

    target.unsigned_attrs = Some(UnsignedAttributes::try_from(unsigned)?);
    sd.signer_infos = SignerInfos::try_from(infos)?;
    crate::rfc5652::encode_signed_data_content_info(&sd)
}

/// **Strictly opt-in legacy CAdES-A v2** (ETSI TS 101 733 §6.4.1): build the
/// `id-aa-ets-archiveTimestampV2` (`1.2.840.113549.1.9.16.2.48`) message imprint input.
///
/// Modern workflows should use [`crate::build_archive_timestamp_v3_input`] (CAdES-B-LTA).
pub fn build_legacy_archive_timestamp_v2_input(
    cades_der: &[u8],
    original: Option<&[u8]>,
) -> Result<Vec<u8>, CadesError> {
    let sd = decode_signed_data(cades_der)?;
    let last = sd
        .signer_infos
        .0
        .iter()
        .last()
        .ok_or(CadesError::InvalidExistingSignature)?;
    archive_v2_imprint_bytes(&sd, last, original, None, false)
}

/// **Strictly opt-in legacy CAdES-A v2**: attach a verified RFC 3161 `TimeStampToken` as
/// `id-aa-ets-archiveTimestampV2` (`1.2.840.113549.1.9.16.2.48`) on the last `SignerInfo`.
pub fn add_legacy_archive_timestamp_v2(
    cades_der: &[u8],
    original: Option<&[u8]>,
    token_der: &[u8],
) -> Result<Vec<u8>, CadesError> {
    if token_der.is_empty() || token_der.len() > crate::MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let mut sd = decode_signed_data(cades_der)?;
    let mut infos: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let target = infos
        .last_mut()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let imprint = archive_v2_imprint_bytes(&sd, target, original, None, false)?;
    if verify_timestamp_token(token_der, &[&imprint]).status != Integrity::Valid {
        return Err(CadesError::InvalidExistingSignature);
    }
    let token_any = Any::from_der(token_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|a| a.iter().cloned().collect())
        .unwrap_or_default();
    unsigned.push(Attribute {
        oid: ID_AA_ETS_ARCHIVE_TIMESTAMP_V2,
        values: SetOfVec::try_from(vec![token_any])?,
    });
    target.unsigned_attrs = Some(UnsignedAttributes::try_from(unsigned)?);
    sd.signer_infos = SignerInfos::try_from(infos)?;
    crate::rfc5652::encode_signed_data_content_info(&sd)
}

fn wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + body.len());
    out.push(tag);
    let len = body.len();
    if len < 128 {
        out.push(len as u8);
    } else if len < 256 {
        out.push(0x81);
        out.push(len as u8);
    } else if len < 65_536 {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else if len < 16_777_216 {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x84);
        out.push(((len >> 24) & 0xff) as u8);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(body);
    out
}
