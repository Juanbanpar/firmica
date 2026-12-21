//! RFC 4998 ASN.1 Evidence Record Syntax (`ERS`) creation, renewal, and offline verification.
//!
//! Implements:
//! - Merkle reduced hash-tree construction and root verification (RFC 4998 §4.2)
//! - Initial `EvidenceRecord` creation over one or more archived data objects
//! - Simple Archive Time-Stamp Renewal within an `ArchiveTimeStampChain` (RFC 4998 §5.2)
//! - Hash-Tree Renewal starting a new `ArchiveTimeStampChain` under a stronger digest
//!   algorithm (RFC 4998 §5.3)
//! - Offline verification of `ArchiveTimeStampSequence` structure, data-object hash bindings,
//!   chaining digests, and embedded RFC 3161 `TimeStampToken` signatures.

use crate::{
    timestamp::{
        build_timestamp_request_digest, extract_tst_hash_algorithm,
        extract_verified_timestamp_token_digest, verify_timestamp_token_digest,
        MAX_TIMESTAMP_TOKEN_BYTES,
    },
    verification::digest_algorithm,
    CadesError, VerificationError, SIGNED_DATA,
};
use cms::{
    content_info::ContentInfo,
    signed_data::{SignedData, SignerInfo, SignerInfos},
};
use der::{
    asn1::{ObjectIdentifier, OctetString, SetOfVec},
    Any, Decode, Encode, Reader, SliceReader, Tag, TagNumber, Tagged,
};
use firmica_signing::{
    verification::{Integrity, TimestampCheck},
    DigestAlgorithm,
};
use x509_cert::{attr::Attribute, spki::AlgorithmIdentifierOwned};

/// RFC 4998 §6.2 / ETSI EN 319 122-3 `id-aa-er-internal` unsigned attribute OID
/// (`1.2.840.113549.1.9.16.2.49`) for embedding an ASN.1 `EvidenceRecord` in CAdES.
pub const ID_AA_ER_INTERNAL: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.49");

/// RFC 4998 §6.2 / ETSI EN 319 122-3 `id-aa-er-external` unsigned attribute OID
/// (`1.2.840.113549.1.9.16.2.50`) for embedding an external ASN.1 `EvidenceRecord` in CAdES.
pub const ID_AA_ER_EXTERNAL: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.50");

/// Maximum accepted DER size of an RFC 4998 `EvidenceRecord` (16 MiB).
pub const MAX_EVIDENCE_RECORD_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHAINS: usize = 32;
const MAX_ATS_PER_CHAIN: usize = 64;
const MAX_DATA_OBJECTS: usize = 256;
const MAX_HASHTREE_LEVELS: usize = 64;
const MAX_HASHTREE_NODES_PER_LEVEL: usize = 512;

/// Offline cryptographic verification summary of an RFC 4998 ASN.1 `EvidenceRecord`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvidenceRecordCheck {
    /// Overall cryptographic integrity of the Evidence Record and its data-object bindings.
    pub status: Integrity,
    /// Number of `ArchiveTimeStampChain` entries verified.
    pub chain_count: usize,
    /// Individual RFC 3161 `TimeStampToken` verification results in chronological order.
    pub timestamps: Vec<TimestampCheck>,
}

struct ParsedArchiveTimeStamp {
    digest_alg: Option<DigestAlgorithm>,
    reduced_hashtree: Option<Vec<Vec<Vec<u8>>>>,
    timestamp_der: Vec<u8>,
}

struct ParsedEvidenceRecord {
    digest_algs: Vec<DigestAlgorithm>,
    chains: Vec<(Vec<u8>, Vec<ParsedArchiveTimeStamp>)>,
}

/// Compute the RFC 4998 §4.2 Merkle reduced hash-tree root digest.
///
/// For a single-level single-hash tree (`[[h]]`), returns `h` directly; otherwise sorts
/// each `PartialHashtree` in ascending binary lexicographical order, concatenates, and
/// hashes iteratively up to the root.
pub fn compute_reduced_hash_tree_root(
    digest_alg: DigestAlgorithm,
    levels: &[Vec<Vec<u8>>],
) -> Option<Vec<u8>> {
    if levels.is_empty() || levels.len() > MAX_HASHTREE_LEVELS {
        return None;
    }
    let first = &levels[0];
    if first.is_empty() || first.len() > MAX_HASHTREE_NODES_PER_LEVEL {
        return None;
    }
    if levels.len() == 1 && first.len() == 1 {
        return Some(first[0].clone());
    }

    let mut current = hash_sorted_level(digest_alg, first);
    for level in &levels[1..] {
        if level.is_empty() || level.len() > MAX_HASHTREE_NODES_PER_LEVEL {
            return None;
        }
        let mut combined = level.clone();
        if !combined.contains(&current) {
            combined.push(current);
        }
        current = hash_sorted_level(digest_alg, &combined);
    }
    Some(current)
}

fn hash_sorted_level(digest_alg: DigestAlgorithm, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut sorted: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
    sorted.sort_unstable();
    digest_alg.digest_slices(&sorted)
}

/// Create a DER-encoded **RFC 4998** `EvidenceRecord` covering one or more `data_objects`
/// using `digest_alg` and an RFC 3161 TSA exchange closure.
///
/// `exchange_tsa` receives a DER-encoded RFC 3161 `TimeStampReq` over the Merkle root hash
/// (never raw document bytes) and returns a DER-encoded RFC 3161 `TimeStampResp`.
pub fn create_evidence_record<F, E>(
    data_objects: &[&[u8]],
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    if data_objects.is_empty() || data_objects.len() > MAX_DATA_OBJECTS {
        return Err(CadesError::InvalidPolicy);
    }
    let mut leaf_hashes: Vec<Vec<u8>> = data_objects
        .iter()
        .map(|bytes| digest_alg.digest(bytes))
        .collect();
    leaf_hashes.sort();
    leaf_hashes.dedup();

    let tree = vec![leaf_hashes];
    let root =
        compute_reduced_hash_tree_root(digest_alg, &tree).ok_or(CadesError::InvalidPolicy)?;
    let tsq = build_timestamp_request_digest(digest_alg, &root, nonce)?;
    let tsr = exchange_tsa(&tsq).map_err(|_| CadesError::InvalidExistingSignature)?;
    let tst_der = extract_verified_timestamp_token_digest(&tsr, digest_alg, &root, nonce)?;

    let ats_der = encode_archive_timestamp(Some(digest_alg), Some(&tree), &tst_der)?;
    let chain_der = wrap_tlv(0x30, &ats_der);
    let seq_der = wrap_tlv(0x30, &chain_der);
    encode_evidence_record(&[digest_alg], &seq_der)
}

/// Create a DER-encoded **RFC 4998** `EvidenceRecord` covering one or more pre-computed
/// data-object digests (e.g. a XAdES ETSI TS 119 132-3 signature data group digest).
pub fn create_evidence_record_from_digests<F, E>(
    digests: &[Vec<u8>],
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    if digests.is_empty() || digests.len() > MAX_DATA_OBJECTS {
        return Err(CadesError::InvalidPolicy);
    }
    let expected_len = digest_alg.digest(&[]).len();
    if digests.iter().any(|d| d.len() != expected_len) {
        return Err(CadesError::InvalidPolicy);
    }
    let mut leaf_hashes = digests.to_vec();
    leaf_hashes.sort();
    leaf_hashes.dedup();

    let tree = vec![leaf_hashes];
    let root =
        compute_reduced_hash_tree_root(digest_alg, &tree).ok_or(CadesError::InvalidPolicy)?;
    let tsq = build_timestamp_request_digest(digest_alg, &root, nonce)?;
    let tsr = exchange_tsa(&tsq).map_err(|_| CadesError::InvalidExistingSignature)?;
    let tst_der = extract_verified_timestamp_token_digest(&tsr, digest_alg, &root, nonce)?;

    let ats_der = encode_archive_timestamp(Some(digest_alg), Some(&tree), &tst_der)?;
    let chain_der = wrap_tlv(0x30, &ats_der);
    let seq_der = wrap_tlv(0x30, &chain_der);
    encode_evidence_record(&[digest_alg], &seq_der)
}

/// Embed an RFC 4998 ASN.1 `EvidenceRecord` inside a CAdES `SignedData` signature as an
/// `id-aa-er-internal` (`1.2.840.113549.1.9.16.2.49`) unsigned `SignerInfo` attribute
/// per RFC 4998 §6.2 and ETSI EN 319 122-3.
///
/// The Evidence Record covers the canonical DER encoding of the CMS `ContentInfo` prior
/// to inserting the attribute (plus `detached_content` when the CAdES signature is detached).
pub fn add_embedded_evidence_record<F, E>(
    cades_der: &[u8],
    detached_content: Option<&[u8]>,
    digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    if cades_der.is_empty() || cades_der.len() > MAX_EVIDENCE_RECORD_BYTES {
        return Err(CadesError::InputTooLarge);
    }
    let ci = ContentInfo::from_der(cades_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if ci.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut sd = ci
        .content
        .decode_as::<SignedData>()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    if sd.signer_infos.0.is_empty() {
        return Err(CadesError::InvalidExistingSignature);
    }
    let is_detached = sd.encap_content_info.econtent.is_none();
    if is_detached && detached_content.is_none() {
        return Err(CadesError::InvalidPolicy);
    }

    let pre_er_der = encode_cms_content_info(&sd)?;
    let mut data_objects: Vec<&[u8]> = vec![pre_er_der.as_slice()];
    if is_detached {
        if let Some(content) = detached_content {
            data_objects.push(content);
        }
    }

    let er_der = create_evidence_record(&data_objects, digest_alg, nonce, exchange_tsa)?;
    let er_any = Any::from_der(&er_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut values = SetOfVec::new();
    values
        .insert(er_any)
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let attr = Attribute {
        oid: ID_AA_ER_INTERNAL,
        values,
    };

    let mut signers: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let target = signers
        .last_mut()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();
    unsigned.push(attr);
    let mut new_set = SetOfVec::new();
    for a in unsigned {
        new_set
            .insert(a)
            .map_err(|_| CadesError::InvalidExistingSignature)?;
    }
    target.unsigned_attrs = Some(new_set);

    let mut new_signers = SetOfVec::new();
    for s in signers {
        new_signers
            .insert(s)
            .map_err(|_| CadesError::InvalidExistingSignature)?;
    }
    sd.signer_infos = SignerInfos(new_signers);
    encode_cms_content_info(&sd)
}

/// Embed a pre-built RFC 4998 ASN.1 `EvidenceRecord` inside a CAdES `SignedData`
/// signature as an `id-aa-er-external` (`1.2.840.113549.1.9.16.2.50`) unsigned attribute.
pub fn add_external_evidence_record(
    cades_der: &[u8],
    er_der: &[u8],
    target_signer_index: Option<usize>,
) -> Result<Vec<u8>, CadesError> {
    if cades_der.is_empty()
        || cades_der.len() > MAX_EVIDENCE_RECORD_BYTES
        || er_der.is_empty()
        || er_der.len() > MAX_EVIDENCE_RECORD_BYTES
    {
        return Err(CadesError::InputTooLarge);
    }
    let _ = parse_evidence_record(er_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let ci = ContentInfo::from_der(cades_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if ci.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut sd = ci
        .content
        .decode_as::<SignedData>()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut signers: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let idx = target_signer_index.unwrap_or_else(|| signers.len().saturating_sub(1));
    let target = signers
        .get_mut(idx)
        .ok_or(CadesError::InvalidExistingSignature)?;

    let er_any = Any::from_der(er_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut values = SetOfVec::new();
    values
        .insert(er_any)
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let attr = Attribute {
        oid: ID_AA_ER_EXTERNAL,
        values,
    };
    let mut unsigned: Vec<Attribute> = target
        .unsigned_attrs
        .as_ref()
        .map(|s| s.iter().cloned().collect())
        .unwrap_or_default();
    unsigned.push(attr);
    let mut new_set = SetOfVec::new();
    for a in unsigned {
        new_set
            .insert(a)
            .map_err(|_| CadesError::InvalidExistingSignature)?;
    }
    target.unsigned_attrs = Some(new_set);
    let mut new_signers = SetOfVec::new();
    for s in signers {
        new_signers
            .insert(s)
            .map_err(|_| CadesError::InvalidExistingSignature)?;
    }
    sd.signer_infos = SignerInfos(new_signers);
    encode_cms_content_info(&sd)
}

/// Perform in-place **RFC 4998 §5.2 Simple Archive Time-Stamp Renewal** on the last
/// embedded `id-aa-er-internal` or `id-aa-er-external` Evidence Record inside a CAdES container.
pub fn renew_embedded_evidence_record_timestamp<F, E>(
    cades_der: &[u8],
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let ci = ContentInfo::from_der(cades_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if ci.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut sd = ci
        .content
        .decode_as::<SignedData>()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let mut signers: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let mut renewed = false;
    for signer in signers.iter_mut().rev() {
        let Some(unsigned) = signer.unsigned_attrs.as_ref() else {
            continue;
        };
        let mut attrs: Vec<Attribute> = unsigned.iter().cloned().collect();
        if let Some(attr) = attrs
            .iter_mut()
            .rev()
            .find(|a| a.oid == ID_AA_ER_INTERNAL || a.oid == ID_AA_ER_EXTERNAL)
        {
            let mut vals: Vec<Any> = attr.values.iter().cloned().collect();
            let last_val = vals
                .last_mut()
                .ok_or(CadesError::InvalidExistingSignature)?;
            let er_der = last_val.to_der()?;
            let updated_er = renew_evidence_record_timestamp(&er_der, nonce, exchange_tsa)?;
            *last_val = Any::from_der(&updated_er)?;
            attr.values = SetOfVec::try_from(vals)?;
            signer.unsigned_attrs = Some(SetOfVec::try_from(attrs)?);
            renewed = true;
            break;
        }
    }
    if !renewed {
        return Err(CadesError::InvalidExistingSignature);
    }
    sd.signer_infos = SignerInfos(SetOfVec::try_from(signers)?);
    encode_cms_content_info(&sd)
}

/// Perform in-place **RFC 4998 §5.3 Hash-Tree Renewal** on the last embedded
/// `id-aa-er-internal` or `id-aa-er-external` Evidence Record inside a CAdES container.
pub fn renew_embedded_evidence_record_hash_tree<F, E>(
    cades_der: &[u8],
    detached_content: Option<&[u8]>,
    new_digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let ci = ContentInfo::from_der(cades_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if ci.content_type != SIGNED_DATA {
        return Err(CadesError::InvalidExistingSignature);
    }
    let mut sd = ci
        .content
        .decode_as::<SignedData>()
        .map_err(|_| CadesError::InvalidExistingSignature)?;
    let is_detached = sd.encap_content_info.econtent.is_none();
    let all_signers: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    let mut signers = all_signers.clone();
    let mut renewed = false;
    for signer_idx in (0..signers.len()).rev() {
        let Some(unsigned) = signers[signer_idx].unsigned_attrs.as_ref() else {
            continue;
        };
        let mut attrs: Vec<Attribute> = unsigned.iter().cloned().collect();
        let Some(attr_pos) = attrs
            .iter()
            .rposition(|a| a.oid == ID_AA_ER_INTERNAL || a.oid == ID_AA_ER_EXTERNAL)
        else {
            continue;
        };
        let attr_oid = attrs[attr_pos].oid;
        let pre_er_der = reconstruct_pre_er_cms(&sd, &all_signers, signer_idx, &attrs, attr_oid)?;
        let mut data_objects: Vec<&[u8]> = vec![pre_er_der.as_slice()];
        if is_detached {
            if let Some(content) = detached_content {
                data_objects.push(content);
            }
        }
        let mut vals: Vec<Any> = attrs[attr_pos].values.iter().cloned().collect();
        let last_val = vals
            .last_mut()
            .ok_or(CadesError::InvalidExistingSignature)?;
        let er_der = last_val.to_der()?;
        let updated_er = renew_evidence_record_hash_tree(
            &er_der,
            &data_objects,
            new_digest_alg,
            nonce,
            exchange_tsa,
        )?;
        *last_val = Any::from_der(&updated_er)?;
        attrs[attr_pos].values = SetOfVec::try_from(vals)?;
        signers[signer_idx].unsigned_attrs = Some(SetOfVec::try_from(attrs)?);
        renewed = true;
        break;
    }
    if !renewed {
        return Err(CadesError::InvalidExistingSignature);
    }
    sd.signer_infos = SignerInfos(SetOfVec::try_from(signers)?);
    encode_cms_content_info(&sd)
}

fn reconstruct_pre_er_cms(
    sd: &SignedData,
    all_signers: &[SignerInfo],
    signer_idx: usize,
    attrs: &[Attribute],
    er_oid: ObjectIdentifier,
) -> Result<Vec<u8>, CadesError> {
    let mut prev_sd = sd.clone();
    let mut prev_signers = all_signers.to_vec();
    let remaining: Vec<Attribute> = attrs
        .iter()
        .filter(|candidate| candidate.oid != er_oid)
        .cloned()
        .collect();
    if remaining.is_empty() {
        prev_signers[signer_idx].unsigned_attrs = None;
    } else {
        prev_signers[signer_idx].unsigned_attrs = Some(SetOfVec::try_from(remaining)?);
    }
    prev_sd.signer_infos = SignerInfos(SetOfVec::try_from(prev_signers)?);
    encode_cms_content_info(&prev_sd)
}

/// Extract and offline-verify all embedded `id-aa-er-internal` (`1.2.840.113549.1.9.16.2.49`)
/// and `id-aa-er-external` (`1.2.840.113549.1.9.16.2.50`) RFC 4998 ASN.1 Evidence Records
/// present in a CAdES `SignedData` container.
pub fn verify_embedded_evidence_records(
    cades_der: &[u8],
    detached_content: Option<&[u8]>,
) -> Result<Vec<EvidenceRecordCheck>, VerificationError> {
    if cades_der.is_empty() || cades_der.len() > MAX_EVIDENCE_RECORD_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let ci = ContentInfo::from_der(cades_der).map_err(|_| VerificationError::Invalid)?;
    if ci.content_type != SIGNED_DATA {
        return Err(VerificationError::Invalid);
    }
    let sd = ci
        .content
        .decode_as::<SignedData>()
        .map_err(|_| VerificationError::Invalid)?;
    let is_detached = sd.encap_content_info.econtent.is_none();

    let mut checks = Vec::new();
    let all_signers: Vec<SignerInfo> = sd.signer_infos.0.iter().cloned().collect();
    for (signer_idx, signer) in all_signers.iter().enumerate() {
        let Some(unsigned) = &signer.unsigned_attrs else {
            continue;
        };
        let attrs: Vec<Attribute> = unsigned.iter().cloned().collect();
        for attr in &attrs {
            if attr.oid != ID_AA_ER_INTERNAL && attr.oid != ID_AA_ER_EXTERNAL {
                continue;
            }
            // Reconstruct the CMS ContentInfo without this ER attribute, independent
            // of DER `SET OF` lexicographical attribute ordering (RFC 4998 §6 / ETSI TS 119 122-3).
            let pre_er_der =
                reconstruct_pre_er_cms(&sd, &all_signers, signer_idx, &attrs, attr.oid)
                    .map_err(|_| VerificationError::Invalid)?;

            let mut data_objects: Vec<&[u8]> = vec![pre_er_der.as_slice()];
            if is_detached {
                if let Some(content) = detached_content {
                    data_objects.push(content);
                }
            }

            for val in attr.values.iter() {
                let er_der = val.to_der().map_err(|_| VerificationError::Invalid)?;
                let check = verify_evidence_record(&er_der, &data_objects)?;
                checks.push(check);
            }
        }
    }
    Ok(checks)
}

/// Offline-verify an RFC 4998 ASN.1 `EvidenceRecord` against pre-computed data-object
/// digests (such as a XAdES ETSI TS 119 132-3 signature data group digest).
pub fn verify_evidence_record_digests(
    ers_der: &[u8],
    expected_digests: &[Vec<u8>],
) -> Result<EvidenceRecordCheck, VerificationError> {
    if expected_digests.is_empty() {
        return Err(VerificationError::Invalid);
    }
    verify_evidence_record_with_digest_fn(ers_der, |_| expected_digests.to_vec())
}

/// Offline-verify an RFC 4998 ASN.1 `EvidenceRecord` using a caller-supplied per-chain
/// digest function, supporting multi-chain RFC 4998 §5.3 hash-tree renewals that rotate
/// digest algorithms across chains.
pub fn verify_evidence_record_with_digest_fn<F>(
    ers_der: &[u8],
    compute_expected_digests: F,
) -> Result<EvidenceRecordCheck, VerificationError>
where
    F: Fn(DigestAlgorithm) -> Vec<Vec<u8>>,
{
    let parsed = parse_evidence_record(ers_der)?;
    if parsed.chains.is_empty() {
        return Err(VerificationError::Invalid);
    }

    let mut timestamps = Vec::new();
    let mut all_valid = true;
    let mut prior_chains_body = Vec::new();

    for (chain_idx, (chain_raw, ats_list)) in parsed.chains.iter().enumerate() {
        let mut prev_tst_der: Option<&[u8]> = None;

        for (ats_idx, ats) in ats_list.iter().enumerate() {
            let alg = ats
                .digest_alg
                .or_else(|| extract_tst_hash_algorithm(&ats.timestamp_der))
                .or_else(|| parsed.digest_algs.first().copied())
                .ok_or(VerificationError::Unsupported)?;

            let expected_imprint = if ats_idx == 0 {
                let expected_digests = compute_expected_digests(alg);
                if expected_digests.is_empty() {
                    return Err(VerificationError::Invalid);
                }
                let levels = ats
                    .reduced_hashtree
                    .as_deref()
                    .ok_or(VerificationError::Invalid)?;
                let first_level = levels.first().ok_or(VerificationError::Invalid)?;
                for d in &expected_digests {
                    if !first_level.contains(d) {
                        all_valid = false;
                    }
                }
                if chain_idx > 0 {
                    // RFC 4998 §5.3: renewed hash tree covers DER(ArchiveTimeStampSequence) of all prior chains.
                    let prev_seq_digest = alg.digest(&wrap_tlv(0x30, &prior_chains_body));
                    if !levels.iter().any(|lvl| lvl.contains(&prev_seq_digest)) {
                        all_valid = false;
                    }
                }
                compute_reduced_hash_tree_root(alg, levels).ok_or(VerificationError::Invalid)?
            } else {
                let prev = prev_tst_der.ok_or(VerificationError::Invalid)?;
                let prev_digest = alg.digest(prev);
                match ats.reduced_hashtree.as_deref() {
                    Some(levels) => {
                        let first_level = levels.first().ok_or(VerificationError::Invalid)?;
                        if !first_level.contains(&prev_digest) {
                            all_valid = false;
                        }
                        compute_reduced_hash_tree_root(alg, levels)
                            .ok_or(VerificationError::Invalid)?
                    }
                    None => prev_digest,
                }
            };

            let ts_check =
                verify_timestamp_token_digest(&ats.timestamp_der, alg, &expected_imprint);
            if ts_check.status != Integrity::Valid {
                all_valid = false;
            }
            timestamps.push(ts_check);
            prev_tst_der = Some(ats.timestamp_der.as_slice());
        }
        prior_chains_body.extend_from_slice(chain_raw);
    }

    Ok(EvidenceRecordCheck {
        status: if all_valid && !timestamps.is_empty() {
            Integrity::Valid
        } else {
            Integrity::Invalid
        },
        chain_count: parsed.chains.len(),
        timestamps,
    })
}

fn encode_cms_content_info(sd: &SignedData) -> Result<Vec<u8>, CadesError> {
    let sd_der = sd.to_der()?;
    let ci = ContentInfo {
        content_type: SIGNED_DATA,
        content: Any::from_der(&sd_der)?,
    };
    Ok(ci.to_der()?)
}

/// Perform **RFC 4998 §5.2 Simple Archive Time-Stamp Renewal** on an existing DER
/// `EvidenceRecord`, appending a new `ArchiveTimeStamp` to the latest chain covering
/// the DER encoding of the previous `ArchiveTimeStamp`'s `timeStamp`.
pub fn renew_evidence_record_timestamp<F, E>(
    ers_der: &[u8],
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    let parsed =
        parse_evidence_record(ers_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    let last_chain = parsed
        .chains
        .last()
        .ok_or(CadesError::InvalidExistingSignature)?;
    if last_chain.1.len() >= MAX_ATS_PER_CHAIN {
        return Err(CadesError::InputTooLarge);
    }
    let prev_ats = last_chain
        .1
        .last()
        .ok_or(CadesError::InvalidExistingSignature)?;
    let chain_alg = prev_ats
        .digest_alg
        .or_else(|| extract_tst_hash_algorithm(&prev_ats.timestamp_der))
        .ok_or(CadesError::InvalidExistingSignature)?;

    let prev_tst_digest = chain_alg.digest(&prev_ats.timestamp_der);
    let tsq = build_timestamp_request_digest(chain_alg, &prev_tst_digest, nonce)?;
    let tsr = exchange_tsa(&tsq).map_err(|_| CadesError::InvalidExistingSignature)?;
    let new_tst_der =
        extract_verified_timestamp_token_digest(&tsr, chain_alg, &prev_tst_digest, nonce)?;

    let new_ats_der = encode_archive_timestamp(Some(chain_alg), None, &new_tst_der)?;

    // Rebuild the last chain with the appended ArchiveTimeStamp, preserving earlier chains verbatim.
    let mut seq_body = Vec::new();
    for (chain_raw, _) in &parsed.chains[..parsed.chains.len() - 1] {
        seq_body.extend_from_slice(chain_raw);
    }
    let last_chain_inner = Any::from_der(&last_chain.0)
        .map_err(|_| CadesError::InvalidExistingSignature)?
        .value()
        .to_vec();
    let mut updated_last_chain_body = last_chain_inner;
    updated_last_chain_body.extend_from_slice(&new_ats_der);
    seq_body.extend_from_slice(&wrap_tlv(0x30, &updated_last_chain_body));

    let seq_der = wrap_tlv(0x30, &seq_body);
    encode_evidence_record(&parsed.digest_algs, &seq_der)
}

/// Perform **RFC 4998 §5.3 Hash-Tree Renewal** on an existing DER `EvidenceRecord`,
/// starting a new `ArchiveTimeStampChain` under `new_digest_alg` whose first
/// `ArchiveTimeStamp` covers both all prior `ArchiveTimeStampSequence` chains and all
/// `data_objects`.
pub fn renew_evidence_record_hash_tree<F, E>(
    ers_der: &[u8],
    data_objects: &[&[u8]],
    new_digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    if data_objects.is_empty() || data_objects.len() > MAX_DATA_OBJECTS {
        return Err(CadesError::InvalidPolicy);
    }
    let mut leaf_hashes: Vec<Vec<u8>> = data_objects
        .iter()
        .map(|bytes| new_digest_alg.digest(bytes))
        .collect();
    leaf_hashes.sort();
    leaf_hashes.dedup();
    renew_evidence_record_hash_tree_from_digests(
        ers_der,
        &leaf_hashes,
        new_digest_alg,
        nonce,
        exchange_tsa,
    )
}

/// Variant of [`renew_evidence_record_hash_tree`] accepting precomputed leaf digests
/// (such as ETSI TS 119 182-3 / TS 119 122-3 / ASiC signature data group digests).
pub fn renew_evidence_record_hash_tree_from_digests<F, E>(
    ers_der: &[u8],
    leaf_digests: &[Vec<u8>],
    new_digest_alg: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, CadesError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, E>,
{
    if leaf_digests.is_empty() || leaf_digests.len() > MAX_DATA_OBJECTS {
        return Err(CadesError::InvalidPolicy);
    }
    let expected_len = new_digest_alg.digest_len();
    if leaf_digests.iter().any(|d| d.len() != expected_len) {
        return Err(CadesError::InvalidPolicy);
    }
    let parsed =
        parse_evidence_record(ers_der).map_err(|_| CadesError::InvalidExistingSignature)?;
    if parsed.chains.len() >= MAX_CHAINS {
        return Err(CadesError::InputTooLarge);
    }

    let mut prev_seq_body = Vec::new();
    for (chain_raw, _) in &parsed.chains {
        prev_seq_body.extend_from_slice(chain_raw);
    }
    let prev_seq_der = wrap_tlv(0x30, &prev_seq_body);
    let prev_seq_hash = new_digest_alg.digest(&prev_seq_der);

    let mut leaf_hashes = leaf_digests.to_vec();
    leaf_hashes.sort();
    leaf_hashes.dedup();

    let tree = vec![leaf_hashes, vec![prev_seq_hash]];
    let root =
        compute_reduced_hash_tree_root(new_digest_alg, &tree).ok_or(CadesError::InvalidPolicy)?;
    let tsq = build_timestamp_request_digest(new_digest_alg, &root, nonce)?;
    let tsr = exchange_tsa(&tsq).map_err(|_| CadesError::InvalidExistingSignature)?;
    let new_tst_der = extract_verified_timestamp_token_digest(&tsr, new_digest_alg, &root, nonce)?;

    let new_ats_der = encode_archive_timestamp(Some(new_digest_alg), Some(&tree), &new_tst_der)?;
    let new_chain_der = wrap_tlv(0x30, &new_ats_der);

    let mut all_algs = parsed.digest_algs;
    if !all_algs.contains(&new_digest_alg) {
        all_algs.push(new_digest_alg);
    }
    let mut new_seq_body = prev_seq_body;
    new_seq_body.extend_from_slice(&new_chain_der);
    let seq_der = wrap_tlv(0x30, &new_seq_body);
    encode_evidence_record(&all_algs, &seq_der)
}

/// Offline-verify a DER-encoded **RFC 4998** `EvidenceRecord` against `data_objects`.
///
/// Verifies every `ArchiveTimeStampChain`, Merkle reduced hash tree, data-object hash
/// inclusion, simple timestamp renewal chaining, hash-tree renewal chaining, and embedded
/// RFC 3161 `TimeStampToken` cryptographic integrity. Does not check TSA trust anchors
/// or revocation (compose with `firmica-validation` for ETSI EN 319 102-1 POE trust).
pub fn verify_evidence_record(
    ers_der: &[u8],
    data_objects: &[&[u8]],
) -> Result<EvidenceRecordCheck, VerificationError> {
    if data_objects.is_empty() || data_objects.len() > MAX_DATA_OBJECTS {
        return Err(VerificationError::Invalid);
    }
    let parsed = parse_evidence_record(ers_der)?;
    let mut timestamps = Vec::new();
    let mut overall = Integrity::Valid;
    let mut prior_chains_body = Vec::new();

    for (chain_idx, (chain_raw, ats_list)) in parsed.chains.iter().enumerate() {
        let mut chain_alg: Option<DigestAlgorithm> = None;

        for (ats_idx, ats) in ats_list.iter().enumerate() {
            let alg = match ats
                .digest_alg
                .or(chain_alg)
                .or_else(|| extract_tst_hash_algorithm(&ats.timestamp_der))
            {
                Some(a) => a,
                None => {
                    overall = Integrity::Unsupported;
                    timestamps.push(TimestampCheck::from(Integrity::Unsupported));
                    continue;
                }
            };
            if let Some(prev_alg) = chain_alg {
                if prev_alg != alg {
                    overall = Integrity::Invalid;
                    timestamps.push(TimestampCheck::from(Integrity::Invalid));
                    continue;
                }
            } else {
                chain_alg = Some(alg);
            }

            let expected_root = if ats_idx == 0 {
                // First ATS in a chain: must cover all data_objects (and, for chain_idx > 0,
                // the DER encoding of the prior ArchiveTimeStampSequence).
                let mut required_hashes: Vec<Vec<u8>> =
                    data_objects.iter().map(|d| alg.digest(d)).collect();
                let prev_seq_hash = if chain_idx > 0 {
                    Some(alg.digest(&wrap_tlv(0x30, &prior_chains_body)))
                } else {
                    None
                };

                if let Some(tree) = &ats.reduced_hashtree {
                    let level0 = &tree[0];
                    let data_ok = required_hashes.iter().all(|h| level0.contains(h));
                    let chain_ok = prev_seq_hash
                        .as_ref()
                        .is_none_or(|ph| tree.iter().any(|lvl| lvl.contains(ph)));
                    if !data_ok || !chain_ok {
                        overall = Integrity::Invalid;
                        timestamps.push(TimestampCheck::from(Integrity::Invalid));
                        continue;
                    }
                    match compute_reduced_hash_tree_root(alg, tree) {
                        Some(r) => r,
                        None => {
                            overall = Integrity::Invalid;
                            timestamps.push(TimestampCheck::from(Integrity::Invalid));
                            continue;
                        }
                    }
                } else if chain_idx == 0 && required_hashes.len() == 1 {
                    required_hashes.remove(0)
                } else {
                    overall = Integrity::Invalid;
                    timestamps.push(TimestampCheck::from(Integrity::Invalid));
                    continue;
                }
            } else {
                // Simple timestamp renewal (RFC 4998 §5.2): must cover DER(prev_ats.timestamp).
                let prev_tst_hash = alg.digest(&ats_list[ats_idx - 1].timestamp_der);
                if let Some(tree) = &ats.reduced_hashtree {
                    if !tree[0].contains(&prev_tst_hash) {
                        overall = Integrity::Invalid;
                        timestamps.push(TimestampCheck::from(Integrity::Invalid));
                        continue;
                    }
                    match compute_reduced_hash_tree_root(alg, tree) {
                        Some(r) => r,
                        None => {
                            overall = Integrity::Invalid;
                            timestamps.push(TimestampCheck::from(Integrity::Invalid));
                            continue;
                        }
                    }
                } else {
                    prev_tst_hash
                }
            };

            let ts_check = verify_timestamp_token_digest(&ats.timestamp_der, alg, &expected_root);
            if ts_check.status != Integrity::Valid {
                overall = ts_check.status;
            }
            timestamps.push(ts_check);
        }

        prior_chains_body.extend_from_slice(chain_raw);
    }

    Ok(EvidenceRecordCheck {
        status: overall,
        chain_count: parsed.chains.len(),
        timestamps,
    })
}

fn parse_evidence_record(ers_der: &[u8]) -> Result<ParsedEvidenceRecord, VerificationError> {
    if ers_der.is_empty() || ers_der.len() > MAX_EVIDENCE_RECORD_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let outer = Any::from_der(ers_der).map_err(|_| VerificationError::Invalid)?;
    if outer.tag() != Tag::Sequence {
        return Err(VerificationError::Invalid);
    }
    let mut reader = SliceReader::new(outer.value()).map_err(|_| VerificationError::Invalid)?;

    // version INTEGER { v1(1) }
    let version = u8::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    if version != 1 {
        return Err(VerificationError::Unsupported);
    }

    // digestAlgorithms SEQUENCE OF AlgorithmIdentifier
    let algs_any = Any::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    if algs_any.tag() != Tag::Sequence {
        return Err(VerificationError::Invalid);
    }
    let mut algs_reader =
        SliceReader::new(algs_any.value()).map_err(|_| VerificationError::Invalid)?;
    let mut digest_algs = Vec::new();
    while !algs_reader.is_finished() {
        let alg_id = AlgorithmIdentifierOwned::decode(&mut algs_reader)
            .map_err(|_| VerificationError::Invalid)?;
        let alg = digest_algorithm(alg_id.oid).ok_or(VerificationError::Unsupported)?;
        if !digest_algs.contains(&alg) {
            digest_algs.push(alg);
        }
    }
    if digest_algs.is_empty() {
        return Err(VerificationError::Invalid);
    }

    // Optional [0] IMPLICIT cryptoInfos, optional [1] IMPLICIT encryptionInfo, then archiveTimeStampSequence
    let mut next = Any::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    if next.tag()
        == (Tag::ContextSpecific {
            number: TagNumber::N0,
            constructed: true,
        })
    {
        next = Any::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    }
    if next.tag()
        == (Tag::ContextSpecific {
            number: TagNumber::N1,
            constructed: true,
        })
    {
        // Encrypted evidence records are not supported offline.
        return Err(VerificationError::Unsupported);
    }
    if next.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(VerificationError::Invalid);
    }

    let mut seq_reader = SliceReader::new(next.value()).map_err(|_| VerificationError::Invalid)?;
    let mut chains = Vec::new();
    while !seq_reader.is_finished() {
        if chains.len() >= MAX_CHAINS {
            return Err(VerificationError::Unsupported);
        }
        let chain_any = Any::decode(&mut seq_reader).map_err(|_| VerificationError::Invalid)?;
        if chain_any.tag() != Tag::Sequence {
            return Err(VerificationError::Invalid);
        }
        let chain_raw = chain_any.to_der().map_err(|_| VerificationError::Invalid)?;
        let mut chain_reader =
            SliceReader::new(chain_any.value()).map_err(|_| VerificationError::Invalid)?;
        let mut ats_list = Vec::new();
        while !chain_reader.is_finished() {
            if ats_list.len() >= MAX_ATS_PER_CHAIN {
                return Err(VerificationError::Unsupported);
            }
            let ats_any = Any::decode(&mut chain_reader).map_err(|_| VerificationError::Invalid)?;
            if ats_any.tag() != Tag::Sequence {
                return Err(VerificationError::Invalid);
            }
            ats_list.push(parse_archive_timestamp(ats_any.value())?);
        }
        if ats_list.is_empty() {
            return Err(VerificationError::Invalid);
        }
        chains.push((chain_raw, ats_list));
    }
    if chains.is_empty() {
        return Err(VerificationError::Invalid);
    }

    Ok(ParsedEvidenceRecord {
        digest_algs,
        chains,
    })
}

fn parse_archive_timestamp(body: &[u8]) -> Result<ParsedArchiveTimeStamp, VerificationError> {
    let mut reader = SliceReader::new(body).map_err(|_| VerificationError::Invalid)?;
    let mut digest_alg = None;
    let mut reduced_hashtree = None;

    let mut next = Any::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    // [0] IMPLICIT AlgorithmIdentifier OPTIONAL
    if next.tag()
        == (Tag::ContextSpecific {
            number: TagNumber::N0,
            constructed: true,
        })
    {
        let alg_seq = wrap_tlv(0x30, next.value());
        let alg_id =
            AlgorithmIdentifierOwned::from_der(&alg_seq).map_err(|_| VerificationError::Invalid)?;
        digest_alg = Some(digest_algorithm(alg_id.oid).ok_or(VerificationError::Unsupported)?);
        next = Any::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    }
    // [1] IMPLICIT Attributes OPTIONAL
    if next.tag()
        == (Tag::ContextSpecific {
            number: TagNumber::N1,
            constructed: true,
        })
    {
        next = Any::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    }
    // [2] IMPLICIT SEQUENCE OF PartialHashtree OPTIONAL
    if next.tag()
        == (Tag::ContextSpecific {
            number: TagNumber::N2,
            constructed: true,
        })
    {
        let mut tree_reader =
            SliceReader::new(next.value()).map_err(|_| VerificationError::Invalid)?;
        let mut levels = Vec::new();
        while !tree_reader.is_finished() {
            if levels.len() >= MAX_HASHTREE_LEVELS {
                return Err(VerificationError::Unsupported);
            }
            let partial = Any::decode(&mut tree_reader).map_err(|_| VerificationError::Invalid)?;
            if partial.tag() != Tag::Sequence {
                return Err(VerificationError::Invalid);
            }
            let mut p_reader =
                SliceReader::new(partial.value()).map_err(|_| VerificationError::Invalid)?;
            let mut hashes = Vec::new();
            while !p_reader.is_finished() {
                if hashes.len() >= MAX_HASHTREE_NODES_PER_LEVEL {
                    return Err(VerificationError::Unsupported);
                }
                let oct =
                    OctetString::decode(&mut p_reader).map_err(|_| VerificationError::Invalid)?;
                hashes.push(oct.as_bytes().to_vec());
            }
            if hashes.is_empty() {
                return Err(VerificationError::Invalid);
            }
            levels.push(hashes);
        }
        if levels.is_empty() {
            return Err(VerificationError::Invalid);
        }
        reduced_hashtree = Some(levels);
        next = Any::decode(&mut reader).map_err(|_| VerificationError::Invalid)?;
    }

    if next.tag() != Tag::Sequence || !reader.is_finished() {
        return Err(VerificationError::Invalid);
    }
    let timestamp_der = next.to_der().map_err(|_| VerificationError::Invalid)?;
    if timestamp_der.len() > MAX_TIMESTAMP_TOKEN_BYTES {
        return Err(VerificationError::Unsupported);
    }

    Ok(ParsedArchiveTimeStamp {
        digest_alg,
        reduced_hashtree,
        timestamp_der,
    })
}

fn encode_evidence_record(algs: &[DigestAlgorithm], seq_der: &[u8]) -> Result<Vec<u8>, CadesError> {
    let mut algs_body = Vec::new();
    for &alg in algs {
        algs_body.extend_from_slice(&encode_digest_alg_id(alg)?);
    }
    let mut body = Vec::new();
    body.extend_from_slice(&[0x02, 0x01, 0x01]); // version = 1
    body.extend_from_slice(&wrap_tlv(0x30, &algs_body));
    body.extend_from_slice(seq_der);
    Ok(wrap_tlv(0x30, &body))
}

fn encode_archive_timestamp(
    digest_alg: Option<DigestAlgorithm>,
    reduced_hashtree: Option<&[Vec<Vec<u8>>]>,
    timestamp_der: &[u8],
) -> Result<Vec<u8>, CadesError> {
    let mut body = Vec::new();
    if let Some(alg) = digest_alg {
        // [0] IMPLICIT AlgorithmIdentifier
        let oid = digest_oid(alg).to_der()?;
        body.extend_from_slice(&wrap_tlv(0xA0, &oid));
    }
    if let Some(levels) = reduced_hashtree {
        // [2] IMPLICIT SEQUENCE OF PartialHashtree
        let mut tree_body = Vec::new();
        for level in levels {
            let mut partial_body = Vec::new();
            for h in level {
                partial_body.extend_from_slice(&OctetString::new(h.as_slice())?.to_der()?);
            }
            tree_body.extend_from_slice(&wrap_tlv(0x30, &partial_body));
        }
        body.extend_from_slice(&wrap_tlv(0xA2, &tree_body));
    }
    body.extend_from_slice(timestamp_der);
    Ok(wrap_tlv(0x30, &body))
}

fn encode_digest_alg_id(alg: DigestAlgorithm) -> Result<Vec<u8>, CadesError> {
    Ok(AlgorithmIdentifierOwned {
        oid: digest_oid(alg),
        parameters: None,
    }
    .to_der()?)
}

fn digest_oid(alg: DigestAlgorithm) -> ObjectIdentifier {
    crate::digest_to_oid(alg)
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
