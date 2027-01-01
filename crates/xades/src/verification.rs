use crate::{
    canonical::{self, parse_c14n_node, BoundedSelector, C14nSpec, XPathFilterOp},
    encoding::XadesExternalDocument,
    legacy::{inspect_legacy_xades, LegacyXadesInfo},
    ltv::{XadesValidationData, XADES141},
    preflight::countersign_parent,
    BASE64, DS, DS_MANIFEST_TYPE, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512, EDDSA_ED25519,
    ENVELOPED, MAX_SIGNATURE_BYTES, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RSA_SHA256,
    RSA_SHA384, RSA_SHA512, XADES, XADES_COUNTERSIGNED_TYPE, XADES_TYPE, XPATH_10, XPATH_FILTER2,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use der::{Decode, Sequence};
use firmica_signing::{
    format::{
        SignatureProductionPlace, MAX_CLAIMED_ROLES, MAX_CLAIMED_ROLE_BYTES, MAX_POLICY_TEXT_BYTES,
    },
    verification::{check_ecdsa_with_digest, check_signature, Integrity, SignatureCheck},
    DigestAlgorithm, SignatureAlgorithm,
};
use roxmltree::{Document, Node};
use std::collections::BTreeMap;
use x509_cert::{
    ext::pkix::name::{GeneralName, GeneralNames},
    serial_number::SerialNumber,
    Certificate,
};

const MAX_XML_SIGNATURES: usize = 32;
const MAX_REFERENCES: usize = 64;
const PSS_NS: &str = "http://www.w3.org/2007/05/xmldsig-more#";
const RSA_PSS_GENERIC: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-pss";
const MGF1_GENERIC: &str = "http://www.w3.org/2007/05/xmldsig-more#MGF1";

/// Raw RFC 3161 `TimeStampToken` extracted from a XAdES timestamp element
/// together with the canonicalized target bytes covered by `TSTInfo.messageImprint`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedTimestamp {
    /// DER-encoded RFC 3161 `TimeStampToken` from `<xades:EncapsulatedTimeStamp>`.
    pub token_der: Vec<u8>,
    /// Canonicalized bytes covered by `TSTInfo.messageImprint`.
    pub target_bytes: Vec<u8>,
}

/// Extended ETSI EN 319 132-1 / TS 101 903 metadata extracted from one `<ds:Signature>`.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct XadesSignatureDetails {
    /// Signature `Id` attribute, when present.
    pub signature_id: Option<String>,
    /// `<xades:CommitmentTypeIndication>` identifier values.
    pub commitment_type_ids: Vec<String>,
    /// `<xades:StreetAddress>` from `<xades:SignatureProductionPlaceV2>`.
    pub street_address: Option<String>,
    /// Count of `<xades:CertifiedRole>` / `<xades:CertifiedRoleV2>` entries.
    pub certified_roles_count: usize,
    /// Count of `<xades:SignedAssertion>` entries.
    pub signed_assertions_count: usize,
    /// Extracted `<xades:DataObjectFormat>` MIME types.
    pub data_object_mime_types: Vec<String>,
    /// True when `<xades:SignaturePolicyImplied/>` is present.
    pub policy_implied: bool,
    /// Explicit text from `<xades:SPUserNotice><xades:ExplicitText>`.
    pub policy_user_notice_text: Option<String>,
    /// `<xades141:SPDocSpecification><xades:Identifier>` value.
    pub policy_doc_spec: Option<String>,
    /// Present when `<xades141:SignaturePolicyStore>` is embedded: `Some(true)` if the embedded
    /// policy document hashes to `<xades:SigPolicyHash>` (or uses `<xades141:SigPolDocLocalURI>`),
    /// `Some(false)` if the embedded document hash mismatches.
    pub policy_store_hash_valid: Option<bool>,
    /// All `<xades:SignatureTimeStamp>` tokens (not just the first).
    pub signature_timestamps: Vec<ExtractedTimestamp>,
    /// All `<xades:AllDataObjectsTimeStamp>` and `<xades:IndividualDataObjectsTimeStamp>` tokens.
    pub content_timestamps: Vec<ExtractedTimestamp>,
    /// Legacy ETSI TS 101 903 (`-C`, `-X`, `-XL`, v1.3.2 `-A`) metadata.
    pub legacy: LegacyXadesInfo,
}

/// Failure to read an XML signature document.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum VerificationError {
    /// Malformed UTF-8 XML or an ambiguous ID.
    #[error("invalid XML signature document")]
    Invalid,
    /// Size, structure or signature profile is outside the supported bounds.
    #[error("unsupported XML signature document")]
    Unsupported,
}

/// Check a single XAdES signature using Firmica's local-reference profile.
pub fn verify(bytes: &[u8]) -> Result<Option<SignatureCheck>, VerificationError> {
    let checks = verify_all(bytes)?;
    match checks.len() {
        0 => Ok(None),
        1 => Ok(checks.into_iter().next()),
        _ => Err(VerificationError::Unsupported),
    }
}

/// Check all XAdES signatures (1..=32) in an XML document.
pub fn verify_all(bytes: &[u8]) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_all_with_timestamps(bytes)
        .map(|items| items.into_iter().map(|(check, _)| check).collect())
}

/// Check all XAdES signatures (1..=32) against caller-supplied external detached documents
/// (supporting externally detached URI references and `<ds:Manifest>` references).
pub fn verify_detached(
    bytes: &[u8],
    external_documents: &[XadesExternalDocument<'_>],
) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_all_inner(bytes, external_documents)
        .map(|items| items.into_iter().map(|(check, _)| check).collect())
}

/// Check all XAdES signatures (1..=32) against caller-supplied external detached documents
/// and also extract the first `<xades:SignatureTimeStamp>` per signature.
pub fn verify_detached_with_timestamps(
    bytes: &[u8],
    external_documents: &[XadesExternalDocument<'_>],
) -> Result<Vec<(SignatureCheck, Option<ExtractedTimestamp>)>, VerificationError> {
    verify_all_inner(bytes, external_documents)
}

/// Check all XAdES signatures (1..=32) and also extract the first `<xades:SignatureTimeStamp>`
/// per signature alongside its canonicalized `<ds:SignatureValue>` target bytes.
pub fn verify_all_with_timestamps(
    bytes: &[u8],
) -> Result<Vec<(SignatureCheck, Option<ExtractedTimestamp>)>, VerificationError> {
    verify_all_inner(bytes, &[])
}

/// Extract extended ETSI EN 319 132-1 / TS 101 903 details (including all signature/content
/// timestamps, commitments, policy store validation, and legacy attributes) for every signature.
pub fn extract_signature_details(
    bytes: &[u8],
    external_documents: &[XadesExternalDocument<'_>],
) -> Result<Vec<XadesSignatureDetails>, VerificationError> {
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let xml = std::str::from_utf8(bytes).map_err(|_| VerificationError::Invalid)?;
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| VerificationError::Invalid)?;
    let mut ids = BTreeMap::new();
    let mut signatures = Vec::new();
    let mut sig_values = Vec::new();
    let mut top_level_ranges = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        for attr in node.attributes() {
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(VerificationError::Invalid);
            }
        }
        if node.has_tag_name((DS, "Signature")) {
            signatures.push(node);
            if !node
                .ancestors()
                .skip(1)
                .any(|a| a.has_tag_name((DS, "Signature")))
            {
                top_level_ranges.push(node.range());
            }
        } else if node.has_tag_name((DS, "SignatureValue")) {
            sig_values.push(node.id());
        }
    }
    top_level_ranges.sort_by_key(|r| r.start);
    let parsed_xml = canonical::ParsedXml::parse(xml).ok();

    let mut out = Vec::with_capacity(signatures.len());
    let mut dummy_ltv = XadesValidationData::default();
    for sig in signatures {
        let mut details = XadesSignatureDetails {
            signature_id: sig
                .attribute("Id")
                .or_else(|| sig.attribute("ID"))
                .or_else(|| sig.attribute("id"))
                .map(str::to_owned),
            ..Default::default()
        };
        let qualifying = sig
            .children()
            .filter(|n| n.has_tag_name((DS, "Object")))
            .find_map(|obj| {
                obj.children()
                    .find(|n| n.has_tag_name((XADES, "QualifyingProperties")))
            });
        if let Some(qp) = qualifying {
            if let Ok(sp) = child(qp, XADES, "SignedProperties") {
                if let Ok(ssp) = child(sp, XADES, "SignedSignatureProperties") {
                    if let Ok(place) = child(ssp, XADES, "SignatureProductionPlaceV2") {
                        details.street_address = child(place, XADES, "StreetAddress")
                            .ok()
                            .and_then(|n| clean_text(n, SignatureProductionPlace::MAX_FIELD_CHARS));
                    }
                    for role_box_name in ["SignerRole", "SignerRoleV2"] {
                        if let Ok(sr) = child(ssp, XADES, role_box_name) {
                            details.certified_roles_count += sr
                                .descendants()
                                .filter(|n| {
                                    n.has_tag_name((XADES, "CertifiedRole"))
                                        || n.has_tag_name((XADES, "CertifiedRoleV2"))
                                })
                                .count();
                            details.signed_assertions_count += sr
                                .descendants()
                                .filter(|n| n.has_tag_name((XADES, "SignedAssertion")))
                                .count();
                        }
                    }
                    if let Ok(pol_id) = child(ssp, XADES, "SignaturePolicyIdentifier") {
                        if pol_id
                            .children()
                            .any(|n| n.has_tag_name((XADES, "SignaturePolicyImplied")))
                        {
                            details.policy_implied = true;
                        } else if let Ok(spid) = child(pol_id, XADES, "SignaturePolicyId") {
                            extract_policy_qualifiers_xml(spid, &mut details);
                            if let Some(store_valid) = verify_xades_policy_store(qp, spid) {
                                details.policy_store_hash_valid = Some(store_valid);
                            }
                        }
                    }
                }
                if let Ok(sdop) = child(sp, XADES, "SignedDataObjectProperties") {
                    for dof in sdop
                        .children()
                        .filter(|n| n.has_tag_name((XADES, "DataObjectFormat")))
                    {
                        if let Ok(mt) = child(dof, XADES, "MimeType") {
                            if let Some(t) = clean_text(mt, 128) {
                                details.data_object_mime_types.push(t);
                            }
                        }
                    }
                    for cti in sdop
                        .children()
                        .filter(|n| n.has_tag_name((XADES, "CommitmentTypeIndication")))
                    {
                        if let Ok(ct_id) = child(cti, XADES, "CommitmentTypeId") {
                            if let Ok(ident) = child(ct_id, XADES, "Identifier") {
                                if let Some(t) = clean_text(ident, MAX_POLICY_TEXT_BYTES) {
                                    details.commitment_type_ids.push(t);
                                }
                            }
                        }
                    }
                    // Extract AllDataObjectsTimeStamp and IndividualDataObjectsTimeStamp
                    extract_content_timestamps(
                        xml,
                        parsed_xml.as_ref(),
                        sig,
                        sdop,
                        &ids,
                        &top_level_ranges,
                        external_documents,
                        &mut details.content_timestamps,
                    );
                }
            }
            if let Ok(sig_val_node) = child(sig, DS, "SignatureValue") {
                details.signature_timestamps = extract_all_signature_timestamps(
                    xml,
                    parsed_xml.as_ref(),
                    qp,
                    sig_val_node,
                    &sig_values,
                );
            }
        }
        details.legacy = inspect_legacy_xades(xml, &doc, parsed_xml.as_ref(), sig, &mut dummy_ltv);
        out.push(details);
    }
    Ok(out)
}

fn verify_all_inner(
    bytes: &[u8],
    external_documents: &[XadesExternalDocument<'_>],
) -> Result<Vec<(SignatureCheck, Option<ExtractedTimestamp>)>, VerificationError> {
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(VerificationError::Unsupported);
    }
    let xml = std::str::from_utf8(bytes).map_err(|_| VerificationError::Invalid)?;
    let doc = Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 100_000,
            ..Default::default()
        },
    )
    .map_err(|_| VerificationError::Invalid)?;
    let mut ids = BTreeMap::new();
    let mut signatures = Vec::new();
    let mut signed_infos = Vec::new();
    let mut signed_props = Vec::new();
    let mut sig_values = Vec::new();
    let mut key_infos = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        if node.ancestors().take(130).count() > 129 {
            return Err(VerificationError::Unsupported);
        }
        for attr in node.attributes() {
            if attr.namespace() == Some("http://www.w3.org/XML/1998/namespace")
                && attr.name() == "base"
            {
                return Err(VerificationError::Unsupported);
            }
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(VerificationError::Invalid);
            }
        }
        if node.has_tag_name((DS, "Signature")) {
            signatures.push(node);
        } else if node.has_tag_name((DS, "SignedInfo")) {
            signed_infos.push(node.id());
        } else if node.has_tag_name((XADES, "SignedProperties")) {
            signed_props.push(node.id());
        } else if node.has_tag_name((DS, "SignatureValue")) {
            sig_values.push(node.id());
        } else if node.has_tag_name((DS, "KeyInfo")) {
            key_infos.push(node.id());
        }
    }
    if signatures.is_empty() {
        return Ok(Vec::new());
    }
    if signatures.len() > MAX_XML_SIGNATURES {
        return Err(VerificationError::Unsupported);
    }
    let mut top_level_ranges: Vec<std::ops::Range<usize>> = Vec::new();
    for &sig in &signatures {
        let has_ancestor_sig = sig
            .ancestors()
            .skip(1)
            .any(|n| n.has_tag_name((DS, "Signature")));
        if has_ancestor_sig {
            let mut depth = 0usize;
            let mut cur = sig;
            while let Some(parent) = countersign_parent(cur) {
                depth += 1;
                if depth > 8 {
                    return Err(VerificationError::Unsupported);
                }
                cur = parent;
            }
            if depth == 0
                || cur
                    .ancestors()
                    .skip(1)
                    .any(|n| n.has_tag_name((DS, "Signature")))
            {
                return Err(VerificationError::Unsupported);
            }
        } else {
            top_level_ranges.push(sig.range());
        }
    }
    top_level_ranges.sort_by_key(|range| range.start);
    for pair in top_level_ranges.windows(2) {
        if pair[0].end > pair[1].start {
            return Err(VerificationError::Unsupported);
        }
    }
    let parsed_xml = canonical::ParsedXml::parse(xml).ok();
    let mut results = Vec::with_capacity(signatures.len());
    for signature in signatures {
        let parent_sig = countersign_parent(signature);
        let checked = check(
            xml,
            parsed_xml.as_ref(),
            signature,
            parent_sig,
            &ids,
            &top_level_ranges,
            &signed_infos,
            &signed_props,
            &sig_values,
            &key_infos,
            external_documents,
        )
        .unwrap_or_else(|status| {
            let mut failed = SignatureCheck::from(status);
            failed.is_countersignature = parent_sig.is_some();
            (failed, None)
        });
        results.push(checked);
    }
    Ok(results)
}

fn strip_ranges(xml: &str, sorted_ranges: &[std::ops::Range<usize>]) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut cursor = 0;
    for range in sorted_ranges {
        out.push_str(&xml[cursor..range.start]);
        cursor = range.end;
    }
    out.push_str(&xml[cursor..]);
    out
}

#[allow(clippy::too_many_arguments)]
fn check<'a, 'i>(
    xml: &str,
    parsed_xml: Option<&canonical::ParsedXml<'_>>,
    signature: Node<'a, 'i>,
    parent_sig: Option<Node<'a, 'i>>,
    ids: &BTreeMap<&str, Node<'a, 'i>>,
    top_level_sig_ranges: &[std::ops::Range<usize>],
    signed_infos: &[roxmltree::NodeId],
    signed_props: &[roxmltree::NodeId],
    sig_values: &[roxmltree::NodeId],
    key_infos: &[roxmltree::NodeId],
    external_documents: &[XadesExternalDocument<'_>],
) -> Result<(SignatureCheck, Option<ExtractedTimestamp>), Integrity> {
    let info = child(signature, DS, "SignedInfo")?;
    let c14n = child(info, DS, "CanonicalizationMethod")?;
    let signed_info_c14n = parse_c14n_node(c14n).ok_or(Integrity::Unsupported)?;

    enum VerifierAlgorithm {
        Standard(SignatureAlgorithm),
        RsaPkcs1(DigestAlgorithm),
        RsaPss {
            hash: DigestAlgorithm,
            mgf1: DigestAlgorithm,
            salt_len: usize,
        },
        Ecdsa(DigestAlgorithm),
        Dsa(DigestAlgorithm),
    }
    let method = child(info, DS, "SignatureMethod")?;
    let algorithm = match method.attribute("Algorithm") {
        Some(RSA_PSS_GENERIC) => {
            let (hash, mgf1, salt_len) = parse_rfc9231_rsa_pss_params(method)?;
            VerifierAlgorithm::RsaPss {
                hash,
                mgf1,
                salt_len,
            }
        }
        other => {
            if method.children().any(|n| n.is_element()) {
                return Err(Integrity::Unsupported);
            }
            match other {
                Some(crate::RSA_SHA1) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha1),
                Some(crate::RSA_SHA224) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha224),
                Some(RSA_SHA256) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha256),
                Some(RSA_SHA384) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha384),
                Some(RSA_SHA512) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha512),
                Some(crate::RSA_SHA3_256) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha3_256),
                Some(crate::RSA_SHA3_384) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha3_384),
                Some(crate::RSA_SHA3_512) => VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Sha3_512),
                Some(crate::RSA_RIPEMD160) => {
                    VerifierAlgorithm::RsaPkcs1(DigestAlgorithm::Ripemd160)
                }
                Some(RSA_PSS_SHA256) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::RsaPssSha256)
                }
                Some(RSA_PSS_SHA384) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::RsaPssSha384)
                }
                Some(RSA_PSS_SHA512) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::RsaPssSha512)
                }
                Some(crate::RSA_PSS_SHA3_256) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::RsaPssSha3_256)
                }
                Some(crate::RSA_PSS_SHA3_384) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::RsaPssSha3_384)
                }
                Some(crate::RSA_PSS_SHA3_512) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::RsaPssSha3_512)
                }
                Some(crate::ECDSA_SHA1) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha1),
                Some(crate::ECDSA_SHA224) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha224),
                Some(ECDSA_SHA256) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha256),
                Some(ECDSA_SHA384) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha384),
                Some(ECDSA_SHA512) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha512),
                Some(crate::ECDSA_SHA3_256) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha3_256),
                Some(crate::ECDSA_SHA3_384) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha3_384),
                Some(crate::ECDSA_SHA3_512) => VerifierAlgorithm::Ecdsa(DigestAlgorithm::Sha3_512),
                Some(crate::ECDSA_RIPEMD160) => {
                    VerifierAlgorithm::Ecdsa(DigestAlgorithm::Ripemd160)
                }
                Some(EDDSA_ED25519) => VerifierAlgorithm::Standard(SignatureAlgorithm::Ed25519),
                Some(crate::EDDSA_ED448) => VerifierAlgorithm::Standard(SignatureAlgorithm::Ed448),
                Some(crate::DSA_SHA1) => VerifierAlgorithm::Dsa(DigestAlgorithm::Sha1),
                Some(crate::DSA_SHA256) => VerifierAlgorithm::Dsa(DigestAlgorithm::Sha256),
                Some(crate::ML_DSA_44) => VerifierAlgorithm::Standard(SignatureAlgorithm::MlDsa44),
                Some(crate::ML_DSA_65) => VerifierAlgorithm::Standard(SignatureAlgorithm::MlDsa65),
                Some(crate::ML_DSA_87) => VerifierAlgorithm::Standard(SignatureAlgorithm::MlDsa87),
                Some(crate::SLH_DSA_SHA2_128S) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaSha2_128s)
                }
                Some(crate::SLH_DSA_SHA2_128F) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaSha2_128f)
                }
                Some(crate::SLH_DSA_SHA2_192S) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaSha2_192s)
                }
                Some(crate::SLH_DSA_SHA2_192F) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaSha2_192f)
                }
                Some(crate::SLH_DSA_SHA2_256S) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaSha2_256s)
                }
                Some(crate::SLH_DSA_SHA2_256F) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaSha2_256f)
                }
                Some(crate::SLH_DSA_SHAKE_128S) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaShake128s)
                }
                Some(crate::SLH_DSA_SHAKE_128F) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaShake128f)
                }
                Some(crate::SLH_DSA_SHAKE_192S) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaShake192s)
                }
                Some(crate::SLH_DSA_SHAKE_192F) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaShake192f)
                }
                Some(crate::SLH_DSA_SHAKE_256S) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaShake256s)
                }
                Some(crate::SLH_DSA_SHAKE_256F) => {
                    VerifierAlgorithm::Standard(SignatureAlgorithm::SlhDsaShake256f)
                }
                _ => return Err(Integrity::Unsupported),
            }
        }
    };
    let key_info = child(signature, DS, "KeyInfo")?;
    let uri = |node: Node<'a, 'i>| node.attribute("URI").ok_or(Integrity::Unsupported);
    let resolve = |value: &str| {
        value
            .strip_prefix('#')
            .and_then(|id| ids.get(id).copied())
            .ok_or(Integrity::Unsupported)
    };
    let references: Vec<_> = info
        .children()
        .filter(|n| n.has_tag_name((DS, "Reference")))
        .collect();
    if references.len() < 2 || references.len() > MAX_REFERENCES {
        return Err(Integrity::Unsupported);
    }

    let mut props_ref = None;
    let mut key_info_ref = None;
    let mut data_refs = Vec::new();
    for r in references {
        if r.attribute("Type") == Some(XADES_TYPE) {
            if props_ref.replace(r).is_some() {
                return Err(Integrity::Unsupported);
            }
        } else if r.attribute("Type").is_none()
            && r.attribute("URI")
                .and_then(|u| u.strip_prefix('#'))
                .and_then(|id| ids.get(id).copied())
                == Some(key_info)
        {
            if key_info_ref.replace(r).is_some() {
                return Err(Integrity::Unsupported);
            }
        } else {
            data_refs.push(r);
        }
    }
    let Some(props_ref) = props_ref else {
        return Err(Integrity::Unsupported);
    };
    if data_refs.is_empty() {
        return Err(Integrity::Unsupported);
    }

    let properties = resolve(uri(props_ref)?)?;
    let qualifying = properties.parent_element().ok_or(Integrity::Invalid)?;
    if !properties.has_tag_name((XADES, "SignedProperties"))
        || !qualifying.has_tag_name((XADES, "QualifyingProperties"))
        || resolve(qualifying.attribute("Target").ok_or(Integrity::Invalid)?)? != signature
        || !qualifying.parent_element().is_some_and(|node| {
            node.has_tag_name((DS, "Object")) && node.parent_element() == Some(signature)
        })
    {
        return Err(Integrity::Unsupported);
    }
    let props_c14n = optional_single_c14n_transform(props_ref)?;
    let props_idx = signed_props
        .iter()
        .position(|&id| id == properties.id())
        .ok_or(Integrity::Unsupported)?;
    let props = match parsed_xml {
        Some(p) => p.subtree_at_with_spec(XADES, "SignedProperties", props_idx, &props_c14n),
        None => {
            canonical::subtree_at_with_spec(xml, XADES, "SignedProperties", props_idx, &props_c14n)
        }
    }
    .map_err(|_| Integrity::Unsupported)?;
    verify_digest(props_ref, &props)?;

    if let Some(ki_ref) = key_info_ref {
        let ki_c14n = optional_single_c14n_transform(ki_ref)?;
        let ki_idx = key_infos
            .iter()
            .position(|&id| id == key_info.id())
            .ok_or(Integrity::Unsupported)?;
        let ki_bytes = match parsed_xml {
            Some(p) => p.subtree_at_with_spec(DS, "KeyInfo", ki_idx, &ki_c14n),
            None => canonical::subtree_at_with_spec(xml, DS, "KeyInfo", ki_idx, &ki_c14n),
        }
        .map_err(|_| Integrity::Unsupported)?;
        verify_digest(ki_ref, &ki_bytes)?;
    }

    if let Some(parent) = parent_sig {
        if data_refs.len() != 1 {
            return Err(Integrity::Unsupported);
        }
        let document_ref = data_refs[0];
        if document_ref.attribute("Type") != Some(XADES_COUNTERSIGNED_TYPE) {
            return Err(Integrity::Unsupported);
        }
        let target_c14n = optional_single_c14n_transform(document_ref)?;
        let target = resolve(uri(document_ref)?)?;
        let parent_sig_val = child(parent, DS, "SignatureValue")?;
        if target != parent_sig_val {
            return Err(Integrity::Invalid);
        }
        let val_idx = sig_values
            .iter()
            .position(|&id| id == parent_sig_val.id())
            .ok_or(Integrity::Unsupported)?;
        let content = match parsed_xml {
            Some(p) => p.subtree_at_with_spec(DS, "SignatureValue", val_idx, &target_c14n),
            None => {
                canonical::subtree_at_with_spec(xml, DS, "SignatureValue", val_idx, &target_c14n)
            }
        }
        .map_err(|_| Integrity::Unsupported)?;
        verify_digest(document_ref, &content)?;
    } else {
        for document_ref in &data_refs {
            let content = resolve_reference_bytes(
                xml,
                parsed_xml,
                signature,
                *document_ref,
                ids,
                top_level_sig_ranges,
                external_documents,
            )?;
            verify_digest(*document_ref, &content)?;

            // If this reference points to a <ds:Manifest>, also verify every inner <ds:Reference>!
            if document_ref.attribute("Type") == Some(DS_MANIFEST_TYPE) {
                let manifest = resolve(uri(*document_ref)?)?;
                if !manifest.has_tag_name((DS, "Manifest")) {
                    return Err(Integrity::Invalid);
                }
                let inner_refs: Vec<_> = manifest
                    .children()
                    .filter(|n| n.has_tag_name((DS, "Reference")))
                    .collect();
                if inner_refs.is_empty() || inner_refs.len() > MAX_REFERENCES {
                    return Err(Integrity::Invalid);
                }
                for inner_ref in inner_refs {
                    let inner_bytes = resolve_reference_bytes(
                        xml,
                        parsed_xml,
                        signature,
                        inner_ref,
                        ids,
                        top_level_sig_ranges,
                        external_documents,
                    )?;
                    verify_digest(inner_ref, &inner_bytes)?;
                }
            }
        }
    }

    let signed = child(properties, XADES, "SignedSignatureProperties")?;
    let (signing_certs, allow_sha1_cert_digest) =
        if let Ok(v2) = child(signed, XADES, "SigningCertificateV2") {
            (v2, false)
        } else if let Ok(v1) = child(signed, XADES, "SigningCertificate") {
            (v1, true)
        } else {
            return Err(Integrity::Invalid);
        };
    let cert_refs: Vec<_> = signing_certs
        .children()
        .filter(|n| n.has_tag_name((XADES, "Cert")))
        .collect();
    let leaf_cert_ref = *cert_refs.first().ok_or(Integrity::Invalid)?;
    let binding = child(leaf_cert_ref, XADES, "CertDigest")?;
    let mut key_info_certs = Vec::new();
    let mut matching = None;
    for data in key_info
        .children()
        .filter(|node| node.has_tag_name((DS, "X509Data")))
    {
        for element in data
            .children()
            .filter(|node| node.has_tag_name((DS, "X509Certificate")))
        {
            let der = decode_text(element)?;
            if der.len() > firmica_signing::limits::MAX_CERTIFICATE_BYTES {
                return Err(Integrity::Unsupported);
            }
            match verify_digest_maybe_sha1(binding, &der, allow_sha1_cert_digest) {
                Ok(()) if matching.is_none() => matching = Some(der.clone()),
                Ok(()) => return Err(Integrity::Invalid),
                Err(Integrity::Invalid) => (),
                Err(status) => return Err(status),
            }
            key_info_certs.push(der);
        }
    }
    let der = matching.ok_or(Integrity::Invalid)?;
    let certificate = Certificate::from_der(&der).map_err(|_| Integrity::Invalid)?;
    // Verify <xades:IssuerSerialV2> if present on leaf <xades:Cert>.
    if let Ok(is_v2_node) = child(leaf_cert_ref, XADES, "IssuerSerialV2") {
        let is_der = decode_text(is_v2_node)?;
        verify_issuer_serial_v2(&is_der, &certificate)?;
    }
    // Validate syntax and any matching KeyInfo certs for additional <xades:Cert> entries
    // (ETSI EN 319 132-1 §5.2.2 multi-certificate SigningCertificateV2).
    for extra_ref in &cert_refs[1..] {
        let extra_digest = child(*extra_ref, XADES, "CertDigest")?;
        // Ensure DigestMethod & DigestValue are well-formed.
        let _ = decode_text(child(extra_digest, DS, "DigestValue")?)?;
        let matched = key_info_certs
            .iter()
            .find(|c| verify_digest_maybe_sha1(extra_digest, c, allow_sha1_cert_digest).is_ok());
        if let (Some(matched_der), Ok(is_v2_node)) =
            (matched, child(*extra_ref, XADES, "IssuerSerialV2"))
        {
            let extra_cert = Certificate::from_der(matched_der).map_err(|_| Integrity::Invalid)?;
            let is_der = decode_text(is_v2_node)?;
            verify_issuer_serial_v2(&is_der, &extra_cert)?;
        }
    }

    let sig_val_node = child(signature, DS, "SignatureValue")?;
    let value = decode_text(sig_val_node)?;
    let info_idx = signed_infos
        .iter()
        .position(|&id| id == info.id())
        .ok_or(Integrity::Unsupported)?;
    let info_bytes = match parsed_xml {
        Some(p) => p.subtree_at_with_spec(DS, "SignedInfo", info_idx, &signed_info_c14n),
        None => canonical::subtree_at_with_spec(xml, DS, "SignedInfo", info_idx, &signed_info_c14n),
    }
    .map_err(|_| Integrity::Unsupported)?;
    let mut result = match algorithm {
        VerifierAlgorithm::Standard(alg) => {
            check_signature(&certificate, alg, &info_bytes, &value, true)
        }
        VerifierAlgorithm::RsaPkcs1(digest) => {
            firmica_signing::verification::check_rsa_pkcs1_with_digest(
                &certificate,
                digest,
                &info_bytes,
                &value,
            )
        }
        VerifierAlgorithm::RsaPss {
            hash,
            mgf1,
            salt_len,
        } => firmica_signing::verification::check_rsa_pss_with_params(
            &certificate,
            hash,
            mgf1,
            salt_len,
            &info_bytes,
            &value,
        ),
        VerifierAlgorithm::Ecdsa(digest) => {
            check_ecdsa_with_digest(&certificate, digest, &info_bytes, &value, true)
        }
        VerifierAlgorithm::Dsa(digest) => firmica_signing::verification::check_dsa_with_digest(
            &certificate,
            digest,
            &info_bytes,
            &value,
        ),
    };
    result.is_countersignature = parent_sig.is_some();
    let mut timestamp = None;
    if result.status == Integrity::Valid {
        result.claimed_signing_time = child(signed, XADES, "SigningTime")
            .ok()
            .and_then(|node| clean_text(node, 64));
        result.policy = extract_policy(signed);
        result.claimed_roles = extract_roles(signed);
        result.production_place = extract_production_place(signed);
        timestamp =
            extract_all_signature_timestamps(xml, parsed_xml, qualifying, sig_val_node, sig_values)
                .into_iter()
                .next();
    }
    Ok((result, timestamp))
}

#[derive(Sequence)]
struct IssuerSerialRef {
    issuer: GeneralNames,
    serial_number: SerialNumber,
}

fn verify_issuer_serial_v2(der_bytes: &[u8], cert: &Certificate) -> Result<(), Integrity> {
    let parsed = IssuerSerialRef::from_der(der_bytes).map_err(|_| Integrity::Invalid)?;
    if parsed.serial_number != cert.tbs_certificate.serial_number {
        return Err(Integrity::Invalid);
    }
    let issuer_ok = parsed.issuer.iter().any(|gn| match gn {
        GeneralName::DirectoryName(name) => *name == cert.tbs_certificate.issuer,
        _ => false,
    });
    if !issuer_ok {
        return Err(Integrity::Invalid);
    }
    Ok(())
}

/// Resolve and process the octets for a single `<ds:Reference>` across enveloped,
/// XPath Filter 2.0 / XPath 1.0, Base64 `<ds:Object>`, XML Enveloping `<ds:Object>`,
/// standard internally detached `#id`, `<ds:Manifest>`, and externally detached URI modes.
fn resolve_reference_bytes<'a, 'i>(
    xml: &str,
    parsed_xml: Option<&canonical::ParsedXml<'_>>,
    signature: Node<'a, 'i>,
    reference: Node<'a, 'i>,
    ids: &BTreeMap<&str, Node<'a, 'i>>,
    top_level_sig_ranges: &[std::ops::Range<usize>],
    external_documents: &[XadesExternalDocument<'_>],
) -> Result<Vec<u8>, Integrity> {
    let ref_type = reference.attribute("Type");
    if ref_type.is_some()
        && ref_type != Some(DS_MANIFEST_TYPE)
        && ref_type != Some("http://www.w3.org/2000/09/xmldsig#Object")
    {
        return Err(Integrity::Unsupported);
    }
    let uri = reference.attribute("URI").ok_or(Integrity::Unsupported)?;

    // 1. Enveloped / whole-document reference (`URI=""`)
    if uri.is_empty() {
        if signature.parent_element().is_none() {
            return Err(Integrity::Unsupported);
        }
        match parse_enveloped_or_xpath_transforms(reference)? {
            EnvelopedTransformPlan::Simple {
                strip_all_sigs,
                c14n,
            } => {
                let outside = if strip_all_sigs {
                    strip_ranges(xml, top_level_sig_ranges)
                } else {
                    strip_ranges(xml, &[signature.range()])
                };
                return canonical::document_with_spec(&outside, &c14n)
                    .map_err(|_| Integrity::Invalid);
            }
            EnvelopedTransformPlan::XPathFilter2 {
                strip_self,
                steps,
                c14n,
            } => {
                let source = if strip_self {
                    strip_ranges(xml, &[signature.range()])
                } else {
                    xml.to_owned()
                };
                return canonical::xpath_filter2_c14n(&source, &steps, &c14n)
                    .map_err(|_| Integrity::Invalid);
            }
        }
    }

    // 2. Same-document fragment reference (`URI="#id"`)
    if let Some(id) = uri.strip_prefix('#') {
        let target = *ids.get(id).ok_or(Integrity::Invalid)?;
        if is_single_base64_transform(reference)? {
            let holder = signature.parent_element();
            if !target.has_tag_name((DS, "Object"))
                || !(target.parent_element() == Some(signature)
                    || target.parent_element() == holder
                        && holder == Some(signature.document().root_element()))
            {
                return Err(Integrity::Unsupported);
            }
            return decode_text(target);
        }
        let c14n = optional_single_c14n_transform(reference)?;
        return match parsed_xml {
            Some(p) => p.subtree_by_id_with_spec(id, &c14n),
            None => canonical::subtree_by_id_with_spec(xml, id, &c14n),
        }
        .map_err(|_| Integrity::Invalid);
    }

    // 3. Externally detached reference (resolved strictly from caller-supplied `external_documents`, never network/disk!)
    let ext_doc = external_documents
        .iter()
        .find(|d| d.uri == uri)
        .or(match external_documents {
            [only] if only.uri.is_empty() => Some(only),
            _ => None,
        })
        .ok_or(Integrity::Unsupported)?;
    if reference
        .children()
        .any(|n| n.has_tag_name((DS, "Transforms")))
    {
        // Apply optional C14N transform if caller supplied XML external document.
        let c14n = optional_single_c14n_transform(reference)?;
        let ext_str = std::str::from_utf8(ext_doc.bytes).map_err(|_| Integrity::Invalid)?;
        return canonical::document_with_spec(ext_str, &c14n).map_err(|_| Integrity::Invalid);
    }
    Ok(ext_doc.bytes.to_vec())
}

fn is_single_base64_transform(reference: Node<'_, '_>) -> Result<bool, Integrity> {
    let Ok(container) = child(reference, DS, "Transforms") else {
        return Ok(false);
    };
    let list: Vec<_> = container.children().filter(Node::is_element).collect();
    Ok(list.len() == 1
        && list[0].has_tag_name((DS, "Transform"))
        && !list[0].children().any(|n| n.is_element())
        && list[0].attribute("Algorithm") == Some(BASE64))
}

fn extract_all_signature_timestamps(
    xml: &str,
    parsed_xml: Option<&canonical::ParsedXml<'_>>,
    qualifying: Node<'_, '_>,
    sig_val_node: Node<'_, '_>,
    sig_values: &[roxmltree::NodeId],
) -> Vec<ExtractedTimestamp> {
    let mut out = Vec::new();
    let Ok(unsigned) = child(qualifying, XADES, "UnsignedProperties") else {
        return out;
    };
    let Ok(unsigned_sig) = child(unsigned, XADES, "UnsignedSignatureProperties") else {
        return out;
    };
    let Some(val_idx) = sig_values.iter().position(|&id| id == sig_val_node.id()) else {
        return out;
    };
    for ts_node in unsigned_sig
        .children()
        .filter(|n| n.has_tag_name((XADES, "SignatureTimeStamp")))
    {
        let ts_c14n = if let Ok(c14n) = child(ts_node, DS, "CanonicalizationMethod") {
            let Some(spec) = parse_c14n_node(c14n) else {
                continue;
            };
            spec
        } else {
            C14nSpec::new(C14nMode::Inclusive)
        };
        let Ok(target_bytes) = (match parsed_xml {
            Some(p) => p.subtree_at_with_spec(DS, "SignatureValue", val_idx, &ts_c14n),
            None => canonical::subtree_at_with_spec(xml, DS, "SignatureValue", val_idx, &ts_c14n),
        }) else {
            continue;
        };
        for enc in ts_node
            .children()
            .filter(|n| n.has_tag_name((XADES, "EncapsulatedTimeStamp")))
        {
            if let Ok(token_der) = decode_text(enc) {
                out.push(ExtractedTimestamp {
                    token_der,
                    target_bytes: target_bytes.clone(),
                });
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn extract_content_timestamps<'a, 'i>(
    xml: &str,
    parsed_xml: Option<&canonical::ParsedXml<'_>>,
    signature: Node<'a, 'i>,
    sdop: Node<'a, 'i>,
    ids: &BTreeMap<&str, Node<'a, 'i>>,
    top_level_sig_ranges: &[std::ops::Range<usize>],
    external_documents: &[XadesExternalDocument<'_>],
    out: &mut Vec<ExtractedTimestamp>,
) {
    let Ok(info) = child(signature, DS, "SignedInfo") else {
        return;
    };
    let data_refs: Vec<Node<'a, 'i>> = info
        .children()
        .filter(|n| n.has_tag_name((DS, "Reference")) && n.attribute("Type") != Some(XADES_TYPE))
        .collect();

    for ts_node in sdop.children().filter(|n| {
        n.has_tag_name((XADES, "AllDataObjectsTimeStamp"))
            || n.has_tag_name((XADES, "IndividualDataObjectsTimeStamp"))
    }) {
        let mut combined = Vec::new();
        let ok = if ts_node.has_tag_name((XADES, "AllDataObjectsTimeStamp")) {
            data_refs.iter().all(|r| {
                if let Ok(bytes) = resolve_reference_bytes(
                    xml,
                    parsed_xml,
                    signature,
                    *r,
                    ids,
                    top_level_sig_ranges,
                    external_documents,
                ) {
                    combined.extend_from_slice(&bytes);
                    true
                } else {
                    false
                }
            })
        } else {
            let includes: Vec<_> = ts_node
                .children()
                .filter(|n| n.has_tag_name((XADES, "Include")))
                .collect();
            !includes.is_empty()
                && includes.iter().all(|inc| {
                    let Some(uri) = inc.attribute("URI") else {
                        return false;
                    };
                    let Some(ref_id) = uri.strip_prefix('#') else {
                        return false;
                    };
                    let Some(matched_ref) =
                        data_refs.iter().find(|r| r.attribute("Id") == Some(ref_id))
                    else {
                        return false;
                    };
                    if let Ok(bytes) = resolve_reference_bytes(
                        xml,
                        parsed_xml,
                        signature,
                        *matched_ref,
                        ids,
                        top_level_sig_ranges,
                        external_documents,
                    ) {
                        combined.extend_from_slice(&bytes);
                        true
                    } else {
                        false
                    }
                })
        };
        if !ok {
            continue;
        }
        for enc in ts_node
            .children()
            .filter(|n| n.has_tag_name((XADES, "EncapsulatedTimeStamp")))
        {
            if let Ok(token_der) = decode_text(enc) {
                out.push(ExtractedTimestamp {
                    token_der,
                    target_bytes: combined.clone(),
                });
            }
        }
    }
}

fn extract_policy_qualifiers_xml(spid: Node<'_, '_>, details: &mut XadesSignatureDetails) {
    let Ok(quals) = child(spid, XADES, "SigPolicyQualifiers") else {
        return;
    };
    for q in quals
        .children()
        .filter(|n| n.has_tag_name((XADES, "SigPolicyQualifier")))
    {
        if let Ok(notice) = child(q, XADES, "SPUserNotice") {
            if let Ok(et) = child(notice, XADES, "ExplicitText") {
                details.policy_user_notice_text = clean_text(et, MAX_POLICY_TEXT_BYTES);
            }
        }
        if let Ok(spec) = child(q, XADES141, "SPDocSpecification") {
            if let Ok(ident) = child(spec, XADES, "Identifier") {
                details.policy_doc_spec = clean_text(ident, MAX_POLICY_TEXT_BYTES);
            }
        }
    }
}

fn verify_xades_policy_store(qp: Node<'_, '_>, spid: Node<'_, '_>) -> Option<bool> {
    let up = child(qp, XADES, "UnsignedProperties").ok()?;
    let usp = child(up, XADES, "UnsignedSignatureProperties").ok()?;
    let store = usp
        .children()
        .find(|n| n.has_tag_name((XADES141, "SignaturePolicyStore")))?;
    if store
        .children()
        .any(|n| n.has_tag_name((XADES141, "SigPolDocLocalURI")))
    {
        return Some(true);
    }
    let doc_node = child(store, XADES141, "SignaturePolicyDocument").ok()?;
    let doc_bytes = decode_text(doc_node).ok()?;
    let hash_node = child(spid, XADES, "SigPolicyHash").ok()?;
    let processed = if let Ok(transforms) = child(spid, DS, "Transforms") {
        let mut cur = doc_bytes;
        for t in transforms
            .children()
            .filter(|n| n.has_tag_name((DS, "Transform")))
        {
            let spec = parse_c14n_node(t)?;
            let text = std::str::from_utf8(&cur).ok()?;
            cur = canonical::document_with_spec(text, &spec).ok()?;
        }
        cur
    } else {
        doc_bytes
    };
    Some(verify_digest_maybe_sha1(hash_node, &processed, true).is_ok())
}

fn clean_text(node: Node<'_, '_>, max_len: usize) -> Option<String> {
    if node.children().any(|n| n.is_element()) {
        return None;
    }
    let raw: String = node
        .children()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .collect();
    let clean: String = raw
        .trim()
        .chars()
        .filter(|ch| !ch.is_control())
        .take(max_len)
        .collect();
    (!clean.is_empty()).then_some(clean)
}

fn extract_policy(signed: Node<'_, '_>) -> Option<String> {
    let policy_identifier = child(signed, XADES, "SignaturePolicyIdentifier").ok()?;
    let policy_id = child(policy_identifier, XADES, "SignaturePolicyId").ok()?;
    let sig_policy_id = child(policy_id, XADES, "SigPolicyId").ok()?;
    let identifier = child(sig_policy_id, XADES, "Identifier").ok()?;
    clean_text(identifier, MAX_POLICY_TEXT_BYTES)
}

fn extract_roles(signed: Node<'_, '_>) -> Vec<String> {
    let mut roles = Vec::new();
    for container_name in ["SignerRole", "SignerRoleV2"] {
        let Ok(role_node) = child(signed, XADES, container_name) else {
            continue;
        };
        let Ok(claimed_roles) = child(role_node, XADES, "ClaimedRoles") else {
            continue;
        };
        for role in claimed_roles
            .children()
            .filter(|n| n.has_tag_name((XADES, "ClaimedRole")))
        {
            if roles.len() >= MAX_CLAIMED_ROLES {
                return roles;
            }
            if let Some(text) = clean_text(role, MAX_CLAIMED_ROLE_BYTES) {
                if !roles.contains(&text) {
                    roles.push(text);
                }
            }
        }
    }
    roles
}

fn extract_production_place(signed: Node<'_, '_>) -> Option<SignatureProductionPlace> {
    let place_node = child(signed, XADES, "SignatureProductionPlaceV2")
        .or_else(|_| child(signed, XADES, "SignatureProductionPlace"))
        .ok()?;
    let limit = SignatureProductionPlace::MAX_FIELD_CHARS;
    let place = SignatureProductionPlace {
        city: child(place_node, XADES, "City")
            .ok()
            .and_then(|n| clean_text(n, limit)),
        state_or_province: child(place_node, XADES, "StateOrProvince")
            .ok()
            .and_then(|n| clean_text(n, limit)),
        postal_code: child(place_node, XADES, "PostalCode")
            .ok()
            .and_then(|n| clean_text(n, limit)),
        country_name: child(place_node, XADES, "CountryName")
            .ok()
            .and_then(|n| clean_text(n, limit)),
    };
    (!place.is_empty()).then_some(place)
}

fn child<'a, 'i>(node: Node<'a, 'i>, ns: &str, name: &str) -> Result<Node<'a, 'i>, Integrity> {
    let mut children = node
        .children()
        .filter(|child| child.has_tag_name((ns, name)));
    match (children.next(), children.next()) {
        (Some(child), None) => Ok(child),
        _ => Err(Integrity::Invalid),
    }
}

fn optional_single_c14n_transform(node: Node<'_, '_>) -> Result<C14nSpec, Integrity> {
    let Ok(container) = child(node, DS, "Transforms") else {
        return Ok(C14nSpec::new(C14nMode::Inclusive));
    };
    let list: Vec<_> = container.children().filter(Node::is_element).collect();
    if list.len() != 1 || !list[0].has_tag_name((DS, "Transform")) {
        return Err(Integrity::Unsupported);
    }
    parse_c14n_node(list[0]).ok_or(Integrity::Unsupported)
}

enum EnvelopedTransformPlan {
    Simple {
        strip_all_sigs: bool,
        c14n: C14nSpec,
    },
    XPathFilter2 {
        strip_self: bool,
        steps: Vec<(XPathFilterOp, BoundedSelector)>,
        c14n: C14nSpec,
    },
}

fn parse_enveloped_or_xpath_transforms(
    node: Node<'_, '_>,
) -> Result<EnvelopedTransformPlan, Integrity> {
    let container = child(node, DS, "Transforms")?;
    let elems: Vec<Node<'_, '_>> = container.children().filter(Node::is_element).collect();
    if elems.is_empty() || elems.len() > 6 {
        return Err(Integrity::Unsupported);
    }
    let mut saw_enveloped = false;
    let mut strip_all_sigs = false;
    let mut filter2_steps: Vec<(XPathFilterOp, BoundedSelector)> = Vec::new();
    let mut c14n_spec: Option<C14nSpec> = None;

    for t in elems {
        if !t.has_tag_name((DS, "Transform")) {
            return Err(Integrity::Unsupported);
        }
        let alg = t.attribute("Algorithm").ok_or(Integrity::Unsupported)?;
        if alg == ENVELOPED {
            if t.children().any(|n| n.is_element()) || c14n_spec.is_some() || saw_enveloped {
                return Err(Integrity::Unsupported);
            }
            saw_enveloped = true;
        } else if alg == XPATH_FILTER2 {
            if c14n_spec.is_some() {
                return Err(Integrity::Unsupported);
            }
            let xpaths: Vec<_> = t
                .children()
                .filter(|n| n.has_tag_name((XPATH_FILTER2, "XPath")))
                .collect();
            if xpaths.is_empty() || xpaths.len() > 8 {
                return Err(Integrity::Unsupported);
            }
            if xpaths.len() == 1
                && filter2_steps.is_empty()
                && xpaths[0].attribute("Filter") == Some("subtract")
                && clean_text(xpaths[0], 128).is_some_and(|expr| {
                    matches!(
                        expr.as_str(),
                        "/descendant::ds:Signature" | "//ds:Signature" | "descendant::ds:Signature"
                    ) && xpaths[0].lookup_namespace_uri(Some("ds")) == Some(DS)
                })
            {
                strip_all_sigs = true;
            } else {
                for xp in xpaths {
                    let op = match xp.attribute("Filter") {
                        Some("intersect") => XPathFilterOp::Intersect,
                        Some("union") => XPathFilterOp::Union,
                        Some("subtract") => XPathFilterOp::Subtract,
                        _ => return Err(Integrity::Unsupported),
                    };
                    let expr = clean_text(xp, 128).ok_or(Integrity::Unsupported)?;
                    let selector = parse_bounded_xpath_selector(&expr, xp)?;
                    filter2_steps.push((op, selector));
                }
            }
        } else if alg == XPATH_10 {
            if c14n_spec.is_some() || strip_all_sigs {
                return Err(Integrity::Unsupported);
            }
            let xp = child(t, DS, "XPath")?;
            let expr = clean_text(xp, 128).ok_or(Integrity::Unsupported)?;
            let normalized: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
            if normalized == "not(ancestor-or-self::ds:Signature)"
                && xp.lookup_namespace_uri(Some("ds")) == Some(DS)
            {
                strip_all_sigs = true;
            } else if let Some(inner) = normalized
                .strip_prefix("not(ancestor-or-self::")
                .and_then(|s| s.strip_suffix(')'))
            {
                let sel = parse_qname_selector(inner, xp)?;
                filter2_steps.push((XPathFilterOp::Subtract, sel));
            } else if let Some(inner) = normalized.strip_prefix("ancestor-or-self::") {
                let sel = parse_qname_selector(inner, xp)?;
                filter2_steps.push((XPathFilterOp::Intersect, sel));
            } else {
                return Err(Integrity::Unsupported);
            }
        } else if let Some(spec) = parse_c14n_node(t) {
            if c14n_spec.is_some() {
                return Err(Integrity::Unsupported);
            }
            c14n_spec = Some(spec);
        } else {
            return Err(Integrity::Unsupported);
        }
    }

    let c14n = c14n_spec.unwrap_or_else(|| C14nSpec::new(C14nMode::Inclusive));
    if !filter2_steps.is_empty() {
        return Ok(EnvelopedTransformPlan::XPathFilter2 {
            strip_self: saw_enveloped,
            steps: filter2_steps,
            c14n,
        });
    }
    if !saw_enveloped && !strip_all_sigs {
        return Err(Integrity::Unsupported);
    }
    Ok(EnvelopedTransformPlan::Simple {
        strip_all_sigs,
        c14n,
    })
}

fn parse_bounded_xpath_selector(
    expr: &str,
    ctx: Node<'_, '_>,
) -> Result<BoundedSelector, Integrity> {
    let trimmed = expr.trim();
    if let Some(id_inner) = trimmed
        .strip_prefix("id('")
        .and_then(|s| s.strip_suffix("')"))
        .or_else(|| {
            trimmed
                .strip_prefix("id(\"")
                .and_then(|s| s.strip_suffix("\")"))
        })
    {
        if id_inner.is_empty() || id_inner.chars().any(char::is_control) {
            return Err(Integrity::Unsupported);
        }
        return Ok(BoundedSelector::ById(id_inner.to_owned()));
    }
    let qname = trimmed
        .strip_prefix("/descendant::")
        .or_else(|| trimmed.strip_prefix("descendant::"))
        .or_else(|| trimmed.strip_prefix("//"))
        .or_else(|| trimmed.strip_prefix("here()/ancestor::"))
        .ok_or(Integrity::Unsupported)?;
    parse_qname_selector(qname, ctx)
}

fn parse_qname_selector(qname: &str, ctx: Node<'_, '_>) -> Result<BoundedSelector, Integrity> {
    if qname.is_empty()
        || qname.contains('/')
        || qname.contains('[')
        || qname.contains('(')
        || qname.contains('*')
    {
        return Err(Integrity::Unsupported);
    }
    if let Some((prefix, local)) = qname.split_once(':') {
        let ns = ctx
            .lookup_namespace_uri(Some(prefix))
            .ok_or(Integrity::Unsupported)?;
        Ok(BoundedSelector::Element {
            ns: Some(ns.to_owned()),
            local: local.to_owned(),
        })
    } else {
        Ok(BoundedSelector::Element {
            ns: None,
            local: qname.to_owned(),
        })
    }
}

fn decode_text(node: Node<'_, '_>) -> Result<Vec<u8>, Integrity> {
    if node.children().any(|n| n.is_element()) {
        return Err(Integrity::Invalid);
    }
    let joined: Vec<_> = node
        .children()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .flat_map(str::bytes)
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    B64.decode(joined).map_err(|_| Integrity::Invalid)
}

fn verify_digest(node: Node<'_, '_>, bytes: &[u8]) -> Result<(), Integrity> {
    verify_digest_maybe_sha1(node, bytes, false)
}

fn verify_digest_maybe_sha1(
    node: Node<'_, '_>,
    bytes: &[u8],
    allow_legacy_sha1: bool,
) -> Result<(), Integrity> {
    let method = child(node, DS, "DigestMethod")?;
    if method.children().any(|n| n.is_element()) {
        return Err(Integrity::Unsupported);
    }
    let claimed = decode_text(child(node, DS, "DigestValue")?)?;
    let Some(alg) = method.attribute("Algorithm").and_then(crate::uri_to_digest) else {
        return Err(Integrity::Unsupported);
    };
    let _ = allow_legacy_sha1;
    if claimed != alg.digest(bytes).as_slice() {
        return Err(Integrity::Invalid);
    }
    Ok(())
}

fn parse_rfc9231_rsa_pss_params(
    method: Node<'_, '_>,
) -> Result<(DigestAlgorithm, DigestAlgorithm, usize), Integrity> {
    let mut children = method.children().filter(|n| n.is_element());
    let params = children.next().ok_or(Integrity::Unsupported)?;
    if children.next().is_some() || !params.has_tag_name((PSS_NS, "RSAPSSParams")) {
        return Err(Integrity::Unsupported);
    }

    let parse_uri = |uri: Option<&str>| {
        uri.and_then(crate::uri_to_digest)
            .ok_or(Integrity::Unsupported)
    };

    let mut digest: Option<DigestAlgorithm> = None;
    let mut mgf_digest: Option<DigestAlgorithm> = None;
    let mut salt_len: Option<u32> = None;
    let mut trailer: Option<u8> = None;

    for elem in params.children().filter(|n| n.is_element()) {
        if elem.has_tag_name((DS, "DigestMethod")) {
            if digest.is_some() || elem.children().any(|n| n.is_element()) {
                return Err(Integrity::Unsupported);
            }
            digest = Some(parse_uri(elem.attribute("Algorithm"))?);
        } else if elem.has_tag_name((PSS_NS, "MaskGenerationFunction")) {
            if mgf_digest.is_some() || elem.attribute("Algorithm") != Some(MGF1_GENERIC) {
                return Err(Integrity::Unsupported);
            }
            let mut inner = elem.children().filter(|n| n.is_element());
            let inner_dm = inner.next().ok_or(Integrity::Unsupported)?;
            if inner.next().is_some()
                || !inner_dm.has_tag_name((DS, "DigestMethod"))
                || inner_dm.children().any(|n| n.is_element())
            {
                return Err(Integrity::Unsupported);
            }
            mgf_digest = Some(parse_uri(inner_dm.attribute("Algorithm"))?);
        } else if elem.has_tag_name((PSS_NS, "SaltLength")) {
            if salt_len.is_some() || elem.children().any(|n| n.is_element()) {
                return Err(Integrity::Unsupported);
            }
            let raw = elem.text().ok_or(Integrity::Unsupported)?.trim();
            salt_len = Some(raw.parse::<u32>().map_err(|_| Integrity::Unsupported)?);
        } else if elem.has_tag_name((PSS_NS, "TrailerField")) {
            if trailer.is_some() || elem.children().any(|n| n.is_element()) {
                return Err(Integrity::Unsupported);
            }
            let raw = elem.text().ok_or(Integrity::Unsupported)?.trim();
            trailer = Some(raw.parse::<u8>().map_err(|_| Integrity::Unsupported)?);
        } else {
            return Err(Integrity::Unsupported);
        }
    }

    let hash = digest.unwrap_or(DigestAlgorithm::Sha1);
    let mgf1 = mgf_digest.unwrap_or(hash);
    let salt = salt_len.unwrap_or(hash.digest_len() as u32) as usize;
    if trailer.unwrap_or(1) != 1 {
        return Err(Integrity::Unsupported);
    }
    Ok((hash, mgf1, salt))
}
