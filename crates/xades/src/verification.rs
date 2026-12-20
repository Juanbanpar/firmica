use crate::{
    canonical::{self, parse_c14n_mode},
    preflight::countersign_parent,
    BASE64, DS, ECDSA_SHA256, ECDSA_SHA384, ECDSA_SHA512, EDDSA_ED25519, ENVELOPED,
    MAX_SIGNATURE_BYTES, RSA_PSS_SHA256, RSA_PSS_SHA384, RSA_PSS_SHA512, RSA_SHA256, RSA_SHA384,
    RSA_SHA512, XADES, XADES_COUNTERSIGNED_TYPE, XADES_TYPE, XPATH_10, XPATH_FILTER2,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::C14nMode;
use der::Decode;
use firmica_signing::{
    format::{
        SignatureProductionPlace, MAX_CLAIMED_ROLES, MAX_CLAIMED_ROLE_BYTES, MAX_POLICY_TEXT_BYTES,
    },
    verification::{check_ecdsa_with_digest, check_signature, Integrity, SignatureCheck},
    DigestAlgorithm, SignatureAlgorithm,
};
use roxmltree::{Document, Node};
use std::collections::BTreeMap;
use x509_cert::Certificate;

const MAX_XML_SIGNATURES: usize = 32;
const PSS_NS: &str = "http://www.w3.org/2007/05/xmldsig-more#";
const RSA_PSS_GENERIC: &str = "http://www.w3.org/2007/05/xmldsig-more#rsa-pss";
const MGF1_GENERIC: &str = "http://www.w3.org/2007/05/xmldsig-more#MGF1";

/// Raw RFC 3161 `TimeStampToken` extracted from `<xades:SignatureTimeStamp>`
/// together with the canonicalized `<ds:SignatureValue>` bytes it covers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractedTimestamp {
    /// DER-encoded RFC 3161 `TimeStampToken` from `<xades:EncapsulatedTimeStamp>`.
    pub token_der: Vec<u8>,
    /// Canonicalized `<ds:SignatureValue>` bytes covered by `TSTInfo.messageImprint`.
    pub target_bytes: Vec<u8>,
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
/// Returns `Ok(None)` for unsigned XML and `Err(Unsupported)` when more than one
/// `<ds:Signature>` is present; use [`verify_all`] to inspect co-signed XML documents.
pub fn verify(bytes: &[u8]) -> Result<Option<SignatureCheck>, VerificationError> {
    let checks = verify_all(bytes)?;
    match checks.len() {
        0 => Ok(None),
        1 => Ok(checks.into_iter().next()),
        _ => Err(VerificationError::Unsupported),
    }
}

/// Check all XAdES signatures (1..=32) in an XML document using Firmica's
/// local-reference profile. Supports SHA-256/384/512, exclusive canonicalization,
/// single or co-signed enveloped documents, base64 enveloping/detached objects,
/// and `SigningCertificateV2`. Returns an empty vector for unsigned XML.
/// Never resolves external entities, files, or remote URIs, and never treats
/// embedded identity as trusted.
pub fn verify_all(bytes: &[u8]) -> Result<Vec<SignatureCheck>, VerificationError> {
    verify_all_with_timestamps(bytes)
        .map(|items| items.into_iter().map(|(check, _)| check).collect())
}

/// Check all XAdES signatures (1..=32) and also extract any embedded
/// `<xades:SignatureTimeStamp>` DER tokens alongside the canonicalized
/// `<ds:SignatureValue>` bytes they cover for RFC 3161 verification.
pub fn verify_all_with_timestamps(
    bytes: &[u8],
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
    // Validate hierarchy: nested <ds:Signature> is allowed ONLY inside a valid
    // <xades:CounterSignature> (up to depth 8); all other nesting fails closed.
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
    let mut results = Vec::with_capacity(signatures.len());
    for signature in signatures {
        let parent_sig = countersign_parent(signature);
        let checked = check(
            xml,
            signature,
            parent_sig,
            &ids,
            &top_level_ranges,
            &signed_infos,
            &signed_props,
            &sig_values,
            &key_infos,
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
    signature: Node<'a, 'i>,
    parent_sig: Option<Node<'a, 'i>>,
    ids: &BTreeMap<&str, Node<'a, 'i>>,
    top_level_sig_ranges: &[std::ops::Range<usize>],
    signed_infos: &[roxmltree::NodeId],
    signed_props: &[roxmltree::NodeId],
    sig_values: &[roxmltree::NodeId],
    key_infos: &[roxmltree::NodeId],
) -> Result<(SignatureCheck, Option<ExtractedTimestamp>), Integrity> {
    let info = child(signature, DS, "SignedInfo")?;
    let c14n = child(info, DS, "CanonicalizationMethod")?;
    if c14n.children().any(|n| n.is_element()) {
        return Err(Integrity::Unsupported);
    }
    let signed_info_c14n = c14n
        .attribute("Algorithm")
        .and_then(parse_c14n_mode)
        .ok_or(Integrity::Unsupported)?;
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
    if !(2..=3).contains(&references.len()) {
        return Err(Integrity::Unsupported);
    }
    let mut props_ref = None;
    let mut key_info_ref = None;
    let mut document_ref = None;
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
        } else if document_ref.replace(r).is_some() {
            return Err(Integrity::Unsupported);
        }
    }
    let (Some(props_ref), Some(document_ref)) = (props_ref, document_ref) else {
        return Err(Integrity::Unsupported);
    };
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
    let props =
        canonical::subtree_at_with_mode(xml, XADES, "SignedProperties", props_idx, props_c14n)
            .map_err(|_| Integrity::Unsupported)?;
    verify_digest(props_ref, &props)?;

    if let Some(ki_ref) = key_info_ref {
        let ki_c14n = optional_single_c14n_transform(ki_ref)?;
        let ki_idx = key_infos
            .iter()
            .position(|&id| id == key_info.id())
            .ok_or(Integrity::Unsupported)?;
        let ki_bytes = canonical::subtree_at_with_mode(xml, DS, "KeyInfo", ki_idx, ki_c14n)
            .map_err(|_| Integrity::Unsupported)?;
        verify_digest(ki_ref, &ki_bytes)?;
    }

    let content = if let Some(parent) = parent_sig {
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
        canonical::subtree_at_with_mode(xml, DS, "SignatureValue", val_idx, target_c14n)
            .map_err(|_| Integrity::Unsupported)?
    } else {
        if document_ref.attribute("Type").is_some() {
            return Err(Integrity::Unsupported);
        }
        match uri(document_ref)? {
            "" if signature.parent_element().is_some() => {
                let (strip_all_sigs, doc_c14n) = parse_enveloped_transforms(document_ref)?;
                let outside = if strip_all_sigs {
                    strip_ranges(xml, top_level_sig_ranges)
                } else {
                    // W3C XMLDSig 1.1 §6.6.4: #enveloped-signature strips ONLY the enclosing signature.
                    strip_ranges(xml, &[signature.range()])
                };
                canonical::document_with_mode(&outside, doc_c14n).map_err(|_| Integrity::Invalid)?
            }
            value if simple_transforms(document_ref)? == [BASE64] => {
                let target = resolve(value)?;
                let holder = signature.parent_element();
                if !target.has_tag_name((DS, "Object"))
                    || !(target.parent_element() == Some(signature)
                        || target.parent_element() == holder
                            && holder == Some(signature.document().root_element()))
                {
                    return Err(Integrity::Unsupported);
                }
                decode_text(target)?
            }
            _ => return Err(Integrity::Unsupported),
        }
    };
    verify_digest(document_ref, &content)?;
    let signed = child(properties, XADES, "SignedSignatureProperties")?;
    let (signing_certs, allow_sha1_cert_digest) =
        if let Ok(v2) = child(signed, XADES, "SigningCertificateV2") {
            (v2, false)
        } else if let Ok(v1) = child(signed, XADES, "SigningCertificate") {
            (v1, true)
        } else {
            return Err(Integrity::Invalid);
        };
    // ETSI EN 319 132-1 §5.2.2 permits multiple <xades:Cert> entries (leaf first, chain following).
    let leaf_cert_ref = signing_certs
        .children()
        .find(|n| n.has_tag_name((XADES, "Cert")))
        .ok_or(Integrity::Invalid)?;
    let binding = child(leaf_cert_ref, XADES, "CertDigest")?;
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
                Ok(()) if matching.is_none() => matching = Some(der),
                Ok(()) => return Err(Integrity::Invalid),
                Err(Integrity::Invalid) => (),
                Err(status) => return Err(status),
            }
        }
    }
    let der = matching.ok_or(Integrity::Invalid)?;
    let certificate = Certificate::from_der(&der).map_err(|_| Integrity::Invalid)?;
    let sig_val_node = child(signature, DS, "SignatureValue")?;
    let value = decode_text(sig_val_node)?;
    let info_idx = signed_infos
        .iter()
        .position(|&id| id == info.id())
        .ok_or(Integrity::Unsupported)?;
    let info_bytes =
        canonical::subtree_at_with_mode(xml, DS, "SignedInfo", info_idx, signed_info_c14n)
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
        timestamp = extract_signature_timestamp(xml, qualifying, sig_val_node, sig_values);
    }
    Ok((result, timestamp))
}

fn extract_signature_timestamp(
    xml: &str,
    qualifying: Node<'_, '_>,
    sig_val_node: Node<'_, '_>,
    sig_values: &[roxmltree::NodeId],
) -> Option<ExtractedTimestamp> {
    let unsigned = child(qualifying, XADES, "UnsignedProperties").ok()?;
    let unsigned_sig = child(unsigned, XADES, "UnsignedSignatureProperties").ok()?;
    let ts_node = unsigned_sig
        .children()
        .find(|n| n.has_tag_name((XADES, "SignatureTimeStamp")))?;
    let encapsulated = child(ts_node, XADES, "EncapsulatedTimeStamp").ok()?;
    let token_der = decode_text(encapsulated).ok()?;
    // ETSI EN 319 132-1 §4.5 / W3C XMLDSig §4.4.3.2: omitted CanonicalizationMethod defaults to Inclusive C14N 1.0.
    let ts_c14n = if let Ok(c14n) = child(ts_node, DS, "CanonicalizationMethod") {
        if c14n.children().any(|n| n.is_element()) {
            return None;
        }
        parse_c14n_mode(c14n.attribute("Algorithm")?)?
    } else {
        C14nMode::Inclusive
    };
    let val_idx = sig_values.iter().position(|&id| id == sig_val_node.id())?;
    let target_bytes =
        canonical::subtree_at_with_mode(xml, DS, "SignatureValue", val_idx, ts_c14n).ok()?;
    Some(ExtractedTimestamp {
        token_der,
        target_bytes,
    })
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

fn optional_single_c14n_transform(node: Node<'_, '_>) -> Result<C14nMode, Integrity> {
    let Ok(container) = child(node, DS, "Transforms") else {
        // W3C XMLDSig §4.4.3.2: omitted Transforms defaults to Inclusive C14N 1.0.
        return Ok(C14nMode::Inclusive);
    };
    let list = simple_transforms_from(container)?;
    if list.len() != 1 {
        return Err(Integrity::Unsupported);
    }
    parse_c14n_mode(list[0]).ok_or(Integrity::Unsupported)
}

fn simple_transforms<'a>(node: Node<'a, '_>) -> Result<Vec<&'a str>, Integrity> {
    simple_transforms_from(child(node, DS, "Transforms")?)
}

fn simple_transforms_from<'a>(container: Node<'a, '_>) -> Result<Vec<&'a str>, Integrity> {
    container
        .children()
        .filter(Node::is_element)
        .map(|child| {
            if !child.has_tag_name((DS, "Transform")) || child.children().any(|n| n.is_element()) {
                return Err(Integrity::Unsupported);
            }
            child.attribute("Algorithm").ok_or(Integrity::Unsupported)
        })
        .collect()
}

/// Parse transforms for an enveloped XML `<ds:Reference URI="">`.
///
/// Returns `(strip_all_signatures, c14n_mode)`.
/// - Plain `#enveloped-signature` (optionally followed by C14N) returns `strip_all_signatures = false`
///   per W3C XMLDSig 1.1 §6.6.4 (strips ONLY the enclosing signature).
/// - W3C XPath Filter 2.0 `Filter="subtract"` `/descendant::ds:Signature` or XPath 1.0
///   `not(ancestor-or-self::ds:Signature)` returns `strip_all_signatures = true` (parallel co-signing).
fn parse_enveloped_transforms(node: Node<'_, '_>) -> Result<(bool, C14nMode), Integrity> {
    let container = child(node, DS, "Transforms")?;
    let elems: Vec<Node<'_, '_>> = container.children().filter(Node::is_element).collect();
    if elems.is_empty() || elems.len() > 3 {
        return Err(Integrity::Unsupported);
    }
    let mut saw_enveloped = false;
    let mut strip_all_sigs = false;
    let mut c14n_mode: Option<C14nMode> = None;

    for t in elems {
        if !t.has_tag_name((DS, "Transform")) {
            return Err(Integrity::Unsupported);
        }
        let alg = t.attribute("Algorithm").ok_or(Integrity::Unsupported)?;
        if alg == ENVELOPED {
            if t.children().any(|n| n.is_element()) || c14n_mode.is_some() || saw_enveloped {
                return Err(Integrity::Unsupported);
            }
            saw_enveloped = true;
        } else if alg == XPATH_FILTER2 {
            if c14n_mode.is_some() || strip_all_sigs {
                return Err(Integrity::Unsupported);
            }
            let xp = child(t, XPATH_FILTER2, "XPath")?;
            let expr = clean_text(xp, 128).ok_or(Integrity::Unsupported)?;
            let is_sig_subtract = xp.attribute("Filter") == Some("subtract")
                && matches!(
                    expr.as_str(),
                    "/descendant::ds:Signature" | "//ds:Signature" | "descendant::ds:Signature"
                )
                && xp.lookup_namespace_uri(Some("ds")) == Some(DS);
            if !is_sig_subtract {
                return Err(Integrity::Unsupported);
            }
            strip_all_sigs = true;
        } else if alg == XPATH_10 {
            if c14n_mode.is_some() || strip_all_sigs {
                return Err(Integrity::Unsupported);
            }
            let xp = child(t, DS, "XPath")?;
            let expr = clean_text(xp, 128).ok_or(Integrity::Unsupported)?;
            let normalized: String = expr.chars().filter(|c| !c.is_whitespace()).collect();
            let prefix_matches_ds = normalized == "not(ancestor-or-self::ds:Signature)"
                && xp.lookup_namespace_uri(Some("ds")) == Some(DS);
            if !prefix_matches_ds {
                return Err(Integrity::Unsupported);
            }
            strip_all_sigs = true;
        } else if let Some(mode) = parse_c14n_mode(alg) {
            if t.children().any(|n| n.is_element()) || c14n_mode.is_some() {
                return Err(Integrity::Unsupported);
            }
            c14n_mode = Some(mode);
        } else {
            return Err(Integrity::Unsupported);
        }
    }
    if !saw_enveloped && !strip_all_sigs {
        return Err(Integrity::Unsupported);
    }
    Ok((strip_all_sigs, c14n_mode.unwrap_or(C14nMode::Inclusive)))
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
    if alg == DigestAlgorithm::Sha1 && !allow_legacy_sha1 {
        // Legacy SHA-1 references still verify cryptographically (crypto policy gates acceptance).
    }
    if claimed != alg.digest(bytes).as_slice() {
        return Err(Integrity::Invalid);
    }
    Ok(())
}

/// Parse RFC 9231 §2.3.9 parameterized `<ds:SignatureMethod Algorithm="...#rsa-pss">`
/// carrying `<pss:RSAPSSParams>` into `(hash, mgf1_hash, salt_len)`.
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
