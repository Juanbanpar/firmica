//! Offline XMLDSig cryptographic verification of signed ETSI TS 119 612 Trusted Lists
//! and the EU List of Trusted Lists (LOTL).
//!
//! Verifies enveloped `<ds:Signature>` over `<TrustServiceStatusList>` against caller-supplied
//! pinned signing certificates (for example European Commission OJ LOTL pivot certificates or
//! Member State TSL signing certificates extracted from a verified LOTL's `PointersToOtherTSL`).

use crate::{
    chain::{is_valid_at, verify_certificate_chain, ChainStatus, TrustAnchor},
    revocation::{verify_crl, verify_ocsp_response, RevocationStatus},
    tsl::{parse_trusted_list_doc, TrustedListSummary, TslError, MAX_TSL_BYTES},
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bergshamra_c14n::{canonicalize, canonicalize_doc, C14nMode};
use bergshamra_xml::{NodeSet, XmlDocument};
use der::Decode;
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_ecdsa_with_digest, check_signature, legacy_sha1_digest, Integrity},
    DigestAlgorithm, SignatureAlgorithm,
};
use roxmltree::{Document, Node, ParsingOptions};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime},
};
use x509_cert::Certificate;

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const EC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const C14N_11: &str = "http://www.w3.org/2009/xml-c14n11";
const EXC: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const XPATH_FILTER2: &str = "http://www.w3.org/2002/06/xmldsig-filter2";
const SHA1: &str = "http://www.w3.org/2000/09/xmldsig#sha1";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#sha384";
const SHA512: &str = "http://www.w3.org/2001/04/xmlenc#sha512";

const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const RSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384";
const RSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512";
const RSA_PSS_SHA256: &str = "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1";
const RSA_PSS_SHA384: &str = "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-MGF1";
const RSA_PSS_SHA512: &str = "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-MGF1";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
const ECDSA_SHA384: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384";
const ECDSA_SHA512: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512";
const EDDSA_ED25519: &str = "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519";

const MAX_XML_DEPTH: usize = 128;
const MAX_REFERENCES: usize = 32;

/// Policy controlling signed ETSI TS 119 612 Trusted List verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TslVerificationPolicy {
    /// Reject Trusted Lists whose `NextUpdate` instant precedes the verification clock.
    pub enforce_next_update: bool,
    /// Permit legacy SHA-1 `<ds:Reference>` digests when verifying historical TSL snapshots.
    pub allow_sha1_reference_digest: bool,
    /// Optional `TLFreshness` maximum age since `ListIssueDateTime` (rejects with [`TslError::Stale`]).
    pub max_freshness: Option<Duration>,
    /// Optional CRLs used to check revocation of the TSL signing certificate.
    pub signer_crls_der: Vec<Vec<u8>>,
    /// Optional OCSP responses used to check revocation of the TSL signing certificate.
    pub signer_ocsps_der: Vec<Vec<u8>>,
    /// Optional intermediate issuer certificates for TSL signer chain & revocation checks.
    pub signer_intermediates_der: Vec<Vec<u8>>,
    /// When `true`, reject a TSL whose signing certificate has no valid `Good` revocation status.
    pub require_signer_revocation: bool,
}

impl Default for TslVerificationPolicy {
    fn default() -> Self {
        Self {
            enforce_next_update: true,
            allow_sha1_reference_digest: false,
            max_freshness: None,
            signer_crls_der: Vec::new(),
            signer_ocsps_der: Vec::new(),
            signer_intermediates_der: Vec::new(),
            require_signer_revocation: false,
        }
    }
}

/// Parse an ETSI TS 119 612 Trusted List or EU LOTL XML document **and** verify its
/// enveloped XMLDSig signature against `trusted_signers` at `at_time`.
///
/// Uses [`TslVerificationPolicy::default`] (enforces `NextUpdate` freshness and requires
/// SHA-2 digests). For verifying archived historical TSL snapshots past their `NextUpdate`,
/// use [`parse_verified_trusted_list_with_policy`].
///
/// Signer authorization succeeds when the TSL's signing certificate matches a certificate in
/// `trusted_signers` directly (the standard EU LOTL / OJ pivot pinning model) or chains to
/// `trusted_signers` under RFC 5280 at `at_time`.
pub fn parse_verified_trusted_list(
    xml_bytes: &[u8],
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
) -> Result<TrustedListSummary, TslError> {
    parse_verified_trusted_list_with_policy(
        xml_bytes,
        trusted_signers,
        at_time,
        &TslVerificationPolicy::default(),
    )
}

/// Parse and verify a signed ETSI TS 119 612 Trusted List or EU LOTL XML document under
/// an explicit [`TslVerificationPolicy`].
pub fn parse_verified_trusted_list_with_policy(
    xml_bytes: &[u8],
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    policy: &TslVerificationPolicy,
) -> Result<TrustedListSummary, TslError> {
    if xml_bytes.is_empty() || xml_bytes.len() > MAX_TSL_BYTES {
        return Err(TslError::Unsupported);
    }
    let xml = std::str::from_utf8(xml_bytes).map_err(|_| TslError::Invalid)?;
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 500_000,
            ..Default::default()
        },
    )
    .map_err(|_| TslError::Invalid)?;

    let root = doc.root_element();
    if root.tag_name().name() != "TrustServiceStatusList" {
        return Err(TslError::Invalid);
    }

    // Collect unique IDs and verify depth/security bounds.
    let mut ids: BTreeMap<&str, Node<'_, '_>> = BTreeMap::new();
    let mut top_signatures = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        if node.ancestors().take(MAX_XML_DEPTH + 2).count() > MAX_XML_DEPTH + 1 {
            return Err(TslError::Unsupported);
        }
        for attr in node.attributes() {
            if attr.namespace() == Some("http://www.w3.org/XML/1998/namespace")
                && attr.name() == "base"
            {
                return Err(TslError::Unsupported);
            }
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(TslError::Invalid);
            }
        }
        if node.has_tag_name((DS, "Signature")) {
            if node.parent() == Some(root) {
                top_signatures.push(node);
            } else {
                // Nested or unexpected signatures inside TSL body are unsupported.
                return Err(TslError::InvalidSignature);
            }
        }
    }

    if top_signatures.is_empty() {
        return Err(TslError::Unsigned);
    }
    if top_signatures.len() != 1 {
        return Err(TslError::InvalidSignature);
    }
    let signature = top_signatures[0];

    verify_enveloped_tsl_signature(xml, root, signature, &ids, trusted_signers, at_time, policy)?;

    let mut summary = parse_trusted_list_doc(&doc)?;
    if policy.enforce_next_update {
        if let Some(next_up) = summary.next_update_time {
            if at_time > next_up {
                return Err(TslError::Expired);
            }
        }
    }
    if let Some(max_age) = policy.max_freshness {
        if let Some(issued) = summary.list_issue_time {
            if at_time > issued + max_age {
                return Err(TslError::Stale);
            }
        }
    }
    summary.signature_verified = true;
    Ok(summary)
}

/// Verify an enveloped XMLDSig signature on an already-parsed XML document (used by
/// ETSI TS 119 602 XML LoTE verification as well as TSLs).
pub(crate) fn verify_enveloped_xml_root(
    xml: &str,
    doc: &Document<'_>,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    policy: &TslVerificationPolicy,
) -> Result<(), TslError> {
    let root = doc.root_element();
    let mut ids: BTreeMap<&str, Node<'_, '_>> = BTreeMap::new();
    let mut top_signatures = Vec::new();
    for node in doc.descendants().filter(Node::is_element) {
        if node.ancestors().take(MAX_XML_DEPTH + 2).count() > MAX_XML_DEPTH + 1 {
            return Err(TslError::Unsupported);
        }
        for attr in node.attributes() {
            if attr.namespace() == Some("http://www.w3.org/XML/1998/namespace")
                && attr.name() == "base"
            {
                return Err(TslError::Unsupported);
            }
            if matches!(attr.name(), "Id" | "ID" | "id") && ids.insert(attr.value(), node).is_some()
            {
                return Err(TslError::Invalid);
            }
        }
        if node.has_tag_name((DS, "Signature")) {
            if node.parent() == Some(root) {
                top_signatures.push(node);
            } else {
                return Err(TslError::InvalidSignature);
            }
        }
    }
    if top_signatures.is_empty() {
        return Err(TslError::Unsigned);
    }
    if top_signatures.len() != 1 {
        return Err(TslError::InvalidSignature);
    }
    verify_enveloped_tsl_signature(
        xml,
        root,
        top_signatures[0],
        &ids,
        trusted_signers,
        at_time,
        policy,
    )
}

enum VerifierAlg {
    Standard(SignatureAlgorithm),
    Ecdsa(DigestAlgorithm),
}

fn verify_enveloped_tsl_signature(
    xml: &str,
    root: Node<'_, '_>,
    signature: Node<'_, '_>,
    ids: &BTreeMap<&str, Node<'_, '_>>,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    policy: &TslVerificationPolicy,
) -> Result<(), TslError> {
    let signed_info = unique_child(signature, DS, "SignedInfo")?;
    let sig_value_node = unique_child(signature, DS, "SignatureValue")?;
    let sig_value = decode_b64_text(sig_value_node)?;

    let c14n_node = unique_child(signed_info, DS, "CanonicalizationMethod")?;
    let (signed_info_c14n, signed_info_prefixes) = parse_c14n_element(c14n_node)?;

    let sig_method = unique_child(signed_info, DS, "SignatureMethod")?;
    let verifier_alg = parse_sig_method(sig_method)?;

    // Extract candidate signing certificates from <ds:KeyInfo><ds:X509Data><ds:X509Certificate>.
    let key_info = unique_child(signature, DS, "KeyInfo")?;
    let mut embedded_certs_der = Vec::new();
    for x509_data in key_info
        .children()
        .filter(|n| n.has_tag_name((DS, "X509Data")))
    {
        for cert_node in x509_data
            .children()
            .filter(|n| n.has_tag_name((DS, "X509Certificate")))
        {
            let der = decode_b64_text(cert_node)?;
            if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
                return Err(TslError::InvalidSignature);
            }
            embedded_certs_der.push(der);
        }
    }
    if embedded_certs_der.is_empty() {
        return Err(TslError::InvalidSignature);
    }

    // Parse the full document with bergshamra-xml once for subtree canonicalization.
    let xml_doc = XmlDocument::parse(xml.to_owned()).map_err(|_| TslError::InvalidSignature)?;
    let uppsala_doc = xml_doc
        .parse_doc()
        .map_err(|_| TslError::InvalidSignature)?;
    let uppsala_ids = xml_doc
        .build_id_map(&uppsala_doc)
        .map_err(|_| TslError::Invalid)?;
    let si_elems = XmlDocument::find_elements(&uppsala_doc, DS, "SignedInfo");
    if si_elems.len() != 1 {
        return Err(TslError::InvalidSignature);
    }
    let si_nodes = NodeSet::tree_without_comments(si_elems[0], &uppsala_doc);
    let prefix_refs: Vec<&str> = signed_info_prefixes.iter().map(String::as_str).collect();
    let canonical_si = canonicalize_doc(
        &uppsala_doc,
        signed_info_c14n,
        Some(&si_nodes),
        &prefix_refs,
    )
    .map_err(|_| TslError::InvalidSignature)?;

    // Find the embedded certificate that actually verifies <ds:SignedInfo>.
    let mut matched_signer: Option<(Vec<u8>, Certificate)> = None;
    for der in &embedded_certs_der {
        let Ok(cert) = Certificate::from_der(der) else {
            continue;
        };
        let check = match verifier_alg {
            VerifierAlg::Standard(alg) => {
                check_signature(&cert, alg, &canonical_si, &sig_value, true)
            }
            VerifierAlg::Ecdsa(digest) => {
                check_ecdsa_with_digest(&cert, digest, &canonical_si, &sig_value, true)
            }
        };
        if check.status == Integrity::Valid {
            matched_signer = Some((der.clone(), cert));
            break;
        }
    }
    let (signer_der, signer_cert) = matched_signer.ok_or(TslError::InvalidSignature)?;

    // Verify signer trust against `trusted_signers` (direct pin OR RFC 5280 chain) and revocation.
    authorize_tsl_signer(
        &signer_der,
        &signer_cert,
        &embedded_certs_der,
        trusted_signers,
        at_time,
        policy,
    )?;

    // Verify every <ds:Reference> in <ds:SignedInfo>.
    let references: Vec<Node<'_, '_>> = signed_info
        .children()
        .filter(|n| n.has_tag_name((DS, "Reference")))
        .collect();
    if references.is_empty() || references.len() > MAX_REFERENCES {
        return Err(TslError::InvalidSignature);
    }

    let sig_range = signature.range();
    let mut covered_root = false;

    for reference in references {
        let uri = reference
            .attribute("URI")
            .ok_or(TslError::InvalidSignature)?;
        let digest_method = unique_child(reference, DS, "DigestMethod")?;
        let digest_alg_uri = digest_method
            .attribute("Algorithm")
            .ok_or(TslError::InvalidSignature)?;
        let digest_value_node = unique_child(reference, DS, "DigestValue")?;
        let expected_digest = decode_b64_text(digest_value_node)?;

        let (has_enveloped, c14n_mode, prefixes) = parse_reference_transforms(reference)?;
        let ref_prefix_refs: Vec<&str> = prefixes.iter().map(String::as_str).collect();

        let canonical_bytes = if uri.is_empty() {
            if !has_enveloped {
                return Err(TslError::InvalidSignature);
            }
            let stripped = strip_range(xml, sig_range.clone());
            covered_root = true;
            canonicalize(&stripped, c14n_mode, None, &ref_prefix_refs)
                .map_err(|_| TslError::InvalidSignature)?
        } else if let Some(target_id) = uri.strip_prefix('#') {
            if target_id.is_empty() {
                return Err(TslError::InvalidSignature);
            }
            let &target_node = ids.get(target_id).ok_or(TslError::InvalidSignature)?;
            if target_node == root {
                if !has_enveloped {
                    return Err(TslError::InvalidSignature);
                }
                let stripped = strip_range(xml, sig_range.clone());
                covered_root = true;
                canonicalize(&stripped, c14n_mode, None, &ref_prefix_refs)
                    .map_err(|_| TslError::InvalidSignature)?
            } else {
                if has_enveloped {
                    return Err(TslError::InvalidSignature);
                }
                let uppsala_target = XmlDocument::find_by_id(&uppsala_doc, &uppsala_ids, target_id)
                    .ok_or(TslError::InvalidSignature)?;
                let nodes = NodeSet::tree_without_comments(uppsala_target, &uppsala_doc);
                canonicalize_doc(&uppsala_doc, c14n_mode, Some(&nodes), &ref_prefix_refs)
                    .map_err(|_| TslError::InvalidSignature)?
            }
        } else {
            // External URIs are forbidden offline (fail closed).
            return Err(TslError::InvalidSignature);
        };

        verify_digest(
            digest_alg_uri,
            &canonical_bytes,
            &expected_digest,
            policy.allow_sha1_reference_digest,
        )?;
    }

    if !covered_root {
        return Err(TslError::InvalidSignature);
    }

    Ok(())
}

fn authorize_tsl_signer(
    signer_der: &[u8],
    signer_cert: &Certificate,
    embedded_certs: &[Vec<u8>],
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    policy: &TslVerificationPolicy,
) -> Result<(), TslError> {
    if trusted_signers.is_empty() {
        return Err(TslError::UntrustedSigner);
    }
    let mut intermediates: Vec<Vec<u8>> = embedded_certs
        .iter()
        .filter(|c| c.as_slice() != signer_der)
        .cloned()
        .collect();
    for extra in &policy.signer_intermediates_der {
        if extra.as_slice() != signer_der && !intermediates.contains(extra) {
            intermediates.push(extra.clone());
        }
    }

    // 1. Direct pinned signer certificate match (standard ETSI TS 119 612 LOTL/TSL model).
    let issuer_der: Option<Vec<u8>> = if trusted_signers
        .iter()
        .any(|anchor| anchor.certificate_der.as_slice() == signer_der)
    {
        if !is_valid_at(signer_cert, at_time) {
            return Err(TslError::SignerExpired);
        }
        // Still locate issuer if revocation data is supplied.
        let chain = verify_certificate_chain(signer_der, &intermediates, trusted_signers, at_time);
        chain.issuer_der.or_else(|| {
            intermediates
                .iter()
                .find(|cand| {
                    Certificate::from_der(cand).ok().is_some_and(|c| {
                        c.tbs_certificate.subject == signer_cert.tbs_certificate.issuer
                    })
                })
                .cloned()
        })
    } else {
        // 2. Chain verification against caller-supplied trust anchors.
        let chain = verify_certificate_chain(signer_der, &intermediates, trusted_signers, at_time);
        match chain.status {
            ChainStatus::Trusted { .. } => chain.issuer_der,
            ChainStatus::ExpiredOrNotYetValid => return Err(TslError::SignerExpired),
            _ => return Err(TslError::UntrustedSigner),
        }
    };

    // 3. Optional TSL signer revocation check when CRL/OCSP data is supplied or required.
    if policy.require_signer_revocation
        || !policy.signer_ocsps_der.is_empty()
        || !policy.signer_crls_der.is_empty()
    {
        let mut saw_good = false;
        if let Some(iss_der) = issuer_der.as_deref() {
            for ocsp in &policy.signer_ocsps_der {
                match verify_ocsp_response(ocsp, signer_der, iss_der, at_time) {
                    RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. } => {
                        return Err(TslError::SignerRevoked);
                    }
                    RevocationStatus::Good { .. } => {
                        saw_good = true;
                    }
                    _ => {}
                }
            }
            for crl in &policy.signer_crls_der {
                match verify_crl(crl, signer_der, iss_der, at_time) {
                    RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. } => {
                        return Err(TslError::SignerRevoked);
                    }
                    RevocationStatus::Good { .. } => {
                        saw_good = true;
                    }
                    _ => {}
                }
            }
        }
        if policy.require_signer_revocation && !saw_good {
            return Err(TslError::SignerRevoked);
        }
    }

    Ok(())
}

fn parse_c14n_mode(uri: &str) -> Option<C14nMode> {
    match uri {
        C14N_10 => Some(C14nMode::Inclusive),
        C14N_11 => Some(C14nMode::Inclusive11),
        EXC => Some(C14nMode::Exclusive),
        _ => None,
    }
}

fn parse_c14n_element(node: Node<'_, '_>) -> Result<(C14nMode, Vec<String>), TslError> {
    let alg = node
        .attribute("Algorithm")
        .ok_or(TslError::InvalidSignature)?;
    let mode = parse_c14n_mode(alg).ok_or(TslError::InvalidSignature)?;
    let mut prefixes = Vec::new();
    for child in node.children().filter(Node::is_element) {
        if child.has_tag_name((EC, "InclusiveNamespaces")) {
            if let Some(list) = child.attribute("PrefixList") {
                for p in list.split_whitespace() {
                    prefixes.push(p.to_owned());
                }
            }
        } else {
            return Err(TslError::InvalidSignature);
        }
    }
    Ok((mode, prefixes))
}

fn parse_reference_transforms(
    reference: Node<'_, '_>,
) -> Result<(bool, C14nMode, Vec<String>), TslError> {
    let Ok(container) = unique_child(reference, DS, "Transforms") else {
        // W3C XMLDSig §4.4.3.2: omitted Transforms defaults to Inclusive C14N 1.0.
        return Ok((false, C14nMode::Inclusive, Vec::new()));
    };
    let mut has_enveloped = false;
    let mut c14n_mode: Option<C14nMode> = None;
    let mut prefixes = Vec::new();
    let mut count = 0usize;
    for t in container.children().filter(Node::is_element) {
        count += 1;
        if count > 4 || !t.has_tag_name((DS, "Transform")) {
            return Err(TslError::InvalidSignature);
        }
        let alg = t.attribute("Algorithm").ok_or(TslError::InvalidSignature)?;
        if alg == ENVELOPED {
            if has_enveloped || c14n_mode.is_some() || t.children().any(|n| n.is_element()) {
                return Err(TslError::InvalidSignature);
            }
            has_enveloped = true;
        } else if alg == XPATH_FILTER2 {
            if has_enveloped || c14n_mode.is_some() || !is_subtract_signature_xpath(t) {
                return Err(TslError::InvalidSignature);
            }
            has_enveloped = true;
        } else if let Some(mode) = parse_c14n_mode(alg) {
            if c14n_mode.is_some() {
                return Err(TslError::InvalidSignature);
            }
            let (parsed_mode, parsed_prefixes) = parse_c14n_element(t)?;
            debug_assert_eq!(mode, parsed_mode);
            c14n_mode = Some(parsed_mode);
            prefixes = parsed_prefixes;
        } else {
            return Err(TslError::InvalidSignature);
        }
    }
    Ok((
        has_enveloped,
        c14n_mode.unwrap_or(C14nMode::Inclusive),
        prefixes,
    ))
}

fn is_subtract_signature_xpath(transform: Node<'_, '_>) -> bool {
    let mut children = transform.children().filter(Node::is_element);
    let Some(xpath) = children.next() else {
        return false;
    };
    if children.next().is_some() {
        return false;
    }
    if !xpath.has_tag_name((XPATH_FILTER2, "XPath")) {
        return false;
    }
    if xpath.attribute("Filter") != Some("subtract") {
        return false;
    }
    let expr = xpath.text().unwrap_or_default().trim();
    expr == "/descendant::ds:Signature" || expr == "descendant::ds:Signature"
}

fn parse_sig_method(sig_method: Node<'_, '_>) -> Result<VerifierAlg, TslError> {
    let alg = sig_method
        .attribute("Algorithm")
        .ok_or(TslError::InvalidSignature)?;
    match alg {
        RSA_SHA256 => Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPkcs1v15Sha256)),
        RSA_SHA384 => Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPkcs1v15Sha384)),
        RSA_SHA512 => Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPkcs1v15Sha512)),
        "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-256" => Ok(VerifierAlg::Standard(
            SignatureAlgorithm::RsaPkcs1v15Sha3_256,
        )),
        "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-384" => Ok(VerifierAlg::Standard(
            SignatureAlgorithm::RsaPkcs1v15Sha3_384,
        )),
        "http://www.w3.org/2007/05/xmldsig-more#rsa-sha3-512" => Ok(VerifierAlg::Standard(
            SignatureAlgorithm::RsaPkcs1v15Sha3_512,
        )),
        RSA_PSS_SHA256 => Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPssSha256)),
        RSA_PSS_SHA384 => Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPssSha384)),
        RSA_PSS_SHA512 => Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPssSha512)),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-256-rsa-MGF1" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPssSha3_256))
        }
        "http://www.w3.org/2007/05/xmldsig-more#sha3-384-rsa-MGF1" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPssSha3_384))
        }
        "http://www.w3.org/2007/05/xmldsig-more#sha3-512-rsa-MGF1" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::RsaPssSha3_512))
        }
        ECDSA_SHA256 => Ok(VerifierAlg::Ecdsa(DigestAlgorithm::Sha256)),
        ECDSA_SHA384 => Ok(VerifierAlg::Ecdsa(DigestAlgorithm::Sha384)),
        ECDSA_SHA512 => Ok(VerifierAlg::Ecdsa(DigestAlgorithm::Sha512)),
        "http://www.w3.org/2007/05/xmldsig-more#ecdsa-sha3-256" => {
            Ok(VerifierAlg::Ecdsa(DigestAlgorithm::Sha3_256))
        }
        "http://www.w3.org/2007/05/xmldsig-more#ecdsa-sha3-384" => {
            Ok(VerifierAlg::Ecdsa(DigestAlgorithm::Sha3_384))
        }
        "http://www.w3.org/2007/05/xmldsig-more#ecdsa-sha3-512" => {
            Ok(VerifierAlg::Ecdsa(DigestAlgorithm::Sha3_512))
        }
        EDDSA_ED25519 => Ok(VerifierAlg::Standard(SignatureAlgorithm::Ed25519)),
        "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::Ed448))
        }
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::MlDsa44))
        }
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::MlDsa65))
        }
        "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::MlDsa87))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaSha2_128s))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaSha2_128f))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaSha2_192s))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaSha2_192f))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaSha2_256s))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaSha2_256f))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaShake128s))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaShake128f))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaShake192s))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaShake192f))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaShake256s))
        }
        "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f" => {
            Ok(VerifierAlg::Standard(SignatureAlgorithm::SlhDsaShake256f))
        }
        _ => Err(TslError::InvalidSignature),
    }
}

fn verify_digest(
    alg_uri: &str,
    data: &[u8],
    expected: &[u8],
    allow_sha1: bool,
) -> Result<(), TslError> {
    let actual: Vec<u8> = match alg_uri {
        SHA256 => DigestAlgorithm::Sha256.digest(data),
        SHA384 => DigestAlgorithm::Sha384.digest(data),
        SHA512 => DigestAlgorithm::Sha512.digest(data),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-256" => DigestAlgorithm::Sha3_256.digest(data),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-384" => DigestAlgorithm::Sha3_384.digest(data),
        "http://www.w3.org/2007/05/xmldsig-more#sha3-512" => DigestAlgorithm::Sha3_512.digest(data),
        SHA1 if allow_sha1 => legacy_sha1_digest(data).to_vec(),
        _ => return Err(TslError::InvalidSignature),
    };
    if actual.as_slice() == expected {
        Ok(())
    } else {
        Err(TslError::InvalidSignature)
    }
}

fn unique_child<'a, 'i>(
    parent: Node<'a, 'i>,
    ns: &str,
    name: &str,
) -> Result<Node<'a, 'i>, TslError> {
    let mut matches = parent.children().filter(|n| n.has_tag_name((ns, name)));
    match (matches.next(), matches.next()) {
        (Some(node), None) => Ok(node),
        _ => Err(TslError::InvalidSignature),
    }
}

fn decode_b64_text(node: Node<'_, '_>) -> Result<Vec<u8>, TslError> {
    if node.children().any(|n| n.is_element()) {
        return Err(TslError::InvalidSignature);
    }
    let raw: String = node
        .children()
        .filter(Node::is_text)
        .filter_map(|n| n.text())
        .collect();
    let stripped: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    if stripped.is_empty() {
        return Err(TslError::InvalidSignature);
    }
    B64.decode(&stripped)
        .map_err(|_| TslError::InvalidSignature)
}

fn strip_range(xml: &str, range: std::ops::Range<usize>) -> String {
    let mut out = String::with_capacity(xml.len().saturating_sub(range.len()));
    out.push_str(&xml[..range.start]);
    out.push_str(&xml[range.end..]);
    out
}
