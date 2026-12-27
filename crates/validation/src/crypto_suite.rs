//! ETSI TS 119 322 machine-readable cryptographic suite catalog parser (XML Annex A &
//! JSON Annex B) aligned with ETSI TS 119 312 and EU DSS `dss-policy-crypto-{xml,json}`.
//!
//! Translates `<SecuritySuitabilityPolicy>` (XML, RFC 5698 / `urn:ietf:params:xml:ns:dssc` +
//! `http://uri.etsi.org/19322/v1.1.1#`) and JSON `SecuritySuitabilityPolicy` catalogs into
//! structured [`CryptographicSuiteCatalog`] metadata and a validation-ready
//! [`CryptoValidationPolicy`].
//!
//! Strictly offline: rejects DTDs/entities, enforces byte limits, and performs no I/O.

use crate::{
    crypto_policy::{CryptoValidationPolicy, RsaKeySizeRule},
    time::parse_iso8601_time,
};
use firmica_signing::{DigestAlgorithm, SignatureAlgorithm};
use roxmltree::{Document, Node, ParsingOptions};
use serde_json::Value;
use std::time::SystemTime;

/// Maximum accepted XML or JSON cryptographic suite catalog size (4 MiB).
pub const MAX_CRYPTO_SUITE_BYTES: usize = 4 * 1024 * 1024;

/// IETF RFC 5698 DSSC XML namespace URI used by ETSI TS 119 322 Annex A.
pub const DSSC_XML_NS: &str = "urn:ietf:params:xml:ns:dssc";

/// ETSI TS 119 322 XML extension namespace URI.
pub const ETSI_19322_NS: &str = "http://uri.etsi.org/19322/v1.1.1#";

/// Failure parsing an ETSI TS 119 322 XML or JSON cryptographic suite catalog.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CryptoSuiteError {
    /// Input is empty or exceeds [`MAX_CRYPTO_SUITE_BYTES`].
    #[error("cryptographic suite catalog exceeds size limit")]
    InputTooLarge,
    /// Input is malformed XML/JSON, contains a forbidden DTD, or lacks `SecuritySuitabilityPolicy`.
    #[error("invalid ETSI TS 119 322 cryptographic suite catalog")]
    InvalidFormat,
}

/// Suitability recommendation level for one evaluated cryptographic algorithm entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SuitabilityRecommendation {
    /// Recommended / permitted for signature creation and validation.
    Recommended,
    /// Legacy / acceptable only before its validity end date.
    Legacy,
    /// Explicitly disallowed / prohibited.
    Disallowed,
}

/// One `<Algorithm>` / `Algorithm[]` entry parsed from an ETSI TS 119 322 catalog.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CryptographicSuiteEntry {
    /// Human-readable algorithm name (if provided).
    pub name: Option<String>,
    /// Canonical OID (e.g. `2.16.840.1.101.3.4.3.18`) or URI (e.g. XMLDSig URI).
    pub identifier: String,
    /// Suitability recommendation for this evaluation window.
    pub recommendation: SuitabilityRecommendation,
    /// Optional minimum key length in bits (`Parameter` / `KeyLength` / `min`).
    pub min_key_bits: Option<u32>,
    /// Optional evaluation validity start instant.
    pub valid_from: Option<SystemTime>,
    /// Optional evaluation validity end (expiration / sunset) instant.
    pub valid_until: Option<SystemTime>,
}

/// Parsed ETSI TS 119 322 machine-readable cryptographic suite catalog (XML or JSON).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CryptographicSuiteCatalog {
    /// Catalog policy name (`PolicyName/Name`).
    pub policy_name: Option<String>,
    /// Catalog publisher (`Publisher/Name`).
    pub publisher: Option<String>,
    /// Policy issue date (`PolicyIssueDate`).
    pub issue_date: Option<SystemTime>,
    /// Optional next update date (`NextUpdate`).
    pub next_update: Option<SystemTime>,
    /// Individual evaluated algorithm entries.
    pub entries: Vec<CryptographicSuiteEntry>,
}

impl CryptographicSuiteCatalog {
    /// Convert this catalog into a Firmica [`CryptoValidationPolicy`] for validation-time checks.
    ///
    /// Algorithms present in the catalog with `Recommended` or `Legacy` status are enabled
    /// (with their `valid_until` sunset timestamps and minimum key-length rules applied);
    /// algorithms explicitly marked `Disallowed` are rejected.
    pub fn to_crypto_policy(&self) -> CryptoValidationPolicy {
        let mut policy = CryptoValidationPolicy {
            digest_expirations: Vec::new(),
            disallowed_digests: Vec::new(),
            signature_expirations: Vec::new(),
            rsa_key_size_rules: Vec::new(),
            min_rsa_bits: 1024,
            sha1_expiration: None,
            ripemd160_expiration: None,
            dsa_expiration: None,
            allow_rsa: false,
            allow_rsa_pss: false,
            allow_ed25519: false,
            allow_ed448: false,
            allow_ml_dsa: false,
            allow_slh_dsa: false,
            allow_ecdsa_nist: false,
            allow_brainpool: false,
            min_ecdsa_bits: 256,
            min_dsa_bits: 2048,
        };

        let mut saw_any_digest = false;
        let mut allowed_digests: Vec<DigestAlgorithm> = Vec::new();

        for entry in &self.entries {
            let id = entry.identifier.trim();
            if let Some(digest) = parse_digest_identifier(id, entry.name.as_deref()) {
                saw_any_digest = true;
                match entry.recommendation {
                    SuitabilityRecommendation::Disallowed => {
                        if !policy.disallowed_digests.contains(&digest) {
                            policy.disallowed_digests.push(digest);
                        }
                    }
                    SuitabilityRecommendation::Recommended | SuitabilityRecommendation::Legacy => {
                        if !allowed_digests.contains(&digest) {
                            allowed_digests.push(digest);
                        }
                        if let Some(end) = entry.valid_until {
                            update_latest_digest_expiration(&mut policy, digest, end);
                        } else {
                            // Unbounded recommendation overrides any earlier sunset for this digest.
                            policy.digest_expirations.retain(|(d, _)| *d != digest);
                        }
                        if digest == DigestAlgorithm::Sha1 {
                            policy.sha1_expiration = entry.valid_until;
                        } else if digest == DigestAlgorithm::Ripemd160 {
                            policy.ripemd160_expiration = entry.valid_until;
                        }
                    }
                }
                continue;
            }

            if let Some(sig) = parse_signature_identifier(id, entry.name.as_deref()) {
                apply_signature_entry(&mut policy, sig, entry);
                continue;
            }

            // Family-level identifier (e.g. "RSA", "RSASSA-PSS", "ECDSA", "ML-DSA", "SLH-DSA").
            apply_family_entry(&mut policy, id, entry.name.as_deref(), entry);
        }

        if saw_any_digest {
            for candidate in [
                DigestAlgorithm::Sha1,
                DigestAlgorithm::Sha224,
                DigestAlgorithm::Sha256,
                DigestAlgorithm::Sha384,
                DigestAlgorithm::Sha512,
                DigestAlgorithm::Sha3_224,
                DigestAlgorithm::Sha3_256,
                DigestAlgorithm::Sha3_384,
                DigestAlgorithm::Sha3_512,
                DigestAlgorithm::Ripemd160,
            ] {
                if !allowed_digests.contains(&candidate)
                    && !policy.disallowed_digests.contains(&candidate)
                {
                    policy.disallowed_digests.push(candidate);
                }
            }
        }

        policy
    }
}

/// Parse an ETSI TS 119 322 Annex A XML `<SecuritySuitabilityPolicy>` document.
pub fn parse_crypto_suite_xml(xml: &[u8]) -> Result<CryptographicSuiteCatalog, CryptoSuiteError> {
    if xml.is_empty() || xml.len() > MAX_CRYPTO_SUITE_BYTES {
        return Err(CryptoSuiteError::InputTooLarge);
    }
    let text = std::str::from_utf8(xml).map_err(|_| CryptoSuiteError::InvalidFormat)?;
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 50_000,
            ..Default::default()
        },
    )
    .map_err(|_| CryptoSuiteError::InvalidFormat)?;
    let root = doc.root_element();
    if root.tag_name().name() != "SecuritySuitabilityPolicy" {
        return Err(CryptoSuiteError::InvalidFormat);
    }

    let policy_name = child_by_name(root, "PolicyName")
        .and_then(|n| child_by_name(n, "Name"))
        .and_then(text_trimmed);
    let publisher = child_by_name(root, "Publisher")
        .and_then(|n| child_by_name(n, "Name"))
        .and_then(text_trimmed);
    let issue_date = child_by_name(root, "PolicyIssueDate")
        .and_then(text_trimmed)
        .and_then(|s| parse_suite_time(&s));
    let next_update = child_by_name(root, "NextUpdate")
        .and_then(text_trimmed)
        .and_then(|s| parse_suite_time(&s));

    let mut entries = Vec::new();
    for alg_node in root
        .children()
        .filter(|n| n.is_element() && n.tag_name().name() == "Algorithm")
    {
        let id_node = child_by_name(alg_node, "AlgorithmIdentifier");
        let name = id_node
            .and_then(|n| child_by_name(n, "Name"))
            .and_then(text_trimmed);
        let identifier = id_node
            .and_then(|n| {
                child_by_name(n, "ObjectIdentifier")
                    .or_else(|| child_by_name(n, "URI"))
                    .or_else(|| child_by_name(n, "Algorithm"))
                    .or_else(|| child_by_name(n, "Name"))
            })
            .and_then(text_trimmed);
        let Some(identifier) = identifier else {
            continue;
        };

        let eval_nodes: Vec<Node<'_, '_>> = alg_node
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "Evaluation")
            .collect();
        if eval_nodes.is_empty() {
            entries.push(CryptographicSuiteEntry {
                name,
                identifier,
                recommendation: SuitabilityRecommendation::Recommended,
                min_key_bits: None,
                valid_from: None,
                valid_until: None,
            });
            continue;
        }
        for eval in eval_nodes {
            let valid_from = child_by_name(eval, "Validity")
                .and_then(|v| child_by_name(v, "Start"))
                .and_then(text_trimmed)
                .and_then(|s| parse_suite_time(&s));
            let valid_until = child_by_name(eval, "Validity")
                .and_then(|v| child_by_name(v, "End"))
                .and_then(text_trimmed)
                .and_then(|s| parse_suite_time(&s));
            let recommendation = extract_xml_recommendation(eval);
            let min_key_bits = extract_xml_min_key_bits(eval);
            entries.push(CryptographicSuiteEntry {
                name: name.clone(),
                identifier: identifier.clone(),
                recommendation,
                min_key_bits,
                valid_from,
                valid_until,
            });
        }
    }

    Ok(CryptographicSuiteCatalog {
        policy_name,
        publisher,
        issue_date,
        next_update,
        entries,
    })
}

/// Parse an ETSI TS 119 322 Annex B JSON `SecuritySuitabilityPolicy` document.
pub fn parse_crypto_suite_json(json: &[u8]) -> Result<CryptographicSuiteCatalog, CryptoSuiteError> {
    if json.is_empty() || json.len() > MAX_CRYPTO_SUITE_BYTES {
        return Err(CryptoSuiteError::InputTooLarge);
    }
    let root: Value = serde_json::from_slice(json).map_err(|_| CryptoSuiteError::InvalidFormat)?;
    let policy_obj = root
        .get("SecuritySuitabilityPolicy")
        .or_else(|| root.get("securitySuitabilityPolicy"))
        .and_then(Value::as_object)
        .ok_or(CryptoSuiteError::InvalidFormat)?;

    let policy_name = policy_obj
        .get("PolicyName")
        .or_else(|| policy_obj.get("policyName"))
        .and_then(|v| v.get("Name").or_else(|| v.get("name")))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string());
    let publisher = policy_obj
        .get("Publisher")
        .or_else(|| policy_obj.get("publisher"))
        .and_then(|v| v.get("Name").or_else(|| v.get("name")))
        .and_then(Value::as_str)
        .map(|s| s.trim().to_string());
    let issue_date = policy_obj
        .get("PolicyIssueDate")
        .or_else(|| policy_obj.get("policyIssueDate"))
        .and_then(Value::as_str)
        .and_then(parse_suite_time);
    let next_update = policy_obj
        .get("NextUpdate")
        .or_else(|| policy_obj.get("nextUpdate"))
        .and_then(Value::as_str)
        .and_then(parse_suite_time);

    let mut entries = Vec::new();
    let algs = policy_obj
        .get("Algorithm")
        .or_else(|| policy_obj.get("algorithm"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    for alg in &algs {
        let id_obj = alg
            .get("AlgorithmIdentifier")
            .or_else(|| alg.get("algorithmIdentifier"));
        let name = id_obj
            .and_then(|v| v.get("Name").or_else(|| v.get("name")))
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string());
        let identifier = id_obj
            .and_then(|v| {
                v.get("ObjectIdentifier")
                    .or_else(|| v.get("objectIdentifier"))
                    .or_else(|| v.get("URI"))
                    .or_else(|| v.get("uri"))
                    .or_else(|| v.get("Algorithm"))
                    .or_else(|| v.get("algorithm"))
                    .or_else(|| v.get("Name"))
                    .or_else(|| v.get("name"))
            })
            .and_then(Value::as_str)
            .map(|s| s.trim().to_string());
        let Some(identifier) = identifier else {
            continue;
        };

        let eval_val = alg.get("Evaluation").or_else(|| alg.get("evaluation"));
        let evals: Vec<&Value> = match eval_val {
            Some(Value::Array(arr)) => arr.iter().collect(),
            Some(obj @ Value::Object(_)) => vec![obj],
            _ => Vec::new(),
        };

        if evals.is_empty() {
            entries.push(CryptographicSuiteEntry {
                name,
                identifier,
                recommendation: SuitabilityRecommendation::Recommended,
                min_key_bits: None,
                valid_from: None,
                valid_until: None,
            });
            continue;
        }

        for eval in evals {
            let validity = eval.get("Validity").or_else(|| eval.get("validity"));
            let valid_from = validity
                .and_then(|v| v.get("Start").or_else(|| v.get("start")))
                .and_then(Value::as_str)
                .and_then(parse_suite_time);
            let valid_until = validity
                .and_then(|v| v.get("End").or_else(|| v.get("end")))
                .and_then(Value::as_str)
                .and_then(parse_suite_time);
            let recommendation = extract_json_recommendation(eval);
            let min_key_bits = extract_json_min_key_bits(eval);
            entries.push(CryptographicSuiteEntry {
                name: name.clone(),
                identifier: identifier.clone(),
                recommendation,
                min_key_bits,
                valid_from,
                valid_until,
            });
        }
    }

    Ok(CryptographicSuiteCatalog {
        policy_name,
        publisher,
        issue_date,
        next_update,
        entries,
    })
}

fn child_by_name<'a, 'i>(node: Node<'a, 'i>, local_name: &str) -> Option<Node<'a, 'i>> {
    node.children()
        .find(|n| n.is_element() && n.tag_name().name() == local_name)
}

fn text_trimmed(node: Node<'_, '_>) -> Option<String> {
    let text = node.text()?.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn parse_suite_time(raw: &str) -> Option<SystemTime> {
    let trimmed = raw.trim();
    if let Some(ts) = parse_iso8601_time(trimmed) {
        return Some(ts);
    }
    // Accept date-only YYYY-MM-DD (used in ETSI TS 119 322 validity tables).
    if trimmed.len() == 10 && trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-' {
        return parse_iso8601_time(&format!("{trimmed}T00:00:00Z"));
    }
    // Accept fractional seconds or +00:00 / +01:00 offsets by normalizing prefix YYYY-MM-DDTHH:MM:SS.
    if trimmed.len() >= 19 && trimmed.as_bytes()[10] == b'T' {
        return parse_iso8601_time(&format!("{}Z", &trimmed[..19]));
    }
    None
}

fn parse_recommendation(raw: &str) -> SuitabilityRecommendation {
    match raw.trim().to_ascii_lowercase().as_str() {
        "legacy" | "l" | "deprecated" | "conditional" => SuitabilityRecommendation::Legacy,
        "disallowed" | "not_recommended" | "not-recommended" | "prohibited" | "rejected"
        | "forbidden" => SuitabilityRecommendation::Disallowed,
        _ => SuitabilityRecommendation::Recommended,
    }
}

fn extract_xml_recommendation(eval: Node<'_, '_>) -> SuitabilityRecommendation {
    for desc in eval.descendants().filter(|n| n.is_element()) {
        if matches!(desc.tag_name().name(), "Recommendation" | "Suitability") {
            if let Some(txt) = text_trimmed(desc) {
                return parse_recommendation(&txt);
            }
        }
    }
    SuitabilityRecommendation::Recommended
}

fn extract_xml_min_key_bits(eval: Node<'_, '_>) -> Option<u32> {
    for desc in eval.descendants().filter(|n| n.is_element()) {
        match desc.tag_name().name() {
            "KeyLength" | "Min" => {
                if let Some(bits) = text_trimmed(desc).and_then(|s| s.parse::<u32>().ok()) {
                    return Some(bits);
                }
            }
            "Parameter" => {
                if let Some(min_node) =
                    child_by_name(desc, "Min").or_else(|| child_by_name(desc, "KeyLength"))
                {
                    if let Some(bits) = text_trimmed(min_node).and_then(|s| s.parse::<u32>().ok()) {
                        return Some(bits);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_json_recommendation(eval: &Value) -> SuitabilityRecommendation {
    fn find_rec(v: &Value) -> Option<&str> {
        match v {
            Value::Object(map) => {
                for key in ["Recommendation", "recommendation"] {
                    if let Some(s) = map.get(key).and_then(Value::as_str) {
                        return Some(s);
                    }
                }
                for val in map.values() {
                    if let Some(found) = find_rec(val) {
                        return Some(found);
                    }
                }
                None
            }
            Value::Array(arr) => arr.iter().find_map(find_rec),
            _ => None,
        }
    }
    find_rec(eval)
        .map(parse_recommendation)
        .unwrap_or(SuitabilityRecommendation::Recommended)
}

fn extract_json_min_key_bits(eval: &Value) -> Option<u32> {
    fn find_bits(v: &Value) -> Option<u32> {
        match v {
            Value::Object(map) => {
                for key in ["KeyLength", "keyLength", "Min", "min"] {
                    if let Some(n) = map.get(key).and_then(Value::as_u64) {
                        return u32::try_from(n).ok();
                    }
                    if let Some(s) = map.get(key).and_then(Value::as_str) {
                        if let Ok(n) = s.trim().parse::<u32>() {
                            return Some(n);
                        }
                    }
                }
                for val in map.values() {
                    if let Some(found) = find_bits(val) {
                        return Some(found);
                    }
                }
                None
            }
            Value::Array(arr) => arr.iter().find_map(find_bits),
            _ => None,
        }
    }
    find_bits(eval)
}

fn update_latest_digest_expiration(
    policy: &mut CryptoValidationPolicy,
    digest: DigestAlgorithm,
    end: SystemTime,
) {
    if let Some((_, existing)) = policy
        .digest_expirations
        .iter_mut()
        .find(|(d, _)| *d == digest)
    {
        if end > *existing {
            *existing = end;
        }
    } else {
        policy.digest_expirations.push((digest, end));
    }
}

fn parse_digest_identifier(id: &str, name: Option<&str>) -> Option<DigestAlgorithm> {
    let check = |s: &str| match s.trim().to_ascii_lowercase().as_str() {
        "1.3.14.3.2.26" | "http://www.w3.org/2000/09/xmldsig#sha1" | "sha1" | "sha-1" => {
            Some(DigestAlgorithm::Sha1)
        }
        "2.16.840.1.101.3.4.2.4"
        | "http://www.w3.org/2001/04/xmldsig-more#sha224"
        | "sha224"
        | "sha-224" => Some(DigestAlgorithm::Sha224),
        "2.16.840.1.101.3.4.2.1"
        | "http://www.w3.org/2001/04/xmlenc#sha256"
        | "sha256"
        | "sha-256" => Some(DigestAlgorithm::Sha256),
        "2.16.840.1.101.3.4.2.2"
        | "http://www.w3.org/2001/04/xmldsig-more#sha384"
        | "sha384"
        | "sha-384" => Some(DigestAlgorithm::Sha384),
        "2.16.840.1.101.3.4.2.3"
        | "http://www.w3.org/2001/04/xmlenc#sha512"
        | "sha512"
        | "sha-512" => Some(DigestAlgorithm::Sha512),
        "2.16.840.1.101.3.4.2.7"
        | "http://www.w3.org/2007/05/xmldsig-more#sha3-224"
        | "sha3-224"
        | "sha3_224" => Some(DigestAlgorithm::Sha3_224),
        "2.16.840.1.101.3.4.2.8"
        | "http://www.w3.org/2007/05/xmldsig-more#sha3-256"
        | "sha3-256"
        | "sha3_256" => Some(DigestAlgorithm::Sha3_256),
        "2.16.840.1.101.3.4.2.9"
        | "http://www.w3.org/2007/05/xmldsig-more#sha3-384"
        | "sha3-384"
        | "sha3_384" => Some(DigestAlgorithm::Sha3_384),
        "2.16.840.1.101.3.4.2.10"
        | "http://www.w3.org/2007/05/xmldsig-more#sha3-512"
        | "sha3-512"
        | "sha3_512" => Some(DigestAlgorithm::Sha3_512),
        "2.16.840.1.101.3.4.2.12" | "shake256" | "shake-256" => Some(DigestAlgorithm::Shake256),
        "1.3.36.3.2.1"
        | "http://www.w3.org/2001/04/xmlenc#ripemd160"
        | "ripemd160"
        | "ripemd-160" => Some(DigestAlgorithm::Ripemd160),
        _ => None,
    };
    check(id).or_else(|| name.and_then(check))
}

fn parse_signature_identifier(id: &str, name: Option<&str>) -> Option<SignatureAlgorithm> {
    let check = |s: &str| {
        let lower = s.trim().to_ascii_lowercase();
        if let Some(alg) = SignatureAlgorithm::from_config_id(&lower) {
            return Some(alg);
        }
        if let Ok(oid) = der::asn1::ObjectIdentifier::new(s.trim()) {
            if let Some(pqc) = firmica_signing::pqc::pqc_algorithm_from_oid(oid) {
                return Some(pqc);
            }
        }
        match lower.as_str() {
            "1.2.840.113549.1.1.11" | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha256)
            }
            "1.2.840.113549.1.1.12" | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384" => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha384)
            }
            "1.2.840.113549.1.1.13" | "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512" => {
                Some(SignatureAlgorithm::RsaPkcs1v15Sha512)
            }
            "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-mgf1" => {
                Some(SignatureAlgorithm::RsaPssSha256)
            }
            "http://www.w3.org/2007/05/xmldsig-more#sha384-rsa-mgf1" => {
                Some(SignatureAlgorithm::RsaPssSha384)
            }
            "http://www.w3.org/2007/05/xmldsig-more#sha512-rsa-mgf1" => {
                Some(SignatureAlgorithm::RsaPssSha512)
            }
            "1.2.840.10045.4.3.2" | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256" => {
                Some(SignatureAlgorithm::EcdsaP256Sha256)
            }
            "1.2.840.10045.4.3.3" | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384" => {
                Some(SignatureAlgorithm::EcdsaP384Sha384)
            }
            "1.2.840.10045.4.3.4" | "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512" => {
                Some(SignatureAlgorithm::EcdsaP521Sha512)
            }
            "1.3.101.112" | "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519" => {
                Some(SignatureAlgorithm::Ed25519)
            }
            "1.3.101.113" | "http://www.w3.org/2021/04/xmldsig-more#eddsa-ed448" => {
                Some(SignatureAlgorithm::Ed448)
            }
            "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44" => Some(SignatureAlgorithm::MlDsa44),
            "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65" => Some(SignatureAlgorithm::MlDsa65),
            "http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87" => Some(SignatureAlgorithm::MlDsa87),
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s" => {
                Some(SignatureAlgorithm::SlhDsaSha2_128s)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128f" => {
                Some(SignatureAlgorithm::SlhDsaSha2_128f)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192s" => {
                Some(SignatureAlgorithm::SlhDsaSha2_192s)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-192f" => {
                Some(SignatureAlgorithm::SlhDsaSha2_192f)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256s" => {
                Some(SignatureAlgorithm::SlhDsaSha2_256s)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-256f" => {
                Some(SignatureAlgorithm::SlhDsaSha2_256f)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128s" => {
                Some(SignatureAlgorithm::SlhDsaShake128s)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-128f" => {
                Some(SignatureAlgorithm::SlhDsaShake128f)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192s" => {
                Some(SignatureAlgorithm::SlhDsaShake192s)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-192f" => {
                Some(SignatureAlgorithm::SlhDsaShake192f)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256s" => {
                Some(SignatureAlgorithm::SlhDsaShake256s)
            }
            "http://www.w3.org/2026/08/xmldsig-more#slh-dsa-shake-256f" => {
                Some(SignatureAlgorithm::SlhDsaShake256f)
            }
            _ => None,
        }
    };
    check(id).or_else(|| name.and_then(check))
}

fn apply_signature_entry(
    policy: &mut CryptoValidationPolicy,
    sig: SignatureAlgorithm,
    entry: &CryptographicSuiteEntry,
) {
    if entry.recommendation == SuitabilityRecommendation::Disallowed {
        return;
    }
    if sig.is_rsa_pss() {
        policy.allow_rsa_pss = true;
    } else if sig.is_rsa() {
        policy.allow_rsa = true;
    } else if sig == SignatureAlgorithm::Ed25519 {
        policy.allow_ed25519 = true;
    } else if sig == SignatureAlgorithm::Ed448 {
        policy.allow_ed448 = true;
    } else if sig.is_ml_dsa() {
        policy.allow_ml_dsa = true;
    } else if sig.is_slh_dsa() {
        policy.allow_slh_dsa = true;
    } else if sig.is_dsa() {
        policy.dsa_expiration = entry.valid_until;
    } else if matches!(
        sig,
        SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
            | SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
            | SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
    ) {
        policy.allow_brainpool = true;
    } else {
        policy.allow_ecdsa_nist = true;
    }

    if let Some(end) = entry.valid_until {
        if sig.is_rsa() {
            if let Some(bits) = entry.min_key_bits {
                policy.rsa_key_size_rules.push(RsaKeySizeRule {
                    min_bits: bits.saturating_add(1),
                    effective_from: end,
                });
            }
        }
        policy.signature_expirations.push((sig, end));
    } else if sig.is_rsa() {
        if let Some(bits) = entry.min_key_bits {
            if bits > policy.min_rsa_bits {
                policy.min_rsa_bits = bits;
            }
        }
    } else if !sig.is_pqc() && !sig.is_eddsa() && !sig.is_dsa() {
        if let Some(bits) = entry.min_key_bits {
            if bits > policy.min_ecdsa_bits {
                policy.min_ecdsa_bits = bits;
            }
        }
    }
}

fn apply_family_entry(
    policy: &mut CryptoValidationPolicy,
    id: &str,
    name: Option<&str>,
    entry: &CryptographicSuiteEntry,
) {
    if entry.recommendation == SuitabilityRecommendation::Disallowed {
        return;
    }
    let key = name.unwrap_or(id).trim().to_ascii_lowercase();
    match key.as_str() {
        "rsa" | "1.2.840.113549.1.1.1" => {
            policy.allow_rsa = true;
            if let Some(bits) = entry.min_key_bits {
                if let Some(end) = entry.valid_until {
                    policy.rsa_key_size_rules.push(RsaKeySizeRule {
                        min_bits: bits.saturating_add(1),
                        effective_from: end,
                    });
                } else if bits > policy.min_rsa_bits {
                    policy.min_rsa_bits = bits;
                }
            }
        }
        "rsassa-pss" | "rsa-pss" | "1.2.840.113549.1.1.10" => {
            policy.allow_rsa_pss = true;
            if let Some(bits) = entry.min_key_bits {
                if let Some(end) = entry.valid_until {
                    policy.rsa_key_size_rules.push(RsaKeySizeRule {
                        min_bits: bits.saturating_add(1),
                        effective_from: end,
                    });
                } else if bits > policy.min_rsa_bits {
                    policy.min_rsa_bits = bits;
                }
            }
        }
        "ecdsa" | "plain-ecdsa" | "1.2.840.10045.2.1" => {
            policy.allow_ecdsa_nist = true;
            policy.allow_brainpool = true;
            if let Some(bits) = entry.min_key_bits {
                if bits > policy.min_ecdsa_bits {
                    policy.min_ecdsa_bits = bits;
                }
            }
        }
        "eddsa" => {
            policy.allow_ed25519 = true;
            policy.allow_ed448 = true;
        }
        "ml-dsa" | "mldsa" => {
            policy.allow_ml_dsa = true;
        }
        "slh-dsa" | "slhdsa" => {
            policy.allow_slh_dsa = true;
        }
        _ => {}
    }
}
