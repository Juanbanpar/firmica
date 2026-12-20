//! Parser for EU eSignature DSS / ETSI TS 119 172-1 XML validation policy files
//! (`<ConstraintsParameters xmlns="http://dss.esig.europa.eu/validation/policy">`).
//!
//! Translates declarative XML constraint levels (`FAIL`, `WARN`, `INFORM`, `IGNORE`),
//! acceptable signature policies, revocation requirements, ETSI TS 119 312 cryptographic
//! algorithm & key-size expiration schedules, and Trusted List signature enforcement
//! into Firmica's [`EtsiValidationPolicy`].
//!
//! Strictly offline: rejects DTDs/entities, enforces size and node limits, and performs
//! no network or filesystem I/O.

use crate::{
    crypto_policy::{CryptoValidationPolicy, RsaKeySizeRule},
    etsi_engine::{ConstraintLevel, EtsiValidationPolicy},
    time::parse_iso8601_time,
};
use firmica_signing::DigestAlgorithm;
use roxmltree::{Document, Node, ParsingOptions};
use std::time::SystemTime;

/// Official EU eSignature DSS XML validation policy namespace URI.
pub const DSS_POLICY_NS: &str = "http://dss.esig.europa.eu/validation/policy";

/// Maximum accepted XML validation policy document size (2 MiB).
pub const MAX_POLICY_XML_BYTES: usize = 2 * 1024 * 1024;

/// Failure to parse an XML validation policy file.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum ValidationPolicyXmlError {
    /// Policy XML is empty or exceeds [`MAX_POLICY_XML_BYTES`].
    #[error("validation policy XML exceeds size limit")]
    InputTooLarge,
    /// Malformed XML, forbidden DTD/entity, missing `<ConstraintsParameters>`, or invalid level/date.
    #[error("invalid XML validation policy")]
    InvalidXml,
    /// Unrecognized constraint level or unsupported policy schema.
    #[error("unsupported XML validation policy")]
    Unsupported,
}

/// Parsed EU DSS / ETSI XML validation policy metadata and executable [`EtsiValidationPolicy`].
#[derive(Clone, Debug)]
pub struct ParsedValidationPolicy {
    /// Optional `Name` attribute on `<ConstraintsParameters>`.
    pub name: Option<String>,
    /// Optional `<Description>` text.
    pub description: Option<String>,
    /// Executable [`EtsiValidationPolicy`] derived from the XML constraints.
    pub policy: EtsiValidationPolicy,
}

/// Parse an EU DSS `constraint.xml` (ETSI TS 119 172-1 aligned) XML validation policy
/// into a [`ParsedValidationPolicy`].
///
/// Unspecified sections retain [`EtsiValidationPolicy::default`] values.
pub fn parse_validation_policy_xml(
    xml_bytes: &[u8],
) -> Result<ParsedValidationPolicy, ValidationPolicyXmlError> {
    if xml_bytes.is_empty() || xml_bytes.len() > MAX_POLICY_XML_BYTES {
        return Err(ValidationPolicyXmlError::InputTooLarge);
    }
    let text = std::str::from_utf8(xml_bytes).map_err(|_| ValidationPolicyXmlError::InvalidXml)?;
    if text.contains("<!DOCTYPE") || text.contains("<!ENTITY") {
        return Err(ValidationPolicyXmlError::InvalidXml);
    }
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 50_000,
        },
    )
    .map_err(|_| ValidationPolicyXmlError::InvalidXml)?;

    let root = doc.root_element();
    if !is_policy_element(root, "ConstraintsParameters") {
        return Err(ValidationPolicyXmlError::InvalidXml);
    }

    let name = root
        .attribute("Name")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let description = child_element(root, "Description")
        .and_then(|n| n.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut policy = EtsiValidationPolicy::default();

    // 1. <SignatureConstraints>
    if let Some(sig_constraints) = child_element(root, "SignatureConstraints") {
        if let Some(acc_policies) = child_element(sig_constraints, "AcceptablePolicies") {
            if let Some(level) = parse_opt_level(acc_policies)? {
                policy.constraint_levels.signature_policy = level;
            }
            let ids: Vec<String> = acc_policies
                .children()
                .filter(|n| is_policy_element(*n, "Id"))
                .filter_map(|n| n.text())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .collect();
            let allows_any = ids
                .iter()
                .any(|id| matches!(id.as_str(), "ANY_POLICY" | "NO_POLICY" | "*"));
            if !allows_any {
                if let Some(first) = ids.into_iter().next() {
                    policy.expected_signature_policy = Some(first);
                }
            }
        }

        if let Some(basic) = child_element(sig_constraints, "BasicSignatureConstraints") {
            if let Some(signing_cert) = child_element(basic, "SigningCertificate") {
                if let Some(rev_avail) = child_element(signing_cert, "RevocationDataAvailable") {
                    if let Some(level) = parse_opt_level(rev_avail)? {
                        policy.constraint_levels.revocation_missing = level;
                        policy.require_revocation_check = level != ConstraintLevel::Ignore;
                    }
                }
                let mut cert_level: Option<ConstraintLevel> = None;
                for tag in ["KeyUsage", "NotExpired", "Recognition"] {
                    if let Some(node) = child_element(signing_cert, tag) {
                        if let Some(lvl) = parse_opt_level(node)? {
                            cert_level = Some(match cert_level {
                                Some(prev) => stricter_level(prev, lvl),
                                None => lvl,
                            });
                        }
                    }
                }
                if let Some(lvl) = cert_level {
                    policy.constraint_levels.signing_cert_constraints = lvl;
                }
            }
        }
    }

    // 2. <Cryptographic>
    if let Some(crypto_node) = child_element(root, "Cryptographic") {
        if let Some(level) = parse_opt_level(crypto_node)? {
            policy.constraint_levels.crypto_constraints = level;
        }
        policy.crypto_policy = parse_crypto_section(crypto_node, policy.crypto_policy)?;
    }

    // 3. <eIDAS>
    if let Some(eidas) = child_element(root, "eIDAS") {
        if let Some(well_signed) = child_element(eidas, "TLWellSigned") {
            if let Some(level) = parse_opt_level(well_signed)? {
                policy.require_trusted_list_signature = level == ConstraintLevel::Fail;
            }
        }
    }

    Ok(ParsedValidationPolicy {
        name,
        description,
        policy,
    })
}

fn parse_crypto_section(
    crypto_node: Node<'_, '_>,
    mut crypto: CryptoValidationPolicy,
) -> Result<CryptoValidationPolicy, ValidationPolicyXmlError> {
    if let Some(enc_algos) = child_element(crypto_node, "AcceptableEncryptionAlgo") {
        let names: Vec<String> = enc_algos
            .children()
            .filter(|n| is_policy_element(*n, "Algo"))
            .filter_map(|n| n.text())
            .map(|s| s.trim().to_ascii_uppercase())
            .collect();
        if !names.is_empty() {
            crypto.allow_ed25519 = names.iter().any(|n| n == "EDDSA" || n == "ED25519");
            crypto.allow_ecdsa_nist = names
                .iter()
                .any(|n| n == "ECDSA" || n == "PLAIN-ECDSA" || n == "EC");
        }
    }

    if let Some(exp_node) = child_element(crypto_node, "AlgoExpirationDate") {
        let mut rsa_tiers: Vec<(u32, Option<SystemTime>)> = Vec::new();
        for algo in exp_node
            .children()
            .filter(|n| is_policy_element(*n, "Algo"))
        {
            let name = algo.text().unwrap_or_default().trim().to_ascii_uppercase();
            let date = match algo.attribute("Date") {
                Some(raw) => Some(parse_policy_date(raw)?),
                None => None,
            };
            let size: Option<u32> = match algo.attribute("Size") {
                Some(raw) => Some(
                    raw.trim()
                        .parse::<u32>()
                        .map_err(|_| ValidationPolicyXmlError::InvalidXml)?,
                ),
                None => None,
            };

            match name.as_str() {
                "SHA1" | "SHA-1" => {
                    if let Some(d) = date {
                        crypto.sha1_expiration = Some(d);
                    }
                }
                "SHA256" | "SHA-256" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha256, d);
                    }
                }
                "SHA384" | "SHA-384" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha384, d);
                    }
                }
                "SHA512" | "SHA-512" => {
                    if let Some(d) = date {
                        crypto = crypto.with_digest_expiration(DigestAlgorithm::Sha512, d);
                    }
                }
                "RSA" | "RSASSA-PSS" => {
                    if let Some(bits) = size {
                        if let Some(existing) = rsa_tiers.iter_mut().find(|(s, _)| *s == bits) {
                            // Keep the earliest expiration date if RSA and RSASSA-PSS both specify this tier.
                            if let (Some(prev), Some(curr)) = (existing.1, date) {
                                if curr < prev {
                                    existing.1 = Some(curr);
                                }
                            } else if existing.1.is_none() {
                                existing.1 = date;
                            }
                        } else {
                            rsa_tiers.push((bits, date));
                        }
                    }
                }
                _ => {}
            }
        }

        if !rsa_tiers.is_empty() {
            rsa_tiers.sort_by_key(|(bits, _)| *bits);
            let mut rules = Vec::new();
            for idx in 0..rsa_tiers.len() {
                let (bits, maybe_date) = rsa_tiers[idx];
                if let Some(effective_from) = maybe_date {
                    let next_min_bits = rsa_tiers
                        .get(idx + 1)
                        .map(|(next_bits, _)| *next_bits)
                        .unwrap_or_else(|| bits.saturating_add(1));
                    rules.push(RsaKeySizeRule {
                        min_bits: next_min_bits,
                        effective_from,
                    });
                }
            }
            if !rules.is_empty() {
                crypto.rsa_key_size_rules = rules;
            }
        }
    }

    Ok(crypto)
}

fn parse_policy_date(raw: &str) -> Result<SystemTime, ValidationPolicyXmlError> {
    let trimmed = raw.trim();
    if trimmed.len() == 10 && trimmed.as_bytes()[4] == b'-' && trimmed.as_bytes()[7] == b'-' {
        let iso = format!("{trimmed}T00:00:00Z");
        parse_iso8601_time(&iso).ok_or(ValidationPolicyXmlError::InvalidXml)
    } else {
        parse_iso8601_time(trimmed).ok_or(ValidationPolicyXmlError::InvalidXml)
    }
}

fn parse_opt_level(
    node: Node<'_, '_>,
) -> Result<Option<ConstraintLevel>, ValidationPolicyXmlError> {
    let Some(raw) = node.attribute("Level") else {
        return Ok(None);
    };
    let level = match raw.trim().to_ascii_uppercase().as_str() {
        "FAIL" => ConstraintLevel::Fail,
        "WARN" => ConstraintLevel::Warn,
        "INFORM" => ConstraintLevel::Inform,
        "IGNORE" => ConstraintLevel::Ignore,
        _ => return Err(ValidationPolicyXmlError::Unsupported),
    };
    Ok(Some(level))
}

fn stricter_level(a: ConstraintLevel, b: ConstraintLevel) -> ConstraintLevel {
    fn rank(level: ConstraintLevel) -> u8 {
        match level {
            ConstraintLevel::Ignore => 0,
            ConstraintLevel::Inform => 1,
            ConstraintLevel::Warn => 2,
            ConstraintLevel::Fail => 3,
        }
    }
    if rank(a) >= rank(b) {
        a
    } else {
        b
    }
}

fn child_element<'a, 'i>(parent: Node<'a, 'i>, local_name: &str) -> Option<Node<'a, 'i>> {
    parent
        .children()
        .find(|n| is_policy_element(*n, local_name))
}

fn is_policy_element(node: Node<'_, '_>, local_name: &str) -> bool {
    node.is_element()
        && node.tag_name().name() == local_name
        && matches!(node.tag_name().namespace(), None | Some(DSS_POLICY_NS))
}
