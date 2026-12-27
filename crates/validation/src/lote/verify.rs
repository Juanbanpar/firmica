//! Cryptographic JAdES/JWS (JSON LoTE) and XAdES/XMLDSig (XML LoTE) signature verification
//! plus EU DSS 6.5.2 `XmlLoTEAnalysis` XML/JSON report export.

use super::{
    json::parse_lote_json,
    model::{LoTEError, LoTEFormat, LoTESummary, LoTEVerificationPolicy, MAX_LOTE_BYTES},
    xml::parse_lote_xml_doc,
};
use crate::{
    chain::{verify_certificate_chain, ChainStatus, TrustAnchor},
    time::format_iso8601_time,
    tsl::TslError,
    tsl_sig::{verify_enveloped_xml_root, TslVerificationPolicy},
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use der::{asn1::ObjectIdentifier, Decode};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    SignatureAlgorithm,
};
use roxmltree::{Document, ParsingOptions};
use serde_json::{json, Value};
use std::time::SystemTime;
use x509_cert::Certificate;

/// Auto-detect and parse an unsigned (or unverified) JSON or XML LoTE/LoLoTE document.
///
/// Accepts plain JSON LoTEs, Compact/Flattened/General JWS-wrapped JSON LoTEs (decoding
/// the payload without verifying the signature), and XML LoTEs.
/// Sets [`LoTESummary::signature_verified`] to `false`.
pub fn parse_lote(bytes: &[u8]) -> Result<LoTESummary, LoTEError> {
    if bytes.is_empty() || bytes.len() > MAX_LOTE_BYTES {
        return Err(LoTEError::InputTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| LoTEError::Invalid)?;
    let trimmed = text.trim();
    if trimmed.starts_with('<') {
        return super::xml::parse_lote_xml(bytes);
    }
    if trimmed.starts_with('{') {
        let val: Value = serde_json::from_str(trimmed).map_err(|_| LoTEError::Invalid)?;
        if let Some(payload_b64) = val.get("payload").and_then(Value::as_str) {
            let payload_bytes = B64_URL
                .decode(payload_b64)
                .map_err(|_| LoTEError::Invalid)?;
            return parse_lote_json(&payload_bytes);
        }
        return parse_lote_json(bytes);
    }
    // Compact JWS: <protected>.<payload>.<signature>
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() == 3 {
        let payload_bytes = B64_URL.decode(parts[1]).map_err(|_| LoTEError::Invalid)?;
        return parse_lote_json(&payload_bytes);
    }
    Err(LoTEError::Invalid)
}

/// Parse and cryptographically verify a signed ETSI TS 119 602 LoTE or LoLoTE document
/// (JSON JAdES/JWS or XML XAdES/XMLDSig) against `trusted_signers` at `at_time` using
/// [`LoTEVerificationPolicy::default`].
pub fn parse_verified_lote(
    bytes: &[u8],
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
) -> Result<LoTESummary, LoTEError> {
    parse_verified_lote_with_policy(
        bytes,
        trusted_signers,
        at_time,
        &LoTEVerificationPolicy::default(),
    )
}

/// Parse and cryptographically verify a signed ETSI TS 119 602 LoTE or LoLoTE document
/// under an explicit [`LoTEVerificationPolicy`].
pub fn parse_verified_lote_with_policy(
    bytes: &[u8],
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    policy: &LoTEVerificationPolicy,
) -> Result<LoTESummary, LoTEError> {
    if bytes.is_empty() || bytes.len() > MAX_LOTE_BYTES {
        return Err(LoTEError::InputTooLarge);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| LoTEError::Invalid)?;
    let trimmed = text.trim();

    let mut summary = if trimmed.starts_with('<') {
        verify_xml_lote(trimmed, trusted_signers, at_time, policy)?
    } else {
        verify_jws_lote(trimmed, trusted_signers, at_time, policy)?
    };

    if policy.enforce_next_update {
        if let Some(next_up) = summary.next_update_time {
            if at_time > next_up {
                return Err(LoTEError::Expired);
            }
        }
    }
    if let Some(max_age) = policy.max_freshness {
        if let Some(issued) = summary.issue_time {
            if at_time > issued + max_age {
                return Err(LoTEError::Stale);
            }
        }
    }
    if let Some(expected) = policy.expected_lote_type.as_ref() {
        if summary.lote_type.as_ref() != Some(expected) {
            return Err(LoTEError::UnexpectedType);
        }
    }
    summary.signature_verified = true;
    Ok(summary)
}

fn verify_xml_lote(
    xml: &str,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    policy: &LoTEVerificationPolicy,
) -> Result<LoTESummary, LoTEError> {
    let doc = Document::parse_with_options(
        xml,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 500_000,
            ..Default::default()
        },
    )
    .map_err(|_| LoTEError::Invalid)?;

    let tsl_policy = TslVerificationPolicy {
        enforce_next_update: false,
        allow_sha1_reference_digest: false,
        max_freshness: None,
        signer_crls_der: Vec::new(),
        signer_ocsps_der: Vec::new(),
        signer_intermediates_der: policy.signer_intermediates_der.clone(),
        require_signer_revocation: false,
    };
    verify_enveloped_xml_root(xml, &doc, trusted_signers, at_time, &tsl_policy).map_err(|err| {
        match err {
            TslError::Unsigned => LoTEError::Unsigned,
            TslError::UntrustedSigner => LoTEError::UntrustedSigner,
            TslError::Expired | TslError::SignerExpired => LoTEError::Expired,
            TslError::SignerRevoked => LoTEError::UntrustedSigner,
            TslError::Stale => LoTEError::Stale,
            TslError::InvalidSignature => LoTEError::InvalidSignature,
            TslError::Unsupported => LoTEError::Unsupported,
            TslError::Invalid => LoTEError::Invalid,
        }
    })?;

    let mut summary = parse_lote_xml_doc(&doc)?;
    summary.format = LoTEFormat::Xml;
    Ok(summary)
}

fn verify_jws_lote(
    text: &str,
    trusted_signers: &[TrustAnchor],
    at_time: SystemTime,
    policy: &LoTEVerificationPolicy,
) -> Result<LoTESummary, LoTEError> {
    let (protected_b64, payload_b64, sig_b64) = extract_jws_parts(text)?;
    let header_bytes = B64_URL
        .decode(&protected_b64)
        .map_err(|_| LoTEError::InvalidSignature)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| LoTEError::InvalidSignature)?;
    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(LoTEError::InvalidSignature)?;
    let base_alg = parse_jws_alg(alg_str).ok_or(LoTEError::Unsupported)?;

    let sig_bytes = B64_URL
        .decode(&sig_b64)
        .map_err(|_| LoTEError::InvalidSignature)?;
    let payload_bytes = B64_URL
        .decode(&payload_b64)
        .map_err(|_| LoTEError::Invalid)?;

    // Collect embedded `x5c` certificates (leaf first), or fall back to matching `trusted_signers`.
    let mut embedded_certs: Vec<Vec<u8>> = Vec::new();
    if let Some(arr) = header.get("x5c").and_then(Value::as_array) {
        for item in arr {
            let b64 = item.as_str().ok_or(LoTEError::InvalidSignature)?;
            let der = B64_STD
                .decode(b64)
                .map_err(|_| LoTEError::InvalidSignature)?;
            if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
                return Err(LoTEError::InvalidSignature);
            }
            embedded_certs.push(der);
        }
    }

    let signing_input = format!("{protected_b64}.{payload_b64}");

    // Candidate signing certificates: `x5c[0]` if present, otherwise try every pinned trust anchor.
    let candidates: Vec<Vec<u8>> = if !embedded_certs.is_empty() {
        vec![embedded_certs[0].clone()]
    } else {
        trusted_signers
            .iter()
            .map(|a| a.certificate_der.clone())
            .collect()
    };
    if candidates.is_empty() {
        return Err(LoTEError::UntrustedSigner);
    }

    let mut verified_signer_der: Option<Vec<u8>> = None;
    for candidate_der in candidates {
        let Ok(cert) = Certificate::from_der(&candidate_der) else {
            continue;
        };
        let resolved_alg = resolve_jws_alg_for_cert(base_alg, &cert);
        let fixed_ecdsa = resolved_alg.ecdsa_coord_len().is_some();
        let check = check_signature(
            &cert,
            resolved_alg,
            signing_input.as_bytes(),
            &sig_bytes,
            fixed_ecdsa,
        );
        if check.status == Integrity::Valid {
            verified_signer_der = Some(candidate_der);
            break;
        }
    }
    let signer_der = verified_signer_der.ok_or(LoTEError::InvalidSignature)?;

    // Confirm `x5t#S256` thumbprint binding when present in the protected header.
    if let Some(x5t_s256) = header.get("x5t#S256").and_then(Value::as_str) {
        let actual = B64_URL.encode(firmica_signing::certificate_fingerprint(&signer_der));
        if actual != x5t_s256 {
            return Err(LoTEError::InvalidSignature);
        }
    }

    // Authorize signer against `trusted_signers` (direct pin OR RFC 5280 chain).
    let mut intermediates = policy.signer_intermediates_der.clone();
    if embedded_certs.len() > 1 {
        intermediates.extend_from_slice(&embedded_certs[1..]);
    }
    let chain = verify_certificate_chain(&signer_der, &intermediates, trusted_signers, at_time);
    match chain.status {
        ChainStatus::Trusted { .. } => {}
        ChainStatus::ExpiredOrNotYetValid => return Err(LoTEError::Expired),
        _ => return Err(LoTEError::UntrustedSigner),
    }

    let mut summary = parse_lote_json(&payload_bytes)?;
    summary.signer_certificate_der = Some(signer_der);
    Ok(summary)
}

fn extract_jws_parts(text: &str) -> Result<(String, String, String), LoTEError> {
    if text.starts_with('{') {
        let val: Value = serde_json::from_str(text).map_err(|_| LoTEError::Invalid)?;
        let obj = val.as_object().ok_or(LoTEError::Invalid)?;
        let Some(payload) = obj.get("payload").and_then(Value::as_str) else {
            // Plain JSON LoTE with no JWS envelope.
            return Err(LoTEError::Unsigned);
        };
        if let (Some(prot), Some(sig)) = (
            obj.get("protected").and_then(Value::as_str),
            obj.get("signature").and_then(Value::as_str),
        ) {
            return Ok((prot.to_string(), payload.to_string(), sig.to_string()));
        }
        if let Some(sigs) = obj.get("signatures").and_then(Value::as_array) {
            if sigs.len() != 1 {
                return Err(LoTEError::InvalidSignature);
            }
            let entry = sigs[0].as_object().ok_or(LoTEError::InvalidSignature)?;
            let prot = entry
                .get("protected")
                .and_then(Value::as_str)
                .ok_or(LoTEError::InvalidSignature)?;
            let sig = entry
                .get("signature")
                .and_then(Value::as_str)
                .ok_or(LoTEError::InvalidSignature)?;
            return Ok((prot.to_string(), payload.to_string(), sig.to_string()));
        }
        return Err(LoTEError::InvalidSignature);
    }
    let parts: Vec<&str> = text.split('.').collect();
    if parts.len() == 3 && !parts[0].is_empty() && !parts[1].is_empty() && !parts[2].is_empty() {
        return Ok((
            parts[0].to_string(),
            parts[1].to_string(),
            parts[2].to_string(),
        ));
    }
    Err(LoTEError::Invalid)
}

fn parse_jws_alg(alg: &str) -> Option<SignatureAlgorithm> {
    match alg {
        "RS256" => Some(SignatureAlgorithm::RsaPkcs1v15Sha256),
        "RS384" => Some(SignatureAlgorithm::RsaPkcs1v15Sha384),
        "RS512" => Some(SignatureAlgorithm::RsaPkcs1v15Sha512),
        "PS256" => Some(SignatureAlgorithm::RsaPssSha256),
        "PS384" => Some(SignatureAlgorithm::RsaPssSha384),
        "PS512" => Some(SignatureAlgorithm::RsaPssSha512),
        "ES256" => Some(SignatureAlgorithm::EcdsaP256Sha256),
        "ES384" => Some(SignatureAlgorithm::EcdsaP384Sha384),
        "ES512" => Some(SignatureAlgorithm::EcdsaP521Sha512),
        "EdDSA" => Some(SignatureAlgorithm::Ed25519),
        "ML-DSA-44" => Some(SignatureAlgorithm::MlDsa44),
        "ML-DSA-65" => Some(SignatureAlgorithm::MlDsa65),
        "ML-DSA-87" => Some(SignatureAlgorithm::MlDsa87),
        "SLH-DSA-SHA2-128s" => Some(SignatureAlgorithm::SlhDsaSha2_128s),
        "SLH-DSA-SHA2-128f" => Some(SignatureAlgorithm::SlhDsaSha2_128f),
        "SLH-DSA-SHA2-192s" => Some(SignatureAlgorithm::SlhDsaSha2_192s),
        "SLH-DSA-SHA2-192f" => Some(SignatureAlgorithm::SlhDsaSha2_192f),
        "SLH-DSA-SHA2-256s" => Some(SignatureAlgorithm::SlhDsaSha2_256s),
        "SLH-DSA-SHA2-256f" => Some(SignatureAlgorithm::SlhDsaSha2_256f),
        "SLH-DSA-SHAKE-128s" => Some(SignatureAlgorithm::SlhDsaShake128s),
        "SLH-DSA-SHAKE-128f" => Some(SignatureAlgorithm::SlhDsaShake128f),
        "SLH-DSA-SHAKE-192s" => Some(SignatureAlgorithm::SlhDsaShake192s),
        "SLH-DSA-SHAKE-192f" => Some(SignatureAlgorithm::SlhDsaShake192f),
        "SLH-DSA-SHAKE-256s" => Some(SignatureAlgorithm::SlhDsaShake256s),
        "SLH-DSA-SHAKE-256f" => Some(SignatureAlgorithm::SlhDsaShake256f),
        _ => None,
    }
}

fn resolve_jws_alg_for_cert(alg: SignatureAlgorithm, cert: &Certificate) -> SignatureAlgorithm {
    const OID_ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
    const OID_BP256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.7");
    const OID_BP384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.11");
    const OID_BP512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.3.2.8.1.1.13");

    let spki = &cert.tbs_certificate.subject_public_key_info;
    if alg == SignatureAlgorithm::Ed25519 && spki.algorithm.oid == OID_ED448 {
        return SignatureAlgorithm::Ed448;
    }
    if let Some(curve) = spki
        .algorithm
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
    {
        return match (alg, curve) {
            (SignatureAlgorithm::EcdsaP256Sha256, OID_BP256) => {
                SignatureAlgorithm::EcdsaBrainpoolP256r1Sha256
            }
            (SignatureAlgorithm::EcdsaP384Sha384, OID_BP384) => {
                SignatureAlgorithm::EcdsaBrainpoolP384r1Sha384
            }
            (SignatureAlgorithm::EcdsaP521Sha512, OID_BP512) => {
                SignatureAlgorithm::EcdsaBrainpoolP512r1Sha512
            }
            _ => alg,
        };
    }
    alg
}

/// Summary record for EU DSS 6.5.2 `XmlLoTEAnalysis` reporting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTEAnalysisRecord {
    /// Source URL or identifier for the LoTE.
    pub id: String,
    /// Origin URL of the LoTE.
    pub url: String,
    /// Parsed LoTE summary.
    pub summary: LoTESummary,
    /// Validation instant used to check freshness.
    pub validation_time: SystemTime,
}

/// Export a slice of [`LoTEAnalysisRecord`]s in EU DSS 6.5.2 `XmlLoTEAnalysis` XML format.
pub fn export_dss_lote_analysis_xml(records: &[LoTEAnalysisRecord]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<LoTEAnalysisList xmlns=\"http://dss.esig.europa.eu/validation/detailed-report\">\n",
    );
    for rec in records {
        let country = rec.summary.scheme_territory.as_deref().unwrap_or("");
        let lote_type = rec
            .summary
            .lote_type
            .as_ref()
            .map(super::model::LoTEType::as_uri)
            .unwrap_or("");
        let indication = if rec.summary.signature_verified {
            "PASSED"
        } else {
            "INDETERMINATE"
        };
        let issued = rec
            .summary
            .issue_time
            .map(format_iso8601_time)
            .unwrap_or_default();
        let next_up = rec
            .summary
            .next_update_time
            .map(format_iso8601_time)
            .unwrap_or_default();
        out.push_str(&format!(
            "  <LoTEAnalysis Id=\"{}\" URL=\"{}\" CountryCode=\"{}\" Type=\"{}\">\n",
            escape_xml(&rec.id),
            escape_xml(&rec.url),
            escape_xml(country),
            escape_xml(lote_type),
        ));
        out.push_str(&format!(
            "    <Conclusion><Indication>{indication}</Indication></Conclusion>\n"
        ));
        if !issued.is_empty() {
            out.push_str(&format!(
                "    <IssueDate>{}</IssueDate>\n",
                escape_xml(&issued)
            ));
        }
        if !next_up.is_empty() {
            out.push_str(&format!(
                "    <NextUpdate>{}</NextUpdate>\n",
                escape_xml(&next_up)
            ));
        }
        out.push_str(&format!(
            "    <TrustedEntitiesCount>{}</TrustedEntitiesCount>\n",
            rec.summary.trusted_entities.len()
        ));
        out.push_str(&format!(
            "    <OtherPointersCount>{}</OtherPointersCount>\n",
            rec.summary.other_pointers.len()
        ));
        out.push_str("  </LoTEAnalysis>\n");
    }
    out.push_str("</LoTEAnalysisList>\n");
    out
}

/// Export a slice of [`LoTEAnalysisRecord`]s as JSON mirroring EU DSS 6.5.2 `XmlLoTEAnalysis`.
pub fn export_dss_lote_analysis_json(records: &[LoTEAnalysisRecord]) -> String {
    let items: Vec<Value> = records
        .iter()
        .map(|rec| {
            json!({
                "id": rec.id,
                "url": rec.url,
                "countryCode": rec.summary.scheme_territory,
                "type": rec.summary.lote_type.as_ref().map(super::model::LoTEType::as_uri),
                "format": match rec.summary.format {
                    LoTEFormat::Json => "JSON",
                    LoTEFormat::Xml => "XML",
                },
                "isLoLoTE": rec.summary.is_lolote(),
                "sequenceNumber": rec.summary.sequence_number,
                "signatureVerified": rec.summary.signature_verified,
                "indication": if rec.summary.signature_verified { "PASSED" } else { "INDETERMINATE" },
                "issueDate": rec.summary.issue_time.map(format_iso8601_time),
                "nextUpdate": rec.summary.next_update_time.map(format_iso8601_time),
                "trustedEntitiesCount": rec.summary.trusted_entities.len(),
                "otherPointersCount": rec.summary.other_pointers.len(),
                "validationTime": format_iso8601_time(rec.validation_time),
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({ "LoTEAnalysis": items }))
        .unwrap_or_else(|_| "{}".to_string())
}

fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

#[allow(dead_code)]
fn _use_encode_trait(_: &Certificate) -> Option<Vec<u8>> {
    None
}
