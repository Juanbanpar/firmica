use firmica_protocol::signing::{CertificateFilter, CertificateFilters, KeyUsageBit, Rfc2254Expr};
use firmica_validation::{CertificateAssessment, KeyUsageFlags, Restriction};

/// Evaluate AutoFirma browser certificate filters against an assessed leaf certificate.
///
/// An empty [`CertificateFilters`] matches every certificate. Otherwise the certificate
/// must satisfy every predicate in at least one disjunctive clause. This does not
/// replace [`CertificateAssessment::permits_local_signing`] or authorize private-key use.
pub fn matches_certificate_filters(
    assessment: &CertificateAssessment,
    filters: &CertificateFilters,
) -> bool {
    if filters.is_empty() {
        return true;
    }
    filters
        .clauses()
        .iter()
        .any(|clause| clause.iter().all(|filter| matches_one(assessment, filter)))
}

fn matches_one(assessment: &CertificateAssessment, filter: &CertificateFilter) -> bool {
    match filter {
        CertificateFilter::NonExpired => !assessment
            .restrictions()
            .iter()
            .any(|r| matches!(r, Restriction::Expired | Restriction::NotYetValid)),
        CertificateFilter::SigningCert => assessment.permits_local_signing(),
        CertificateFilter::AuthCert => assessment.is_auth_certificate(),
        CertificateFilter::Qualified(issuer_needle) => {
            assessment.is_qualified()
                && issuer_needle.as_deref().is_none_or(|needle| {
                    assessment
                        .issuer()
                        .to_lowercase()
                        .contains(&needle.to_lowercase())
                })
        }
        CertificateFilter::NonQualified => !assessment.is_qualified(),
        CertificateFilter::Sscd => assessment.is_qscd(),
        CertificateFilter::Pseudonym { only } => !only || assessment.is_pseudonym(),
        CertificateFilter::SubjectContains(needle) => assessment
            .subject()
            .to_lowercase()
            .contains(&needle.to_lowercase()),
        CertificateFilter::IssuerContains(needle) => assessment
            .issuer()
            .to_lowercase()
            .contains(&needle.to_lowercase()),
        CertificateFilter::SubjectRfc2254(expr) => {
            matches_rfc2254(assessment.subject_attributes(), expr)
        }
        CertificateFilter::IssuerRfc2254(expr) => {
            matches_rfc2254(assessment.issuer_attributes(), expr)
        }
        CertificateFilter::PolicyIds(oids) => oids
            .iter()
            .any(|oid| assessment.policy_oids().iter().any(|found| found == oid)),
        CertificateFilter::KeyUsage { bit, required } => assessment
            .key_usage()
            .is_some_and(|flags| key_usage_bit(flags, *bit) == *required),
        CertificateFilter::Sha256Thumbprint(expected)
        | CertificateFilter::EncodedCertSha256(expected) => assessment.fingerprint() == expected,
        CertificateFilter::Sha1Thumbprint(expected) => assessment.sha1_fingerprint() == expected,
    }
}

fn matches_rfc2254(attrs: &[(String, String)], expr: &Rfc2254Expr) -> bool {
    match expr {
        Rfc2254Expr::And(items) => items.iter().all(|child| matches_rfc2254(attrs, child)),
        Rfc2254Expr::Or(items) => items.iter().any(|child| matches_rfc2254(attrs, child)),
        Rfc2254Expr::Not(child) => !matches_rfc2254(attrs, child),
        Rfc2254Expr::Match {
            attribute,
            segments,
            leading_wildcard,
            trailing_wildcard,
        } => {
            let target_oid = attribute_to_oid(attribute);
            attrs.iter().any(|(oid, value)| {
                oid == target_oid
                    && matches_wildcard(
                        &value.to_lowercase(),
                        segments,
                        *leading_wildcard,
                        *trailing_wildcard,
                    )
            })
        }
    }
}

fn attribute_to_oid(name: &str) -> &str {
    match name {
        "CN" | "COMMONNAME" => "2.5.4.3",
        "SN" | "SURNAME" => "2.5.4.4",
        "SERIALNUMBER" => "2.5.4.5",
        "C" | "COUNTRY" => "2.5.4.6",
        "L" | "LOCALITY" => "2.5.4.7",
        "ST" | "S" | "STATE" => "2.5.4.8",
        "O" | "ORGANIZATION" => "2.5.4.10",
        "OU" | "ORGANIZATIONALUNIT" => "2.5.4.11",
        "TITLE" => "2.5.4.12",
        "GIVENNAME" | "GN" => "2.5.4.42",
        "ORGANIZATIONIDENTIFIER" => "2.5.4.97",
        "E" | "EMAIL" | "EMAILADDRESS" => "1.2.840.113549.1.9.1",
        "DC" => "0.9.2342.19200300.100.1.25",
        "UID" => "0.9.2342.19200300.100.1.1",
        other => other,
    }
}

/// Linear-time wildcard matcher (`*` matches 0+ chars) with zero backtracking.
fn matches_wildcard(
    haystack: &str,
    segments: &[String],
    leading_wildcard: bool,
    trailing_wildcard: bool,
) -> bool {
    if segments.is_empty() {
        // Pure presence filter like `(CN=*)`.
        return leading_wildcard || trailing_wildcard;
    }
    let lowered: Vec<String> = segments.iter().map(|s| s.to_lowercase()).collect();
    if lowered.len() == 1 && !leading_wildcard && !trailing_wildcard {
        return haystack == lowered[0];
    }
    let mut rest = haystack;
    let last_index = lowered.len() - 1;
    for (idx, seg) in lowered.iter().enumerate() {
        if idx == 0 && !leading_wildcard {
            let Some(after) = rest.strip_prefix(seg.as_str()) else {
                return false;
            };
            rest = after;
        } else if idx == last_index && !trailing_wildcard {
            return rest.ends_with(seg.as_str());
        } else {
            let Some(pos) = rest.find(seg.as_str()) else {
                return false;
            };
            rest = &rest[pos + seg.len()..];
        }
    }
    true
}

fn key_usage_bit(flags: KeyUsageFlags, bit: KeyUsageBit) -> bool {
    match bit {
        KeyUsageBit::DigitalSignature => flags.digital_signature,
        KeyUsageBit::NonRepudiation => flags.non_repudiation,
        KeyUsageBit::KeyEncipherment => flags.key_encipherment,
        KeyUsageBit::DataEncipherment => flags.data_encipherment,
        KeyUsageBit::KeyAgreement => flags.key_agreement,
        KeyUsageBit::KeyCertSign => flags.key_cert_sign,
        KeyUsageBit::CrlSign => flags.crl_sign,
        KeyUsageBit::EncipherOnly => flags.encipher_only,
        KeyUsageBit::DecipherOnly => flags.decipher_only,
    }
}
