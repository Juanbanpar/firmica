use firmica_protocol::signing::{CertificateFilter, CertificateFilters, KeyUsageBit};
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
        CertificateFilter::SubjectContains(needle) => assessment
            .subject()
            .to_lowercase()
            .contains(&needle.to_lowercase()),
        CertificateFilter::IssuerContains(needle) => assessment
            .issuer()
            .to_lowercase()
            .contains(&needle.to_lowercase()),
        CertificateFilter::PolicyIds(oids) => oids
            .iter()
            .any(|oid| assessment.policy_oids().iter().any(|found| found == oid)),
        CertificateFilter::KeyUsage { bit, required } => assessment
            .key_usage()
            .is_some_and(|flags| key_usage_bit(flags, *bit) == *required),
        CertificateFilter::Sha256Thumbprint(expected) => assessment.fingerprint() == expected,
    }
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
