use crate::{AssessmentError, KeyUsageFlags, QcType, Restriction};
use der::{asn1::ObjectIdentifier, AnyRef, Decode, Encode, Sequence};
use std::{collections::BTreeSet, time::SystemTime};
use x509_cert::{
    ext::pkix::{
        name::{DistributionPointName, GeneralName},
        AuthorityInfoAccessSyntax, BasicConstraints, CertificatePolicies, CrlDistributionPoints,
        ExtendedKeyUsage, KeyUsage, PrivateKeyUsagePeriod, SubjectAltName,
    },
    TbsCertificate,
};

const DOCUMENT_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.36");
const MICROSOFT_DOCUMENT_SIGNING: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.311.10.3.12");
const ANY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37.0");
const DNIE_AUTHENTICATION_POLICY: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.724.1.2.2.2.4");
const QC_STATEMENTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.3");
const QC_COMPLIANCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1862.1.1");
const QC_SSCD: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1862.1.4");
const QC_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1862.1.6");
const QCT_ESIGN: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.1");
const QCT_ESEAL: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.2");
const QCT_WEB: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1862.1.6.3");
const ID_AD_OCSP: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.1");
const ID_AD_CA_ISSUERS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2");
const MAX_AIA_OR_CDP_URLS: usize = 8;
const MAX_REVOCATION_URL_LEN: usize = 512;

#[derive(Sequence)]
struct QcStatement<'a> {
    statement_id: ObjectIdentifier,
    statement_info: Option<AnyRef<'a>>,
}

pub(super) struct RestrictionReport {
    pub restrictions: Vec<Restriction>,
    pub key_usage: Option<KeyUsageFlags>,
    pub extended_key_usages: Vec<String>,
    pub policy_oids: Vec<String>,
    pub is_qualified: bool,
    pub is_qscd: bool,
    pub qc_types: Vec<QcType>,
    pub ocsp_urls: Vec<String>,
    pub crl_urls: Vec<String>,
    pub ca_issuer_urls: Vec<String>,
}

pub(super) fn restrictions(
    tbs: &TbsCertificate,
    not_before: SystemTime,
    not_after: SystemTime,
    now: SystemTime,
) -> Result<RestrictionReport, AssessmentError> {
    use AssessmentError::InvalidCertificate;
    let mut restrictions = Vec::new();
    let mut key_usage = None;
    let mut extended_key_usages = Vec::new();
    let mut policy_oids = Vec::new();
    let mut is_qualified = false;
    let mut is_qscd = false;
    let mut qc_types = Vec::new();
    let mut ocsp_urls = Vec::new();
    let mut crl_urls = Vec::new();
    let mut ca_issuer_urls = Vec::new();
    let mut restrict = |restriction| {
        if !restrictions.contains(&restriction) {
            restrictions.push(restriction);
        }
    };
    if now < not_before {
        restrict(Restriction::NotYetValid);
    }
    if now > not_after {
        restrict(Restriction::Expired);
    }
    let mut seen = BTreeSet::new();
    for extension in tbs.extensions.iter().flatten() {
        if !seen.insert(extension.extn_id) {
            return Err(InvalidCertificate);
        }
        let bytes = extension.extn_value.as_bytes();
        match extension.extn_id {
            <KeyUsage as der::oid::AssociatedOid>::OID => {
                let usage = decode_constraint::<KeyUsage>(bytes)?;
                if usage.0.is_empty()
                    || ((usage.encipher_only() || usage.decipher_only()) && !usage.key_agreement())
                {
                    return Err(InvalidCertificate);
                }
                key_usage = Some(KeyUsageFlags {
                    digital_signature: usage.digital_signature(),
                    non_repudiation: usage.non_repudiation(),
                    key_encipherment: usage.key_encipherment(),
                    data_encipherment: usage.data_encipherment(),
                    key_agreement: usage.key_agreement(),
                    key_cert_sign: usage.key_cert_sign(),
                    crl_sign: usage.crl_sign(),
                    encipher_only: usage.encipher_only(),
                    decipher_only: usage.decipher_only(),
                });
                if usage.key_cert_sign() {
                    restrict(Restriction::CertificateAuthority);
                }
                if !usage.digital_signature() && !usage.non_repudiation() {
                    restrict(Restriction::KeyUsage);
                }
            }
            <BasicConstraints as der::oid::AssociatedOid>::OID => {
                let constraints = decode_constraint::<BasicConstraints>(bytes)?;
                if !constraints.ca && constraints.path_len_constraint.is_some() {
                    return Err(InvalidCertificate);
                }
                if constraints.ca {
                    restrict(Restriction::CertificateAuthority);
                }
            }
            <ExtendedKeyUsage as der::oid::AssociatedOid>::OID => {
                let usage = decode_constraint::<ExtendedKeyUsage>(bytes)?;
                if usage.0.is_empty() {
                    return Err(InvalidCertificate);
                }
                extended_key_usages = usage.0.iter().map(ToString::to_string).collect();
                if !usage.0.iter().any(|purpose| {
                    matches!(
                        *purpose,
                        DOCUMENT_SIGNING | MICROSOFT_DOCUMENT_SIGNING | ANY_USAGE
                    )
                }) {
                    restrict(Restriction::ExtendedKeyUsage);
                }
            }
            // Non-critical ETSI QCStatements (RFC 3739 / EN 319 412-5): parse declared
            // QcCompliance / QcSSCD / QcType claims strictly for certificate-selection filters.
            // This does not establish legal qualification or issuer trust.
            QC_STATEMENTS if !extension.critical => {
                let statements =
                    Vec::<QcStatement<'_>>::from_der(bytes).map_err(|_| InvalidCertificate)?;
                for statement in statements {
                    if statement.statement_id == QC_COMPLIANCE {
                        is_qualified = true;
                    } else if statement.statement_id == QC_SSCD {
                        is_qscd = true;
                    } else if statement.statement_id == QC_TYPE {
                        let info = statement.statement_info.ok_or(InvalidCertificate)?;
                        let oids: Vec<ObjectIdentifier> =
                            info.decode_as().map_err(|_| InvalidCertificate)?;
                        for oid in oids {
                            let parsed = match oid {
                                QCT_ESIGN => Some(QcType::Esign),
                                QCT_ESEAL => Some(QcType::Eseal),
                                QCT_WEB => Some(QcType::Web),
                                _ => None,
                            };
                            if let Some(kind) = parsed {
                                if !qc_types.contains(&kind) {
                                    qc_types.push(kind);
                                }
                            }
                        }
                    }
                }
            }
            // Non-critical RFC 5280 §4.2.2.1 AuthorityInfoAccess: extract OCSP & CA Issuers HTTP(S) URLs
            // purely as read-only metadata (never fetched implicitly).
            <AuthorityInfoAccessSyntax as der::oid::AssociatedOid>::OID if !extension.critical => {
                if let Ok(aia) = AuthorityInfoAccessSyntax::from_der(bytes) {
                    for desc in aia.0 {
                        if let GeneralName::UniformResourceIdentifier(uri) = desc.access_location {
                            let url = uri.as_str().trim();
                            if is_http_or_https_uri(url) {
                                if desc.access_method == ID_AD_OCSP {
                                    push_bounded_url(&mut ocsp_urls, url);
                                } else if desc.access_method == ID_AD_CA_ISSUERS {
                                    push_bounded_url(&mut ca_issuer_urls, url);
                                }
                            }
                        }
                    }
                }
            }
            // Non-critical RFC 5280 §4.2.1.13 CRLDistributionPoints: extract HTTP(S) CRL URLs
            // purely as read-only metadata (never fetched implicitly).
            <CrlDistributionPoints as der::oid::AssociatedOid>::OID if !extension.critical => {
                if let Ok(cdp) = CrlDistributionPoints::from_der(bytes) {
                    for dp in cdp.0 {
                        if let Some(DistributionPointName::FullName(names)) = dp.distribution_point
                        {
                            for name in names {
                                if let GeneralName::UniformResourceIdentifier(uri) = name {
                                    let url = uri.as_str().trim();
                                    if is_http_or_https_uri(url) {
                                        push_bounded_url(&mut crl_urls, url);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            // RFC 5280 §4.2.1.6: SubjectAltName MUST be critical when Subject DN is empty.
            <SubjectAltName as der::oid::AssociatedOid>::OID => {
                let _ = decode_constraint::<SubjectAltName>(bytes)?;
            }
            // Parse certificate policies even when marked critical so policy OIDs and
            // DNIe auth detection remain visible, while preserving fail-closed blocking
            // for critical policies that a local check cannot interpret.
            <CertificatePolicies as der::oid::AssociatedOid>::OID => {
                let identifiers = parse_certificate_policies(bytes)?;
                if identifiers.contains(&DNIE_AUTHENTICATION_POLICY) {
                    restrict(Restriction::KeyUsage);
                }
                policy_oids = identifiers.into_iter().map(|oid| oid.to_string()).collect();
                if extension.critical {
                    restrict(Restriction::UnhandledCriticalExtension);
                }
            }
            <PrivateKeyUsagePeriod as der::oid::AssociatedOid>::OID => {
                let period = decode_constraint::<PrivateKeyUsagePeriod>(bytes)?;
                let start = period.not_before.map(|time| time.to_system_time());
                let end = period.not_after.map(|time| time.to_system_time());
                if (start.is_none() && end.is_none())
                    || matches!((start, end), (Some(start), Some(end)) if start > end)
                {
                    return Err(InvalidCertificate);
                }
                if start.is_some_and(|start| now < start) {
                    restrict(Restriction::PrivateKeyNotYetValid);
                }
                if end.is_some_and(|end| now > end) {
                    restrict(Restriction::PrivateKeyExpired);
                }
            }
            _ if extension.critical => restrict(Restriction::UnhandledCriticalExtension),
            _ => {}
        }
    }
    Ok(RestrictionReport {
        restrictions,
        key_usage,
        extended_key_usages,
        policy_oids,
        is_qualified,
        is_qscd,
        qc_types,
        ocsp_urls,
        crl_urls,
        ca_issuer_urls,
    })
}

fn is_http_or_https_uri(url: &str) -> bool {
    !url.is_empty()
        && url.len() <= MAX_REVOCATION_URL_LEN
        && url.is_ascii()
        && !url
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        && (url.starts_with("http://") || url.starts_with("https://"))
}

fn push_bounded_url(list: &mut Vec<String>, url: &str) {
    if list.len() < MAX_AIA_OR_CDP_URLS && !list.iter().any(|existing| existing == url) {
        list.push(url.to_owned());
    }
}

// Extension OCTET STRING contents are opaque to the outer certificate decoder.
// In particular FlagSet decoding truncates unknown KU bits; round-trip the value
// itself so unknown bits and noncanonical constraint encodings cannot disappear.
fn decode_constraint<'a, T: Decode<'a> + Encode>(bytes: &'a [u8]) -> Result<T, AssessmentError> {
    let value = T::from_der(bytes).map_err(|_| AssessmentError::InvalidCertificate)?;
    if value
        .to_der()
        .map_err(|_| AssessmentError::InvalidCertificate)?
        != bytes
    {
        return Err(AssessmentError::InvalidCertificate);
    }
    Ok(value)
}

fn parse_certificate_policies(bytes: &[u8]) -> Result<BTreeSet<ObjectIdentifier>, AssessmentError> {
    use AssessmentError::InvalidCertificate;
    let policies = decode_constraint::<CertificatePolicies>(bytes)?;
    let mut identifiers = BTreeSet::new();
    if policies.0.is_empty() {
        return Err(InvalidCertificate);
    }
    for policy in policies.0 {
        if !identifiers.insert(policy.policy_identifier)
            || policy.policy_qualifiers.is_some_and(|qualifiers| {
                qualifiers.is_empty() || qualifiers.iter().any(|q| q.qualifier.is_none())
            })
        {
            return Err(InvalidCertificate);
        }
    }
    Ok(identifiers)
}
