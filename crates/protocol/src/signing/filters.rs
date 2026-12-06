use super::RequestError;
use std::collections::BTreeMap;

const MAX_FILTER_CLAUSES: usize = 16;
const MAX_SUBFILTERS_PER_CLAUSE: usize = 16;
const MAX_PATTERN_BYTES: usize = 256;
const MAX_POLICY_OIDS_PER_FILTER: usize = 16;

/// X.509 `KeyUsage` bit targeted by an AutoFirma `keyusage.<bit>:<bool>` filter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyUsageBit {
    DigitalSignature,
    NonRepudiation,
    KeyEncipherment,
    DataEncipherment,
    KeyAgreement,
    KeyCertSign,
    CrlSign,
    EncipherOnly,
    DecipherOnly,
}

/// One atomic AutoFirma certificate filter predicate inside a clause.
#[derive(Clone, Eq, PartialEq)]
pub enum CertificateFilter {
    /// Require the certificate to be within its validity window (`nonexpired:`).
    NonExpired,
    /// Require the certificate to be permitted for document signing (`signingcert:`).
    SigningCert,
    /// Case-insensitive substring match against the subject DN (`subject.contains:`).
    SubjectContains(String),
    /// Case-insensitive substring match against the issuer DN (`issuer.contains:`).
    IssuerContains(String),
    /// Require at least one of these dotted policy OIDs (`policyid:`).
    PolicyIds(Vec<String>),
    /// Require a specific X.509 `KeyUsage` bit value (`keyusage.<bit>:true|false`).
    KeyUsage { bit: KeyUsageBit, required: bool },
    /// Require an exact SHA-256 leaf certificate fingerprint (`thumbprint:sha-256:<hex>`).
    Sha256Thumbprint([u8; 32]),
}

impl std::fmt::Debug for CertificateFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonExpired => f.write_str("NonExpired"),
            Self::SigningCert => f.write_str("SigningCert"),
            Self::SubjectContains(_) => f.write_str("SubjectContains(..)"),
            Self::IssuerContains(_) => f.write_str("IssuerContains(..)"),
            Self::PolicyIds(oids) => f.debug_tuple("PolicyIds").field(&oids.len()).finish(),
            Self::KeyUsage { bit, required } => f
                .debug_struct("KeyUsage")
                .field("bit", bit)
                .field("required", required)
                .finish(),
            Self::Sha256Thumbprint(_) => f.write_str("Sha256Thumbprint(..)"),
        }
    }
}

/// Disjunction (OR) of filter clauses; within each clause, all predicates are AND-ed.
///
/// An empty filter set imposes no extra restrictions beyond Firmica's local policy.
/// `Debug` deliberately omits filter pattern strings to avoid logging personal identifiers.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct CertificateFilters {
    clauses: Vec<Vec<CertificateFilter>>,
}

impl CertificateFilters {
    /// Whether no browser certificate filters were requested.
    pub fn is_empty(&self) -> bool {
        self.clauses.is_empty()
    }

    /// Number of alternative filter clauses (`filters` = 1, `filters.1..N` = N).
    pub fn clause_count(&self) -> usize {
        self.clauses.len()
    }

    /// Disjunctive clauses; a certificate matches when it satisfies every predicate
    /// in at least one clause (or when `clauses` is empty).
    pub fn clauses(&self) -> &[Vec<CertificateFilter>] {
        &self.clauses
    }
}

impl std::fmt::Debug for CertificateFilters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateFilters")
            .field("clauses", &self.clauses.len())
            .finish()
    }
}

/// Extract and parse `filters` or sequential `filters.1..N` entries from decoded properties.
pub(super) fn take_filters(
    properties: &mut BTreeMap<String, String>,
) -> Result<CertificateFilters, RequestError> {
    let single = properties.remove("filters");
    let mut numbered: Vec<(usize, String)> = Vec::new();
    let numbered_keys: Vec<String> = properties
        .keys()
        .filter(|key| key.starts_with("filters."))
        .cloned()
        .collect();
    for key in numbered_keys {
        let suffix = &key["filters.".len()..];
        let index = suffix.parse::<usize>().map_err(|_| RequestError::Invalid)?;
        if index == 0 || index > MAX_FILTER_CLAUSES {
            return Err(RequestError::Invalid);
        }
        let value = properties.remove(&key).unwrap();
        numbered.push((index, value));
    }
    if single.is_some() && !numbered.is_empty() {
        return Err(RequestError::Invalid);
    }
    let raw_clauses = if let Some(value) = single {
        if value.trim().is_empty() {
            return Ok(CertificateFilters::default());
        }
        vec![value]
    } else if !numbered.is_empty() {
        numbered.sort_by_key(|(index, _)| *index);
        for (expected, (actual, _)) in (1..=numbered.len()).zip(&numbered) {
            if *actual != expected {
                return Err(RequestError::Invalid);
            }
        }
        numbered.into_iter().map(|(_, value)| value).collect()
    } else {
        return Ok(CertificateFilters::default());
    };

    let mut clauses = Vec::with_capacity(raw_clauses.len());
    for raw in raw_clauses {
        clauses.push(parse_clause(&raw)?);
    }
    Ok(CertificateFilters { clauses })
}

fn parse_clause(raw: &str) -> Result<Vec<CertificateFilter>, RequestError> {
    let mut filters = Vec::new();
    for part in raw.split(';') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        if filters.len() >= MAX_SUBFILTERS_PER_CLAUSE {
            return Err(RequestError::Unsupported);
        }
        if let Some(filter) = parse_subfilter(part)? {
            filters.push(filter);
        }
    }
    if filters.is_empty() {
        return Err(RequestError::Invalid);
    }
    Ok(filters)
}

fn parse_subfilter(token: &str) -> Result<Option<CertificateFilter>, RequestError> {
    let (raw_name, raw_value) = match token.split_once(':') {
        Some((name, value)) => (name.trim(), value.trim()),
        None => (token.trim(), ""),
    };
    let name = raw_name.to_ascii_lowercase();
    match name.as_str() {
        "nonexpired" => {
            if !raw_value.is_empty() {
                return Err(RequestError::Invalid);
            }
            Ok(Some(CertificateFilter::NonExpired))
        }
        "signingcert" => {
            if !raw_value.is_empty() {
                return Err(RequestError::Invalid);
            }
            Ok(Some(CertificateFilter::SigningCert))
        }
        "subject.contains" => {
            validate_pattern(raw_value)?;
            Ok(Some(CertificateFilter::SubjectContains(
                raw_value.to_owned(),
            )))
        }
        "issuer.contains" => {
            validate_pattern(raw_value)?;
            Ok(Some(CertificateFilter::IssuerContains(
                raw_value.to_owned(),
            )))
        }
        "policyid" => {
            let mut oids = Vec::new();
            for item in raw_value.split(',') {
                let oid = item.trim();
                if oid.is_empty() || !is_valid_oid(oid) {
                    return Err(RequestError::Invalid);
                }
                if oids.len() >= MAX_POLICY_OIDS_PER_FILTER {
                    return Err(RequestError::Unsupported);
                }
                oids.push(oid.to_owned());
            }
            if oids.is_empty() {
                return Err(RequestError::Invalid);
            }
            Ok(Some(CertificateFilter::PolicyIds(oids)))
        }
        "thumbprint" => {
            let Some((alg, hex_value)) = raw_value.split_once(':') else {
                return Err(RequestError::Invalid);
            };
            let alg = alg.trim().to_ascii_lowercase();
            if !matches!(alg.as_str(), "sha-256" | "sha256") {
                return Err(RequestError::Unsupported);
            }
            let digest = decode_sha256_hex(hex_value.trim())?;
            Ok(Some(CertificateFilter::Sha256Thumbprint(digest)))
        }
        _ if name.starts_with("keyusage.") => {
            let bit = match &name["keyusage.".len()..] {
                "digitalsignature" => KeyUsageBit::DigitalSignature,
                "nonrepudiation" => KeyUsageBit::NonRepudiation,
                "keyencipherment" => KeyUsageBit::KeyEncipherment,
                "dataencipherment" => KeyUsageBit::DataEncipherment,
                "keyagreement" => KeyUsageBit::KeyAgreement,
                "keycertsign" => KeyUsageBit::KeyCertSign,
                "crlsign" => KeyUsageBit::CrlSign,
                "encipheronly" => KeyUsageBit::EncipherOnly,
                "decipheronly" => KeyUsageBit::DecipherOnly,
                _ => return Err(RequestError::Unsupported),
            };
            match raw_value.to_ascii_lowercase().as_str() {
                "true" => Ok(Some(CertificateFilter::KeyUsage {
                    bit,
                    required: true,
                })),
                "false" => Ok(Some(CertificateFilter::KeyUsage {
                    bit,
                    required: false,
                })),
                "null" => Ok(None),
                _ => Err(RequestError::Invalid),
            }
        }
        _ => Err(RequestError::Unsupported),
    }
}

fn validate_pattern(value: &str) -> Result<(), RequestError> {
    if value.is_empty() || value.len() > MAX_PATTERN_BYTES || value.chars().any(char::is_control) {
        return Err(RequestError::Invalid);
    }
    Ok(())
}

fn is_valid_oid(oid: &str) -> bool {
    if oid.len() > 128 {
        return false;
    }
    let mut count = 0usize;
    for arc in oid.split('.') {
        if arc.is_empty() || !arc.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if arc.len() > 1 && arc.starts_with('0') {
            return false;
        }
        if arc.parse::<u32>().is_err() {
            return false;
        }
        count += 1;
    }
    count >= 2
}

fn decode_sha256_hex(raw: &str) -> Result<[u8; 32], RequestError> {
    let cleaned: String = raw.chars().filter(|&c| c != ':' && c != ' ').collect();
    if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RequestError::Invalid);
    }
    let mut out = [0u8; 32];
    let (chunks, _) = cleaned.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| RequestError::Invalid)?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|_| RequestError::Invalid)?;
    }
    Ok(out)
}
