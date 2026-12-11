use super::{decode, RequestError};
use firmica_signing::{certificate_fingerprint, limits::MAX_CERTIFICATE_BYTES};
use std::collections::BTreeMap;

const MAX_FILTER_CLAUSES: usize = 16;
const MAX_SUBFILTERS_PER_CLAUSE: usize = 16;
const MAX_PATTERN_BYTES: usize = 256;
const MAX_POLICY_OIDS_PER_FILTER: usize = 16;
const MAX_RFC2254_DEPTH: usize = 8;
const MAX_RFC2254_NODES: usize = 32;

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

/// Bounded RFC 2254 / RFC 4515 LDAP search filter expression used by
/// `subject.rfc2254:` and `issuer.rfc2254:`.
#[derive(Clone, Eq, PartialEq)]
pub enum Rfc2254Expr {
    /// Logical conjunction (`&(...)`).
    And(Vec<Rfc2254Expr>),
    /// Logical disjunction (`|(...)`).
    Or(Vec<Rfc2254Expr>),
    /// Logical negation (`!(...)`).
    Not(Box<Rfc2254Expr>),
    /// Attribute equality/wildcard match (`ATTR=pattern`, where `*` matches any sequence).
    Match {
        /// Normalized attribute name or dotted OID (ASCII uppercase).
        attribute: String,
        /// Unescaped wildcard pattern (`*` matches 0+ characters; literal `*` is escaped via `\2a`).
        segments: Vec<String>,
        /// Whether the pattern starts with `*`.
        leading_wildcard: bool,
        /// Whether the pattern ends with `*`.
        trailing_wildcard: bool,
    },
}

impl std::fmt::Debug for Rfc2254Expr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::And(items) => f.debug_tuple("And").field(&items.len()).finish(),
            Self::Or(items) => f.debug_tuple("Or").field(&items.len()).finish(),
            Self::Not(_) => f.write_str("Not(..)"),
            Self::Match { attribute, .. } => f
                .debug_struct("Match")
                .field("attribute", attribute)
                .finish(),
        }
    }
}

/// One atomic AutoFirma certificate filter predicate inside a clause.
#[derive(Clone, Eq, PartialEq)]
pub enum CertificateFilter {
    /// Require the certificate to be within its validity window (`nonexpired:`).
    NonExpired,
    /// Require the certificate to be permitted for document signing (`signingcert:`).
    SigningCert,
    /// Require a client authentication certificate (`authcert:`).
    AuthCert,
    /// Require the `id-etsi-qcs-QcCompliance` claim (`qualified:` or `qualified:<issuer>`).
    Qualified(Option<String>),
    /// Require the certificate NOT to declare `id-etsi-qcs-QcCompliance` (`nonqualified:`).
    NonQualified,
    /// Require the `id-etsi-qcs-QcSSCD` claim (`sscd:`).
    Sscd,
    /// Spanish civil-servant pseudonym filter (`pseudonym:only` or `pseudonym:andothers`).
    Pseudonym { only: bool },
    /// Case-insensitive substring match against the subject DN (`subject.contains:`).
    SubjectContains(String),
    /// Case-insensitive substring match against the issuer DN (`issuer.contains:`).
    IssuerContains(String),
    /// Bounded RFC 2254 LDAP filter against subject RDN attributes (`subject.rfc2254:`).
    SubjectRfc2254(Rfc2254Expr),
    /// Bounded RFC 2254 LDAP filter against issuer RDN attributes (`issuer.rfc2254:`).
    IssuerRfc2254(Rfc2254Expr),
    /// Require at least one of these dotted policy OIDs (`policyid:`).
    PolicyIds(Vec<String>),
    /// Require a specific X.509 `KeyUsage` bit value (`keyusage.<bit>:true|false`).
    KeyUsage { bit: KeyUsageBit, required: bool },
    /// Require an exact SHA-256 leaf certificate fingerprint (`thumbprint:sha-256:<hex>`).
    Sha256Thumbprint([u8; 32]),
    /// Require an exact SHA-1 leaf certificate fingerprint (`thumbprint:sha-1:<hex>`).
    Sha1Thumbprint([u8; 20]),
    /// Require the exact leaf certificate matching this Base64-encoded DER (`encodedcert:<b64>`),
    /// stored as its SHA-256 digest.
    EncodedCertSha256([u8; 32]),
}

impl std::fmt::Debug for CertificateFilter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonExpired => f.write_str("NonExpired"),
            Self::SigningCert => f.write_str("SigningCert"),
            Self::AuthCert => f.write_str("AuthCert"),
            Self::Pseudonym { only } => f.debug_struct("Pseudonym").field("only", only).finish(),
            Self::Qualified(ca) => f.debug_tuple("Qualified").field(&ca.is_some()).finish(),
            Self::NonQualified => f.write_str("NonQualified"),
            Self::Sscd => f.write_str("Sscd"),
            Self::SubjectContains(_) => f.write_str("SubjectContains(..)"),
            Self::IssuerContains(_) => f.write_str("IssuerContains(..)"),
            Self::SubjectRfc2254(expr) => f.debug_tuple("SubjectRfc2254").field(expr).finish(),
            Self::IssuerRfc2254(expr) => f.debug_tuple("IssuerRfc2254").field(expr).finish(),
            Self::PolicyIds(oids) => f.debug_tuple("PolicyIds").field(&oids.len()).finish(),
            Self::KeyUsage { bit, required } => f
                .debug_struct("KeyUsage")
                .field("bit", bit)
                .field("required", required)
                .finish(),
            Self::Sha256Thumbprint(_) => f.write_str("Sha256Thumbprint(..)"),
            Self::Sha1Thumbprint(_) => f.write_str("Sha1Thumbprint(..)"),
            Self::EncodedCertSha256(_) => f.write_str("EncodedCertSha256(..)"),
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

    /// Number of alternative filter clauses (`filters`/`filter` = 1, `filters.1..N` = N).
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

/// Extract and parse `filter`, `filters`, or sequential `filters.1..N` entries from decoded properties.
pub(super) fn take_filters(
    properties: &mut BTreeMap<String, String>,
) -> Result<CertificateFilters, RequestError> {
    let single_plural = properties.remove("filters");
    let single_singular = properties.remove("filter");
    if single_plural.is_some() && single_singular.is_some() {
        return Err(RequestError::Invalid);
    }
    let single = single_plural.or(single_singular);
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
        "authcert" => {
            if !raw_value.is_empty() {
                return Err(RequestError::Invalid);
            }
            Ok(Some(CertificateFilter::AuthCert))
        }
        "qualified" => {
            if raw_value.is_empty() {
                Ok(Some(CertificateFilter::Qualified(None)))
            } else {
                validate_pattern(raw_value)?;
                Ok(Some(CertificateFilter::Qualified(Some(
                    raw_value.to_owned(),
                ))))
            }
        }
        "nonqualified" => {
            if !raw_value.is_empty() {
                return Err(RequestError::Invalid);
            }
            Ok(Some(CertificateFilter::NonQualified))
        }
        "sscd" => {
            if !raw_value.is_empty() {
                return Err(RequestError::Invalid);
            }
            Ok(Some(CertificateFilter::Sscd))
        }
        "pseudonym" => match raw_value.to_ascii_lowercase().as_str() {
            "only" => Ok(Some(CertificateFilter::Pseudonym { only: true })),
            "andothers" => Ok(Some(CertificateFilter::Pseudonym { only: false })),
            _ => Err(RequestError::Unsupported),
        },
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
        "subject.rfc2254" => {
            validate_pattern(raw_value)?;
            Ok(Some(CertificateFilter::SubjectRfc2254(parse_rfc2254(
                raw_value,
            )?)))
        }
        "issuer.rfc2254" => {
            validate_pattern(raw_value)?;
            Ok(Some(CertificateFilter::IssuerRfc2254(parse_rfc2254(
                raw_value,
            )?)))
        }
        "encodedcert" => {
            let compact: String = raw_value
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            if compact.is_empty() || compact.len() > MAX_CERTIFICATE_BYTES.div_ceil(3) * 4 + 4 {
                return Err(RequestError::Invalid);
            }
            let der = decode(&compact)?;
            if der.len() < 4 || der.len() > MAX_CERTIFICATE_BYTES || der[0] != 0x30 {
                return Err(RequestError::Invalid);
            }
            Ok(Some(CertificateFilter::EncodedCertSha256(
                certificate_fingerprint(&der),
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
            match alg.as_str() {
                "sha-256" | "sha256" => {
                    let digest = decode_hex::<32>(hex_value.trim())?;
                    Ok(Some(CertificateFilter::Sha256Thumbprint(digest)))
                }
                "sha-1" | "sha1" => {
                    let digest = decode_hex::<20>(hex_value.trim())?;
                    Ok(Some(CertificateFilter::Sha1Thumbprint(digest)))
                }
                _ => Err(RequestError::Unsupported),
            }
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

/// Parse a bounded RFC 2254 / RFC 4515 LDAP search filter expression.
/// Also accepts unparenthesized `ATTR=pattern` shorthand used by some portals.
fn parse_rfc2254(input: &str) -> Result<Rfc2254Expr, RequestError> {
    let trimmed = input.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PATTERN_BYTES {
        return Err(RequestError::Invalid);
    }
    let mut nodes = 0usize;
    if trimmed.starts_with('(') {
        let (expr, rest) = parse_rfc2254_group(trimmed, 0, &mut nodes)?;
        if !rest.trim().is_empty() {
            return Err(RequestError::Invalid);
        }
        Ok(expr)
    } else {
        parse_rfc2254_item(trimmed, &mut nodes)
    }
}

fn parse_rfc2254_group<'a>(
    input: &'a str,
    depth: usize,
    nodes: &mut usize,
) -> Result<(Rfc2254Expr, &'a str), RequestError> {
    if depth >= MAX_RFC2254_DEPTH {
        return Err(RequestError::Unsupported);
    }
    let input = input.trim_start();
    let rest = input.strip_prefix('(').ok_or(RequestError::Invalid)?;
    let rest = rest.trim_start();
    if let Some(after) = rest.strip_prefix('&') {
        *nodes += 1;
        if *nodes > MAX_RFC2254_NODES {
            return Err(RequestError::Unsupported);
        }
        let (children, tail) = parse_rfc2254_list(after, depth + 1, nodes)?;
        Ok((Rfc2254Expr::And(children), tail))
    } else if let Some(after) = rest.strip_prefix('|') {
        *nodes += 1;
        if *nodes > MAX_RFC2254_NODES {
            return Err(RequestError::Unsupported);
        }
        let (children, tail) = parse_rfc2254_list(after, depth + 1, nodes)?;
        Ok((Rfc2254Expr::Or(children), tail))
    } else if let Some(after) = rest.strip_prefix('!') {
        *nodes += 1;
        if *nodes > MAX_RFC2254_NODES {
            return Err(RequestError::Unsupported);
        }
        let (child, after_child) = parse_rfc2254_group(after, depth + 1, nodes)?;
        let tail = after_child
            .trim_start()
            .strip_prefix(')')
            .ok_or(RequestError::Invalid)?;
        Ok((Rfc2254Expr::Not(Box::new(child)), tail))
    } else {
        let close = rest.find(')').ok_or(RequestError::Invalid)?;
        let item = &rest[..close];
        if item.contains('(') {
            return Err(RequestError::Invalid);
        }
        let expr = parse_rfc2254_item(item, nodes)?;
        Ok((expr, &rest[close + 1..]))
    }
}

fn parse_rfc2254_list<'a>(
    mut input: &'a str,
    depth: usize,
    nodes: &mut usize,
) -> Result<(Vec<Rfc2254Expr>, &'a str), RequestError> {
    let mut items = Vec::new();
    loop {
        input = input.trim_start();
        if let Some(tail) = input.strip_prefix(')') {
            if items.is_empty() {
                return Err(RequestError::Invalid);
            }
            return Ok((items, tail));
        }
        let (child, next) = parse_rfc2254_group(input, depth, nodes)?;
        items.push(child);
        input = next;
    }
}

fn parse_rfc2254_item(item: &str, nodes: &mut usize) -> Result<Rfc2254Expr, RequestError> {
    *nodes += 1;
    if *nodes > MAX_RFC2254_NODES {
        return Err(RequestError::Unsupported);
    }
    let (raw_attr, raw_val) = item.split_once('=').ok_or(RequestError::Invalid)?;
    // Reject LDAP >=, <=, ~=, := operators we do not support.
    if raw_attr.ends_with(['>', '<', '~', ':']) {
        return Err(RequestError::Unsupported);
    }
    let attr = raw_attr.trim();
    if attr.is_empty()
        || !attr
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err(RequestError::Invalid);
    }
    if raw_val.is_empty() {
        return Err(RequestError::Invalid);
    }
    // Split unescaped '*' wildcards and decode RFC 2254 \XX hex escapes.
    let bytes = raw_val.as_bytes();
    let mut segments: Vec<String> = Vec::new();
    let mut current = Vec::new();
    let mut leading_wildcard = false;
    let mut trailing_wildcard = false;
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'*' {
            if i == 0 {
                leading_wildcard = true;
            }
            if !current.is_empty() {
                let seg = String::from_utf8(std::mem::take(&mut current))
                    .map_err(|_| RequestError::Invalid)?;
                segments.push(seg);
            }
            if i + 1 == bytes.len() {
                trailing_wildcard = true;
            }
            i += 1;
        } else if bytes[i] == b'\\' {
            if i + 2 >= bytes.len() {
                return Err(RequestError::Invalid);
            }
            let hex =
                std::str::from_utf8(&bytes[i + 1..i + 3]).map_err(|_| RequestError::Invalid)?;
            let decoded = u8::from_str_radix(hex, 16).map_err(|_| RequestError::Invalid)?;
            current.push(decoded);
            i += 3;
        } else {
            current.push(bytes[i]);
            i += 1;
        }
    }
    if !current.is_empty() {
        let seg = String::from_utf8(current).map_err(|_| RequestError::Invalid)?;
        segments.push(seg);
    }
    Ok(Rfc2254Expr::Match {
        attribute: attr.to_ascii_uppercase(),
        segments,
        leading_wildcard,
        trailing_wildcard,
    })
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

fn decode_hex<const N: usize>(raw: &str) -> Result<[u8; N], RequestError> {
    let cleaned: String = raw.chars().filter(|&c| c != ':' && c != ' ').collect();
    if cleaned.len() != N * 2 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RequestError::Invalid);
    }
    let mut out = [0u8; N];
    let (chunks, _) = cleaned.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| RequestError::Invalid)?;
        out[idx] = u8::from_str_radix(pair, 16).map_err(|_| RequestError::Invalid)?;
    }
    Ok(out)
}
