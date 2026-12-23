//! Core data model and ETSI TS 119 605 temporal matching for ETSI TS 119 602
//! Lists of Trusted Entities (LoTE & LoLoTE).

use crate::chain::TrustAnchor;
use der::Decode;
use serde_json::Value;
use std::time::{Duration, SystemTime};
use x509_cert::{ext::pkix::SubjectKeyIdentifier, Certificate};

/// Maximum accepted LoTE/LoLoTE document byte length (16 MiB).
pub const MAX_LOTE_BYTES: usize = 16 * 1024 * 1024;

// Official ETSI TS 119 602 / EU DSS 6.5.2 `LoTETypeEnum` URIs.
/// EU List of providers of Person Identification Data (PID).
pub const LOTE_TYPE_EU_PID_PROVIDERS: &str =
    "http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList";
/// EU List of Wallet Providers.
pub const LOTE_TYPE_EU_WALLET_PROVIDERS: &str =
    "http://uri.etsi.org/19602/LoTEType/EUWalletProvidersList";
/// EU List of providers of Wallet Relying Party Access Certificates (WRPAC).
pub const LOTE_TYPE_EU_WRPAC_PROVIDERS: &str =
    "http://uri.etsi.org/19602/LoTEType/EUWRPACProvidersList";
/// EU List of providers of Wallet Relying Party Registration Certificates (WRPRC).
pub const LOTE_TYPE_EU_WRPRC_PROVIDERS: &str =
    "http://uri.etsi.org/19602/LoTEType/EUWRPRCProvidersList";
/// EU List of public sector bodies issuing Electronic Attestations of Attributes (PuB-EAA).
pub const LOTE_TYPE_EU_PUB_EAA_PROVIDERS: &str =
    "http://uri.etsi.org/19602/LoTEType/EUPubEAAProvidersList";
/// EU List of registrars and registers.
pub const LOTE_TYPE_EU_REGISTRARS_AND_REGISTERS: &str =
    "http://uri.etsi.org/19602/LoTEType/EURegistrarsAndRegistersList";

// Official ETSI TS 119 602 / EU DSS 6.5.2 `LoTEServiceTypeIdentifierEnum` URIs.
/// PID Issuance service.
pub const LOTE_SVC_TYPE_PID_ISSUANCE: &str = "http://uri.etsi.org/19602/SvcType/PID/Issuance";
/// PID Revocation service.
pub const LOTE_SVC_TYPE_PID_REVOCATION: &str = "http://uri.etsi.org/19602/SvcType/PID/Revocation";
/// Wallet Solution Issuance service.
pub const LOTE_SVC_TYPE_WALLET_ISSUANCE: &str =
    "http://uri.etsi.org/19602/SvcType/WalletSolution/Issuance";
/// Wallet Solution Revocation service.
pub const LOTE_SVC_TYPE_WALLET_REVOCATION: &str =
    "http://uri.etsi.org/19602/SvcType/WalletSolution/Revocation";
/// WRPAC Issuance service.
pub const LOTE_SVC_TYPE_WRPAC_ISSUANCE: &str = "http://uri.etsi.org/19602/SvcType/WRPAC/Issuance";
/// WRPAC Revocation service.
pub const LOTE_SVC_TYPE_WRPAC_REVOCATION: &str =
    "http://uri.etsi.org/19602/SvcType/WRPAC/Revocation";
/// WRPRC Issuance service.
pub const LOTE_SVC_TYPE_WRPRC_ISSUANCE: &str = "http://uri.etsi.org/19602/SvcType/WRPRC/Issuance";
/// WRPRC Revocation service.
pub const LOTE_SVC_TYPE_WRPRC_REVOCATION: &str =
    "http://uri.etsi.org/19602/SvcType/WRPRC/Revocation";
/// PuB-EAA Issuance service.
pub const LOTE_SVC_TYPE_PUB_EAA_ISSUANCE: &str =
    "http://uri.etsi.org/19602/SvcType/PubEAA/Issuance";
/// PuB-EAA Revocation service.
pub const LOTE_SVC_TYPE_PUB_EAA_REVOCATION: &str =
    "http://uri.etsi.org/19602/SvcType/PubEAA/Revocation";
/// Register service.
pub const LOTE_SVC_TYPE_REGISTER: &str = "http://uri.etsi.org/19602/SvcType/Register";

// Official ETSI TS 119 602 / EU DSS 6.5.2 `LoTEServiceStatusEnum` URIs.
/// Active / notified Pub-EAA provider service status.
pub const LOTE_SVC_STATUS_NOTIFIED: &str =
    "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/notified";
/// Withdrawn Pub-EAA provider service status.
pub const LOTE_SVC_STATUS_WITHDRAWN: &str =
    "http://uri.etsi.org/19602/PubEAAProvidersList/SvcStatus/withdrawn";

/// Failure parsing or cryptographically verifying an ETSI TS 119 602 LoTE or LoLoTE document.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum LoTEError {
    /// Document is empty or exceeds [`MAX_LOTE_BYTES`].
    #[error("LoTE document exceeds size limit")]
    InputTooLarge,
    /// Document is malformed JSON/XML, contains a forbidden DTD, or lacks required fields.
    #[error("invalid ETSI TS 119 602 LoTE document")]
    Invalid,
    /// Document is unsigned when cryptographic verification was requested.
    #[error("LoTE document has no signature")]
    Unsigned,
    /// JAdES/JWS or XAdES/XMLDSig signature verification failed.
    #[error("LoTE signature verification failed")]
    InvalidSignature,
    /// Signing certificate is not authorized by the supplied scheme-operator trust anchors.
    #[error("LoTE signer is not trusted")]
    UntrustedSigner,
    /// LoTE `NextUpdate` has passed at the validation instant.
    #[error("LoTE document is expired past NextUpdate")]
    Expired,
    /// LoTE `ListIssueDateTime` is older than the policy's freshness window.
    #[error("LoTE document is stale")]
    Stale,
    /// LoTE type did not match the expected scheme type constraint.
    #[error("unexpected LoTE type")]
    UnexpectedType,
    /// Unsupported structure, nesting depth, or signature algorithm.
    #[error("unsupported LoTE construction")]
    Unsupported,
}

/// Wire syntax of an ETSI TS 119 602 List of Trusted Entities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoTEFormat {
    /// JSON binding (optionally wrapped in a JAdES/JWS signature).
    Json,
    /// XML binding (optionally carrying an enveloped XAdES/XMLDSig signature).
    Xml,
}

/// Recognized ETSI TS 119 602 LoTE scheme types.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoTEType {
    /// `EUPIDProvidersList`
    EuPidProviders,
    /// `EUWalletProvidersList`
    EuWalletProviders,
    /// `EUWRPACProvidersList`
    EuWrpacProviders,
    /// `EUWRPRCProvidersList`
    EuWrprcProviders,
    /// `EUPubEAAProvidersList`
    EuPubEaaProviders,
    /// `EURegistrarsAndRegistersList`
    EuRegistrarsAndRegisters,
    /// Any other / custom LoTE type URI.
    Other(String),
}

impl LoTEType {
    /// Classify a LoTE type URI string.
    pub fn from_uri(uri: &str) -> Self {
        match uri.trim() {
            LOTE_TYPE_EU_PID_PROVIDERS => Self::EuPidProviders,
            LOTE_TYPE_EU_WALLET_PROVIDERS => Self::EuWalletProviders,
            LOTE_TYPE_EU_WRPAC_PROVIDERS => Self::EuWrpacProviders,
            LOTE_TYPE_EU_WRPRC_PROVIDERS => Self::EuWrprcProviders,
            LOTE_TYPE_EU_PUB_EAA_PROVIDERS => Self::EuPubEaaProviders,
            LOTE_TYPE_EU_REGISTRARS_AND_REGISTERS => Self::EuRegistrarsAndRegisters,
            other => Self::Other(other.to_string()),
        }
    }

    /// Canonical ETSI TS 119 602 URI string.
    pub fn as_uri(&self) -> &str {
        match self {
            Self::EuPidProviders => LOTE_TYPE_EU_PID_PROVIDERS,
            Self::EuWalletProviders => LOTE_TYPE_EU_WALLET_PROVIDERS,
            Self::EuWrpacProviders => LOTE_TYPE_EU_WRPAC_PROVIDERS,
            Self::EuWrprcProviders => LOTE_TYPE_EU_WRPRC_PROVIDERS,
            Self::EuPubEaaProviders => LOTE_TYPE_EU_PUB_EAA_PROVIDERS,
            Self::EuRegistrarsAndRegisters => LOTE_TYPE_EU_REGISTRARS_AND_REGISTERS,
            Self::Other(uri) => uri.as_str(),
        }
    }
}

/// Recognized ETSI TS 119 602 Trusted Entity Service type identifiers.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoTEServiceType {
    /// PID Issuance (`SvcType/PID/Issuance`).
    PidIssuance,
    /// PID Revocation (`SvcType/PID/Revocation`).
    PidRevocation,
    /// Wallet Solution Issuance.
    WalletIssuance,
    /// Wallet Solution Revocation.
    WalletRevocation,
    /// WRPAC Issuance.
    WrpacIssuance,
    /// WRPAC Revocation.
    WrpacRevocation,
    /// WRPRC Issuance.
    WrprcIssuance,
    /// WRPRC Revocation.
    WrprcRevocation,
    /// PuB-EAA Issuance (`SvcType/PubEAA/Issuance`).
    PubEaaIssuance,
    /// PuB-EAA Revocation (`SvcType/PubEAA/Revocation`).
    PubEaaRevocation,
    /// Register (`SvcType/Register`).
    Register,
    /// Custom or unrecognized service type URI.
    Other(String),
}

impl LoTEServiceType {
    /// Classify a service type URI string.
    pub fn from_uri(uri: &str) -> Self {
        match uri.trim() {
            LOTE_SVC_TYPE_PID_ISSUANCE => Self::PidIssuance,
            LOTE_SVC_TYPE_PID_REVOCATION => Self::PidRevocation,
            LOTE_SVC_TYPE_WALLET_ISSUANCE => Self::WalletIssuance,
            LOTE_SVC_TYPE_WALLET_REVOCATION => Self::WalletRevocation,
            LOTE_SVC_TYPE_WRPAC_ISSUANCE => Self::WrpacIssuance,
            LOTE_SVC_TYPE_WRPAC_REVOCATION => Self::WrpacRevocation,
            LOTE_SVC_TYPE_WRPRC_ISSUANCE => Self::WrprcIssuance,
            LOTE_SVC_TYPE_WRPRC_REVOCATION => Self::WrprcRevocation,
            LOTE_SVC_TYPE_PUB_EAA_ISSUANCE => Self::PubEaaIssuance,
            LOTE_SVC_TYPE_PUB_EAA_REVOCATION => Self::PubEaaRevocation,
            LOTE_SVC_TYPE_REGISTER => Self::Register,
            other => Self::Other(other.to_string()),
        }
    }

    /// Canonical URI string.
    pub fn as_uri(&self) -> &str {
        match self {
            Self::PidIssuance => LOTE_SVC_TYPE_PID_ISSUANCE,
            Self::PidRevocation => LOTE_SVC_TYPE_PID_REVOCATION,
            Self::WalletIssuance => LOTE_SVC_TYPE_WALLET_ISSUANCE,
            Self::WalletRevocation => LOTE_SVC_TYPE_WALLET_REVOCATION,
            Self::WrpacIssuance => LOTE_SVC_TYPE_WRPAC_ISSUANCE,
            Self::WrpacRevocation => LOTE_SVC_TYPE_WRPAC_REVOCATION,
            Self::WrprcIssuance => LOTE_SVC_TYPE_WRPRC_ISSUANCE,
            Self::WrprcRevocation => LOTE_SVC_TYPE_WRPRC_REVOCATION,
            Self::PubEaaIssuance => LOTE_SVC_TYPE_PUB_EAA_ISSUANCE,
            Self::PubEaaRevocation => LOTE_SVC_TYPE_PUB_EAA_REVOCATION,
            Self::Register => LOTE_SVC_TYPE_REGISTER,
            Self::Other(uri) => uri.as_str(),
        }
    }
}

/// Service approval status under ETSI TS 119 602.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoTEServiceStatus {
    /// Active/approved status (`notified`, `granted`, `recognisedatnationallevel`, etc.).
    Active(String),
    /// Inactive/revoked/withdrawn status (`withdrawn`, `revoked`, `deprecated`, etc.).
    Inactive(String),
    /// Unrecognized status URI (fail-closed: treated as non-active).
    Unknown(String),
}

impl LoTEServiceStatus {
    /// Classify a LoTE service status URI.
    pub fn from_uri(uri: &str) -> Self {
        let trimmed = uri.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed == LOTE_SVC_STATUS_NOTIFIED
            || lower.ends_with("/notified")
            || lower.ends_with("/granted")
            || lower.ends_with("/recognisedatnationallevel")
            || lower.ends_with("/accredited")
        {
            Self::Active(trimmed.to_string())
        } else if trimmed == LOTE_SVC_STATUS_WITHDRAWN
            || lower.ends_with("/withdrawn")
            || lower.ends_with("/revoked")
            || lower.ends_with("/deprecatedatnationallevel")
            || lower.ends_with("/deprecatedbygranting")
        {
            Self::Inactive(trimmed.to_string())
        } else {
            Self::Unknown(trimmed.to_string())
        }
    }

    /// True only when the status explicitly denotes an active/approved service.
    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active(_))
    }

    /// Original status URI string.
    pub fn as_uri(&self) -> &str {
        match self {
            Self::Active(u) | Self::Inactive(u) | Self::Unknown(u) => u.as_str(),
        }
    }
}

/// Digital identity material binding a LoTE entity service or pointer to a cryptographic key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LoTEDigitalIdentity {
    /// DER-encoded X.509 certificate.
    X509Certificate(Vec<u8>),
    /// X.509 Subject Distinguished Name.
    X509SubjectName(String),
    /// Raw X.509 Subject Key Identifier bytes.
    X509Ski(Vec<u8>),
    /// Public JWK object (`kty`, `crv`, `x`, `y`, `n`, `e`, etc.).
    Jwk(Value),
    /// Public key / DID / entity URI identifier.
    Uri(String),
}

/// Historical status interval for one [`LoTEEntityService`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTEServiceHistoryEntry {
    /// Service type during this historical interval.
    pub service_type: LoTEServiceType,
    /// Service status during this historical interval.
    pub status: LoTEServiceStatus,
    /// Starting time of this historical status interval.
    pub start_time: Option<SystemTime>,
}

/// One service provided by a [`LoTETrustedEntity`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTEEntityService {
    /// Service display name (preferred language).
    pub name: Option<String>,
    /// Service type URI / enum.
    pub service_type: LoTEServiceType,
    /// Current approval status.
    pub status: LoTEServiceStatus,
    /// Timestamp from which the current status took effect.
    pub status_starting_time: Option<SystemTime>,
    /// Cryptographic digital identities identifying this service.
    pub digital_identities: Vec<LoTEDigitalIdentity>,
    /// Historical service status entries (most recent first or chronological).
    pub history: Vec<LoTEServiceHistoryEntry>,
}

impl LoTEEntityService {
    /// Return all X.509 certificates listed in [`Self::digital_identities`] as [`TrustAnchor`]s.
    pub fn trust_anchors(&self) -> Vec<TrustAnchor> {
        self.digital_identities
            .iter()
            .filter_map(|id| match id {
                LoTEDigitalIdentity::X509Certificate(der) => {
                    let mut anchor = TrustAnchor::from_der(der.clone())?;
                    anchor.label = self.name.clone();
                    anchor.qualified_service_type = Some(self.service_type.as_uri().to_string());
                    Some(anchor)
                }
                _ => None,
            })
            .collect()
    }

    /// Evaluate the service's status at `at_time`, consulting [`Self::history`] when `at_time`
    /// precedes [`Self::status_starting_time`].
    pub fn status_at(&self, at_time: SystemTime) -> Option<&LoTEServiceStatus> {
        match self.status_starting_time {
            None => Some(&self.status),
            Some(start) if at_time >= start => Some(&self.status),
            Some(_) => {
                // Find the latest history entry whose start_time <= at_time.
                self.history
                    .iter()
                    .filter(|h| h.start_time.is_some_and(|t| t <= at_time))
                    .max_by_key(|h| h.start_time)
                    .map(|h| &h.status)
            }
        }
    }
}

/// One trusted entity listed in `TrustedEntitiesList`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTETrustedEntity {
    /// Primary entity name (`TEName`).
    pub name: String,
    /// Optional trade names (`TETradeName`).
    pub trade_names: Vec<String>,
    /// Optional territory code (inherited from LoTE scheme territory when omitted).
    pub territory: Option<String>,
    /// Optional entity information URIs.
    pub information_uris: Vec<String>,
    /// Services offered by this trusted entity.
    pub services: Vec<LoTEEntityService>,
}

/// Pointer from a LoTE or LoLoTE to another LoTE (`PointersToOtherLoTE`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTEOtherPointer {
    /// Target LoTE URL (`LoTELocation`).
    pub location: String,
    /// Scheme territory of the pointed-to LoTE (e.g. `"ES"`, `"DE"`, `"EU"`).
    pub scheme_territory: Option<String>,
    /// LoTE type of the pointed-to list.
    pub lote_type: Option<LoTEType>,
    /// Expected MIME type (e.g. `"application/json"`, `"application/jose"`, `"application/xml"`).
    pub mime_type: Option<String>,
    /// Scheme operator names for the pointed-to list.
    pub scheme_operator_names: Vec<String>,
    /// Authorized signing certificates (`ServiceDigitalIdentities`) for verifying the target LoTE.
    pub signing_certificates_der: Vec<Vec<u8>>,
}

impl LoTEOtherPointer {
    /// Convert [`Self::signing_certificates_der`] into [`TrustAnchor`]s for verifying the target LoTE.
    pub fn signer_trust_anchors(&self) -> Vec<TrustAnchor> {
        self.signing_certificates_der
            .iter()
            .filter_map(|der| TrustAnchor::from_der(der.clone()))
            .collect()
    }
}

/// Parsed ETSI TS 119 602 List of Trusted Entities (or LoLoTE) summary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTESummary {
    /// Wire syntax (`Json` or `Xml`).
    pub format: LoTEFormat,
    /// `LoTEVersionIdentifier` (typically `"1"` or `"1.0"`).
    pub version_identifier: Option<String>,
    /// Monotonic `LoTESequenceNumber`.
    pub sequence_number: Option<u64>,
    /// `LoTEType` URI / classification.
    pub lote_type: Option<LoTEType>,
    /// `SchemeTerritory` (ISO 3166-1 alpha-2 or `"EU"`).
    pub scheme_territory: Option<String>,
    /// `SchemeOperatorName` (preferred display name).
    pub scheme_operator_name: Option<String>,
    /// `SchemeName` (preferred display name).
    pub scheme_name: Option<String>,
    /// `ListIssueDateTime` (ISO-8601 string and parsed `SystemTime`).
    pub issue_date_raw: Option<String>,
    /// Parsed `ListIssueDateTime`.
    pub issue_time: Option<SystemTime>,
    /// `NextUpdate` (ISO-8601 string and parsed `SystemTime`).
    pub next_update_raw: Option<String>,
    /// Parsed `NextUpdate`.
    pub next_update_time: Option<SystemTime>,
    /// `SchemeInformationURI` pointers (used for pivot discovery).
    pub scheme_information_uris: Vec<String>,
    /// `TrustedEntitiesList` entries.
    pub trusted_entities: Vec<LoTETrustedEntity>,
    /// `PointersToOtherLoTE` entries (present in LoLoTEs and federated LoTEs).
    pub other_pointers: Vec<LoTEOtherPointer>,
    /// `true` only when the LoTE's JAdES/JWS or XAdES/XMLDSig signature was verified
    /// against caller-supplied scheme-operator trust anchors.
    pub signature_verified: bool,
    /// DER-encoded signing certificate that verified the LoTE signature, when verified.
    pub signer_certificate_der: Option<Vec<u8>>,
}

impl LoTESummary {
    /// Returns `true` when this LoTE acts as a List of Lists of Trusted Entities (`LoLoTE`),
    /// i.e. carries `PointersToOtherLoTE`.
    pub fn is_lolote(&self) -> bool {
        !self.other_pointers.is_empty()
    }

    /// Collect all active X.509 trust anchors across all listed trusted entity services at `at_time`.
    pub fn active_trust_anchors_at(&self, at_time: SystemTime) -> Vec<TrustAnchor> {
        let mut anchors = Vec::new();
        for entity in &self.trusted_entities {
            for svc in &entity.services {
                if svc
                    .status_at(at_time)
                    .is_some_and(LoTEServiceStatus::is_active)
                {
                    anchors.extend(svc.trust_anchors());
                }
            }
        }
        anchors
    }
}

/// Policy controlling cryptographic verification of a signed ETSI TS 119 602 LoTE / LoLoTE.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTEVerificationPolicy {
    /// Reject LoTEs whose `NextUpdate` has elapsed at `at_time` (default: `true`).
    pub enforce_next_update: bool,
    /// Optional maximum age since `ListIssueDateTime`.
    pub max_freshness: Option<Duration>,
    /// Optional required `LoTEType` constraint.
    pub expected_lote_type: Option<LoTEType>,
    /// Optional intermediate certificates used when chaining the LoTE signer to `trusted_signers`.
    pub signer_intermediates_der: Vec<Vec<u8>>,
}

impl Default for LoTEVerificationPolicy {
    fn default() -> Self {
        Self {
            enforce_next_update: true,
            max_freshness: None,
            expected_lote_type: None,
            signer_intermediates_der: Vec::new(),
        }
    }
}

/// Result of ETSI TS 119 605 trusted-entity matching for a certificate at a reference time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoTEMatchResult {
    /// Matched LoTE scheme type (e.g. `EuPidProviders`, `EuPubEaaProviders`).
    pub lote_type: Option<LoTEType>,
    /// Scheme territory of the LoTE.
    pub scheme_territory: Option<String>,
    /// Matched trusted entity name.
    pub entity_name: String,
    /// Matched service type.
    pub service_type: LoTEServiceType,
    /// Evaluated service status at the query instant.
    pub status: LoTEServiceStatus,
    /// Whether the matched service was active at the query instant.
    pub active_at_time: bool,
}

/// Match a DER-encoded X.509 certificate (or its issuer certificate in a verified chain) against
/// one or more **verified** [`LoTESummary`] registries at `at_time` per ETSI TS 119 605.
///
/// Matches by exact DER X.509 certificate equality or X.509 Subject Key Identifier (SKI).
/// Unverified LoTEs (`signature_verified == false`) are ignored (fail-closed) unless callers
/// explicitly verify them first via [`crate::lote::parse_verified_lote`].
pub fn match_trusted_entity_at_time(
    cert_chain_der: &[Vec<u8>],
    lotes: &[LoTESummary],
    at_time: SystemTime,
    require_verified_lote: bool,
) -> Option<LoTEMatchResult> {
    let cert_skis: Vec<Option<Vec<u8>>> = cert_chain_der
        .iter()
        .map(|der| extract_cert_ski(der))
        .collect();

    for lote in lotes {
        if require_verified_lote && !lote.signature_verified {
            continue;
        }
        for entity in &lote.trusted_entities {
            for svc in &entity.services {
                let matched = svc.digital_identities.iter().any(|id| match id {
                    LoTEDigitalIdentity::X509Certificate(listed_der) => {
                        cert_chain_der.iter().any(|c| c == listed_der)
                    }
                    LoTEDigitalIdentity::X509Ski(listed_ski) => cert_skis
                        .iter()
                        .any(|s| s.as_deref() == Some(listed_ski.as_slice())),
                    _ => false,
                });
                if !matched {
                    continue;
                }
                let status = svc
                    .status_at(at_time)
                    .cloned()
                    .unwrap_or_else(|| LoTEServiceStatus::Unknown("no-status-at-time".into()));
                return Some(LoTEMatchResult {
                    lote_type: lote.lote_type.clone(),
                    scheme_territory: lote.scheme_territory.clone(),
                    entity_name: entity.name.clone(),
                    service_type: svc.service_type.clone(),
                    active_at_time: status.is_active(),
                    status,
                });
            }
        }
    }
    None
}

fn extract_cert_ski(cert_der: &[u8]) -> Option<Vec<u8>> {
    const OID_SKI: der::asn1::ObjectIdentifier =
        der::asn1::ObjectIdentifier::new_unwrap("2.5.29.14");
    let cert = Certificate::from_der(cert_der).ok()?;
    let exts = cert.tbs_certificate.extensions.as_ref()?;
    for ext in exts {
        if ext.extn_id == OID_SKI {
            let ski = SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes()).ok()?;
            return Some(ski.0.as_bytes().to_vec());
        }
    }
    None
}
