//! **eIDAS 2.0 OpenID4VCI** (OpenID for Verifiable Credential Issuance 1.0 / Draft 15)
//! sans-IO protocol models, URI parsing/building, Issuer Metadata, Proof-of-Possession JWT
//! (`openid4vci-proof+jwt`) creation and cryptographic verification, and bounded credential
//! request/response serialization.

use crate::{
    sd_jwt::verify_jwk_ecdsa_signature,
    status_list::{jws_alg_str, parse_jws_alg_str, resolve_alg_for_cert, sign_jws_bytes},
    uri::{
        extract_custom_scheme_query, insert_well_known_path, parse_query_pairs,
        percent_encode_query_component, validate_public_https_url,
    },
    EaaError,
};
use base64::{
    engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL},
    Engine,
};
use der::{
    asn1::{BitString, ObjectIdentifier, Uint, UintRef},
    Decode, Encode, Header, Length, Reader, SliceReader, Tag,
};
use firmica_signing::{
    limits::MAX_CERTIFICATE_BYTES,
    verification::{check_signature, Integrity},
    SignatureAlgorithm, SigningKey,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use x509_cert::{
    name::Name,
    serial_number::SerialNumber,
    spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned},
    time::{Time, Validity},
    Certificate, TbsCertificate, Version,
};

/// Custom URI scheme for OpenID4VCI Credential Offers (`openid-credential-offer://`).
pub const OID4VCI_CREDENTIAL_OFFER_SCHEME: &str = "openid-credential-offer";
/// Required JWS `typ` header for OpenID4VCI Proof-of-Possession JWTs (OID4VCI §8.2.1.1).
pub const OID4VCI_PROOF_JWT_TYP: &str = "openid4vci-proof+jwt";
/// Well-known path for Credential Issuer Metadata (OID4VCI §11.2.2).
pub const OID4VCI_ISSUER_METADATA_WELL_KNOWN: &str = "/.well-known/openid-credential-issuer";
/// Grant type URI for the OpenID4VCI Pre-Authorized Code flow.
pub const PRE_AUTHORIZED_CODE_GRANT_TYPE: &str =
    "urn:ietf:params:oauth:grant-type:pre-authorized_code";

/// Canonical SD-JWT VC credential format identifier (`dc+sd-jwt`).
pub const FORMAT_DC_SD_JWT: &str = "dc+sd-jwt";
/// Legacy SD-JWT VC credential format identifier (`vc+sd-jwt`).
pub const FORMAT_VC_SD_JWT: &str = "vc+sd-jwt";
/// ISO/IEC 18013-5 mdoc credential format identifier (`mso_mdoc`).
pub const FORMAT_MSO_MDOC: &str = "mso_mdoc";

/// Maximum accepted `openid-credential-offer://` URI length (8 KiB).
pub const MAX_OID4VCI_URI_LEN: usize = 8 * 1024;
/// Maximum accepted OpenID4VCI HTTPS endpoint URL length (2 KiB).
pub const MAX_OID4VCI_URL_LEN: usize = 2048;
/// Maximum accepted OpenID4VCI JSON metadata, offer, request, or response payload (1 MiB).
pub const MAX_OID4VCI_JSON_BYTES: usize = 1024 * 1024;
/// Maximum accepted `openid4vci-proof+jwt` compact JWS size (64 KiB).
pub const MAX_PROOF_JWT_BYTES: usize = 64 * 1024;
/// Maximum credential configurations supported in issuer metadata.
pub const MAX_CREDENTIAL_CONFIGURATIONS: usize = 256;
/// Maximum credential configuration IDs in a single offer.
pub const MAX_OFFER_CREDENTIAL_IDS: usize = 64;
/// Maximum issued credential items in a single `CredentialResponse`.
pub const MAX_CREDENTIAL_ITEMS: usize = 32;

const RSA_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_PSS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const EC_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const P384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const P521_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
const ED25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// Verifiable Credential format identifier used across OpenID4VCI and OpenID4VP/DCQL.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum CredentialFormat {
    /// IETF SD-JWT VC (`dc+sd-jwt`).
    DcSdJwt,
    /// Legacy IETF SD-JWT VC (`vc+sd-jwt`).
    VcSdJwt,
    /// ISO/IEC 18013-5 mdoc / mDL (`mso_mdoc`).
    MsoMdoc,
    /// Other format advertised by an issuer (kept for forward-compatible metadata parsing).
    Other(String),
}

impl CredentialFormat {
    /// Canonical wire string representation.
    pub fn as_str(&self) -> &str {
        match self {
            Self::DcSdJwt => FORMAT_DC_SD_JWT,
            Self::VcSdJwt => FORMAT_VC_SD_JWT,
            Self::MsoMdoc => FORMAT_MSO_MDOC,
            Self::Other(s) => s.as_str(),
        }
    }

    /// Returns `true` for the eIDAS 2.0 ARF credential formats (`dc+sd-jwt`, `vc+sd-jwt`, `mso_mdoc`).
    pub fn is_eidas_format(&self) -> bool {
        matches!(self, Self::DcSdJwt | Self::VcSdJwt | Self::MsoMdoc)
    }
}

impl Serialize for CredentialFormat {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CredentialFormat {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s.is_empty() {
            return Err(serde::de::Error::custom("empty credential format"));
        }
        Ok(match s.as_str() {
            FORMAT_DC_SD_JWT => Self::DcSdJwt,
            FORMAT_VC_SD_JWT => Self::VcSdJwt,
            FORMAT_MSO_MDOC => Self::MsoMdoc,
            _ => Self::Other(s),
        })
    }
}

/// Allowed input mode for an OpenID4VCI Pre-Authorized Code `tx_code` (OID4VCI §4.1.1).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TxCodeInputMode {
    /// Numeric digits only (e.g. SMS/email PIN).
    Numeric,
    /// Arbitrary text characters.
    Text,
}

/// Transaction code constraints advertised inside a Pre-Authorized Code grant.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TxCodeSpec {
    /// Character set hint (`numeric` or `text`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_mode: Option<TxCodeInputMode>,
    /// Expected length of the transaction code (`1..=64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u32>,
    /// Human-readable guidance for the user (`<= 300` chars).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// OpenID4VCI `authorization_code` grant parameters inside a [`CredentialOffer`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationCodeGrant {
    /// Opaque issuer state to forward to the authorization endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer_state: Option<String>,
    /// Optional explicit authorization server identifier (must be a public HTTPS URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_server: Option<String>,
}

/// OpenID4VCI `urn:ietf:params:oauth:grant-type:pre-authorized_code` grant parameters.
/// `Debug` redacts `pre_authorized_code`.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PreAuthorizedCodeGrant {
    /// Secret one-time pre-authorized code issued to the wallet.
    #[serde(rename = "pre-authorized_code")]
    pub pre_authorized_code: String,
    /// Optional out-of-band transaction code requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx_code: Option<TxCodeSpec>,
    /// Optional explicit authorization server identifier (must be a public HTTPS URL).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_server: Option<String>,
}

impl fmt::Debug for PreAuthorizedCodeGrant {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreAuthorizedCodeGrant")
            .field("pre_authorized_code", &"[REDACTED]")
            .field("tx_code", &self.tx_code)
            .field("authorization_server", &self.authorization_server)
            .finish()
    }
}

/// Grant definitions carried inside a [`CredentialOffer`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialOfferGrants {
    /// Standard OAuth 2.0 Authorization Code grant parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_code: Option<AuthorizationCodeGrant>,
    /// OpenID4VCI Pre-Authorized Code grant parameters.
    #[serde(
        default,
        rename = "urn:ietf:params:oauth:grant-type:pre-authorized_code",
        skip_serializing_if = "Option::is_none"
    )]
    pub pre_authorized_code: Option<PreAuthorizedCodeGrant>,
}

/// OpenID4VCI Credential Offer JSON object (OID4VCI §4.1.1).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialOffer {
    /// Credential Issuer identifier (public `https://` URL without query or fragment).
    pub credential_issuer: String,
    /// Non-empty list of credential configuration IDs offered by the issuer.
    pub credential_configuration_ids: Vec<String>,
    /// Optional supported grant types (`authorization_code` and/or `pre-authorized_code`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grants: Option<CredentialOfferGrants>,
}

/// Result of parsing an `openid-credential-offer://` URI (either inline JSON or by-reference URL).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CredentialOfferSource {
    /// Offer object embedded inline via `credential_offer=...`.
    Inline(CredentialOffer),
    /// Public `https://` URL referencing the offer object via `credential_offer_uri=...`.
    ByReference {
        /// Validated public `https://` URL to fetch the JSON [`CredentialOffer`] from.
        credential_offer_uri: String,
    },
}

impl CredentialOffer {
    /// Parse and validate a bounded JSON [`CredentialOffer`].
    pub fn from_json(raw: &[u8]) -> Result<Self, EaaError> {
        if raw.is_empty() || raw.len() > MAX_OID4VCI_JSON_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        let offer: Self =
            serde_json::from_slice(raw).map_err(|_| EaaError::InvalidProtocolRequest)?;
        offer.validate()?;
        Ok(offer)
    }

    /// Validate all structural and security invariants of this offer.
    pub fn validate(&self) -> Result<(), EaaError> {
        validate_public_https_url(&self.credential_issuer, MAX_OID4VCI_URL_LEN, false)?;
        if self.credential_configuration_ids.is_empty()
            || self.credential_configuration_ids.len() > MAX_OFFER_CREDENTIAL_IDS
        {
            return Err(EaaError::InvalidProtocolRequest);
        }
        if self
            .credential_configuration_ids
            .iter()
            .any(|id| id.is_empty() || id.len() > 256)
        {
            return Err(EaaError::InvalidProtocolRequest);
        }
        if let Some(ref grants) = self.grants {
            if let Some(ref authz) = grants.authorization_code {
                if let Some(ref st) = authz.issuer_state {
                    if st.is_empty() || st.len() > 1024 {
                        return Err(EaaError::InvalidProtocolRequest);
                    }
                }
                if let Some(ref as_url) = authz.authorization_server {
                    validate_public_https_url(as_url, MAX_OID4VCI_URL_LEN, false)?;
                }
            }
            if let Some(ref pre) = grants.pre_authorized_code {
                if pre.pre_authorized_code.is_empty() || pre.pre_authorized_code.len() > 1024 {
                    return Err(EaaError::InvalidProtocolRequest);
                }
                if let Some(ref tx) = pre.tx_code {
                    if let Some(len) = tx.length {
                        if len == 0 || len > 64 {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                    if let Some(ref desc) = tx.description {
                        if desc.len() > 300 {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                }
                if let Some(ref as_url) = pre.authorization_server {
                    validate_public_https_url(as_url, MAX_OID4VCI_URL_LEN, false)?;
                }
            }
        }
        Ok(())
    }

    /// Build an inline `openid-credential-offer://?credential_offer=...` URI.
    pub fn to_offer_uri(&self) -> Result<String, EaaError> {
        self.validate()?;
        let json = serde_json::to_string(self).map_err(|_| EaaError::InvalidProtocolRequest)?;
        let encoded = percent_encode_query_component(&json);
        let uri = format!("{OID4VCI_CREDENTIAL_OFFER_SCHEME}://?credential_offer={encoded}");
        if uri.len() > MAX_OID4VCI_URI_LEN {
            return Err(EaaError::InputTooLarge);
        }
        Ok(uri)
    }
}

/// Build a by-reference `openid-credential-offer://?credential_offer_uri=...` URI after
/// validating that `credential_offer_uri` is a public `https://` URL.
pub fn build_credential_offer_uri_by_ref(credential_offer_uri: &str) -> Result<String, EaaError> {
    validate_public_https_url(credential_offer_uri, MAX_OID4VCI_URL_LEN, true)?;
    let encoded = percent_encode_query_component(credential_offer_uri);
    let uri = format!("{OID4VCI_CREDENTIAL_OFFER_SCHEME}://?credential_offer_uri={encoded}");
    if uri.len() > MAX_OID4VCI_URI_LEN {
        return Err(EaaError::InputTooLarge);
    }
    Ok(uri)
}

/// Parse an `openid-credential-offer://` URI into either an inline [`CredentialOffer`] or a
/// validated public `https://` `credential_offer_uri`.
///
/// Rejects URIs containing both `credential_offer` and `credential_offer_uri`, duplicate
/// parameters, missing parameters, or non-public/non-HTTPS `credential_offer_uri` values.
pub fn parse_credential_offer_uri(uri: &str) -> Result<CredentialOfferSource, EaaError> {
    let query =
        extract_custom_scheme_query(uri, OID4VCI_CREDENTIAL_OFFER_SCHEME, MAX_OID4VCI_URI_LEN)?;
    let pairs = parse_query_pairs(query)?;
    let mut seen = HashSet::new();
    let mut inline_raw: Option<String> = None;
    let mut ref_uri: Option<String> = None;

    for (k, v) in pairs {
        if !seen.insert(k.clone()) {
            return Err(EaaError::InvalidUri);
        }
        match k.as_str() {
            "credential_offer" => inline_raw = Some(v),
            "credential_offer_uri" => ref_uri = Some(v),
            _ => return Err(EaaError::InvalidUri),
        }
    }

    match (inline_raw, ref_uri) {
        (Some(json_str), None) => {
            let offer = CredentialOffer::from_json(json_str.as_bytes())?;
            Ok(CredentialOfferSource::Inline(offer))
        }
        (None, Some(url)) => {
            validate_public_https_url(&url, MAX_OID4VCI_URL_LEN, true)?;
            Ok(CredentialOfferSource::ByReference {
                credential_offer_uri: url,
            })
        }
        _ => Err(EaaError::InvalidUri),
    }
}

/// Proof-type metadata entry inside [`CredentialConfigurationMetadata::proof_types_supported`].
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProofTypeMetadata {
    /// JWS `alg` values supported by the issuer for this proof type (e.g. `["ES256", "RS256"]`).
    #[serde(default)]
    pub proof_signing_alg_values_supported: Vec<String>,
}

/// One entry in `credential_configurations_supported` (OID4VCI §11.2.3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialConfigurationMetadata {
    /// Credential format (`dc+sd-jwt`, `vc+sd-jwt`, `mso_mdoc`, ...).
    pub format: CredentialFormat,
    /// Optional OAuth 2.0 scope value for requesting this credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Supported holder key binding methods (e.g. `["jwk"]`, `["cose_key"]`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cryptographic_binding_methods_supported: Option<Vec<String>>,
    /// Supported issuer credential signing algorithms (e.g. `["ES256"]` or COSE alg IDs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_signing_alg_values_supported: Option<Vec<Value>>,
    /// Proof types supported by the issuer (e.g. `"jwt"` -> `ProofTypeMetadata`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub proof_types_supported: BTreeMap<String, ProofTypeMetadata>,
    /// Verifiable Credential Type URI (`vct`) for `dc+sd-jwt` / `vc+sd-jwt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vct: Option<String>,
    /// ISO/IEC 18013-5 document type (`doctype`) for `mso_mdoc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctype: Option<String>,
    /// Optional claim metadata (format-specific JSON structure).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claims: Option<Value>,
    /// Optional display metadata entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<Vec<Value>>,
}

/// OpenID4VCI Credential Issuer Metadata (`/.well-known/openid-credential-issuer`, OID4VCI §11.2.3).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialIssuerMetadata {
    /// Credential Issuer identifier (public `https://` URL without query or fragment).
    pub credential_issuer: String,
    /// Optional list of OAuth 2.0 Authorization Server identifiers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,
    /// Credential Endpoint URL (public `https://` URL).
    pub credential_endpoint: String,
    /// Optional Nonce Endpoint URL for obtaining fresh `c_nonce` challenges (OID4VCI 1.0 §7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce_endpoint: Option<String>,
    /// Optional Deferred Credential Endpoint URL (OID4VCI §9).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deferred_credential_endpoint: Option<String>,
    /// Optional Notification Endpoint URL (OID4VCI §10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_endpoint: Option<String>,
    /// Map from credential configuration ID -> supported credential metadata.
    #[serde(default)]
    pub credential_configurations_supported: BTreeMap<String, CredentialConfigurationMetadata>,
    /// Optional display metadata for the issuer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<Vec<Value>>,
}

impl CredentialIssuerMetadata {
    /// Parse and validate bounded JSON Credential Issuer Metadata.
    pub fn from_json(raw: &[u8]) -> Result<Self, EaaError> {
        if raw.is_empty() || raw.len() > MAX_OID4VCI_JSON_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        let meta: Self =
            serde_json::from_slice(raw).map_err(|_| EaaError::InvalidProtocolRequest)?;
        meta.validate(None)?;
        Ok(meta)
    }

    /// Validate all endpoint URLs, configuration limits, and optional issuer identifier match
    /// (RFC 8414 / OID4VCI §11.2.2 mix-up protection).
    pub fn validate(&self, expected_issuer: Option<&str>) -> Result<(), EaaError> {
        validate_public_https_url(&self.credential_issuer, MAX_OID4VCI_URL_LEN, false)?;
        if let Some(expected) = expected_issuer {
            if self.credential_issuer != expected {
                return Err(EaaError::InvalidProtocolRequest);
            }
        }
        validate_public_https_url(&self.credential_endpoint, MAX_OID4VCI_URL_LEN, false)?;
        if let Some(ref nonce_ep) = self.nonce_endpoint {
            validate_public_https_url(nonce_ep, MAX_OID4VCI_URL_LEN, false)?;
        }
        if let Some(ref def_ep) = self.deferred_credential_endpoint {
            validate_public_https_url(def_ep, MAX_OID4VCI_URL_LEN, false)?;
        }
        if let Some(ref notif_ep) = self.notification_endpoint {
            validate_public_https_url(notif_ep, MAX_OID4VCI_URL_LEN, false)?;
        }
        for as_url in &self.authorization_servers {
            validate_public_https_url(as_url, MAX_OID4VCI_URL_LEN, false)?;
        }
        if self.credential_configurations_supported.len() > MAX_CREDENTIAL_CONFIGURATIONS {
            return Err(EaaError::InputTooLarge);
        }
        for (id, cfg) in &self.credential_configurations_supported {
            if id.is_empty() || id.len() > 256 {
                return Err(EaaError::InvalidProtocolRequest);
            }
            match cfg.format {
                CredentialFormat::DcSdJwt | CredentialFormat::VcSdJwt => {
                    if let Some(ref vct) = cfg.vct {
                        if vct.is_empty() {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                }
                CredentialFormat::MsoMdoc => {
                    if let Some(ref doctype) = cfg.doctype {
                        if doctype.is_empty() {
                            return Err(EaaError::InvalidProtocolRequest);
                        }
                    }
                }
                CredentialFormat::Other(_) => {}
            }
        }
        Ok(())
    }
}

/// Construct the RFC 8414 / OID4VCI §11.2.2 `/.well-known/openid-credential-issuer` URL
/// for a validated `credential_issuer` identifier.
pub fn build_issuer_metadata_url(credential_issuer: &str) -> Result<String, EaaError> {
    insert_well_known_path(
        credential_issuer,
        OID4VCI_ISSUER_METADATA_WELL_KNOWN,
        MAX_OID4VCI_URL_LEN,
    )
}

/// How the holder's public key is carried in an `openid4vci-proof+jwt` JWS header.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProofHeaderKey {
    /// Embed the holder's public JWK in the `jwk` header parameter (OID4VCI §8.2.1.1).
    Jwk,
    /// Embed the holder's X.509 certificate chain in the `x5c` header parameter.
    X5c,
}

/// Parameters for creating an OpenID4VCI Proof-of-Possession JWT (`openid4vci-proof+jwt`).
#[derive(Clone, Debug)]
pub struct ProofJwtOptions {
    /// Optional OAuth 2.0 `client_id` (`iss` claim; omitted in pre-authorized code flow).
    pub issuer: Option<String>,
    /// Credential Issuer identifier (`aud` claim; MUST match `credential_issuer`).
    pub audience: String,
    /// Proof creation timestamp (`iat` claim).
    pub issued_at: SystemTime,
    /// Fresh challenge nonce (`nonce` claim, e.g. `c_nonce` from `nonce_endpoint`).
    pub nonce: Option<String>,
    /// Whether to carry the holder public key in `jwk` or `x5c`.
    pub header_key: ProofHeaderKey,
}

/// Cryptographically verified OpenID4VCI Proof-of-Possession JWT (`openid4vci-proof+jwt`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedProofJwt {
    /// Verified JWS signature algorithm.
    pub algorithm: SignatureAlgorithm,
    /// Optional `iss` claim (`client_id`).
    pub issuer: Option<String>,
    /// Verified `aud` claim (`credential_issuer`).
    pub audience: String,
    /// Proof creation timestamp (`iat`).
    pub issued_at: SystemTime,
    /// Optional verified `nonce` claim (`c_nonce`).
    pub nonce: Option<String>,
    /// Holder public JWK when carried in header `jwk`.
    pub jwk: Option<Value>,
    /// DER certificate chain when carried in header `x5c` (leaf first).
    pub x5c_der: Vec<Vec<u8>>,
}

/// Build and sign an OpenID4VCI Proof-of-Possession JWT (`typ: "openid4vci-proof+jwt"`)
/// using `firmica_signing::SigningKey`.
pub fn build_proof_jwt(
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: &ProofJwtOptions,
) -> Result<String, EaaError> {
    if options.audience.is_empty() {
        return Err(EaaError::InvalidOptions);
    }
    let iat_s = options
        .issued_at
        .duration_since(UNIX_EPOCH)
        .map_err(|_| EaaError::InvalidOptions)?
        .as_secs();

    let id = key.identity();
    let mut header = Map::new();
    header.insert("alg".into(), Value::String(jws_alg_str(algorithm)?.into()));
    header.insert("typ".into(), Value::String(OID4VCI_PROOF_JWT_TYP.into()));

    match options.header_key {
        ProofHeaderKey::Jwk => {
            let jwk = public_jwk_from_cert_der(&id.certificate_der)?;
            header.insert("jwk".into(), jwk);
        }
        ProofHeaderKey::X5c => {
            let mut x5c = vec![Value::String(B64_STD.encode(&id.certificate_der))];
            for extra in &id.additional_certificates {
                x5c.push(Value::String(B64_STD.encode(extra)));
            }
            header.insert("x5c".into(), Value::Array(x5c));
        }
    }

    let mut payload = Map::new();
    if let Some(ref iss) = options.issuer {
        if iss.is_empty() {
            return Err(EaaError::InvalidOptions);
        }
        payload.insert("iss".into(), Value::String(iss.clone()));
    }
    payload.insert("aud".into(), Value::String(options.audience.clone()));
    payload.insert("iat".into(), json!(iat_s));
    if let Some(ref nonce) = options.nonce {
        if nonce.is_empty() {
            return Err(EaaError::InvalidOptions);
        }
        payload.insert("nonce".into(), Value::String(nonce.clone()));
    }

    let h_b64 = B64_URL
        .encode(serde_json::to_vec(&Value::Object(header)).map_err(|_| EaaError::InvalidOptions)?);
    let p_b64 = B64_URL
        .encode(serde_json::to_vec(&Value::Object(payload)).map_err(|_| EaaError::InvalidOptions)?);
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig_bytes = sign_jws_bytes(key, algorithm, signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", B64_URL.encode(sig_bytes)))
}

/// Cryptographically verify an OpenID4VCI Proof-of-Possession JWT (`openid4vci-proof+jwt`).
///
/// Validates `typ == "openid4vci-proof+jwt"`, mutually exclusive `jwk` or `x5c` header key
/// material (rejecting private JWK members), cryptographic signature (RSA PKCS#1 v1.5/PSS,
/// ECDSA P-256/P-384/P-521, Ed25519), exact `aud == expected_audience`, and optional
/// `nonce == expected_nonce`.
///
/// Note: This function is strictly deterministic/offline and does **not** enforce wall-clock
/// `iat` freshness or clock-skew bounds. Issuers enforcing replay/freshness windows SHOULD pass
/// an unpredictable `expected_nonce: Some(...)` and call [`verify_proof_jwt_at`].
pub fn verify_proof_jwt(
    jwt: &str,
    expected_audience: &str,
    expected_nonce: Option<&str>,
) -> Result<VerifiedProofJwt, EaaError> {
    verify_proof_jwt_inner(jwt, expected_audience, expected_nonce)
}

/// Cryptographically verify an OpenID4VCI Proof-of-Possession JWT (`openid4vci-proof+jwt`)
/// and enforce `iat` freshness relative to `now` (`now - max_age <= iat <= now + max_future_skew`).
pub fn verify_proof_jwt_at(
    jwt: &str,
    expected_audience: &str,
    expected_nonce: Option<&str>,
    now: SystemTime,
    max_age: Duration,
    max_future_skew: Duration,
) -> Result<VerifiedProofJwt, EaaError> {
    let verified = verify_proof_jwt_inner(jwt, expected_audience, expected_nonce)?;
    let earliest = now.checked_sub(max_age).unwrap_or(UNIX_EPOCH);
    let latest = now
        .checked_add(max_future_skew)
        .ok_or(EaaError::InvalidOptions)?;
    if verified.issued_at < earliest || verified.issued_at > latest {
        return Err(EaaError::InvalidKeyBinding);
    }
    Ok(verified)
}

fn verify_proof_jwt_inner(
    jwt: &str,
    expected_audience: &str,
    expected_nonce: Option<&str>,
) -> Result<VerifiedProofJwt, EaaError> {
    let trimmed = jwt.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PROOF_JWT_BYTES {
        return Err(EaaError::InputTooLarge);
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(EaaError::InvalidFormat);
    }

    let header_bytes = B64_URL
        .decode(parts[0])
        .map_err(|_| EaaError::InvalidFormat)?;
    let header: Value =
        serde_json::from_slice(&header_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let typ = header
        .get("typ")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;
    if typ != OID4VCI_PROOF_JWT_TYP {
        return Err(EaaError::InvalidKeyBinding);
    }
    let alg_str = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;
    let base_alg = parse_jws_alg_str(alg_str).ok_or(EaaError::UnsupportedAlgorithm)?;

    let jwk_opt = header.get("jwk");
    let x5c_opt = header.get("x5c");
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let sig_bytes = B64_URL
        .decode(parts[2])
        .map_err(|_| EaaError::InvalidSignature)?;

    let (resolved_alg, jwk_out, x5c_der) = match (jwk_opt, x5c_opt) {
        (Some(jwk), None) => {
            verify_jwk_signature(jwk, base_alg, alg_str, signing_input.as_bytes(), &sig_bytes)?;
            (base_alg, Some(jwk.clone()), Vec::new())
        }
        (None, Some(x5c_val)) => {
            let arr = x5c_val.as_array().ok_or(EaaError::InvalidKeyBinding)?;
            if arr.is_empty() || arr.len() > 16 {
                return Err(EaaError::InvalidKeyBinding);
            }
            let mut certs = Vec::with_capacity(arr.len());
            for item in arr {
                let b64 = item.as_str().ok_or(EaaError::InvalidKeyBinding)?;
                let der = B64_STD.decode(b64).map_err(|_| EaaError::InvalidFormat)?;
                if der.is_empty() || der.len() > MAX_CERTIFICATE_BYTES {
                    return Err(EaaError::InvalidFormat);
                }
                certs.push(der);
            }
            let leaf = Certificate::from_der(&certs[0]).map_err(|_| EaaError::InvalidFormat)?;
            let resolved = resolve_alg_for_cert(base_alg, &leaf);
            let check = check_signature(
                &leaf,
                resolved,
                signing_input.as_bytes(),
                &sig_bytes,
                resolved.ecdsa_coord_len().is_some(),
            );
            if check.status != Integrity::Valid {
                return Err(EaaError::InvalidSignature);
            }
            (resolved, None, certs)
        }
        // OID4VCI §8.2.1.1: `jwk` and `x5c` are mutually exclusive; one MUST be present.
        _ => return Err(EaaError::InvalidKeyBinding),
    };

    let payload_bytes = B64_URL
        .decode(parts[1])
        .map_err(|_| EaaError::InvalidFormat)?;
    let payload: Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| EaaError::InvalidFormat)?;
    let aud = payload
        .get("aud")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?
        .to_string();
    if aud != expected_audience {
        return Err(EaaError::InvalidKeyBinding);
    }
    let iat_s = payload
        .get("iat")
        .and_then(Value::as_u64)
        .ok_or(EaaError::InvalidKeyBinding)?;
    let issuer = payload
        .get("iss")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    let nonce = payload
        .get("nonce")
        .and_then(Value::as_str)
        .map(ToOwned::to_owned);
    if let Some(req_nonce) = expected_nonce {
        if nonce.as_deref() != Some(req_nonce) {
            return Err(EaaError::InvalidKeyBinding);
        }
    }

    Ok(VerifiedProofJwt {
        algorithm: resolved_alg,
        issuer,
        audience: aud,
        issued_at: UNIX_EPOCH + Duration::from_secs(iat_s),
        nonce,
        jwk: jwk_out,
        x5c_der,
    })
}

/// Extract a public JWK JSON object (`EC`, `RSA`, or `OKP/Ed25519`) from a DER X.509 certificate.
pub fn public_jwk_from_cert_der(cert_der: &[u8]) -> Result<Value, EaaError> {
    let cert = Certificate::from_der(cert_der).map_err(|_| EaaError::InvalidFormat)?;
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let key_bytes = spki
        .subject_public_key
        .as_bytes()
        .ok_or(EaaError::InvalidFormat)?;

    if spki.algorithm.oid == EC_OID {
        let curve = spki
            .algorithm
            .parameters
            .as_ref()
            .and_then(|p| p.decode_as::<ObjectIdentifier>().ok())
            .ok_or(EaaError::UnsupportedAlgorithm)?;
        let (crv, coord_len) = if curve == P256_OID {
            ("P-256", 32usize)
        } else if curve == P384_OID {
            ("P-384", 48usize)
        } else if curve == P521_OID {
            ("P-521", 66usize)
        } else {
            return Err(EaaError::UnsupportedAlgorithm);
        };
        if key_bytes.len() != 1 + 2 * coord_len || key_bytes[0] != 0x04 {
            return Err(EaaError::InvalidFormat);
        }
        let x = &key_bytes[1..1 + coord_len];
        let y = &key_bytes[1 + coord_len..];
        Ok(json!({
            "kty": "EC",
            "crv": crv,
            "x": B64_URL.encode(x),
            "y": B64_URL.encode(y),
        }))
    } else if spki.algorithm.oid == RSA_OID || spki.algorithm.oid == RSA_PSS_OID {
        let mut reader = SliceReader::new(key_bytes).map_err(|_| EaaError::InvalidFormat)?;
        let (n, e) = reader
            .sequence(|seq| {
                let n = UintRef::decode(seq)?;
                let e = UintRef::decode(seq)?;
                Ok((n.as_bytes().to_vec(), e.as_bytes().to_vec()))
            })
            .map_err(|_| EaaError::InvalidFormat)?;
        Ok(json!({
            "kty": "RSA",
            "n": B64_URL.encode(n),
            "e": B64_URL.encode(e),
        }))
    } else if spki.algorithm.oid == ED25519_OID {
        if key_bytes.len() != 32 {
            return Err(EaaError::InvalidFormat);
        }
        Ok(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": B64_URL.encode(key_bytes),
        }))
    } else {
        Err(EaaError::UnsupportedAlgorithm)
    }
}

pub(crate) fn verify_jwk_signature(
    jwk: &Value,
    alg: SignatureAlgorithm,
    alg_str: &str,
    message: &[u8],
    sig_bytes: &[u8],
) -> Result<(), EaaError> {
    let obj = jwk.as_object().ok_or(EaaError::InvalidKeyBinding)?;
    // Never accept private key material inside a public JWK header.
    for forbidden in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
        if obj.contains_key(forbidden) {
            return Err(EaaError::InvalidKeyBinding);
        }
    }
    let kty = obj
        .get("kty")
        .and_then(Value::as_str)
        .ok_or(EaaError::InvalidKeyBinding)?;

    match kty {
        "EC" => verify_jwk_ecdsa_signature(jwk, alg_str, message, sig_bytes),
        "RSA" => {
            if !matches!(
                alg,
                SignatureAlgorithm::RsaPkcs1v15Sha256
                    | SignatureAlgorithm::RsaPkcs1v15Sha384
                    | SignatureAlgorithm::RsaPkcs1v15Sha512
                    | SignatureAlgorithm::RsaPssSha256
                    | SignatureAlgorithm::RsaPssSha384
                    | SignatureAlgorithm::RsaPssSha512
            ) {
                return Err(EaaError::UnsupportedAlgorithm);
            }
            let n = B64_URL
                .decode(
                    obj.get("n")
                        .and_then(Value::as_str)
                        .ok_or(EaaError::InvalidKeyBinding)?,
                )
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            let e = B64_URL
                .decode(
                    obj.get("e")
                        .and_then(Value::as_str)
                        .ok_or(EaaError::InvalidKeyBinding)?,
                )
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            if n.is_empty() || e.is_empty() || n.len() > 1024 || e.len() > 16 {
                return Err(EaaError::InvalidKeyBinding);
            }
            let pkcs1_der = encode_rsa_pkcs1_public_key_der(&n, &e)?;
            let spki = SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid: RSA_OID,
                    parameters: Some(der::Any::null()),
                },
                subject_public_key: BitString::from_bytes(&pkcs1_der)
                    .map_err(|_| EaaError::InvalidKeyBinding)?,
            };
            let cert = synthetic_cert_for_spki(spki)?;
            let check = check_signature(&cert, alg, message, sig_bytes, false);
            if check.status == Integrity::Valid {
                Ok(())
            } else {
                Err(EaaError::InvalidSignature)
            }
        }
        "OKP" => {
            let crv = obj
                .get("crv")
                .and_then(Value::as_str)
                .ok_or(EaaError::InvalidKeyBinding)?;
            if crv != "Ed25519" || alg != SignatureAlgorithm::Ed25519 {
                return Err(EaaError::UnsupportedAlgorithm);
            }
            let x = B64_URL
                .decode(
                    obj.get("x")
                        .and_then(Value::as_str)
                        .ok_or(EaaError::InvalidKeyBinding)?,
                )
                .map_err(|_| EaaError::InvalidKeyBinding)?;
            if x.len() != 32 {
                return Err(EaaError::InvalidKeyBinding);
            }
            let spki = SubjectPublicKeyInfoOwned {
                algorithm: AlgorithmIdentifierOwned {
                    oid: ED25519_OID,
                    parameters: None,
                },
                subject_public_key: BitString::from_bytes(&x)
                    .map_err(|_| EaaError::InvalidKeyBinding)?,
            };
            let cert = synthetic_cert_for_spki(spki)?;
            let check = check_signature(
                &cert,
                SignatureAlgorithm::Ed25519,
                message,
                sig_bytes,
                false,
            );
            if check.status == Integrity::Valid {
                Ok(())
            } else {
                Err(EaaError::InvalidSignature)
            }
        }
        _ => Err(EaaError::UnsupportedAlgorithm),
    }
}

fn encode_rsa_pkcs1_public_key_der(n: &[u8], e: &[u8]) -> Result<Vec<u8>, EaaError> {
    let n_uint = Uint::new(n).map_err(|_| EaaError::InvalidKeyBinding)?;
    let e_uint = Uint::new(e).map_err(|_| EaaError::InvalidKeyBinding)?;
    let mut inner = Vec::new();
    n_uint
        .encode_to_vec(&mut inner)
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    e_uint
        .encode_to_vec(&mut inner)
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    let len = Length::try_from(inner.len()).map_err(|_| EaaError::InvalidKeyBinding)?;
    let hdr = Header::new(Tag::Sequence, len).map_err(|_| EaaError::InvalidKeyBinding)?;
    let mut out = Vec::with_capacity(inner.len() + 8);
    hdr.encode_to_vec(&mut out)
        .map_err(|_| EaaError::InvalidKeyBinding)?;
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Construct an in-memory `Certificate` carrier around a `SubjectPublicKeyInfoOwned` solely
/// for delegating raw public-key signature checks to `firmica_signing::verification::check_signature`.
fn synthetic_cert_for_spki(spki: SubjectPublicKeyInfoOwned) -> Result<Certificate, EaaError> {
    let dummy_alg = AlgorithmIdentifierOwned {
        oid: ED25519_OID,
        parameters: None,
    };
    let zero_time = Time::UtcTime(
        der::asn1::UtcTime::from_unix_duration(Duration::from_secs(0))
            .map_err(|_| EaaError::InvalidKeyBinding)?,
    );
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::from(1u8),
        signature: dummy_alg.clone(),
        issuer: Name::default(),
        validity: Validity {
            not_before: zero_time,
            not_after: zero_time,
        },
        subject: Name::default(),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: None,
    };
    Ok(Certificate {
        tbs_certificate: tbs,
        signature_algorithm: dummy_alg,
        signature: BitString::from_bytes(&[0u8]).map_err(|_| EaaError::InvalidKeyBinding)?,
    })
}

/// Single key-binding proof object (OpenID4VCI Draft 15 `proof`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialProof {
    /// Proof type identifier (typically `"jwt"`).
    pub proof_type: String,
    /// Compact `openid4vci-proof+jwt` string when `proof_type == "jwt"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt: Option<String>,
}

/// Batch key-binding proofs container (OpenID4VCI 1.0 `proofs`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialProofs {
    /// One or more compact `openid4vci-proof+jwt` strings.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jwt: Vec<String>,
}

/// OpenID4VCI Credential Request sent to `credential_endpoint` (OID4VCI 1.0 / Draft 15).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialRequest {
    /// Credential configuration ID from issuer metadata (OID4VCI 1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_configuration_id: Option<String>,
    /// Credential identifier granted via RAR `authorization_details` (OID4VCI 1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_identifier: Option<String>,
    /// Explicit format (Draft 15 compatibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<CredentialFormat>,
    /// Verifiable Credential Type URI (`vct`, Draft 15 SD-JWT VC).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vct: Option<String>,
    /// ISO 18013-5 document type (`doctype`, Draft 15 mdoc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doctype: Option<String>,
    /// Single Proof-of-Possession object (Draft 15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<CredentialProof>,
    /// Batch Proof-of-Possession container (OID4VCI 1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proofs: Option<CredentialProofs>,
}

impl CredentialRequest {
    /// Validate request selectors, proof bounds, and mutually exclusive fields.
    pub fn validate(&self) -> Result<(), EaaError> {
        let has_selector = self.credential_configuration_id.is_some()
            || self.credential_identifier.is_some()
            || self.format.is_some();
        if !has_selector {
            return Err(EaaError::InvalidProtocolRequest);
        }
        if self.proof.is_some() && self.proofs.is_some() {
            return Err(EaaError::InvalidProtocolRequest);
        }
        if let Some(ref p) = self.proof {
            if p.proof_type == "jwt" {
                let jwt = p.jwt.as_deref().ok_or(EaaError::InvalidProtocolRequest)?;
                if jwt.is_empty() || jwt.len() > MAX_PROOF_JWT_BYTES {
                    return Err(EaaError::InputTooLarge);
                }
            }
        }
        if let Some(ref ps) = self.proofs {
            if ps.jwt.len() > MAX_CREDENTIAL_ITEMS {
                return Err(EaaError::InputTooLarge);
            }
            for jwt in &ps.jwt {
                if jwt.is_empty() || jwt.len() > MAX_PROOF_JWT_BYTES {
                    return Err(EaaError::InputTooLarge);
                }
            }
        }
        Ok(())
    }

    /// Serialize to bounded JSON bytes after validating invariants.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, EaaError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| EaaError::InvalidProtocolRequest)?;
        if bytes.len() > MAX_OID4VCI_JSON_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        Ok(bytes)
    }

    /// Parse and validate a bounded JSON [`CredentialRequest`].
    pub fn from_json(raw: &[u8]) -> Result<Self, EaaError> {
        if raw.is_empty() || raw.len() > MAX_OID4VCI_JSON_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        let req: Self =
            serde_json::from_slice(raw).map_err(|_| EaaError::InvalidProtocolRequest)?;
        req.validate()?;
        Ok(req)
    }
}

/// One issued credential object inside OpenID4VCI 1.0 `CredentialResponse.credentials`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IssuedCredentialItem {
    /// Credential payload (compact SD-JWT VC string, base64url mdoc CBOR string, or JSON object).
    pub credential: Value,
}

/// OpenID4VCI Credential Response supporting immediate (`credential` / `credentials`) and
/// deferred (`transaction_id`) issuance (OID4VCI 1.0 / Draft 15).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CredentialResponse {
    /// Immediate single issued credential (Draft 15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<Value>,
    /// Immediate single or batch issued credentials (OID4VCI 1.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<Vec<IssuedCredentialItem>>,
    /// Deferred issuance transaction identifier to poll `deferred_credential_endpoint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transaction_id: Option<String>,
    /// Recommended minimum polling interval in seconds for deferred issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interval: Option<u64>,
    /// Optional fresh `c_nonce` for subsequent requests (Draft 15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_nonce: Option<String>,
    /// Optional `c_nonce` lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_nonce_expires_in: Option<u64>,
    /// Optional notification identifier for `notification_endpoint`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_id: Option<String>,
}

impl CredentialResponse {
    /// Parse and validate a bounded JSON [`CredentialResponse`].
    pub fn from_json(raw: &[u8]) -> Result<Self, EaaError> {
        if raw.is_empty() || raw.len() > MAX_OID4VCI_JSON_BYTES {
            return Err(EaaError::InputTooLarge);
        }
        let resp: Self =
            serde_json::from_slice(raw).map_err(|_| EaaError::InvalidProtocolRequest)?;
        resp.validate()?;
        Ok(resp)
    }

    /// Validate that the response carries either immediate credentials or a deferred
    /// `transaction_id`, within bounded item counts.
    pub fn validate(&self) -> Result<(), EaaError> {
        let has_immediate = self.credential.is_some()
            || self
                .credentials
                .as_ref()
                .is_some_and(|items| !items.is_empty());
        let has_deferred = self
            .transaction_id
            .as_deref()
            .is_some_and(|t| !t.is_empty());

        if has_immediate == has_deferred {
            return Err(EaaError::InvalidProtocolRequest);
        }
        if let Some(ref items) = self.credentials {
            if items.is_empty() || items.len() > MAX_CREDENTIAL_ITEMS {
                return Err(EaaError::InputTooLarge);
            }
        }
        if let Some(ref tid) = self.transaction_id {
            if tid.is_empty() || tid.len() > 1024 {
                return Err(EaaError::InvalidProtocolRequest);
            }
        }
        Ok(())
    }

    /// Returns `true` when this response indicates deferred issuance (`transaction_id` set).
    pub fn is_deferred(&self) -> bool {
        self.transaction_id.is_some()
    }

    /// Extract all string-encoded credentials from either `credential` or `credentials`.
    pub fn credential_strings(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(s) = self.credential.as_ref().and_then(Value::as_str) {
            out.push(s);
        }
        if let Some(ref items) = self.credentials {
            for item in items {
                if let Some(s) = item.credential.as_str() {
                    out.push(s);
                }
            }
        }
        out
    }
}

/// Request body for `deferred_credential_endpoint` (OID4VCI §9).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeferredCredentialRequest {
    /// Deferred transaction identifier returned by `credential_endpoint`.
    pub transaction_id: String,
}

/// Response body from `nonce_endpoint` (OID4VCI 1.0 §7.2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NonceResponse {
    /// Fresh unpredictable `c_nonce` to embed inside `openid4vci-proof+jwt`.
    pub c_nonce: String,
    /// Optional lifetime in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_nonce_expires_in: Option<u64>,
}

impl NonceResponse {
    /// Parse and validate a bounded JSON [`NonceResponse`].
    pub fn from_json(raw: &[u8]) -> Result<Self, EaaError> {
        if raw.is_empty() || raw.len() > 64 * 1024 {
            return Err(EaaError::InputTooLarge);
        }
        let resp: Self =
            serde_json::from_slice(raw).map_err(|_| EaaError::InvalidProtocolRequest)?;
        if resp.c_nonce.is_empty() || resp.c_nonce.len() > 1024 {
            return Err(EaaError::InvalidProtocolRequest);
        }
        Ok(resp)
    }
}
