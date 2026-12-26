//! Commented TOML signing, crypto-agility, policy-catalog, and network configuration.
//!
//! Stored in private per-user storage (`config.toml` under Firmica's config directory,
//! with `0600` permissions on Unix and symlink refusal). Users may edit the file
//! directly in a text editor and reload it from Settings, or modify it through the UI.
//!
//! Strict validation (`deny_unknown_fields`, bounded values, validated URLs/hashes)
//! ensures malformed manual edits fail closed with clear diagnostics rather than
//! silently weakening cryptographic or network policy.

use crate::local_tls::{self, app_config};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use firmica_core::preferences::{OverwriteBehavior, SignatureLevel, ValidationModelPreference};
use firmica_net::{validate_csc_base_url, validate_lote_url};
use firmica_signing::{
    format::{
        is_valid_claimed_role, is_valid_oid, is_valid_pdf_metadata, is_valid_policy_text,
        supports_appearance_text, AsicContainerKind, AsicSignatureFormat, CadesOptions,
        ContentMode, CountersignTarget, Format, JadesSerialization, PdfOptions,
        PolicyDigestAlgorithm, SignOperation, SignaturePolicy, SignatureProductionPlace,
        XadesOptions, XmlMode,
    },
    CryptoAgilityPolicy, DigestAlgorithm, RsaPaddingPreference, SignatureAlgorithm,
};
use firmica_transport::{proxy::ProxyConfig, tsa::validate_tsa_url};
use firmica_validation::CertificateAssessment;
use openssl::hash::{hash, MessageDigest};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
};

/// Current `config.toml` schema version (accepts both v1 and v2 on load).
pub const SCHEMA_VERSION: u32 = 2;
const FILE: &str = "config.toml";
const LOCK: &str = "config.lock";
const MAX_IMPORT_BYTES: usize = 256 * 1024;
const MAX_POLICY_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CUSTOM_POLICIES: usize = 64;

/// Built-in policy reference identifiers recognized in `[pades]`, `[cades]`, `[xades]`, `[facturae]`.
pub const BUILTIN_POLICY_IDS: [&str; 5] =
    ["none", "age_19", "age_18", "facturae_31", "facturae_30"];

/// Errors returned while loading, validating, importing, exporting, or hashing policy files.
#[derive(Debug, thiserror::Error)]
pub enum SigningConfigError {
    /// TOML syntax error or unrecognized field name in `config.toml`.
    #[error("configuration TOML syntax error: {0}")]
    Parse(String),
    /// Semantic validation error (invalid algorithm, key size, policy hash, URL, etc.).
    #[error("invalid configuration value: {0}")]
    Validation(String),
    /// Local private storage or file-system error.
    #[error("configuration storage failed: {0}")]
    Storage(String),
    /// Input file exceeds size bounds or is a symlink/non-regular file.
    #[error("file is unreadable, not a regular file, or exceeds the size limit")]
    InvalidFile,
}

impl From<local_tls::Error> for SigningConfigError {
    fn from(error: local_tls::Error) -> Self {
        Self::Storage(error.to_string())
    }
}

/// Preferred signing format for a file category (`[formats]`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileFormatChoice {
    /// PAdES (PDF only).
    Pades,
    /// CAdES.
    Cades,
    /// XAdES Enveloped (XML only).
    XadesEnveloped,
    /// XAdES Enveloping.
    XadesEnveloping,
    /// XAdES Internally Detached.
    XadesDetached,
    /// Spanish FacturaE enveloped XAdES-EPES (FacturaE XML only).
    Facturae,
    /// ASiC-S container with CAdES signature.
    AsicSCades,
    /// ASiC-S container with XAdES signature.
    AsicSXades,
    /// ASiC-E container with CAdES signature.
    AsicECades,
    /// ASiC-E container with XAdES signature.
    AsicEXades,
    /// JAdES Flattened JSON Serialization.
    JadesFlattened,
    /// JAdES General JSON Serialization.
    JadesGeneral,
    /// JAdES Compact Serialization.
    JadesCompact,
    /// CB-AdES COSE_Sign1 attached signature.
    CbadesAttached,
    /// CB-AdES COSE_Sign1 detached signature.
    CbadesDetached,
}

impl FileFormatChoice {
    /// Canonical TOML string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pades => "pades",
            Self::Cades => "cades",
            Self::XadesEnveloped => "xades_enveloped",
            Self::XadesEnveloping => "xades_enveloping",
            Self::XadesDetached => "xades_detached",
            Self::Facturae => "facturae",
            Self::AsicSCades => "asic_s_cades",
            Self::AsicSXades => "asic_s_xades",
            Self::AsicECades => "asic_e_cades",
            Self::AsicEXades => "asic_e_xades",
            Self::JadesFlattened => "jades_flattened",
            Self::JadesGeneral => "jades_general",
            Self::JadesCompact => "jades_compact",
            Self::CbadesAttached => "cbades_attached",
            Self::CbadesDetached => "cbades_detached",
        }
    }

    /// Whether this choice is valid for arbitrary binary files (non-PDF / non-XML).
    pub const fn is_general_binary_format(self) -> bool {
        !matches!(self, Self::Pades | Self::XadesEnveloped | Self::Facturae)
    }
}

/// Default multi-signature operation for CAdES or XAdES (`multisign_operation`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultisignOperation {
    /// Parallel co-signature.
    #[default]
    Cosign,
    /// Countersignature targeting only leaf signatures (`target=leafs`).
    CountersignLeafs,
    /// Countersignature targeting every node in the signature tree (`target=tree`).
    CountersignTree,
}

impl MultisignOperation {
    /// Canonical TOML string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cosign => "cosign",
            Self::CountersignLeafs => "countersign_leafs",
            Self::CountersignTree => "countersign_tree",
        }
    }

    /// Corresponding [`CountersignTarget`] when this is a countersignature mode.
    pub const fn countersign_target(self) -> Option<CountersignTarget> {
        match self {
            Self::Cosign => None,
            Self::CountersignLeafs => Some(CountersignTarget::Leafs),
            Self::CountersignTree => Some(CountersignTarget::Tree),
        }
    }
}

/// Default XAdES packaging mode (`[xades].mode`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XadesModeConfig {
    /// Enveloped XML signature inside the document root.
    Enveloped,
    /// Enveloping XML signature wrapping base64 bytes.
    Enveloping,
    /// Internally detached XML signature (`<AFIRMA>` wrapper, AutoFirma default).
    #[default]
    Detached,
}

impl XadesModeConfig {
    /// Canonical TOML string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enveloped => "enveloped",
            Self::Enveloping => "enveloping",
            Self::Detached => "detached",
        }
    }

    /// Convert to [`XmlMode`].
    pub const fn to_xml_mode(self) -> XmlMode {
        match self {
            Self::Enveloped => XmlMode::Enveloped,
            Self::Enveloping => XmlMode::Enveloping,
            Self::Detached => XmlMode::Detached,
        }
    }
}

/// Default certificate source (`[keystore].default_source`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultKeystoreSource {
    /// Combined system/NSS/PKCS#11 sources as available on this platform.
    #[default]
    Auto,
    /// OS native store (Windows MY / macOS Keychain / Linux NSS).
    System,
    /// Mozilla NSS profile store.
    Nss,
    /// Authorized PKCS#11 smart card / token module.
    Pkcs11,
    /// Direct PC/SC Spanish DNIe (contact & contactless NFC, no OpenSC required).
    #[serde(alias = "dnie-pcsc")]
    DniePcsc,
    /// Local PKCS#12 / PFX file.
    Pkcs12,
    /// Remote Cloud QES (CSC API v2).
    RemoteCsc,
}

impl DefaultKeystoreSource {
    /// Canonical TOML string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::System => "system",
            Self::Nss => "nss",
            Self::Pkcs11 => "pkcs11",
            Self::DniePcsc => "dnie_pcsc",
            Self::Pkcs12 => "pkcs12",
            Self::RemoteCsc => "remote_csc",
        }
    }
}

/// `[general]` everyday user experience and output defaults.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneralConfig {
    /// Keep the selected certificate across sequential local signatures until changed.
    pub remember_last_certificate: bool,
    /// Output filename template supporting `{stem}`, `{ext}`, `{format}`, `{date}`.
    pub output_filename_template: String,
    /// Optional default output directory path (empty = ask in file dialog).
    pub default_output_dir: String,
    /// Behavior when the destination filename already exists (`auto_increment` or `fail`).
    pub overwrite_behavior: OverwriteBehavior,
    /// Default target AdES conformance level (`baseline_b`, `baseline_t`, `baseline_lt`, `baseline_lta`).
    pub default_level: SignatureLevel,
}

impl Default for GeneralConfig {
    fn default() -> Self {
        Self {
            remember_last_certificate: true,
            output_filename_template: "{stem}-signed.{ext}".into(),
            default_output_dir: String::new(),
            overwrite_behavior: OverwriteBehavior::AutoIncrement,
            default_level: SignatureLevel::BaselineB,
        }
    }
}

/// `[verification]` persisted trust store, EU LOTL, and ETSI validation defaults.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VerificationConfig {
    /// Default ETSI validation path model (`shell`, `chain`, `hybrid`).
    pub default_validation_model: ValidationModelPreference,
    /// Default 2-letter EU/EEA Member State territory code for LOTL sync (e.g. `"ES"`).
    pub lotl_territory: String,
    /// Fetch missing intermediate CA certificates via AIA `caIssuers` during trust checks & LTV.
    pub auto_aia_fetch: bool,
    /// Default state of the "Fetch online revocation (OCSP / CRL)" checkbox.
    pub online_revocation_default: bool,
    /// Persisted local paths to CA / Trusted List files (`.pem`, `.cer`, `.der`, `.xml`).
    pub trusted_anchor_paths: Vec<String>,
    /// Persisted local paths to EU OJ LOTL signer certificates and optional pivot XMLs.
    pub lotl_signer_paths: Vec<String>,
    /// Optional local path to a default ETSI / DSS XML validation policy.
    pub default_policy_xml_path: String,
}

impl Default for VerificationConfig {
    fn default() -> Self {
        Self {
            default_validation_model: ValidationModelPreference::Shell,
            lotl_territory: "ES".into(),
            auto_aia_fetch: true,
            online_revocation_default: false,
            trusted_anchor_paths: Vec::new(),
            lotl_signer_paths: Vec::new(),
            default_policy_xml_path: String::new(),
        }
    }
}

/// `[crypto]` crypto-agility section.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CryptoConfig {
    /// Preferred digest for RSA keys (`"sha256"`, `"sha384"`, `"sha512"`).
    pub preferred_digest: String,
    /// Preferred RSA padding (`"pkcs1v15"` or `"pss"`).
    pub preferred_rsa_padding: String,
    /// Digest algorithm for RFC 3161 TSA imprints (`"sha256"`, `"sha384"`, `"sha512"`).
    pub tsa_digest: String,
    /// Explicit algorithm allowlist (config IDs). Empty permits all supported algorithms.
    pub allowed_algorithms: Vec<String>,
    /// Minimum RSA modulus length in bits (`2048`, `3072`, or `4096`).
    pub min_rsa_bits: u32,
    /// Allow SHA-1 policy document hashes (required for Spanish AGE 1.8/1.9 and FacturaE 3.0/3.1).
    pub allow_legacy_policy_sha1: bool,
    /// Enforce `allowed_algorithms` and `min_rsa_bits` on incoming browser requests as well.
    pub enforce_on_browser: bool,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            preferred_digest: "sha256".into(),
            preferred_rsa_padding: "pkcs1v15".into(),
            tsa_digest: "sha256".into(),
            allowed_algorithms: SignatureAlgorithm::ALL
                .iter()
                .map(|alg| alg.as_config_id().to_owned())
                .collect(),
            min_rsa_bits: 2048,
            allow_legacy_policy_sha1: true,
            enforce_on_browser: false,
        }
    }
}

/// `[formats]` per-file-type default format mapping (AutoFirma "Configurar formatos" parity).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FormatsConfig {
    /// Default format for `.pdf` documents.
    pub pdf: FileFormatChoice,
    /// Default format for generic `.xml` documents.
    pub xml: FileFormatChoice,
    /// Default format for Spanish FacturaE XML invoices.
    pub facturae: FileFormatChoice,
    /// Default format for OOXML Office documents (`.docx`, `.xlsx`, `.pptx`).
    pub ooxml: FileFormatChoice,
    /// Default format for ODF LibreOffice/OpenOffice documents (`.odt`, `.ods`, `.odp`).
    pub odf: FileFormatChoice,
    /// Default format for `.json` documents.
    pub json: FileFormatChoice,
    /// Default format for `.cbor` binary documents.
    pub cbor: FileFormatChoice,
    /// Default format for all other binary files.
    pub other: FileFormatChoice,
}

impl Default for FormatsConfig {
    fn default() -> Self {
        Self {
            pdf: FileFormatChoice::Pades,
            xml: FileFormatChoice::XadesEnveloped,
            facturae: FileFormatChoice::Facturae,
            ooxml: FileFormatChoice::Cades,
            odf: FileFormatChoice::Cades,
            json: FileFormatChoice::Cades,
            cbor: FileFormatChoice::Cades,
            other: FileFormatChoice::Cades,
        }
    }
}

/// `[pades]` default PAdES options.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PadesConfig {
    /// Policy reference (`"none"`, `"age_19"`, `"age_18"`, or custom policy ID).
    pub policy: String,
    /// Start local PDF signing with a visible signature box enabled.
    pub visible_by_default: bool,
    /// Allow signing certified PDFs (`/DocMDP` `/P 2` or `/P 3`; `/P 1` is always rejected).
    pub allow_certified: bool,
    /// Default `/Reason` metadata.
    pub default_reason: String,
    /// Default `/Location` metadata.
    pub default_location: String,
    /// Default `/ContactInfo` metadata.
    pub default_contact: String,
    /// Default visible signature template (`$$SUBJECTCN$$`, etc.; empty = built-in template).
    pub default_template: String,
}

/// `[cades]` default CAdES options.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CadesConfig {
    /// Policy reference (`"none"`, `"age_19"`, `"age_18"`, or custom policy ID).
    pub policy: String,
    /// Embed signed content inside the CMS container (`true` = implicit/attached, `false` = detached).
    pub attached: bool,
    /// Default multi-signature operation when signing an already-signed CAdES container.
    pub multisign_operation: MultisignOperation,
}

impl Default for CadesConfig {
    fn default() -> Self {
        Self {
            policy: "none".into(),
            attached: true,
            multisign_operation: MultisignOperation::Cosign,
        }
    }
}

/// `[xades]` default XAdES options.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct XadesConfig {
    /// Policy reference (`"none"`, `"age_19"`, `"age_18"`, or custom policy ID).
    pub policy: String,
    /// Default XAdES packaging mode (`enveloped`, `enveloping`, or `detached`).
    pub mode: XadesModeConfig,
    /// Default multi-signature operation when signing an already-signed XAdES document.
    pub multisign_operation: MultisignOperation,
    /// Default `<xades:City>` inside `<xades:SignatureProductionPlace>`.
    pub production_city: String,
    /// Default `<xades:StateOrProvince>`.
    pub production_province: String,
    /// Default `<xades:PostalCode>`.
    pub production_postal_code: String,
    /// Default `<xades:CountryName>`.
    pub production_country: String,
    /// Default claimed signer role (`<xades:ClaimedRole>`).
    pub claimed_role: String,
}

impl Default for XadesConfig {
    fn default() -> Self {
        Self {
            policy: "none".into(),
            mode: XadesModeConfig::Detached,
            multisign_operation: MultisignOperation::Cosign,
            production_city: String::new(),
            production_province: String::new(),
            production_postal_code: String::new(),
            production_country: String::new(),
            claimed_role: String::new(),
        }
    }
}

/// `[facturae]` default Spanish FacturaE options.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FacturaeConfig {
    /// Policy reference (`"facturae_31"`, `"facturae_30"`, `"none"`, or custom policy ID).
    pub policy: String,
    /// Signer role (`"emisor"`, `"receptor"`, or `"tercero"`).
    pub role: String,
    /// Default `<xades:City>`.
    pub production_city: String,
    /// Default `<xades:StateOrProvince>`.
    pub production_province: String,
    /// Default `<xades:PostalCode>`.
    pub production_postal_code: String,
    /// Default `<xades:CountryName>`.
    pub production_country: String,
}

impl Default for FacturaeConfig {
    fn default() -> Self {
        Self {
            policy: "facturae_31".into(),
            role: "emisor".into(),
            production_city: String::new(),
            production_province: String::new(),
            production_postal_code: String::new(),
            production_country: String::new(),
        }
    }
}

/// `[keystore]` default store & certificate-picker filter options (AutoFirma "Almacenes de claves" parity).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct KeystoreConfig {
    /// Default certificate source for local signing.
    pub default_source: DefaultKeystoreSource,
    /// Prefer `default_source` for browser invocations when compatible with the request.
    pub use_default_for_browser: bool,
    /// Show only certificates with `nonRepudiation` (`contentCommitment`) key usage.
    pub only_non_repudiation: bool,
    /// Show only certificates carrying the X.509 `pseudonym` (`2.5.4.65`) subject attribute.
    pub only_pseudonym: bool,
    /// Hide Spanish DNIe authentication certificates (`2.16.724.1.2.2.2.4`).
    pub hide_dnie_auth: bool,
    /// Show only certificates declaring `id-etsi-qcs-QcCompliance`.
    pub only_qualified: bool,
    /// Display expired certificates in pickers for visibility (signing still blocks expired certs).
    pub show_expired: bool,
    /// Enable direct PC/SC Spanish DNIe support (contact CWA-14890 & contactless NFC PACE, no OpenSC required).
    pub enable_direct_dnie_pcsc: bool,
    /// Allow selecting connected remote CSC API v2 cloud certificates for browser invocations.
    pub allow_csc_for_browser: bool,
}

impl Default for KeystoreConfig {
    fn default() -> Self {
        Self {
            default_source: DefaultKeystoreSource::Auto,
            use_default_for_browser: false,
            only_non_repudiation: false,
            only_pseudonym: false,
            hide_dnie_auth: true,
            only_qualified: false,
            show_expired: false,
            enable_direct_dnie_pcsc: true,
            allow_csc_for_browser: false,
        }
    }
}

impl KeystoreConfig {
    /// Evaluate local certificate-picker preference filters plus the configured
    /// minimum RSA modulus bit length (`min_rsa_bits`).
    ///
    /// Note that `show_expired` affects picker visibility only and never permits
    /// signing with an expired certificate.
    pub fn matches_certificate(
        &self,
        assessment: &CertificateAssessment,
        min_rsa_bits: u32,
    ) -> bool {
        if self.only_non_repudiation && !assessment.has_non_repudiation() {
            return false;
        }
        if self.only_pseudonym && !assessment.is_pseudonym() {
            return false;
        }
        if self.hide_dnie_auth && assessment.is_dnie_auth() {
            return false;
        }
        if self.only_qualified && !assessment.is_qualified() {
            return false;
        }
        if assessment
            .rsa_modulus_bits()
            .is_some_and(|bits| bits < min_rsa_bits)
        {
            return false;
        }
        true
    }
}

/// `[tsa]` optional explicit-consent RFC 3161 TSA preferences.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TsaSection {
    /// Whether local signing defaults to requesting an RFC 3161 timestamp (`-T`).
    pub enabled: bool,
    /// Validated public `https://` RFC 3161 TSA endpoint URL (empty if unset).
    pub url: String,
}

/// `[network.proxy]` explicit outbound HTTP/HTTPS proxy settings.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxySection {
    /// Whether outbound HTTPS requests (TSA / mobile servlets) tunnel through `url`.
    pub enabled: bool,
    /// Explicit `http://` or `https://` proxy URL (empty if unset).
    pub url: String,
    /// Hostnames or `.domain` suffixes that bypass the proxy.
    pub no_proxy: Vec<String>,
}

/// `[network]` network configuration section.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// Explicit outbound HTTP/HTTPS proxy settings.
    pub proxy: ProxySection,
}

/// One user-defined signature policy entry under `[policies.<id>]`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomPolicyEntry {
    /// Policy OID, `urn:oid:...`, or HTTP(S) URI.
    pub identifier: String,
    /// Policy digest algorithm (`"sha256"`, `"sha384"`, `"sha512"`, or legacy `"sha1"`).
    pub hash_algorithm: String,
    /// Base64-encoded digest of the policy document.
    pub hash_base64: String,
    /// Optional policy qualifier URL (`SPURI`).
    #[serde(default)]
    pub qualifier: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
}

/// `[eidas2]` eIDAS 2.0 validation, LoTE, and post-quantum suite configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Eidas2Config {
    /// Allow NIST FIPS 204 ML-DSA and FIPS 205 SLH-DSA post-quantum algorithms during validation.
    pub allow_pqc_algorithms: bool,
    /// Require online revocation checking during live QWAC website probes.
    pub qwac_require_revocation: bool,
    /// Optional public `https://` ETSI TS 119 602 LoTE / LoLoTE URLs for opt-in refresh.
    pub lote_urls: Vec<String>,
    /// Optional local path to an ETSI TS 119 322 XML/JSON cryptographic suite catalog.
    pub crypto_suite_path: String,
}

impl Default for Eidas2Config {
    fn default() -> Self {
        Self {
            allow_pqc_algorithms: true,
            qwac_require_revocation: false,
            lote_urls: Vec::new(),
            crypto_suite_path: String::new(),
        }
    }
}

/// `[csc]` CSC API v2.0.0.2 / ETSI TS 119 432 remote QES provider metadata.
///
/// Security invariant: only public endpoint URLs and non-secret OAuth2 client IDs are stored
/// here; access tokens, refresh tokens, PINs, OTPs, and SADs are never persisted to `config.toml`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CscConfig {
    /// Whether the configured remote CSC API v2 QTSP is enabled for interactive signing.
    pub enabled: bool,
    /// Public `https://` CSC API v2 base URL (e.g. `"https://qtsp.example.eu"`).
    pub endpoint_url: String,
    /// OAuth 2.0 client identifier registered with the QTSP.
    pub client_id: String,
    /// OAuth 2.0 authorization endpoint (`https://...`).
    pub oauth_authorize_url: String,
    /// OAuth 2.0 token endpoint (`https://...`).
    pub oauth_token_url: String,
    /// Optional OAuth 2.0 PAR endpoint (RFC 9126, `https://...`).
    pub oauth_par_url: String,
    /// Optional preferred remote credential ID.
    pub default_credential_id: String,
    /// OAuth 2.0 scope (default: `"credential"`).
    pub scope: String,
}

impl Default for CscConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint_url: String::new(),
            client_id: String::new(),
            oauth_authorize_url: String::new(),
            oauth_token_url: String::new(),
            oauth_par_url: String::new(),
            default_credential_id: String::new(),
            scope: "credential".into(),
        }
    }
}

/// Complete desktop signing, crypto-agility, policy-catalog, and network configuration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SigningConfig {
    /// Configuration schema version (`1` or `2`; saved as `2`).
    pub schema_version: u32,
    /// Everyday UX, output naming, and default signature level settings.
    pub general: GeneralConfig,
    /// Persisted trust anchors, EU LOTL, AIA, and ETSI validation defaults.
    pub verification: VerificationConfig,
    /// Cryptographic algorithm and key-strength agility settings.
    pub crypto: CryptoConfig,
    /// Per-file-type default signing formats.
    pub formats: FormatsConfig,
    /// PAdES defaults.
    pub pades: PadesConfig,
    /// CAdES defaults.
    pub cades: CadesConfig,
    /// XAdES defaults.
    pub xades: XadesConfig,
    /// FacturaE defaults.
    pub facturae: FacturaeConfig,
    /// Keystore and certificate-picker filter defaults.
    pub keystore: KeystoreConfig,
    /// Optional RFC 3161 TSA defaults.
    pub tsa: TsaSection,
    /// Optional explicit proxy settings.
    pub network: NetworkConfig,
    /// Optional eIDAS 2.0 (LoTE, PQC, TS 119 322 suite) settings.
    pub eidas2: Eidas2Config,
    /// Optional CSC API v2.0.0.2 remote QES endpoint configuration (never stores secrets).
    pub csc: CscConfig,
    /// User-defined agile signature policies keyed by short slug (`[policies.<id>]`).
    pub policies: BTreeMap<String, CustomPolicyEntry>,
}

impl Default for SigningConfig {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            general: GeneralConfig::default(),
            verification: VerificationConfig::default(),
            crypto: CryptoConfig::default(),
            formats: FormatsConfig::default(),
            pades: PadesConfig {
                policy: "none".into(),
                ..PadesConfig::default()
            },
            cades: CadesConfig::default(),
            xades: XadesConfig::default(),
            facturae: FacturaeConfig::default(),
            keystore: KeystoreConfig::default(),
            tsa: TsaSection::default(),
            network: NetworkConfig::default(),
            eidas2: Eidas2Config::default(),
            csc: CscConfig::default(),
            policies: BTreeMap::new(),
        }
    }
}

impl SigningConfig {
    /// Parse and strictly validate a `config.toml` document (accepting v1 and v2).
    pub fn from_toml_str(source: &str) -> Result<Self, SigningConfigError> {
        let mut parsed: Self =
            toml::from_str(source).map_err(|e| SigningConfigError::Parse(e.to_string()))?;
        if parsed.schema_version == 1 {
            parsed.schema_version = SCHEMA_VERSION;
            if parsed.tsa.enabled && parsed.general.default_level == SignatureLevel::BaselineB {
                parsed.general.default_level = SignatureLevel::BaselineT;
            }
        }
        if parsed.pades.policy.trim().is_empty() {
            parsed.pades.policy = "none".into();
        }
        if parsed.cades.policy.trim().is_empty() {
            parsed.cades.policy = "none".into();
        }
        if parsed.xades.policy.trim().is_empty() {
            parsed.xades.policy = "none".into();
        }
        if parsed.facturae.policy.trim().is_empty() {
            parsed.facturae.policy = "facturae_31".into();
        }
        if parsed.general.output_filename_template.trim().is_empty() {
            parsed.general.output_filename_template = "{stem}-signed.{ext}".into();
        }
        if parsed.verification.lotl_territory.trim().is_empty() {
            parsed.verification.lotl_territory = "ES".into();
        }
        parsed.validate()?;
        Ok(parsed)
    }

    /// Validate all sections, algorithms, policies, metadata bounds, TSA URL, and proxy rules.
    pub fn validate(&self) -> Result<(), SigningConfigError> {
        if !matches!(self.schema_version, 1 | SCHEMA_VERSION) {
            return Err(SigningConfigError::Validation(format!(
                "unsupported schema_version {} (expected 1 or {SCHEMA_VERSION})",
                self.schema_version
            )));
        }
        let tpl = self.general.output_filename_template.trim();
        if tpl.is_empty()
            || tpl.len() > 160
            || tpl.contains('/')
            || tpl.contains('\\')
            || tpl.contains("..")
            || tpl.chars().any(char::is_control)
        {
            return Err(SigningConfigError::Validation(
                "general.output_filename_template must be a safe single filename without path separators".into(),
            ));
        }
        let territory = self.verification.lotl_territory.trim();
        if territory.len() != 2 || !territory.bytes().all(|b| b.is_ascii_alphabetic()) {
            return Err(SigningConfigError::Validation(
                "verification.lotl_territory must be a 2-letter ISO country code (e.g. ES)".into(),
            ));
        }
        if self.verification.trusted_anchor_paths.len() > 32
            || self.verification.lotl_signer_paths.len() > 32
        {
            return Err(SigningConfigError::Validation(
                "verification trust anchor / LOTL signer path lists cannot exceed 32 entries"
                    .into(),
            ));
        }
        parse_digest_id(&self.crypto.preferred_digest, "crypto.preferred_digest")?;
        parse_digest_id(&self.crypto.tsa_digest, "crypto.tsa_digest")?;
        parse_padding_id(&self.crypto.preferred_rsa_padding)?;
        if !matches!(self.crypto.min_rsa_bits, 2048 | 3072 | 4096) {
            return Err(SigningConfigError::Validation(
                "crypto.min_rsa_bits must be 2048, 3072, or 4096".into(),
            ));
        }
        let mut seen_algs = Vec::with_capacity(self.crypto.allowed_algorithms.len());
        for id in &self.crypto.allowed_algorithms {
            let alg = SignatureAlgorithm::from_config_id(id.trim()).ok_or_else(|| {
                SigningConfigError::Validation(format!(
                    "unknown algorithm '{id}' in crypto.allowed_algorithms"
                ))
            })?;
            if seen_algs.contains(&alg) {
                return Err(SigningConfigError::Validation(format!(
                    "duplicate algorithm '{id}' in crypto.allowed_algorithms"
                )));
            }
            seen_algs.push(alg);
        }

        // Validate format choices per file category.
        if !(self.formats.pdf == FileFormatChoice::Pades
            || self.formats.pdf.is_general_binary_format())
        {
            return Err(SigningConfigError::Validation(
                "formats.pdf must be pades or a general binary signature format".into(),
            ));
        }
        if !(self.formats.xml == FileFormatChoice::XadesEnveloped
            || self.formats.xml.is_general_binary_format())
        {
            return Err(SigningConfigError::Validation(
                "formats.xml must be xades_enveloped or a general signature format".into(),
            ));
        }
        if !(matches!(
            self.formats.facturae,
            FileFormatChoice::Facturae | FileFormatChoice::XadesEnveloped
        ) || self.formats.facturae.is_general_binary_format())
        {
            return Err(SigningConfigError::Validation(
                "formats.facturae must be facturae, xades_enveloped, or a general signature format"
                    .into(),
            ));
        }
        for (name, choice) in [
            ("formats.ooxml", self.formats.ooxml),
            ("formats.odf", self.formats.odf),
            ("formats.json", self.formats.json),
            ("formats.cbor", self.formats.cbor),
            ("formats.other", self.formats.other),
        ] {
            if !choice.is_general_binary_format() {
                return Err(SigningConfigError::Validation(format!(
                    "{name} cannot use a PDF-only or XML-only format"
                )));
            }
        }

        // Validate custom policy catalog.
        if self.policies.len() > MAX_CUSTOM_POLICIES {
            return Err(SigningConfigError::Validation(format!(
                "at most {MAX_CUSTOM_POLICIES} custom policies are allowed"
            )));
        }
        for (id, entry) in &self.policies {
            validate_policy_slug(id)?;
            let _ = build_custom_policy(id, entry, self.crypto.allow_legacy_policy_sha1)?;
        }

        // Validate policy references per format (PAdES & CAdES require OID-based policies).
        if let Some(policy) = self.resolve_policy(&self.pades.policy)? {
            if policy.oid().is_none() {
                return Err(SigningConfigError::Validation(
                    "pades.policy must use a dotted OID or urn:oid: identifier".into(),
                ));
            }
        }
        if let Some(policy) = self.resolve_policy(&self.cades.policy)? {
            if policy.oid().is_none() {
                return Err(SigningConfigError::Validation(
                    "cades.policy must use a dotted OID or urn:oid: identifier".into(),
                ));
            }
        }
        let _ = self.resolve_policy(&self.xades.policy)?;
        let _ = self.resolve_policy(&self.facturae.policy)?;

        // Validate PAdES metadata & template.
        for (field, value) in [
            ("pades.default_reason", &self.pades.default_reason),
            ("pades.default_location", &self.pades.default_location),
            ("pades.default_contact", &self.pades.default_contact),
        ] {
            if !value.trim().is_empty() && !is_valid_pdf_metadata(value) {
                return Err(SigningConfigError::Validation(format!(
                    "{field} exceeds length limit or contains control characters"
                )));
            }
        }
        if !self.pades.default_template.trim().is_empty()
            && !supports_appearance_text(&self.pades.default_template)
        {
            return Err(SigningConfigError::Validation(
                "pades.default_template contains unsupported characters or exceeds line/length bounds"
                    .into(),
            ));
        }

        // Validate XAdES metadata & claimed role.
        if let Some(place) = build_production_place(
            &self.xades.production_city,
            &self.xades.production_province,
            &self.xades.production_postal_code,
            &self.xades.production_country,
        ) {
            if !place.is_valid() {
                return Err(SigningConfigError::Validation(
                    "xades production place contains control characters or exceeds 128 chars"
                        .into(),
                ));
            }
        }
        if !self.xades.claimed_role.trim().is_empty()
            && !is_valid_claimed_role(&self.xades.claimed_role)
        {
            return Err(SigningConfigError::Validation(
                "xades.claimed_role exceeds 128 bytes or contains control characters".into(),
            ));
        }

        // Validate FacturaE role and production place.
        if !matches!(
            self.facturae.role.trim().to_ascii_lowercase().as_str(),
            "emisor" | "receptor" | "tercero"
        ) {
            return Err(SigningConfigError::Validation(
                "facturae.role must be emisor, receptor, or tercero".into(),
            ));
        }
        if let Some(place) = build_production_place(
            &self.facturae.production_city,
            &self.facturae.production_province,
            &self.facturae.production_postal_code,
            &self.facturae.production_country,
        ) {
            if !place.is_valid() {
                return Err(SigningConfigError::Validation(
                    "facturae production place contains control characters or exceeds 128 chars"
                        .into(),
                ));
            }
        }

        // Validate TSA section.
        let tsa_url = self.tsa.url.trim();
        if !tsa_url.is_empty() {
            validate_tsa_url(tsa_url).map_err(|_| {
                SigningConfigError::Validation(
                    "tsa.url must be a valid public https:// RFC 3161 endpoint".into(),
                )
            })?;
        } else if self.tsa.enabled {
            return Err(SigningConfigError::Validation(
                "tsa.url is required when tsa.enabled is true".into(),
            ));
        }

        // Validate explicit proxy section.
        let proxy_url = self.network.proxy.url.trim();
        if !proxy_url.is_empty() {
            ProxyConfig::new(proxy_url, self.network.proxy.no_proxy.clone()).map_err(|_| {
                SigningConfigError::Validation(
                    "network.proxy must have a valid http(s):// url and valid no_proxy entries"
                        .into(),
                )
            })?;
        } else if self.network.proxy.enabled {
            return Err(SigningConfigError::Validation(
                "network.proxy.url is required when network.proxy.enabled is true".into(),
            ));
        }

        // Validate eIDAS 2.0 LoTE URLs.
        if self.eidas2.lote_urls.len() > 32 {
            return Err(SigningConfigError::Validation(
                "eidas2.lote_urls cannot exceed 32 entries".into(),
            ));
        }
        for url in &self.eidas2.lote_urls {
            validate_lote_url(url.trim()).map_err(|_| {
                SigningConfigError::Validation(format!(
                    "eidas2.lote_urls entry '{url}' must be a valid public https:// URL"
                ))
            })?;
        }

        // Validate CSC API v2 remote QES URLs (never stores tokens or SADs).
        for (field, raw) in [
            ("csc.endpoint_url", self.csc.endpoint_url.trim()),
            (
                "csc.oauth_authorize_url",
                self.csc.oauth_authorize_url.trim(),
            ),
            ("csc.oauth_token_url", self.csc.oauth_token_url.trim()),
            ("csc.oauth_par_url", self.csc.oauth_par_url.trim()),
        ] {
            if !raw.is_empty() {
                validate_csc_base_url(raw).map_err(|_| {
                    SigningConfigError::Validation(format!(
                        "{field} must be a valid public https:// CSC endpoint"
                    ))
                })?;
            }
        }
        if self.csc.enabled && self.csc.endpoint_url.trim().is_empty() {
            return Err(SigningConfigError::Validation(
                "csc.endpoint_url is required when csc.enabled is true".into(),
            ));
        }

        Ok(())
    }

    /// Build the active [`CryptoAgilityPolicy`] from `[crypto]`.
    pub fn crypto_agility_policy(&self) -> CryptoAgilityPolicy {
        let preferred_digest = DigestAlgorithm::from_config_id(self.crypto.preferred_digest.trim())
            .unwrap_or(DigestAlgorithm::Sha256);
        let preferred_rsa_padding = match self.crypto.preferred_rsa_padding.trim() {
            "pss" => RsaPaddingPreference::Pss,
            _ => RsaPaddingPreference::Pkcs1v15,
        };
        let tsa_digest = DigestAlgorithm::from_config_id(self.crypto.tsa_digest.trim())
            .unwrap_or(DigestAlgorithm::Sha256);
        let allowed_algorithms = if self.crypto.allowed_algorithms.is_empty() {
            SignatureAlgorithm::ALL.to_vec()
        } else {
            self.crypto
                .allowed_algorithms
                .iter()
                .filter_map(|id| SignatureAlgorithm::from_config_id(id.trim()))
                .collect()
        };
        CryptoAgilityPolicy {
            preferred_digest,
            preferred_rsa_padding,
            tsa_digest,
            allowed_algorithms,
            min_rsa_bits: self.crypto.min_rsa_bits,
            allow_legacy_policy_sha1: self.crypto.allow_legacy_policy_sha1,
        }
    }

    /// Active explicit [`ProxyConfig`] when `network.proxy.enabled` is true and valid.
    pub fn active_proxy(&self) -> Option<ProxyConfig> {
        if !self.network.proxy.enabled {
            return None;
        }
        ProxyConfig::new(
            self.network.proxy.url.trim(),
            self.network.proxy.no_proxy.clone(),
        )
        .ok()
    }

    /// Active validated public `https://` TSA URL when `tsa.enabled` is true.
    pub fn active_tsa_url(&self) -> Option<&str> {
        if !self.tsa.enabled {
            return None;
        }
        let trimmed = self.tsa.url.trim();
        validate_tsa_url(trimmed).ok().map(|_| trimmed)
    }

    /// Resolve a policy reference (`"none"`, `"age_19"`, `"age_18"`, `"facturae_31"`,
    /// `"facturae_30"`, or a key in `self.policies`) under the current agility rules.
    pub fn resolve_policy(
        &self,
        policy_ref: &str,
    ) -> Result<Option<SignaturePolicy>, SigningConfigError> {
        let key = policy_ref.trim();
        let resolved = match key {
            "" | "none" => return Ok(None),
            "age_19" => SignaturePolicy::age_19(),
            "age_18" => SignaturePolicy::age_18(),
            "facturae_31" => SignaturePolicy::facturae_31(),
            "facturae_30" => SignaturePolicy::facturae_30(),
            custom => {
                let entry = self.policies.get(custom).ok_or_else(|| {
                    SigningConfigError::Validation(format!(
                        "policy '{custom}' is not a built-in or defined under [policies.{custom}]"
                    ))
                })?;
                return Ok(Some(build_custom_policy(
                    custom,
                    entry,
                    self.crypto.allow_legacy_policy_sha1,
                )?));
            }
        };
        if resolved.hash_algorithm == PolicyDigestAlgorithm::Sha1
            && !self.crypto.allow_legacy_policy_sha1
        {
            return Err(SigningConfigError::Validation(format!(
                "policy '{key}' uses a SHA-1 policy hash, which is disabled by crypto.allow_legacy_policy_sha1 = false"
            )));
        }
        Ok(Some(resolved))
    }

    /// Resolve the configured default XAdES [`SignatureProductionPlace`], if any field is set.
    pub fn xades_production_place(&self) -> Option<SignatureProductionPlace> {
        build_production_place(
            &self.xades.production_city,
            &self.xades.production_province,
            &self.xades.production_postal_code,
            &self.xades.production_country,
        )
    }

    /// Resolve the configured default FacturaE [`SignatureProductionPlace`], if any field is set.
    pub fn facturae_production_place(&self) -> Option<SignatureProductionPlace> {
        build_production_place(
            &self.facturae.production_city,
            &self.facturae.production_province,
            &self.facturae.production_postal_code,
            &self.facturae.production_country,
        )
    }

    /// Resolve the default [`Format`] for a newly selected local document according to
    /// `[formats]` and the per-format defaults (`[pades]`, `[cades]`, `[xades]`, `[facturae]`).
    ///
    /// Already-signed CAdES containers (`.csig`/`.p7s`/`.p7m`) and XMLDSig/XAdES documents
    /// automatically use the configured `multisign_operation` (`cosign`, `countersign_leafs`,
    /// or `countersign_tree`).
    pub fn default_format_for_document(&self, filename: &str, bytes: &[u8]) -> Format {
        if looks_like_signed_cms(filename, bytes) {
            let (operation, countersign_target) =
                multisign_to_operation(self.cades.multisign_operation);
            return Format::Cades(CadesOptions {
                mode: if self.cades.attached {
                    ContentMode::Attached
                } else {
                    ContentMode::Detached
                },
                operation,
                countersign_target,
                policy: self.resolve_policy(&self.cades.policy).ok().flatten(),
                claimed_roles: Vec::new(),
                production_place: None,
            });
        }
        if looks_like_signed_xml(bytes) {
            let (operation, countersign_target) =
                multisign_to_operation(self.xades.multisign_operation);
            let claimed_roles = {
                let trimmed = self.xades.claimed_role.trim();
                if trimmed.is_empty() {
                    Vec::new()
                } else {
                    vec![trimmed.to_owned()]
                }
            };
            return Format::Xades(XadesOptions {
                mode: XmlMode::Enveloped,
                operation,
                countersign_target,
                policy: self.resolve_policy(&self.xades.policy).ok().flatten(),
                claimed_roles,
                production_place: self.xades_production_place(),
                facturae: false,
            });
        }

        let choice = self.format_choice_for_document(filename, bytes);
        match choice {
            FileFormatChoice::Pades => {
                let opt = |raw: &str| {
                    let trimmed = raw.trim();
                    (!trimmed.is_empty()).then(|| trimmed.to_owned())
                };
                Format::Pades(PdfOptions {
                    appearance: None,
                    deferred_pages: Vec::new(),
                    reason: opt(&self.pades.default_reason),
                    location: opt(&self.pades.default_location),
                    contact_info: opt(&self.pades.default_contact),
                    policy: self.resolve_policy(&self.pades.policy).ok().flatten(),
                    claimed_roles: Vec::new(),
                    signature_field: None,
                    append_page: false,
                    allow_certified: self.pades.allow_certified.then_some(true),
                    certification_level: None,
                    field_lock: None,
                    ..PdfOptions::default()
                })
            }
            FileFormatChoice::Cades => Format::Cades(CadesOptions {
                mode: if self.cades.attached {
                    ContentMode::Attached
                } else {
                    ContentMode::Detached
                },
                operation: SignOperation::Sign,
                countersign_target: self
                    .cades
                    .multisign_operation
                    .countersign_target()
                    .unwrap_or(CountersignTarget::Leafs),
                policy: self.resolve_policy(&self.cades.policy).ok().flatten(),
                claimed_roles: Vec::new(),
                production_place: None,
            }),
            FileFormatChoice::Facturae => Format::Xades(XadesOptions {
                mode: XmlMode::Enveloped,
                operation: SignOperation::Sign,
                countersign_target: CountersignTarget::Leafs,
                policy: self.resolve_policy(&self.facturae.policy).ok().flatten(),
                claimed_roles: vec![self.facturae.role.trim().to_ascii_lowercase()],
                production_place: self.facturae_production_place(),
                facturae: true,
            }),
            FileFormatChoice::XadesEnveloped => self.build_xades_format(XmlMode::Enveloped),
            FileFormatChoice::XadesEnveloping => self.build_xades_format(XmlMode::Enveloping),
            FileFormatChoice::XadesDetached => self.build_xades_format(XmlMode::Detached),
            FileFormatChoice::AsicSCades => {
                Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades)
            }
            FileFormatChoice::AsicSXades => {
                Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Xades)
            }
            FileFormatChoice::AsicECades => {
                Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades)
            }
            FileFormatChoice::AsicEXades => {
                Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades)
            }
            FileFormatChoice::JadesFlattened => Format::jades(JadesSerialization::FlattenedJson),
            FileFormatChoice::JadesGeneral => Format::jades(JadesSerialization::GeneralJson),
            FileFormatChoice::JadesCompact => Format::jades(JadesSerialization::Compact),
            FileFormatChoice::CbadesAttached => Format::cbades(false),
            FileFormatChoice::CbadesDetached => Format::cbades(true),
        }
    }

    /// Return the effective default [`SignatureLevel`] for local signing.
    pub fn effective_signature_level(&self) -> SignatureLevel {
        if self.general.default_level == SignatureLevel::BaselineB && self.tsa.enabled {
            SignatureLevel::BaselineT
        } else {
            self.general.default_level
        }
    }

    /// Return the configured default output directory when non-empty and an existing directory.
    pub fn default_output_directory(&self) -> Option<PathBuf> {
        let trimmed = self.general.default_output_dir.trim();
        if trimmed.is_empty() {
            return None;
        }
        let path = PathBuf::from(trimmed);
        path.is_dir().then_some(path)
    }

    /// Render a sanitized output filename using `general.output_filename_template`
    /// (`{stem}`, `{ext}`, `{format}`, `{date}`).
    pub fn suggested_output_filename(&self, input_name: &str, format: &Format) -> String {
        let extension = format.extension();
        let format_tag = match format {
            Format::Pades(_) => "pades",
            Format::Cades(_) => "cades",
            Format::Xades(opts) if opts.facturae => "facturae",
            Format::Xades(_) => "xades",
            Format::Asic(opts) => match opts.kind {
                AsicContainerKind::Simple => "asics",
                AsicContainerKind::Extended => "asice",
            },
            Format::Jades(_) => "jades",
            Format::Cbades(_) => "cbades",
            _ => "signed",
        };
        let date_ymd = der::DateTime::from_system_time(std::time::SystemTime::now())
            .map(|dt| format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day()))
            .unwrap_or_else(|_| "signed".to_owned());
        let base = input_name.rsplit(['/', '\\']).next().unwrap_or("document");
        let stem = match base.rsplit_once('.') {
            Some((s, _)) if !s.is_empty() => s,
            _ => base,
        };
        let clean_ext = extension.trim_start_matches('.');
        let raw = self
            .general
            .output_filename_template
            .replace("{stem}", stem)
            .replace("{ext}", clean_ext)
            .replace("{format}", format_tag)
            .replace("{date}", &date_ymd);
        let sanitized: String = raw
            .chars()
            .filter(|c| !matches!(c, '/' | '\\' | '\0') && !c.is_control())
            .collect();
        let trimmed = sanitized.trim().trim_matches('.');
        if trimmed.is_empty() || trimmed.contains("..") {
            format!("document-signed.{clean_ext}")
        } else {
            trimmed.to_owned()
        }
    }

    /// When `general.overwrite_behavior == OverwriteBehavior::AutoIncrement` and `path`
    /// already exists, return a non-colliding sibling (`{stem}-2.{ext}`, etc.).
    /// Never overwrites or removes existing files or symlinks.
    pub fn resolve_non_colliding_path(&self, path: &Path) -> PathBuf {
        if self.general.overwrite_behavior != OverwriteBehavior::AutoIncrement {
            return path.to_path_buf();
        }
        if std::fs::symlink_metadata(path).is_err() && !path.exists() {
            return path.to_path_buf();
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("document-signed");
        let (stem, ext) = match file_name.rsplit_once('.') {
            Some((s, e)) if !s.is_empty() => (s, Some(e)),
            _ => (file_name, None),
        };
        for counter in 2..=9999_usize {
            let next_name = match ext {
                Some(e) => format!("{stem}-{counter}.{e}"),
                None => format!("{stem}-{counter}"),
            };
            let candidate = parent.join(next_name);
            if std::fs::symlink_metadata(&candidate).is_err() && !candidate.exists() {
                return candidate;
            }
        }
        path.to_path_buf()
    }

    fn build_xades_format(&self, mode: XmlMode) -> Format {
        let claimed_roles = {
            let trimmed = self.xades.claimed_role.trim();
            if trimmed.is_empty() {
                Vec::new()
            } else {
                vec![trimmed.to_owned()]
            }
        };
        Format::Xades(XadesOptions {
            mode,
            operation: SignOperation::Sign,
            countersign_target: self
                .xades
                .multisign_operation
                .countersign_target()
                .unwrap_or(CountersignTarget::Leafs),
            policy: self.resolve_policy(&self.xades.policy).ok().flatten(),
            claimed_roles,
            production_place: self.xades_production_place(),
            facturae: false,
        })
    }

    fn format_choice_for_document(&self, filename: &str, bytes: &[u8]) -> FileFormatChoice {
        let ext = Path::new(filename)
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase());
        if bytes.starts_with(b"%PDF-") || ext.as_deref() == Some("pdf") {
            return self.formats.pdf;
        }
        let body = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
        let trimmed = body.trim_ascii_start();
        if trimmed.starts_with(b"<") {
            if let Ok(text) = std::str::from_utf8(trimmed) {
                if looks_like_facturae_xml(text) {
                    return self.formats.facturae;
                }
                return self.formats.xml;
            }
        }
        match ext.as_deref() {
            Some("docx" | "xlsx" | "pptx") => self.formats.ooxml,
            Some("odt" | "ods" | "odp") => self.formats.odf,
            Some("xml" | "xsig") => self.formats.xml,
            Some("json" | "jws") => self.formats.json,
            Some("cbor" | "cose") => self.formats.cbor,
            _ => self.formats.other,
        }
    }

    /// Render a clean, commented, manually editable TOML document that round-trips through
    /// [`Self::from_toml_str`].
    pub fn to_commented_toml(&self) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(2048);
        let _ = writeln!(
            out,
            "# Firmica signing, crypto-agility, policy-catalog, and network configuration."
        );
        let _ = writeln!(
            out,
            "# Edit this file manually and click 'Reload from disk' in Settings -> Signing preferences,"
        );
        let _ = writeln!(out, "# or configure it from the desktop UI.");
        let _ = writeln!(out, "schema_version = {}", self.schema_version);
        let _ = writeln!(out);

        let _ = writeln!(out, "[general]");
        let _ = writeln!(
            out,
            "remember_last_certificate = {}",
            self.general.remember_last_certificate
        );
        let _ = writeln!(
            out,
            "output_filename_template = {}  # supports {{stem}}, {{ext}}, {{format}}, {{date}}",
            toml_str(&self.general.output_filename_template)
        );
        let _ = writeln!(
            out,
            "default_output_dir = {}",
            toml_str(&self.general.default_output_dir)
        );
        let _ = writeln!(
            out,
            "overwrite_behavior = {}  # \"auto_increment\" | \"fail\"",
            toml_str(match self.general.overwrite_behavior {
                OverwriteBehavior::AutoIncrement => "auto_increment",
                OverwriteBehavior::Fail => "fail",
            })
        );
        let _ = writeln!(
            out,
            "default_level = {}       # \"baseline_b\" | \"baseline_t\" | \"baseline_lt\" | \"baseline_lta\"",
            toml_str(match self.general.default_level {
                SignatureLevel::BaselineB => "baseline_b",
                SignatureLevel::BaselineT => "baseline_t",
                SignatureLevel::BaselineLt => "baseline_lt",
                SignatureLevel::BaselineLta => "baseline_lta",
            })
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[verification]");
        let _ = writeln!(
            out,
            "default_validation_model = {}  # \"shell\" | \"chain\" | \"hybrid\"",
            toml_str(match self.verification.default_validation_model {
                ValidationModelPreference::Shell => "shell",
                ValidationModelPreference::Chain => "chain",
                ValidationModelPreference::Hybrid => "hybrid",
            })
        );
        let _ = writeln!(
            out,
            "lotl_territory = {}            # 2-letter EU/EEA country code (e.g. \"ES\")",
            toml_str(&self.verification.lotl_territory)
        );
        let _ = writeln!(
            out,
            "auto_aia_fetch = {}            # fetch missing intermediate CAs via AIA caIssuers",
            self.verification.auto_aia_fetch
        );
        let _ = writeln!(
            out,
            "online_revocation_default = {}",
            self.verification.online_revocation_default
        );
        let _ = writeln!(
            out,
            "trusted_anchor_paths = {}",
            toml_str_array(&self.verification.trusted_anchor_paths)
        );
        let _ = writeln!(
            out,
            "lotl_signer_paths = {}",
            toml_str_array(&self.verification.lotl_signer_paths)
        );
        let _ = writeln!(
            out,
            "default_policy_xml_path = {}",
            toml_str(&self.verification.default_policy_xml_path)
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[crypto]");
        let _ = writeln!(
            out,
            "preferred_digest = {}          # \"sha256\" | \"sha384\" | \"sha512\"",
            toml_str(&self.crypto.preferred_digest)
        );
        let _ = writeln!(
            out,
            "preferred_rsa_padding = {}  # \"pkcs1v15\" | \"pss\"",
            toml_str(&self.crypto.preferred_rsa_padding)
        );
        let _ = writeln!(
            out,
            "tsa_digest = {}                # \"sha256\" | \"sha384\" | \"sha512\"",
            toml_str(&self.crypto.tsa_digest)
        );
        let _ = writeln!(
            out,
            "allowed_algorithms = {}  # empty permits all supported algorithms",
            toml_str_array(&self.crypto.allowed_algorithms)
        );
        let _ = writeln!(
            out,
            "min_rsa_bits = {}                   # 2048 | 3072 | 4096",
            self.crypto.min_rsa_bits
        );
        let _ = writeln!(
            out,
            "allow_legacy_policy_sha1 = {}     # required for official Spanish AGE 1.8/1.9 & FacturaE 3.0/3.1",
            self.crypto.allow_legacy_policy_sha1
        );
        let _ = writeln!(
            out,
            "enforce_on_browser = {}          # reject browser requests violating allowed_algorithms / min_rsa_bits",
            self.crypto.enforce_on_browser
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[formats]");
        let _ = writeln!(
            out,
            "pdf = {}              # \"pades\" | \"cades\" | \"xades_enveloping\" | \"xades_detached\"",
            toml_str(self.formats.pdf.as_str())
        );
        let _ = writeln!(
            out,
            "xml = {}    # \"xades_enveloped\" | \"xades_enveloping\" | \"xades_detached\" | \"cades\"",
            toml_str(self.formats.xml.as_str())
        );
        let _ = writeln!(
            out,
            "facturae = {}      # \"facturae\" | \"xades_enveloped\" | \"cades\"",
            toml_str(self.formats.facturae.as_str())
        );
        let _ = writeln!(
            out,
            "ooxml = {}            # \"cades\" | \"xades_enveloping\" | \"xades_detached\"",
            toml_str(self.formats.ooxml.as_str())
        );
        let _ = writeln!(
            out,
            "odf = {}              # \"cades\" | \"asic_s_cades\" | \"asic_e_cades\" | ...",
            toml_str(self.formats.odf.as_str())
        );
        let _ = writeln!(
            out,
            "json = {}             # \"cades\" | \"jades_flattened\" | \"jades_general\" | \"jades_compact\" | ...",
            toml_str(self.formats.json.as_str())
        );
        let _ = writeln!(
            out,
            "cbor = {}             # \"cades\" | \"cbades_attached\" | \"cbades_detached\" | ...",
            toml_str(self.formats.cbor.as_str())
        );
        let _ = writeln!(
            out,
            "other = {}            # \"cades\" | \"asic_s_cades\" | \"asic_e_cades\" | ...",
            toml_str(self.formats.other.as_str())
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[pades]");
        let _ = writeln!(
            out,
            "policy = {}             # \"none\" | \"age_19\" | \"age_18\" | custom policy id",
            toml_str(&self.pades.policy)
        );
        let _ = writeln!(
            out,
            "visible_by_default = {}",
            self.pades.visible_by_default
        );
        let _ = writeln!(
            out,
            "allow_certified = {}    # allow /DocMDP /P 2 & /P 3 certified PDFs (/P 1 is always rejected)",
            self.pades.allow_certified
        );
        let _ = writeln!(
            out,
            "default_reason = {}",
            toml_str(&self.pades.default_reason)
        );
        let _ = writeln!(
            out,
            "default_location = {}",
            toml_str(&self.pades.default_location)
        );
        let _ = writeln!(
            out,
            "default_contact = {}",
            toml_str(&self.pades.default_contact)
        );
        let _ = writeln!(
            out,
            "default_template = {}",
            toml_str(&self.pades.default_template)
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[cades]");
        let _ = writeln!(
            out,
            "policy = {}             # \"none\" | \"age_19\" | \"age_18\" | custom policy id",
            toml_str(&self.cades.policy)
        );
        let _ = writeln!(
            out,
            "attached = {}            # true = implicit/attached; false = explicit/detached",
            self.cades.attached
        );
        let _ = writeln!(
            out,
            "multisign_operation = {}  # \"cosign\" | \"countersign_leafs\" | \"countersign_tree\"",
            toml_str(self.cades.multisign_operation.as_str())
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[xades]");
        let _ = writeln!(
            out,
            "policy = {}             # \"none\" | \"age_19\" | \"age_18\" | custom policy id",
            toml_str(&self.xades.policy)
        );
        let _ = writeln!(
            out,
            "mode = {}         # \"enveloped\" | \"enveloping\" | \"detached\"",
            toml_str(self.xades.mode.as_str())
        );
        let _ = writeln!(
            out,
            "multisign_operation = {}  # \"cosign\" | \"countersign_leafs\" | \"countersign_tree\"",
            toml_str(self.xades.multisign_operation.as_str())
        );
        let _ = writeln!(
            out,
            "production_city = {}",
            toml_str(&self.xades.production_city)
        );
        let _ = writeln!(
            out,
            "production_province = {}",
            toml_str(&self.xades.production_province)
        );
        let _ = writeln!(
            out,
            "production_postal_code = {}",
            toml_str(&self.xades.production_postal_code)
        );
        let _ = writeln!(
            out,
            "production_country = {}",
            toml_str(&self.xades.production_country)
        );
        let _ = writeln!(out, "claimed_role = {}", toml_str(&self.xades.claimed_role));
        let _ = writeln!(out);

        let _ = writeln!(out, "[facturae]");
        let _ = writeln!(
            out,
            "policy = {}      # \"facturae_31\" | \"facturae_30\" | \"none\" | custom policy id",
            toml_str(&self.facturae.policy)
        );
        let _ = writeln!(
            out,
            "role = {}           # \"emisor\" | \"receptor\" | \"tercero\"",
            toml_str(&self.facturae.role)
        );
        let _ = writeln!(
            out,
            "production_city = {}",
            toml_str(&self.facturae.production_city)
        );
        let _ = writeln!(
            out,
            "production_province = {}",
            toml_str(&self.facturae.production_province)
        );
        let _ = writeln!(
            out,
            "production_postal_code = {}",
            toml_str(&self.facturae.production_postal_code)
        );
        let _ = writeln!(
            out,
            "production_country = {}",
            toml_str(&self.facturae.production_country)
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[keystore]");
        let _ = writeln!(
            out,
            "default_source = {}     # \"auto\" | \"system\" | \"nss\" | \"dnie_pcsc\" | \"pkcs11\" | \"pkcs12\" | \"remote_csc\"",
            toml_str(self.keystore.default_source.as_str())
        );
        let _ = writeln!(
            out,
            "use_default_for_browser = {}",
            self.keystore.use_default_for_browser
        );
        let _ = writeln!(
            out,
            "enable_direct_dnie_pcsc = {}",
            self.keystore.enable_direct_dnie_pcsc
        );
        let _ = writeln!(
            out,
            "allow_csc_for_browser = {}",
            self.keystore.allow_csc_for_browser
        );
        let _ = writeln!(
            out,
            "only_non_repudiation = {}",
            self.keystore.only_non_repudiation
        );
        let _ = writeln!(out, "only_pseudonym = {}", self.keystore.only_pseudonym);
        let _ = writeln!(out, "hide_dnie_auth = {}", self.keystore.hide_dnie_auth);
        let _ = writeln!(out, "only_qualified = {}", self.keystore.only_qualified);
        let _ = writeln!(
            out,
            "show_expired = {}       # display-only visibility; expired certificates remain blocked at signing",
            self.keystore.show_expired
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[tsa]");
        let _ = writeln!(out, "enabled = {}", self.tsa.enabled);
        let _ = writeln!(out, "url = {}", toml_str(&self.tsa.url));
        let _ = writeln!(out);

        let _ = writeln!(out, "[network.proxy]");
        let _ = writeln!(out, "enabled = {}", self.network.proxy.enabled);
        let _ = writeln!(
            out,
            "url = {}                # \"http://proxy.corp:8080\" or \"https://...\"",
            toml_str(&self.network.proxy.url)
        );
        let _ = writeln!(
            out,
            "no_proxy = {}",
            toml_str_array(&self.network.proxy.no_proxy)
        );
        let _ = writeln!(out);

        let _ = writeln!(out, "[eidas2]");
        let _ = writeln!(
            out,
            "allow_pqc_algorithms = {} # ML-DSA (FIPS 204) and SLH-DSA (FIPS 205)",
            self.eidas2.allow_pqc_algorithms
        );
        let _ = writeln!(
            out,
            "qwac_require_revocation = {}",
            self.eidas2.qwac_require_revocation
        );
        let _ = writeln!(
            out,
            "lote_urls = {}",
            toml_str_array(&self.eidas2.lote_urls)
        );
        let _ = writeln!(
            out,
            "crypto_suite_path = {}",
            toml_str(&self.eidas2.crypto_suite_path)
        );
        let _ = writeln!(out);

        let _ = writeln!(
            out,
            "[csc]                   # CSC API v2.0.0.2 remote QES (never stores tokens/SADs)"
        );
        let _ = writeln!(out, "enabled = {}", self.csc.enabled);
        let _ = writeln!(out, "endpoint_url = {}", toml_str(&self.csc.endpoint_url));
        let _ = writeln!(out, "client_id = {}", toml_str(&self.csc.client_id));
        let _ = writeln!(
            out,
            "oauth_authorize_url = {}",
            toml_str(&self.csc.oauth_authorize_url)
        );
        let _ = writeln!(
            out,
            "oauth_token_url = {}",
            toml_str(&self.csc.oauth_token_url)
        );
        let _ = writeln!(out, "oauth_par_url = {}", toml_str(&self.csc.oauth_par_url));
        let _ = writeln!(
            out,
            "default_credential_id = {}",
            toml_str(&self.csc.default_credential_id)
        );
        let _ = writeln!(out, "scope = {}", toml_str(&self.csc.scope));

        if self.policies.is_empty() {
            let _ = writeln!(out);
            let _ = writeln!(out, "# Custom agile signature policies (referenced by slug in [pades]/[cades]/[xades]/[facturae]):");
            let _ = writeln!(out, "# [policies.my_org_policy]");
            let _ = writeln!(out, "# identifier = \"urn:oid:1.2.3.4.5\"");
            let _ = writeln!(
                out,
                "# hash_algorithm = \"sha256\"  # \"sha256\" | \"sha384\" | \"sha512\" | \"sha1\""
            );
            let _ = writeln!(out, "# hash_base64 = \"\"");
            let _ = writeln!(out, "# qualifier = \"https://example.org/policy.pdf\"");
            let _ = writeln!(out, "# description = \"My organization policy\"");
        } else {
            for (slug, entry) in &self.policies {
                let _ = writeln!(out);
                let _ = writeln!(out, "[policies.{slug}]");
                let _ = writeln!(out, "identifier = {}", toml_str(&entry.identifier));
                let _ = writeln!(out, "hash_algorithm = {}", toml_str(&entry.hash_algorithm));
                let _ = writeln!(out, "hash_base64 = {}", toml_str(&entry.hash_base64));
                if !entry.qualifier.trim().is_empty() {
                    let _ = writeln!(out, "qualifier = {}", toml_str(&entry.qualifier));
                }
                if !entry.description.trim().is_empty() {
                    let _ = writeln!(out, "description = {}", toml_str(&entry.description));
                }
            }
        }
        out
    }
}

/// Return the canonical per-user path to `config.toml` (`~/.config/firmica/config.toml` on Linux,
/// `%APPDATA%\Firmica\config.toml` on Windows, `~/Library/Application Support/Firmica/config.toml` on macOS).
pub fn config_path() -> Result<PathBuf, local_tls::Error> {
    app_config::path(FILE)
}

/// Load `config.toml` directly without falling back to legacy JSON files.
pub(crate) fn load_toml_only() -> Result<Option<SigningConfig>, SigningConfigError> {
    let Some(bytes) = app_config::read(FILE)? else {
        return Ok(None);
    };
    let raw = bytes.expose_secret();
    if raw.is_empty() {
        return Ok(Some(SigningConfig::default()));
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| SigningConfigError::Parse("config.toml is not valid UTF-8".into()))?;
    SigningConfig::from_toml_str(text).map(Some)
}

/// Load `config.toml` from private per-user storage.
///
/// When `config.toml` does not exist yet, returns [`SigningConfig::default`] migrated
/// with any legacy `tsa-config.json` and `csc-config.json` preferences.
pub fn load() -> Result<SigningConfig, SigningConfigError> {
    if let Some(cfg) = load_toml_only()? {
        return Ok(cfg);
    }
    let mut defaults = SigningConfig::default();
    if let Ok(legacy_tsa) = crate::tsa_config::load() {
        defaults.tsa.enabled = legacy_tsa.enabled;
        defaults.tsa.url = legacy_tsa.url.unwrap_or_default();
        if legacy_tsa.enabled {
            defaults.general.default_level = SignatureLevel::BaselineT;
        }
    }
    if let Ok(legacy_csc) = crate::csc_config::load_json_only() {
        if let Some(first) = legacy_csc.profiles.first() {
            defaults.csc.enabled = true;
            defaults.csc.endpoint_url = first.base_url.clone();
            defaults.csc.client_id = first.client_id.clone();
            defaults.csc.oauth_authorize_url =
                first.oauth_authorize_url.clone().unwrap_or_default();
            defaults.csc.oauth_token_url = first.oauth_token_url.clone().unwrap_or_default();
            defaults.csc.oauth_par_url = first.oauth_par_url.clone().unwrap_or_default();
            defaults.csc.scope = first.scope.clone();
        }
    }
    Ok(defaults)
}

/// Validate and atomically save `config.toml` with private permissions (`0600` on Unix).
pub fn save(config: &SigningConfig) -> Result<(), SigningConfigError> {
    config.validate()?;
    let rendered = config.to_commented_toml().into_bytes();
    app_config::update::<SigningConfigError>(FILE, LOCK, |_| Ok(rendered.clone()))?;
    Ok(())
}

/// Reset `config.toml` to [`SigningConfig::default`] and return the defaults.
pub fn reset() -> Result<SigningConfig, SigningConfigError> {
    let defaults = SigningConfig::default();
    save(&defaults)?;
    Ok(defaults)
}

/// Export a validated [`SigningConfig`] as commented TOML to an explicit user-selected file.
///
/// Refuses symlinks and writes private permissions (`0600` on Unix).
pub fn export_to(path: &Path, config: &SigningConfig) -> Result<(), SigningConfigError> {
    config.validate()?;
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SigningConfigError::InvalidFile);
        }
    }
    let rendered = config.to_commented_toml();
    write_private_export(path, rendered.as_bytes())
}

/// Import, validate, and persist a TOML configuration file from an explicit user-selected path.
///
/// Refuses symlinks on Unix, bounds the file to 256 KiB, and never mutates `config.toml`
/// if parsing or validation fails.
pub fn import_from(path: &Path) -> Result<SigningConfig, SigningConfigError> {
    let bytes = read_bounded_regular_file(path, MAX_IMPORT_BYTES as u64)?;
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| SigningConfigError::Parse("imported file is not valid UTF-8".into()))?;
    let parsed = SigningConfig::from_toml_str(text)?;
    save(&parsed)?;
    Ok(parsed)
}

/// Compute the Base64 digest of a local policy document offline (up to 16 MiB).
///
/// Never performs network fetches; refuses symlinks on Unix and non-regular files.
pub fn hash_policy_file(
    path: &Path,
    algorithm: PolicyDigestAlgorithm,
) -> Result<String, SigningConfigError> {
    let bytes = read_bounded_regular_file(path, MAX_POLICY_FILE_BYTES)?;
    let md = match algorithm {
        PolicyDigestAlgorithm::Sha1 => MessageDigest::sha1(),
        PolicyDigestAlgorithm::Sha256 => MessageDigest::sha256(),
        PolicyDigestAlgorithm::Sha384 => MessageDigest::sha384(),
        PolicyDigestAlgorithm::Sha512 => MessageDigest::sha512(),
    };
    let digest =
        hash(md, &bytes).map_err(|_| SigningConfigError::Storage("digest failed".into()))?;
    Ok(B64.encode(digest.as_ref()))
}

/// Validate a custom policy slug (`[a-z0-9_-]{1..=64}`, not colliding with built-in IDs).
pub fn validate_policy_slug(slug: &str) -> Result<(), SigningConfigError> {
    if slug.is_empty()
        || slug.len() > 64
        || !slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        || BUILTIN_POLICY_IDS.contains(&slug)
    {
        return Err(SigningConfigError::Validation(format!(
            "invalid custom policy id '{slug}' (use 1..=64 lowercase ASCII letters, digits, '_' or '-', and not a built-in id)"
        )));
    }
    Ok(())
}

/// Parse a `PolicyDigestAlgorithm` from its TOML config name.
pub fn parse_policy_digest_id(raw: &str) -> Result<PolicyDigestAlgorithm, SigningConfigError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sha1" | "sha-1" => Ok(PolicyDigestAlgorithm::Sha1),
        "sha256" | "sha-256" => Ok(PolicyDigestAlgorithm::Sha256),
        "sha384" | "sha-384" => Ok(PolicyDigestAlgorithm::Sha384),
        "sha512" | "sha-512" => Ok(PolicyDigestAlgorithm::Sha512),
        other => Err(SigningConfigError::Validation(format!(
            "unsupported policy hash_algorithm '{other}' (expected sha256, sha384, sha512, or sha1)"
        ))),
    }
}

fn parse_digest_id(raw: &str, field: &str) -> Result<DigestAlgorithm, SigningConfigError> {
    DigestAlgorithm::from_config_id(raw.trim()).ok_or_else(|| {
        SigningConfigError::Validation(format!(
            "{field} must be sha256, sha384, or sha512 (got '{raw}')"
        ))
    })
}

fn parse_padding_id(raw: &str) -> Result<RsaPaddingPreference, SigningConfigError> {
    match raw.trim() {
        "pkcs1v15" => Ok(RsaPaddingPreference::Pkcs1v15),
        "pss" => Ok(RsaPaddingPreference::Pss),
        other => Err(SigningConfigError::Validation(format!(
            "crypto.preferred_rsa_padding must be pkcs1v15 or pss (got '{other}')"
        ))),
    }
}

/// Validate a single custom policy entry independently of unrelated config fields.
pub fn validate_custom_policy_entry(
    slug: &str,
    entry: &CustomPolicyEntry,
    allow_legacy_sha1: bool,
    existing_count: usize,
    is_update: bool,
) -> Result<SignaturePolicy, SigningConfigError> {
    validate_policy_slug(slug)?;
    if !is_update && existing_count >= MAX_CUSTOM_POLICIES {
        return Err(SigningConfigError::Validation(format!(
            "at most {MAX_CUSTOM_POLICIES} custom policies are allowed"
        )));
    }
    build_custom_policy(slug, entry, allow_legacy_sha1)
}

fn multisign_to_operation(op: MultisignOperation) -> (SignOperation, CountersignTarget) {
    match op {
        MultisignOperation::Cosign => (SignOperation::Cosign, CountersignTarget::Leafs),
        MultisignOperation::CountersignLeafs => {
            (SignOperation::Countersign, CountersignTarget::Leafs)
        }
        MultisignOperation::CountersignTree => {
            (SignOperation::Countersign, CountersignTarget::Tree)
        }
    }
}

fn looks_like_signed_cms(filename: &str, bytes: &[u8]) -> bool {
    let lower = filename.to_ascii_lowercase();
    (lower.ends_with(".csig") || lower.ends_with(".p7s") || lower.ends_with(".p7m"))
        && bytes.first() == Some(&0x30)
}

fn looks_like_signed_xml(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let trimmed = text.trim_start_matches('\u{feff}').trim_start();
    trimmed.starts_with('<')
        && text.contains("http://www.w3.org/2000/09/xmldsig#")
        && (text.contains("<ds:Signature") || text.contains("<Signature"))
}

fn build_custom_policy(
    slug: &str,
    entry: &CustomPolicyEntry,
    allow_legacy_sha1: bool,
) -> Result<SignaturePolicy, SigningConfigError> {
    let hash_algorithm = parse_policy_digest_id(&entry.hash_algorithm)?;
    if hash_algorithm == PolicyDigestAlgorithm::Sha1 && !allow_legacy_sha1 {
        return Err(SigningConfigError::Validation(format!(
            "policies.{slug} uses SHA-1, which is disabled by crypto.allow_legacy_policy_sha1 = false"
        )));
    }
    let identifier = entry.identifier.trim().to_owned();
    let valid_id = if let Some(oid) = identifier
        .strip_prefix("urn:oid:")
        .or_else(|| identifier.strip_prefix("URN:OID:"))
    {
        is_valid_oid(oid)
    } else {
        is_valid_oid(&identifier) || is_http_url(&identifier)
    };
    if !valid_id {
        return Err(SigningConfigError::Validation(format!(
            "policies.{slug}.identifier must be a dotted OID, urn:oid:..., or http(s):// URL"
        )));
    }
    let hash = B64.decode(entry.hash_base64.trim()).map_err(|_| {
        SigningConfigError::Validation(format!(
            "policies.{slug}.hash_base64 is not valid standard Base64"
        ))
    })?;
    if hash.len() != hash_algorithm.digest_len() {
        return Err(SigningConfigError::Validation(format!(
            "policies.{slug}.hash_base64 decoded to {} bytes (expected {} for {:?})",
            hash.len(),
            hash_algorithm.digest_len(),
            hash_algorithm
        )));
    }
    let qualifier = {
        let trimmed = entry.qualifier.trim();
        if trimmed.is_empty() {
            None
        } else if !is_http_url(trimmed) {
            return Err(SigningConfigError::Validation(format!(
                "policies.{slug}.qualifier must be a valid http(s):// URL"
            )));
        } else {
            Some(trimmed.to_owned())
        }
    };
    let description = {
        let trimmed = entry.description.trim();
        if trimmed.is_empty() {
            None
        } else if !is_valid_policy_text(trimmed) {
            return Err(SigningConfigError::Validation(format!(
                "policies.{slug}.description exceeds length limit or contains control characters"
            )));
        } else {
            Some(trimmed.to_owned())
        }
    };
    let policy = SignaturePolicy {
        identifier,
        hash,
        hash_algorithm,
        qualifier,
        description,
    };
    if !policy.is_valid() {
        return Err(SigningConfigError::Validation(format!(
            "policies.{slug} failed policy validation"
        )));
    }
    Ok(policy)
}

fn is_http_url(value: &str) -> bool {
    is_valid_policy_text(value)
        && value.is_ascii()
        && !value.bytes().any(|b| b.is_ascii_whitespace())
        && (value.starts_with("https://") || value.starts_with("http://"))
        && value.len() > "http://a".len()
}

fn build_production_place(
    city: &str,
    province: &str,
    postal_code: &str,
    country: &str,
) -> Option<SignatureProductionPlace> {
    let opt = |raw: &str| {
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    };
    let place = SignatureProductionPlace {
        city: opt(city),
        state_or_province: opt(province),
        postal_code: opt(postal_code),
        country_name: opt(country),
    };
    (!place.is_empty()).then_some(place)
}

fn looks_like_facturae_xml(xml: &str) -> bool {
    const FACTURAE_NAMESPACES: [&str; 5] = [
        "http://www.facturae.es/Facturae/2007/v3.0/Facturae",
        "http://www.facturae.es/Facturae/2007/v3.1/Facturae",
        "http://www.facturae.es/Facturae/2009/v3.2/Facturae",
        "http://www.facturae.es/Facturae/2014/v3.2.1/Facturae",
        "http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml",
    ];
    let mut rest = xml.trim_start();
    loop {
        if let Some(after) = rest.strip_prefix("<?") {
            let Some(end) = after.find("?>") else {
                return false;
            };
            rest = after[end + 2..].trim_start();
        } else if let Some(after) = rest.strip_prefix("<!--") {
            let Some(end) = after.find("-->") else {
                return false;
            };
            rest = after[end + 3..].trim_start();
        } else {
            break;
        }
    }
    let Some(after_lt) = rest.strip_prefix('<') else {
        return false;
    };
    let Some(gt) = after_lt.find('>') else {
        return false;
    };
    let open_tag = &after_lt[..gt];
    let qname = open_tag
        .split(|c: char| c.is_ascii_whitespace() || c == '/')
        .next()
        .unwrap_or_default();
    let local = qname.rsplit(':').next().unwrap_or_default();
    local == "Facturae" && FACTURAE_NAMESPACES.iter().any(|ns| open_tag.contains(ns))
}

fn toml_str(value: &str) -> String {
    toml::Value::String(value.to_owned()).to_string()
}

fn toml_str_array(values: &[String]) -> String {
    let items: Vec<String> = values.iter().map(|v| toml_str(v)).collect();
    format!("[{}]", items.join(", "))
}

fn read_bounded_regular_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, SigningConfigError> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow())
            .open(path)
            .map_err(|_| SigningConfigError::InvalidFile)?
    };
    #[cfg(not(unix))]
    let file = {
        let meta = fs::symlink_metadata(path).map_err(|_| SigningConfigError::InvalidFile)?;
        if meta.file_type().is_symlink() {
            return Err(SigningConfigError::InvalidFile);
        }
        fs::File::open(path).map_err(|_| SigningConfigError::InvalidFile)?
    };
    let meta = file
        .metadata()
        .map_err(|_| SigningConfigError::InvalidFile)?;
    if !meta.file_type().is_file() || meta.len() > max_bytes {
        return Err(SigningConfigError::InvalidFile);
    }
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    let mut limited = file.take(max_bytes + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|_| SigningConfigError::InvalidFile)?;
    if bytes.len() as u64 > max_bytes {
        return Err(SigningConfigError::InvalidFile);
    }
    Ok(bytes)
}

#[cfg(unix)]
fn libc_o_nofollow() -> i32 {
    rustix::fs::OFlags::NOFOLLOW.bits() as i32
}

fn write_private_export(path: &Path, bytes: &[u8]) -> Result<(), SigningConfigError> {
    use std::io::Write;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc_o_nofollow())
            .open(path)
            .map_err(|e| SigningConfigError::Storage(e.to_string()))?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .map_err(|e| SigningConfigError::Storage(e.to_string()))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|e| SigningConfigError::Storage(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_renders_commented_toml_and_round_trips() {
        let defaults = SigningConfig::default();
        defaults.validate().unwrap();
        let toml_text = defaults.to_commented_toml();
        assert!(toml_text.contains("schema_version = 2"));
        assert!(toml_text.contains("[general]"));
        assert!(toml_text.contains("[verification]"));
        assert!(toml_text.contains("[crypto]"));
        assert!(toml_text.contains("[formats]"));
        assert!(toml_text.contains("[pades]"));
        assert!(toml_text.contains("[cades]"));
        assert!(toml_text.contains("[xades]"));
        assert!(toml_text.contains("[facturae]"));
        assert!(toml_text.contains("[keystore]"));
        assert!(toml_text.contains("[tsa]"));
        assert!(toml_text.contains("[network.proxy]"));
        let reparsed = SigningConfig::from_toml_str(&toml_text).unwrap();
        assert_eq!(reparsed, defaults);

        // Legacy v1 TOML upgrades seamlessly to v2.
        let v1_toml =
            "schema_version = 1\n[tsa]\nenabled = true\nurl = \"https://tsa.example.org/tsr\"\n";
        let upgraded = SigningConfig::from_toml_str(v1_toml).unwrap();
        assert_eq!(upgraded.schema_version, SCHEMA_VERSION);
        assert_eq!(upgraded.general.default_level, SignatureLevel::BaselineT);
    }

    #[test]
    fn output_filename_template_and_auto_increment_resolve_safely() {
        let mut cfg = SigningConfig::default();
        let pdf_fmt = Format::Pades(PdfOptions::default());
        assert_eq!(
            cfg.suggested_output_filename("contrato.pdf", &pdf_fmt),
            "contrato-signed.pdf"
        );
        cfg.general.output_filename_template = "{stem}_{format}.{ext}".into();
        assert_eq!(
            cfg.suggested_output_filename("/tmp/contrato.pdf", &pdf_fmt),
            "contrato_pades.pdf"
        );
        let dir = tempfile::tempdir().unwrap();
        let first = dir.path().join("contrato-signed.pdf");
        fs::write(&first, b"existing").unwrap();
        let resolved = cfg.resolve_non_colliding_path(&first);
        assert_eq!(resolved, dir.path().join("contrato-signed-2.pdf"));
        cfg.general.overwrite_behavior = OverwriteBehavior::Fail;
        assert_eq!(cfg.resolve_non_colliding_path(&first), first);
    }

    #[test]
    fn custom_agile_sha256_policy_and_offline_file_hashing_work() {
        let dir = tempfile::tempdir().unwrap();
        let policy_pdf = dir.path().join("policy.pdf");
        fs::write(&policy_pdf, b"%PDF-1.7 synthetic policy document").unwrap();
        let b64_hash = hash_policy_file(&policy_pdf, PolicyDigestAlgorithm::Sha256).unwrap();

        let mut cfg = SigningConfig::default();
        cfg.crypto.preferred_digest = "sha384".into();
        cfg.crypto.preferred_rsa_padding = "pss".into();
        cfg.crypto.tsa_digest = "sha512".into();
        cfg.crypto.min_rsa_bits = 3072;
        cfg.crypto.allow_legacy_policy_sha1 = false;
        cfg.policies.insert(
            "my_org".into(),
            CustomPolicyEntry {
                identifier: "urn:oid:1.2.3.4.5.6".into(),
                hash_algorithm: "sha256".into(),
                hash_base64: b64_hash.clone(),
                qualifier: "https://example.org/policy.pdf".into(),
                description: "Org SHA-256 Policy".into(),
            },
        );
        cfg.pades.policy = "my_org".into();
        cfg.cades.policy = "my_org".into();
        cfg.xades.policy = "my_org".into();
        // FacturaE 3.1 uses SHA-1, so switch FacturaE to none when SHA-1 is disallowed.
        cfg.facturae.policy = "none".into();
        cfg.network.proxy.enabled = true;
        cfg.network.proxy.url = "http://proxy.corp.example:8080".into();
        cfg.network.proxy.no_proxy = vec!["internal.example".into()];

        let rendered = cfg.to_commented_toml();
        let reloaded = SigningConfig::from_toml_str(&rendered).unwrap();
        assert_eq!(reloaded, cfg);

        let policy = reloaded.resolve_policy("my_org").unwrap().unwrap();
        assert_eq!(policy.hash_algorithm, PolicyDigestAlgorithm::Sha256);
        assert_eq!(policy.oid(), Some("1.2.3.4.5.6"));
        assert_eq!(B64.encode(&policy.hash), b64_hash);

        let agility = reloaded.crypto_agility_policy();
        assert_eq!(agility.preferred_digest, DigestAlgorithm::Sha384);
        assert_eq!(agility.preferred_rsa_padding, RsaPaddingPreference::Pss);
        assert_eq!(agility.tsa_digest, DigestAlgorithm::Sha512);
        assert_eq!(agility.min_rsa_bits, 3072);
        assert!(!agility.allow_legacy_policy_sha1);
        assert!(reloaded.active_proxy().is_some());

        // Export and re-read round-trip.
        let export_path = dir.path().join("exported.toml");
        export_to(&export_path, &reloaded).unwrap();
        let exported_text = fs::read_to_string(&export_path).unwrap();
        assert_eq!(SigningConfig::from_toml_str(&exported_text).unwrap(), cfg);
    }

    #[test]
    fn rejects_unknown_keys_bad_schema_legacy_sha1_when_disabled_and_non_oid_cades_policy() {
        // Unknown key fails closed (deny_unknown_fields).
        assert!(matches!(
            SigningConfig::from_toml_str("schema_version = 1\n[crypto]\ntypo_key = true\n"),
            Err(SigningConfigError::Parse(_))
        ));
        // Wrong schema version fails closed.
        assert!(matches!(
            SigningConfig::from_toml_str("schema_version = 99\n"),
            Err(SigningConfigError::Validation(_))
        ));
        // Disabling legacy SHA-1 while keeping default facturae_31 fails closed.
        assert!(matches!(
            SigningConfig::from_toml_str(
                "schema_version = 1\n[crypto]\nallow_legacy_policy_sha1 = false\n"
            ),
            Err(SigningConfigError::Validation(_))
        ));
        // Non-OID URL policy rejected for CAdES/PAdES.
        let mut cfg = SigningConfig::default();
        cfg.policies.insert(
            "uri_only".into(),
            CustomPolicyEntry {
                identifier: "https://example.org/policy.pdf".into(),
                hash_algorithm: "sha256".into(),
                hash_base64: B64.encode([0x11u8; 32]),
                qualifier: String::new(),
                description: String::new(),
            },
        );
        cfg.cades.policy = "uri_only".into();
        assert!(matches!(
            cfg.validate(),
            Err(SigningConfigError::Validation(_))
        ));
        // Valid for XAdES!
        cfg.cades.policy = "none".into();
        cfg.xades.policy = "uri_only".into();
        cfg.validate().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_for_export_and_policy_hashing() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.txt");
        fs::write(&real, b"hello").unwrap();
        let link = dir.path().join("link.txt");
        symlink(&real, &link).unwrap();

        assert!(matches!(
            hash_policy_file(&link, PolicyDigestAlgorithm::Sha256),
            Err(SigningConfigError::InvalidFile)
        ));
        assert!(matches!(
            export_to(&link, &SigningConfig::default()),
            Err(SigningConfigError::InvalidFile)
        ));
    }

    #[test]
    fn default_format_for_document_respects_file_types_and_facturae_detection() {
        let mut cfg = SigningConfig::default();
        cfg.pades.default_reason = "Aprobación".into();
        cfg.pades.allow_certified = true;
        cfg.facturae.role = "tercero".into();
        cfg.facturae.production_city = "Vigo".into();
        cfg.cades.attached = false;

        let pdf_fmt = cfg.default_format_for_document("doc.pdf", b"%PDF-1.7\n");
        assert!(matches!(
            pdf_fmt,
            Format::Pades(ref o)
                if o.reason.as_deref() == Some("Aprobación") && o.allow_certified == Some(true)
        ));

        let invoice = br#"<?xml version="1.0"?><fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"><FileHeader/></fe:Facturae>"#;
        let fe_fmt = cfg.default_format_for_document("factura.xml", invoice);
        assert!(matches!(
            fe_fmt,
            Format::Xades(ref o)
                if o.facturae
                    && o.claimed_roles == vec!["tercero".to_owned()]
                    && o.production_place.as_ref().and_then(|p| p.city.as_deref()) == Some("Vigo")
        ));

        let xml_fmt = cfg.default_format_for_document("solicitud.xml", b"<solicitud/>");
        assert!(matches!(
            xml_fmt,
            Format::Xades(ref o) if !o.facturae && o.mode == XmlMode::Enveloped
        ));

        let bin_fmt = cfg.default_format_for_document("archivo.bin", b"\x00\x01\x02");
        assert!(matches!(
            bin_fmt,
            Format::Cades(ref o) if o.mode == ContentMode::Detached && o.operation == SignOperation::Sign
        ));

        // Already-signed CMS/XAdES honor configured multisign_operation.
        cfg.cades.multisign_operation = MultisignOperation::CountersignTree;
        cfg.xades.multisign_operation = MultisignOperation::CountersignLeafs;
        let signed_cms =
            cfg.default_format_for_document("contrato.csig", &[0x30, 0x82, 0x01, 0x00]);
        assert!(matches!(
            signed_cms,
            Format::Cades(ref o)
                if o.operation == SignOperation::Countersign
                    && o.countersign_target == CountersignTarget::Tree
        ));
        let signed_xml = cfg.default_format_for_document(
            "firmado.xsig",
            br#"<doc><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/></doc>"#,
        );
        assert!(matches!(
            signed_xml,
            Format::Xades(ref o)
                if o.operation == SignOperation::Countersign
                    && o.countersign_target == CountersignTarget::Leafs
        ));
    }

    #[test]
    fn keystore_matches_certificate_enforces_filters_and_min_rsa_bits() {
        use openssl::{
            asn1::Asn1Time,
            bn::BigNum,
            hash::MessageDigest,
            pkey::PKey,
            rsa::Rsa,
            x509::{extension::KeyUsage, X509NameBuilder, X509},
        };

        fn build_rsa_cert(
            bits: u32,
            cn: &str,
            non_repudiation: bool,
            policy_oid: Option<&str>,
        ) -> Vec<u8> {
            let rsa = Rsa::generate(bits).unwrap();
            let pkey = PKey::from_rsa(rsa).unwrap();
            let mut name = X509NameBuilder::new().unwrap();
            name.append_entry_by_text("CN", cn).unwrap();
            let name = name.build();

            let mut builder = X509::builder().unwrap();
            builder.set_version(2).unwrap();
            let serial = BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap();
            builder.set_serial_number(&serial).unwrap();
            builder.set_subject_name(&name).unwrap();
            builder.set_issuer_name(&name).unwrap();
            builder.set_pubkey(&pkey).unwrap();
            let not_before = Asn1Time::days_from_now(0).unwrap();
            let not_after = Asn1Time::days_from_now(365).unwrap();
            builder.set_not_before(&not_before).unwrap();
            builder.set_not_after(&not_after).unwrap();
            let mut ku = KeyUsage::new();
            ku.digital_signature();
            if non_repudiation {
                ku.non_repudiation();
            }
            let ext = ku.build().unwrap();
            builder.append_extension(ext).unwrap();
            if let Some(oid) = policy_oid {
                use der::Encode as _;
                let oid_der = der::asn1::ObjectIdentifier::new_unwrap(oid)
                    .to_der()
                    .unwrap();
                // PolicyInformation ::= SEQUENCE { policyIdentifier OID }
                let mut policy_info = vec![0x30, oid_der.len() as u8];
                policy_info.extend_from_slice(&oid_der);
                // CertificatePolicies ::= SEQUENCE OF PolicyInformation
                let mut policies_der = vec![0x30, policy_info.len() as u8];
                policies_der.extend_from_slice(&policy_info);
                let ext_oid = openssl::asn1::Asn1Object::from_str("2.5.29.32").unwrap();
                let ext_val =
                    openssl::asn1::Asn1OctetString::new_from_bytes(&policies_der).unwrap();
                let policy_ext =
                    openssl::x509::X509Extension::new_from_der(&ext_oid, false, &ext_val).unwrap();
                builder.append_extension(policy_ext).unwrap();
            }
            builder.sign(&pkey, MessageDigest::sha256()).unwrap();
            builder.build().to_der().unwrap()
        }

        let now = std::time::SystemTime::now();
        let signing_2048 = firmica_validation::assess_document_signing(
            &build_rsa_cert(2048, "ANA PRUEBA (FIRMA)", true, None),
            now,
        )
        .unwrap();
        let dnie_auth = firmica_validation::assess_document_signing(
            &build_rsa_cert(
                2048,
                "PRUEBA, ANA (AUTENTICACIÓN)",
                false,
                Some("2.16.724.1.2.2.2.4"),
            ),
            now,
        )
        .unwrap();

        let default_ks = KeystoreConfig::default();
        assert!(default_ks.matches_certificate(&signing_2048, 2048));
        // Default hides DNIe authentication certs.
        assert!(!default_ks.matches_certificate(&dnie_auth, 2048));
        // Raising min_rsa_bits to 3072 rejects a 2048-bit RSA key.
        assert!(!default_ks.matches_certificate(&signing_2048, 3072));

        let nr_only = KeystoreConfig {
            hide_dnie_auth: false,
            only_non_repudiation: true,
            ..KeystoreConfig::default()
        };
        assert!(nr_only.matches_certificate(&signing_2048, 2048));
        assert!(!nr_only.matches_certificate(&dnie_auth, 2048));

        let qualified_only = KeystoreConfig {
            only_qualified: true,
            ..KeystoreConfig::default()
        };
        assert!(!qualified_only.matches_certificate(&signing_2048, 2048));
    }

    #[test]
    fn eidas2_and_csc_config_round_trip_and_reject_insecure_endpoints() {
        let mut cfg = SigningConfig::default();
        cfg.eidas2.lote_urls = vec!["https://ec.europa.eu/lote/pid-providers.json".into()];
        cfg.csc.enabled = true;
        cfg.csc.endpoint_url = "https://qtsp.example.eu/csc".into();
        cfg.csc.client_id = "firmica-desktop".into();
        cfg.csc.oauth_authorize_url = "https://qtsp.example.eu/oauth2/authorize".into();
        cfg.csc.oauth_token_url = "https://qtsp.example.eu/oauth2/token".into();
        cfg.csc.oauth_par_url = "https://qtsp.example.eu/oauth2/par".into();

        let toml_out = cfg.to_commented_toml();
        let reparsed = SigningConfig::from_toml_str(&toml_out).unwrap();
        assert_eq!(reparsed, cfg);

        let mut bad_lote = cfg.clone();
        bad_lote.eidas2.lote_urls = vec!["http://127.0.0.1/lote.json".into()];
        assert!(bad_lote.validate().is_err());

        let mut bad_csc = cfg.clone();
        bad_csc.csc.endpoint_url = "https://127.0.0.1/csc".into();
        assert!(bad_csc.validate().is_err());

        let mut missing_csc = cfg;
        missing_csc.csc.endpoint_url.clear();
        assert!(missing_csc.validate().is_err());
    }

    #[test]
    fn load_and_csc_load_do_not_recurse_mutually() {
        let _ = load();
        let _ = crate::csc_config::load();
    }
}
