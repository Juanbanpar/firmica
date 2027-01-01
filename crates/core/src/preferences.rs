//! Unified cross-platform user preferences schema shared by Desktop (`config.toml`),
//! Mobile (`app-preferences.json`), and Web (`localStorage` + JSON backup).
//!
//! Pure Rust and WASM-safe: no filesystem, OS-store, or OpenSSL dependencies live here.
//! Platform shells load, persist, and apply these preferences according to their native
//! storage boundaries while sharing one consistent schema, validation contract, and
//! v1-to-v2 migration path.

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Current unified preferences schema version.
pub const PREFERENCES_SCHEMA_VERSION: u32 = 2;

/// Maximum serialized preferences document size accepted on import (256 KiB).
pub const MAX_PREFERENCES_BYTES: usize = 256 * 1024;

/// Maximum number of custom user-defined signature policies.
pub const MAX_CUSTOM_POLICIES: usize = 64;

/// Maximum number of remote CSC API v2 profiles.
pub const MAX_CSC_PROFILES: usize = 16;

/// Built-in signature policy reference identifiers.
pub const BUILTIN_POLICY_IDS: [&str; 5] =
    ["none", "age_19", "age_18", "facturae_31", "facturae_30"];

/// Validation or parsing error for [`AppPreferences`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreferencesError {
    /// Syntax error while parsing JSON or TOML.
    Parse(String),
    /// Semantic validation failure (unsupported version, invalid URL, out-of-range limit).
    Validation(String),
    /// Input document exceeds [`MAX_PREFERENCES_BYTES`].
    Oversized,
}

impl std::fmt::Display for PreferencesError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(msg) => write!(f, "preferences syntax error: {msg}"),
            Self::Validation(msg) => write!(f, "invalid preference value: {msg}"),
            Self::Oversized => f.write_str("preferences document exceeds maximum size"),
        }
    }
}

impl std::error::Error for PreferencesError {}

/// UI language preference.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LanguagePreference {
    /// Follow operating system / browser locale.
    #[default]
    System,
    /// English interface (`"en"`).
    #[serde(rename = "en", alias = "english")]
    En,
    /// Spanish interface (`"es"`).
    #[serde(rename = "es", alias = "spanish")]
    Es,
    /// Galician interface (`"gl"`).
    #[serde(rename = "gl", alias = "galician")]
    Galician,
    /// Catalan interface (`"ca"`).
    #[serde(rename = "ca", alias = "catalan")]
    Catalan,
    /// Basque interface (`"eu"`).
    #[serde(rename = "eu", alias = "basque")]
    Basque,
    /// French interface (`"fr"`).
    #[serde(rename = "fr", alias = "french")]
    French,
    /// Portuguese interface (`"pt"`).
    #[serde(rename = "pt", alias = "portuguese")]
    Portuguese,
    /// German interface (`"de"`).
    #[serde(rename = "de", alias = "german")]
    German,
    /// Italian interface (`"it"`).
    #[serde(rename = "it", alias = "italian")]
    Italian,
}

impl LanguagePreference {
    /// Every supported language preference option in selector order.
    pub const ALL: [Self; 10] = [
        Self::System,
        Self::Es,
        Self::En,
        Self::Galician,
        Self::Catalan,
        Self::Basque,
        Self::French,
        Self::Portuguese,
        Self::German,
        Self::Italian,
    ];

    /// Canonical serialized preference code (`"system"` or ISO 639-1 two-letter code).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::En => "en",
            Self::Es => "es",
            Self::Galician => "gl",
            Self::Catalan => "ca",
            Self::Basque => "eu",
            Self::French => "fr",
            Self::Portuguese => "pt",
            Self::German => "de",
            Self::Italian => "it",
        }
    }

    /// Parse a stored preference code (`"system"`, `"es"`, `"en"`, `"gl"`, `"ca"`, `"eu"`, `"fr"`, `"pt"`, `"de"`, `"it"`).
    pub fn from_code(value: &str) -> Option<Self> {
        let code = value.trim();
        if code.eq_ignore_ascii_case("system") {
            Some(Self::System)
        } else if code.eq_ignore_ascii_case("en") {
            Some(Self::En)
        } else if code.eq_ignore_ascii_case("es") {
            Some(Self::Es)
        } else if code.eq_ignore_ascii_case("gl") {
            Some(Self::Galician)
        } else if code.eq_ignore_ascii_case("ca") {
            Some(Self::Catalan)
        } else if code.eq_ignore_ascii_case("eu") {
            Some(Self::Basque)
        } else if code.eq_ignore_ascii_case("fr") {
            Some(Self::French)
        } else if code.eq_ignore_ascii_case("pt") {
            Some(Self::Portuguese)
        } else if code.eq_ignore_ascii_case("de") {
            Some(Self::German)
        } else if code.eq_ignore_ascii_case("it") {
            Some(Self::Italian)
        } else {
            None
        }
    }
}

/// UI color theme preference.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppearancePreference {
    /// Follow operating system / browser light or dark preference.
    #[default]
    System,
    /// Light theme.
    Light,
    /// Dark theme.
    Dark,
}

/// Behavior when a target signed output path already exists on disk.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverwriteBehavior {
    /// Prompt or automatically pick an incremented filename (`doc-signed-2.pdf`).
    #[default]
    AutoIncrement,
    /// Refuse to overwrite and report that the destination already exists.
    Fail,
}

/// Target AdES signature conformance level for new signatures.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureLevel {
    /// Baseline B (basic electronic signature, offline).
    #[default]
    BaselineB,
    /// Baseline T (includes RFC 3161 trusted timestamp).
    BaselineT,
    /// Baseline LT (embeds chain certificates and OCSP/CRL revocation data for long-term validation).
    BaselineLt,
    /// Baseline LTA (long-term validation plus archive timestamp for indefinite archival).
    BaselineLta,
}

impl SignatureLevel {
    /// Canonical lowercase identifier.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BaselineB => "b_b",
            Self::BaselineT => "b_t",
            Self::BaselineLt => "b_lt",
            Self::BaselineLta => "b_lta",
        }
    }

    /// Whether this level requires an RFC 3161 TSA endpoint.
    pub const fn requires_tsa(self) -> bool {
        matches!(self, Self::BaselineT | Self::BaselineLt | Self::BaselineLta)
    }

    /// Whether this level requires long-term validation data (chain + OCSP/CRL).
    pub const fn requires_ltv(self) -> bool {
        matches!(self, Self::BaselineLt | Self::BaselineLta)
    }
}

/// Default signature format choice for a file category.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefaultFileFormat {
    /// PAdES incremental PDF signature.
    Pades,
    /// CAdES CMS signature.
    Cades,
    /// XAdES Enveloped (XML documents).
    XadesEnveloped,
    /// XAdES Enveloping.
    XadesEnveloping,
    /// XAdES Internally Detached (`<AFIRMA>` wrapper).
    XadesDetached,
    /// Spanish FacturaE XAdES-EPES invoice signature.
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

impl DefaultFileFormat {
    /// Canonical lowercase serialized string value.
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

/// Default multi-signature operation when signing an already-signed document.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MultisignDefault {
    /// Parallel co-signature alongside existing signatures.
    #[default]
    Cosign,
    /// Countersignature targeting leaf signatures only (`target=leafs`).
    CountersignLeafs,
    /// Countersignature targeting all signature tree nodes (`target=tree`).
    CountersignTree,
}

impl MultisignDefault {
    /// Canonical lowercase serialized string value.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cosign => "cosign",
            Self::CountersignLeafs => "countersign_leafs",
            Self::CountersignTree => "countersign_tree",
        }
    }

    /// Corresponding [`firmica_signing::format::CountersignTarget`] when this is a countersignature mode.
    #[cfg(feature = "signing")]
    pub const fn countersign_target(self) -> Option<firmica_signing::format::CountersignTarget> {
        match self {
            Self::Cosign => None,
            Self::CountersignLeafs => Some(firmica_signing::format::CountersignTarget::Leafs),
            Self::CountersignTree => Some(firmica_signing::format::CountersignTarget::Tree),
        }
    }
}

/// Preferred certificate source for local signing.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeystoreSourcePreference {
    /// Automatic discovery across available OS, browser, and smartcard stores.
    #[default]
    Auto,
    /// Operating system native store (Windows MY / macOS Keychain / Linux NSS / Android KeyChain).
    System,
    /// Mozilla Firefox / NSS profile store (Desktop).
    Nss,
    /// Authorized PKCS#11 hardware token module (Desktop).
    Pkcs11,
    /// Direct PC/SC Spanish DNIe without OpenSC (Desktop).
    #[serde(alias = "dnie-pcsc")]
    DniePcsc,
    /// Contactless NFC Spanish DNIe 3.0 / 4.0 (Mobile).
    NfcDnie,
    /// Local PKCS#12 / PFX certificate file.
    Pkcs12,
    /// Remote Cloud QES via CSC API v2.
    RemoteCsc,
    /// Firmica / AutoFirma local WebSocket bridge (Web).
    AfirmaBridge,
    /// European Web eID browser extension (Web).
    WebEid,
    /// Experimental WebUSB CCID direct DNIe (Web).
    WebUsbDnie,
}

/// Offline ETSI validation path model preference.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ValidationModelPreference {
    /// Shell model (every certificate valid at validation time).
    #[default]
    Shell,
    /// Chain model (each certificate valid at child issuance / signature time).
    Chain,
    /// Hybrid model (shell for CA chain, chain for end-entity).
    Hybrid,
}

/// General everyday user experience and output defaults.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeneralPreferences {
    /// UI language (`system`, `en`, `es`, `gl`, `ca`, `eu`, `fr`, `pt`, `de`, `it`).
    pub language: LanguagePreference,
    /// UI appearance (`system`, `light`, `dark`).
    pub appearance: AppearancePreference,
    /// Keep the selected certificate across sequential local signatures until changed.
    pub remember_last_certificate: bool,
    /// Output filename template supporting `{stem}`, `{ext}`, `{format}`, `{date}`.
    pub output_filename_template: String,
    /// Optional default output directory path (Desktop only; empty = same directory / ask).
    pub default_output_dir: String,
    /// Collision handling when the output filename already exists.
    pub overwrite_behavior: OverwriteBehavior,
}

impl Default for GeneralPreferences {
    fn default() -> Self {
        Self {
            language: LanguagePreference::System,
            appearance: AppearancePreference::System,
            remember_last_certificate: true,
            output_filename_template: "{stem}-signed.{ext}".to_owned(),
            default_output_dir: String::new(),
            overwrite_behavior: OverwriteBehavior::AutoIncrement,
        }
    }
}

/// Per-file-type default signature format mapping.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FileFormatPreferences {
    /// Default format for `.pdf` files.
    pub pdf: DefaultFileFormat,
    /// Default format for `.xml` files.
    pub xml: DefaultFileFormat,
    /// Default format for Spanish FacturaE XML invoices.
    pub facturae: DefaultFileFormat,
    /// Default format for OOXML Office files (`.docx`, `.xlsx`, `.pptx`).
    pub ooxml: DefaultFileFormat,
    /// Default format for ODF Office files (`.odt`, `.ods`, `.odp`).
    pub odf: DefaultFileFormat,
    /// Default format for `.json` files.
    pub json: DefaultFileFormat,
    /// Default format for `.cbor` files.
    pub cbor: DefaultFileFormat,
    /// Default format for all other files.
    pub other: DefaultFileFormat,
}

impl Default for FileFormatPreferences {
    fn default() -> Self {
        Self {
            pdf: DefaultFileFormat::Pades,
            xml: DefaultFileFormat::XadesEnveloped,
            facturae: DefaultFileFormat::Facturae,
            ooxml: DefaultFileFormat::Cades,
            odf: DefaultFileFormat::Cades,
            json: DefaultFileFormat::Cades,
            cbor: DefaultFileFormat::Cades,
            other: DefaultFileFormat::Cades,
        }
    }
}

/// Cryptographic agility preferences.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CryptoPreferences {
    /// Preferred digest for RSA keys (`"sha256"`, `"sha384"`, `"sha512"`).
    pub preferred_digest: String,
    /// Preferred RSA padding (`"pkcs1v15"` or `"pss"`).
    pub preferred_rsa_padding: String,
    /// Digest algorithm for RFC 3161 TSA imprints (`"sha256"`, `"sha384"`, `"sha512"`).
    pub tsa_digest: String,
    /// Explicit algorithm allowlist (config IDs). Empty allows all supported modern algorithms.
    pub allowed_algorithms: Vec<String>,
    /// Minimum RSA modulus length in bits (`2048`, `3072`, or `4096`).
    pub min_rsa_bits: u32,
    /// Allow legacy SHA-1 policy hashes (needed by Spanish AGE 1.8/1.9 and FacturaE 3.0/3.1).
    pub allow_legacy_policy_sha1: bool,
    /// Enforce algorithm allowlist and key-size minimums on incoming browser requests.
    pub enforce_on_browser: bool,
}

impl Default for CryptoPreferences {
    fn default() -> Self {
        Self {
            preferred_digest: "sha256".to_owned(),
            preferred_rsa_padding: "pkcs1v15".to_owned(),
            tsa_digest: "sha256".to_owned(),
            allowed_algorithms: Vec::new(),
            min_rsa_bits: 2048,
            allow_legacy_policy_sha1: true,
            enforce_on_browser: false,
        }
    }
}

/// PAdES default options.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PadesPreferences {
    /// Default policy slug (`"none"`, `"age_19"`, `"age_18"`, or custom slug).
    pub policy: String,
    /// Start PDF signing with a visible signature box enabled.
    pub visible_by_default: bool,
    /// Allow signing certified PDFs (`/DocMDP` `/P 2` or `/P 3`).
    pub allow_certified: bool,
    /// Default `/Reason` metadata.
    pub default_reason: String,
    /// Default `/Location` metadata.
    pub default_location: String,
    /// Default `/ContactInfo` metadata.
    pub default_contact: String,
    /// Default visible signature template text (empty = use saved default or built-in).
    pub default_template: String,
    /// Optional default `/DocMDP` certification level (`0` = ordinary approval, `1..=3` = certify).
    pub default_certification_level: u8,
}

impl Default for PadesPreferences {
    fn default() -> Self {
        Self {
            policy: "none".to_owned(),
            visible_by_default: false,
            allow_certified: false,
            default_reason: String::new(),
            default_location: String::new(),
            default_contact: String::new(),
            default_template: String::new(),
            default_certification_level: 0,
        }
    }
}

/// CAdES default options.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CadesPreferences {
    /// Default policy slug.
    pub policy: String,
    /// Embed signed content inside the CMS container (`true` = attached).
    pub attached: bool,
    /// Default multi-signature operation.
    pub multisign_operation: MultisignDefault,
}

impl Default for CadesPreferences {
    fn default() -> Self {
        Self {
            policy: "none".to_owned(),
            attached: true,
            multisign_operation: MultisignDefault::Cosign,
        }
    }
}

/// XAdES default options.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct XadesPreferences {
    /// Default policy slug.
    pub policy: String,
    /// Default multi-signature operation.
    pub multisign_operation: MultisignDefault,
    /// Default production city.
    pub production_city: String,
    /// Default production province/state.
    pub production_province: String,
    /// Default production postal code.
    pub production_postal_code: String,
    /// Default production country.
    pub production_country: String,
    /// Default claimed signer role.
    pub claimed_role: String,
}

impl Default for XadesPreferences {
    fn default() -> Self {
        Self {
            policy: "none".to_owned(),
            multisign_operation: MultisignDefault::Cosign,
            production_city: String::new(),
            production_province: String::new(),
            production_postal_code: String::new(),
            production_country: String::new(),
            claimed_role: String::new(),
        }
    }
}

/// Spanish FacturaE default options.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FacturaePreferences {
    /// Default policy slug (`"facturae_31"`, `"facturae_30"`, `"none"`, or custom).
    pub policy: String,
    /// Default role (`"emisor"`, `"receptor"`, `"tercero"`).
    pub role: String,
    /// Default production city.
    pub production_city: String,
    /// Default production province.
    pub production_province: String,
    /// Default production postal code.
    pub production_postal_code: String,
    /// Default production country.
    pub production_country: String,
}

impl Default for FacturaePreferences {
    fn default() -> Self {
        Self {
            policy: "facturae_31".to_owned(),
            role: "emisor".to_owned(),
            production_city: String::new(),
            production_province: String::new(),
            production_postal_code: String::new(),
            production_country: String::new(),
        }
    }
}

/// Keystore and certificate-picker filter preferences.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct KeystorePreferences {
    /// Preferred certificate source for local signing.
    pub default_source: KeystoreSourcePreference,
    /// Apply `default_source` to browser signing when compatible.
    pub use_default_for_browser: bool,
    /// Allow using configured remote CSC QES profiles for browser requests.
    pub allow_csc_for_browser: bool,
    /// Show only certificates with `nonRepudiation` (`contentCommitment`).
    pub only_non_repudiation: bool,
    /// Show only pseudonym certificates.
    pub only_pseudonym: bool,
    /// Hide Spanish DNIe authentication-only certificates (`2.16.724.1.2.2.2.4`).
    pub hide_dnie_auth: bool,
    /// Show only eIDAS qualified certificates (`id-etsi-qcs-QcCompliance`).
    pub only_qualified: bool,
    /// Show expired certificates in pickers (signing still blocks expired certs).
    pub show_expired: bool,
    /// Enable direct PC/SC Spanish DNIe without OpenSC.
    pub enable_direct_dnie_pcsc: bool,
}

impl Default for KeystorePreferences {
    fn default() -> Self {
        Self {
            default_source: KeystoreSourcePreference::Auto,
            use_default_for_browser: false,
            allow_csc_for_browser: false,
            only_non_repudiation: false,
            only_pseudonym: false,
            hide_dnie_auth: true,
            only_qualified: false,
            show_expired: false,
            enable_direct_dnie_pcsc: true,
        }
    }
}

/// One user-defined signature policy entry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomPolicyPreference {
    /// Policy OID, `urn:oid:...`, or HTTP(S) URI.
    pub identifier: String,
    /// Policy digest algorithm (`"sha256"`, `"sha384"`, `"sha512"`, or legacy `"sha1"`).
    pub hash_algorithm: String,
    /// Base64-encoded policy document hash.
    pub hash_base64: String,
    /// Optional policy qualifier URL (`SPURI`).
    #[serde(default)]
    pub qualifier: String,
    /// Optional human-readable description.
    #[serde(default)]
    pub description: String,
}

/// Signing defaults group.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SigningPreferences {
    /// Default target AdES level (`b_b`, `b_t`, `b_lt`, `b_lta`).
    pub default_level: SignatureLevel,
    /// Per-file-type default format mapping.
    pub formats: FileFormatPreferences,
    /// PAdES defaults.
    pub pades: PadesPreferences,
    /// CAdES defaults.
    pub cades: CadesPreferences,
    /// XAdES defaults.
    pub xades: XadesPreferences,
    /// FacturaE defaults.
    pub facturae: FacturaePreferences,
    /// Keystore and picker filter defaults.
    pub keystore: KeystorePreferences,
    /// Cryptographic agility rules.
    pub crypto: CryptoPreferences,
    /// User-defined agile signature policies keyed by short slug.
    pub policies: BTreeMap<String, CustomPolicyPreference>,
}

/// RFC 3161 Time-Stamp Authority preferences.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TsaPreferences {
    /// Whether timestamping is enabled for local signing.
    pub enabled: bool,
    /// Public `https://` RFC 3161 TSA endpoint URL (empty if unset).
    pub url: String,
    /// Digest algorithm for TSA message imprints (`"sha256"`, `"sha384"`, `"sha512"`).
    pub digest_algorithm: String,
}

impl Default for TsaPreferences {
    fn default() -> Self {
        Self {
            enabled: false,
            url: String::new(),
            digest_algorithm: "sha256".to_owned(),
        }
    }
}

/// Verification and trust-anchor defaults.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VerificationPreferences {
    /// Default ETSI path validation model (`shell`, `chain`, `hybrid`).
    pub default_validation_model: ValidationModelPreference,
    /// Default 2-letter EU Member State territory code for LOTL TSL sync (e.g. `"ES"`).
    pub lotl_territory: String,
    /// Automatically fetch missing AIA `caIssuers` intermediate certificates during online trust checks.
    pub auto_aia_fetch: bool,
    /// Enable live OCSP/CRL revocation lookups by default when running an explicit trust check.
    pub online_revocation_default: bool,
    /// Persisted local paths to CA/TSL trust anchor files (Desktop/Mobile).
    pub trusted_anchor_paths: Vec<String>,
    /// Persisted local paths to EU Official Journal LOTL signer certificates (Desktop/Mobile).
    pub lotl_signer_paths: Vec<String>,
    /// Optional default XML validation policy (`constraint.xml`) file path.
    pub default_policy_xml_path: String,
}

impl Default for VerificationPreferences {
    fn default() -> Self {
        Self {
            default_validation_model: ValidationModelPreference::Shell,
            lotl_territory: "ES".to_owned(),
            auto_aia_fetch: true,
            online_revocation_default: false,
            trusted_anchor_paths: Vec::new(),
            lotl_signer_paths: Vec::new(),
            default_policy_xml_path: String::new(),
        }
    }
}

/// Explicit outbound HTTP/HTTPS proxy configuration.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyPreferences {
    /// Whether outbound requests use `url`.
    pub enabled: bool,
    /// Explicit `http://` or `https://` proxy URL.
    pub url: String,
    /// Hostnames or `.domain` suffixes bypassing the proxy.
    pub no_proxy: Vec<String>,
}

/// Network transport preferences.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkPreferences {
    /// Explicit outbound HTTP/HTTPS proxy settings.
    pub proxy: ProxyPreferences,
    /// Default network request timeout in seconds (clamped to 5..=300).
    pub request_timeout_secs: u16,
}

impl Default for NetworkPreferences {
    fn default() -> Self {
        Self {
            proxy: ProxyPreferences::default(),
            request_timeout_secs: 30,
        }
    }
}

/// eIDAS 2.0 validation, LoTE, QWAC, and post-quantum preferences.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Eidas2Preferences {
    /// Permit NIST FIPS 204 ML-DSA and FIPS 205 SLH-DSA algorithms during validation.
    pub allow_pqc_algorithms: bool,
    /// Public `https://` ETSI TS 119 602 LoTE / LoLoTE URLs for opt-in refresh.
    pub lote_urls: Vec<String>,
    /// Optional local path to an ETSI TS 119 322 XML/JSON cryptographic suite catalog.
    pub crypto_suite_path: String,
    /// Require online revocation checking during live 1-QWAC / 2-QWAC HTTPS probes.
    pub qwac_require_revocation: bool,
}

impl Default for Eidas2Preferences {
    fn default() -> Self {
        Self {
            allow_pqc_algorithms: true,
            lote_urls: Vec::new(),
            crypto_suite_path: String::new(),
            qwac_require_revocation: false,
        }
    }
}

/// Public (non-secret) CSC API v2.0.0.2 remote QES profile metadata.
///
/// Access tokens, refresh tokens, PINs, OTPs, and SADs are never persisted.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CscProfilePreferences {
    /// Stable profile identifier slug.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Whether this profile is active.
    pub enabled: bool,
    /// Public `https://` CSC API v2 base URL.
    pub endpoint_url: String,
    /// OAuth 2.0 client identifier.
    pub client_id: String,
    /// OAuth 2.0 authorization endpoint (`https://...`).
    pub oauth_authorize_url: String,
    /// OAuth 2.0 token endpoint (`https://...`).
    pub oauth_token_url: String,
    /// Optional OAuth 2.0 PAR endpoint (`https://...`).
    pub oauth_par_url: String,
    /// Optional preferred remote credential ID.
    pub default_credential_id: String,
    /// OAuth 2.0 scope (default: `"service"`).
    pub scope: String,
}

impl Default for CscProfilePreferences {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            endpoint_url: String::new(),
            client_id: String::new(),
            oauth_authorize_url: String::new(),
            oauth_token_url: String::new(),
            oauth_par_url: String::new(),
            default_credential_id: String::new(),
            scope: "service".to_owned(),
        }
    }
}

/// Complete unified cross-platform preferences document (schema v2).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppPreferences {
    /// Schema version (`2`; v1 documents are migrated automatically on load).
    pub schema_version: u32,
    /// Everyday general and output preferences.
    pub general: GeneralPreferences,
    /// Signing format, policy, keystore, and crypto-agility preferences.
    pub signing: SigningPreferences,
    /// RFC 3161 TSA preferences.
    pub tsa: TsaPreferences,
    /// Signature verification and trust-anchor preferences.
    pub verification: VerificationPreferences,
    /// Outbound proxy and network timeouts.
    pub network: NetworkPreferences,
    /// eIDAS 2.0 preferences.
    pub eidas2: Eidas2Preferences,
    /// Configured remote CSC API v2 profiles (never contains secrets).
    pub csc_profiles: Vec<CscProfilePreferences>,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self {
            schema_version: PREFERENCES_SCHEMA_VERSION,
            general: GeneralPreferences::default(),
            signing: SigningPreferences::default(),
            tsa: TsaPreferences::default(),
            verification: VerificationPreferences::default(),
            network: NetworkPreferences::default(),
            eidas2: Eidas2Preferences::default(),
            csc_profiles: Vec::new(),
        }
    }
}

impl AppPreferences {
    /// Parse and validate unified preferences from JSON (used by Mobile and Web).
    pub fn from_json_str(source: &str) -> Result<Self, PreferencesError> {
        if source.len() > MAX_PREFERENCES_BYTES {
            return Err(PreferencesError::Oversized);
        }
        let mut prefs: Self =
            serde_json::from_str(source).map_err(|e| PreferencesError::Parse(e.to_string()))?;
        prefs.normalize();
        prefs.validate()?;
        Ok(prefs)
    }

    /// Serialize unified preferences to pretty JSON.
    pub fn to_json_pretty(&self) -> Result<String, PreferencesError> {
        self.validate()?;
        serde_json::to_string_pretty(self).map_err(|e| PreferencesError::Parse(e.to_string()))
    }

    /// Parse and validate unified preferences from TOML (supports both schema v2 and legacy Desktop v1).
    pub fn from_toml_str(source: &str) -> Result<Self, PreferencesError> {
        if source.len() > MAX_PREFERENCES_BYTES {
            return Err(PreferencesError::Oversized);
        }
        let raw: toml::Value =
            toml::from_str(source).map_err(|e| PreferencesError::Parse(e.to_string()))?;
        let version = raw
            .get("schema_version")
            .and_then(toml::Value::as_integer)
            .unwrap_or(i64::from(PREFERENCES_SCHEMA_VERSION));

        let mut prefs = if version == 1 {
            Self::migrate_from_v1_toml(&raw)?
        } else if version == i64::from(PREFERENCES_SCHEMA_VERSION) {
            toml::from_str(source).map_err(|e| PreferencesError::Parse(e.to_string()))?
        } else {
            return Err(PreferencesError::Validation(format!(
                "unsupported schema_version {version}"
            )));
        };
        prefs.normalize();
        prefs.validate()?;
        Ok(prefs)
    }

    /// Serialize unified preferences to pretty TOML.
    pub fn to_toml_pretty(&self) -> Result<String, PreferencesError> {
        self.validate()?;
        toml::to_string_pretty(self).map_err(|e| PreferencesError::Parse(e.to_string()))
    }

    fn normalize(&mut self) {
        self.schema_version = PREFERENCES_SCHEMA_VERSION;
        if self.general.output_filename_template.trim().is_empty() {
            self.general.output_filename_template = "{stem}-signed.{ext}".to_owned();
        }
        if self.signing.pades.policy.trim().is_empty() {
            self.signing.pades.policy = "none".to_owned();
        }
        if self.signing.cades.policy.trim().is_empty() {
            self.signing.cades.policy = "none".to_owned();
        }
        if self.signing.xades.policy.trim().is_empty() {
            self.signing.xades.policy = "none".to_owned();
        }
        if self.signing.facturae.policy.trim().is_empty() {
            self.signing.facturae.policy = "facturae_31".to_owned();
        }
        self.verification.lotl_territory =
            self.verification.lotl_territory.trim().to_ascii_uppercase();
        if self.verification.lotl_territory.is_empty() {
            self.verification.lotl_territory = "ES".to_owned();
        }
    }

    /// Strictly validate every preference field.
    pub fn validate(&self) -> Result<(), PreferencesError> {
        if self.schema_version != PREFERENCES_SCHEMA_VERSION {
            return Err(PreferencesError::Validation(format!(
                "unsupported schema_version {}",
                self.schema_version
            )));
        }
        if !matches!(self.signing.crypto.min_rsa_bits, 2048 | 3072 | 4096) {
            return Err(PreferencesError::Validation(
                "min_rsa_bits must be 2048, 3072, or 4096".to_owned(),
            ));
        }
        if !matches!(
            self.signing.crypto.preferred_digest.as_str(),
            "sha256" | "sha384" | "sha512"
        ) {
            return Err(PreferencesError::Validation(
                "preferred_digest must be sha256, sha384, or sha512".to_owned(),
            ));
        }
        if !matches!(
            self.signing.crypto.preferred_rsa_padding.as_str(),
            "pkcs1v15" | "pss"
        ) {
            return Err(PreferencesError::Validation(
                "preferred_rsa_padding must be pkcs1v15 or pss".to_owned(),
            ));
        }
        if !matches!(
            self.tsa.digest_algorithm.as_str(),
            "sha256" | "sha384" | "sha512"
        ) {
            return Err(PreferencesError::Validation(
                "tsa.digest_algorithm must be sha256, sha384, or sha512".to_owned(),
            ));
        }
        if self.signing.pades.default_certification_level > 3 {
            return Err(PreferencesError::Validation(
                "pades.default_certification_level must be 0..=3".to_owned(),
            ));
        }
        if self.signing.policies.len() > MAX_CUSTOM_POLICIES {
            return Err(PreferencesError::Validation(format!(
                "at most {MAX_CUSTOM_POLICIES} custom policies are allowed"
            )));
        }
        if self.csc_profiles.len() > MAX_CSC_PROFILES {
            return Err(PreferencesError::Validation(format!(
                "at most {MAX_CSC_PROFILES} CSC profiles are allowed"
            )));
        }
        let tpl = &self.general.output_filename_template;
        if tpl.is_empty()
            || tpl.len() > 160
            || tpl.contains('/')
            || tpl.contains('\\')
            || tpl.contains("..")
            || tpl.chars().any(char::is_control)
        {
            return Err(PreferencesError::Validation(
                "output_filename_template must be a safe single filename pattern".to_owned(),
            ));
        }
        let terr = &self.verification.lotl_territory;
        if terr.len() != 2 || !terr.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(PreferencesError::Validation(
                "verification.lotl_territory must be a 2-letter uppercase country code".to_owned(),
            ));
        }
        if !(5..=300).contains(&self.network.request_timeout_secs) {
            return Err(PreferencesError::Validation(
                "network.request_timeout_secs must be between 5 and 300".to_owned(),
            ));
        }
        Ok(())
    }

    /// Render a safe output filename from `general.output_filename_template`.
    ///
    /// Substitutes `{stem}`, `{ext}`, `{format}`, and `{date}` and strips any
    /// path separators or control characters so output filenames cannot escape
    /// the destination directory.
    pub fn format_output_filename(
        &self,
        input_name: &str,
        extension: &str,
        format_tag: &str,
        date_ymd: &str,
    ) -> String {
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
            .replace("{date}", date_ymd);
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

    /// Migrate a legacy Desktop `config.toml` (schema v1) into unified schema v2.
    fn migrate_from_v1_toml(raw: &toml::Value) -> Result<Self, PreferencesError> {
        let mut prefs = Self::default();
        if let Some(v) = raw.get("crypto") {
            prefs.signing.crypto = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
            prefs.tsa.digest_algorithm = prefs.signing.crypto.tsa_digest.clone();
        }
        if let Some(v) = raw.get("formats") {
            prefs.signing.formats = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("pades") {
            prefs.signing.pades = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("cades") {
            prefs.signing.cades = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("xades") {
            prefs.signing.xades = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("facturae") {
            prefs.signing.facturae = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("keystore") {
            prefs.signing.keystore = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("tsa") {
            let enabled = v
                .get("enabled")
                .and_then(toml::Value::as_bool)
                .unwrap_or(false);
            let url = v
                .get("url")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .to_owned();
            prefs.tsa.enabled = enabled;
            prefs.tsa.url = url;
            if enabled {
                prefs.signing.default_level = SignatureLevel::BaselineT;
            }
        }
        if let Some(v) = raw.get("network") {
            prefs.network = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("eidas2") {
            prefs.eidas2 = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(v) = raw.get("policies") {
            prefs.signing.policies = v
                .clone()
                .try_into()
                .map_err(|e: toml::de::Error| PreferencesError::Parse(e.to_string()))?;
        }
        if let Some(csc) = raw.get("csc") {
            let endpoint = csc
                .get("endpoint_url")
                .and_then(toml::Value::as_str)
                .unwrap_or_default()
                .trim();
            if !endpoint.is_empty() {
                prefs.csc_profiles.push(CscProfilePreferences {
                    id: "migrated-default".to_owned(),
                    name: "Remote QES".to_owned(),
                    enabled: csc
                        .get("enabled")
                        .and_then(toml::Value::as_bool)
                        .unwrap_or(false),
                    endpoint_url: endpoint.to_owned(),
                    client_id: csc
                        .get("client_id")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    oauth_authorize_url: csc
                        .get("oauth_authorize_url")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    oauth_token_url: csc
                        .get("oauth_token_url")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    oauth_par_url: csc
                        .get("oauth_par_url")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    default_credential_id: csc
                        .get("default_credential_id")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_default()
                        .to_owned(),
                    scope: csc
                        .get("scope")
                        .and_then(toml::Value::as_str)
                        .unwrap_or("service")
                        .to_owned(),
                });
            }
        }
        Ok(prefs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_and_toml_roundtrip_defaults() {
        let defaults = AppPreferences::default();
        let json = defaults.to_json_pretty().unwrap();
        assert_eq!(AppPreferences::from_json_str(&json).unwrap(), defaults);

        let toml_text = defaults.to_toml_pretty().unwrap();
        assert_eq!(AppPreferences::from_toml_str(&toml_text).unwrap(), defaults);
    }

    #[test]
    fn migrates_legacy_desktop_v1_toml_cleanly() {
        let v1 = r#"
schema_version = 1

[crypto]
preferred_digest = "sha384"
preferred_rsa_padding = "pss"
min_rsa_bits = 3072

[pades]
visible_by_default = true
default_reason = "Approved"

[tsa]
enabled = true
url = "https://tsa.example.eu/tsa"

[network.proxy]
enabled = true
url = "http://proxy.corp.local:8080"
no_proxy = [".corp.local"]

[csc]
enabled = true
endpoint_url = "https://qtsp.example.eu"
client_id = "firmica-client"
"#;
        let migrated = AppPreferences::from_toml_str(v1).unwrap();
        assert_eq!(migrated.schema_version, PREFERENCES_SCHEMA_VERSION);
        assert_eq!(migrated.signing.crypto.preferred_digest, "sha384");
        assert_eq!(migrated.signing.crypto.min_rsa_bits, 3072);
        assert!(migrated.signing.pades.visible_by_default);
        assert_eq!(migrated.signing.pades.default_reason, "Approved");
        assert_eq!(migrated.signing.default_level, SignatureLevel::BaselineT);
        assert!(migrated.network.proxy.enabled);
        assert_eq!(migrated.csc_profiles.len(), 1);
        assert_eq!(
            migrated.csc_profiles[0].endpoint_url,
            "https://qtsp.example.eu"
        );
    }

    #[test]
    fn formats_and_sanitizes_output_filenames() {
        let mut prefs = AppPreferences::default();
        assert_eq!(
            prefs.format_output_filename("contract.pdf", "pdf", "pades", "2026-12-26"),
            "contract-signed.pdf"
        );
        prefs.general.output_filename_template = "{stem}_{format}_{date}.{ext}".to_owned();
        assert_eq!(
            prefs.format_output_filename("/tmp/invoice.xml", ".xsig", "facturae", "2026-12-26"),
            "invoice_facturae_2026-12-26.xsig"
        );
        prefs.general.output_filename_template = "../escape.{ext}".to_owned();
        assert!(prefs.validate().is_err());
    }

    #[test]
    fn language_preferences_roundtrip_all_iso_codes_through_json_and_toml() {
        let cases = [
            (LanguagePreference::System, "system"),
            (LanguagePreference::En, "en"),
            (LanguagePreference::Es, "es"),
            (LanguagePreference::Galician, "gl"),
            (LanguagePreference::Catalan, "ca"),
            (LanguagePreference::Basque, "eu"),
            (LanguagePreference::French, "fr"),
            (LanguagePreference::Portuguese, "pt"),
            (LanguagePreference::German, "de"),
            (LanguagePreference::Italian, "it"),
        ];
        for (lang, expected_code) in cases {
            assert_eq!(lang.as_str(), expected_code);
            assert_eq!(LanguagePreference::from_code(expected_code), Some(lang));
            assert_eq!(
                LanguagePreference::from_code(&expected_code.to_ascii_uppercase()),
                Some(lang)
            );

            let mut prefs = AppPreferences::default();
            prefs.general.language = lang;
            prefs.validate().unwrap();

            let json = prefs.to_json_pretty().unwrap();
            assert!(
                json.contains(&format!("\"language\": \"{expected_code}\"")),
                "expected serialized JSON code {expected_code} in:\n{json}"
            );
            let from_json = AppPreferences::from_json_str(&json).unwrap();
            assert_eq!(from_json.general.language, lang);

            let toml_text = prefs.to_toml_pretty().unwrap();
            assert!(
                toml_text.contains(&format!("language = \"{expected_code}\"")),
                "expected serialized TOML code {expected_code} in:\n{toml_text}"
            );
            let from_toml = AppPreferences::from_toml_str(&toml_text).unwrap();
            assert_eq!(from_toml.general.language, lang);
        }

        let invalid_json = r#"{"schema_version":2,"general":{"language":"xx"}}"#;
        assert!(matches!(
            AppPreferences::from_json_str(invalid_json),
            Err(PreferencesError::Parse(_))
        ));
    }
}
