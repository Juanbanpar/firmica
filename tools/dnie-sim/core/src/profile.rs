//! Card profiles, built-in DNIe 3.0 / 4.0 presets, and TOML/JSON configuration loading.

use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    str::FromStr,
};

/// Built-in Spanish DNIe and eID test presets.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Preset {
    /// Spanish DNIe 3.0: RSA-2048 keys, `CKA_ALWAYS_AUTHENTICATE` on `CertFirma`, 3 PIN retries.
    #[default]
    Dnie30Rsa2048,
    /// Spanish DNIe 4.0 (RSA-3072): RSA-3072 keys, `CKA_ALWAYS_AUTHENTICATE` on `CertFirma`.
    Dnie40Rsa3072,
    /// Spanish DNIe 4.0 (ECDSA P-256): NIST P-256 keys, `CKA_ALWAYS_AUTHENTICATE` on `CertFirma`.
    Dnie40EcdsaP256,
    /// Spanish DNIe 4.0 (ECDSA P-384): NIST P-384 keys, `CKA_ALWAYS_AUTHENTICATE` on `CertFirma`.
    Dnie40EcdsaP384,
    /// DNIe 3.0 card whose `CertFirma` certificate is expired (negative compliance testing).
    ExpiredSignCert,
    /// DNIe 3.0 card inside a PIN-pad reader (`CKF_PROTECTED_AUTHENTICATION_PATH`).
    PinPadReader,
    /// DNIe 4.0 contactless NFC card requiring 6-digit CAN + BSI TR-03110 PACE (`brainpoolP256r1`).
    Dnie40PaceNfc,
    /// Spanish FNMT CERES smart card (non-DNIe qualified cert, no `CKA_ALWAYS_AUTHENTICATE`).
    FnmtCeres,
    /// DNIe 3.0 card with CRL Distribution Point and OCSP AIA extensions for revocation testing.
    Dnie30Revoked,
}

impl Preset {
    /// All built-in preset identifiers.
    pub const ALL: &'static [Self] = &[
        Self::Dnie30Rsa2048,
        Self::Dnie40Rsa3072,
        Self::Dnie40EcdsaP256,
        Self::Dnie40EcdsaP384,
        Self::ExpiredSignCert,
        Self::PinPadReader,
        Self::Dnie40PaceNfc,
        Self::FnmtCeres,
        Self::Dnie30Revoked,
    ];

    /// Canonical CLI/config kebab-case name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dnie30Rsa2048 => "dnie30-rsa2048",
            Self::Dnie40Rsa3072 => "dnie40-rsa3072",
            Self::Dnie40EcdsaP256 => "dnie40-ecdsa-p256",
            Self::Dnie40EcdsaP384 => "dnie40-ecdsa-p384",
            Self::ExpiredSignCert => "expired-sign-cert",
            Self::PinPadReader => "pin-pad-reader",
            Self::Dnie40PaceNfc => "dnie40-pace-nfc",
            Self::FnmtCeres => "fnmt-ceres",
            Self::Dnie30Revoked => "dnie30-revoked",
        }
    }
}

impl FromStr for Preset {
    type Err = ProfileError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "dnie30" | "dnie30-rsa2048" | "dnie30_rsa2048" => Ok(Self::Dnie30Rsa2048),
            "dnie40" | "dnie40-rsa3072" | "dnie40_rsa3072" => Ok(Self::Dnie40Rsa3072),
            "dnie40-ecdsa-p256" | "dnie40_ecdsa_p256" | "ecdsa-p256" => Ok(Self::Dnie40EcdsaP256),
            "dnie40-ecdsa-p384" | "dnie40_ecdsa_p384" | "ecdsa-p384" => Ok(Self::Dnie40EcdsaP384),
            "expired" | "expired-sign-cert" | "expired_sign_cert" => Ok(Self::ExpiredSignCert),
            "pin-pad" | "pin-pad-reader" | "pin_pad_reader" | "pinpad" => Ok(Self::PinPadReader),
            "dnie40-pace-nfc" | "dnie40_pace_nfc" | "pace-nfc" | "nfc" => Ok(Self::Dnie40PaceNfc),
            "fnmt" | "fnmt-ceres" | "fnmt_ceres" | "ceres" => Ok(Self::FnmtCeres),
            "revoked" | "dnie30-revoked" | "dnie30_revoked" => Ok(Self::Dnie30Revoked),
            _ => Err(ProfileError::UnknownPreset(s.to_owned())),
        }
    }
}

/// Elliptic curve domain parameters advertised in `EF.CardAccess` for BSI TR-03110 PACE.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PaceCurve {
    /// BSI TR-03110 standardized parameter ID `13` (`brainpoolP256r1`, official Spanish DNIe 3.0/4.0).
    #[default]
    BrainpoolP256r1,
    /// BSI TR-03110 standardized parameter ID `12` (`secp256r1` / NIST P-256).
    NistP256,
}

impl PaceCurve {
    /// BSI TR-03110 Part 3 standardized domain parameter ID.
    pub const fn parameter_id(self) -> u8 {
        match self {
            Self::NistP256 => 12,
            Self::BrainpoolP256r1 => 13,
        }
    }
}

/// Asymmetric key type for generated virtual card keys.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum KeyAlgorithm {
    /// 2048-bit RSA (classic DNIe 2.0/3.0).
    #[default]
    Rsa2048,
    /// 3072-bit RSA (modern DNIe 4.0).
    Rsa3072,
    /// ECDSA over NIST P-256 (`secp256r1`).
    EcdsaP256,
    /// ECDSA over NIST P-384 (`secp384r1`).
    EcdsaP384,
}

/// Synthetic citizen subject fields embedded in `CertAutenticacion` and `CertFirma`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CitizenIdentity {
    /// Given name (`GN` / `2.5.4.42`).
    pub given_name: String,
    /// Surnames (`SN` / `2.5.4.4`).
    pub surname: String,
    /// Spanish eID subject serial number (`serialNumber`, e.g. `"IDCES-99999999R"`).
    pub serial_number: String,
    /// Two-letter ISO 3166-1 alpha-2 country code (default `"ES"`).
    pub country: String,
}

impl Default for CitizenIdentity {
    fn default() -> Self {
        Self {
            given_name: "CARMEN".to_owned(),
            surname: "GARCIA LOPEZ".to_owned(),
            serial_number: "IDCES-99999999R".to_owned(),
            country: "ES".to_owned(),
        }
    }
}

/// Optional custom PEM paths pointing to pre-generated synthetic CA/key/certificate files.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomPkiFiles {
    /// Root CA certificate PEM path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_ca_cert: Option<PathBuf>,
    /// Intermediate CA certificate PEM path (`AC DNIE 001 TEST`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_ca_cert: Option<PathBuf>,
    /// Intermediate CA private key PEM path (optional; enables live CRL/OCSP signing in `ca-server`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_ca_key: Option<PathBuf>,
    /// `CertAutenticacion` X.509 certificate PEM path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_cert: Option<PathBuf>,
    /// `CertAutenticacion` private key PEM path (PKCS#8 unencrypted test key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_key: Option<PathBuf>,
    /// `CertFirma` X.509 certificate PEM path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_cert: Option<PathBuf>,
    /// `CertFirma` private key PEM path (PKCS#8 unencrypted test key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_key: Option<PathBuf>,
}

/// Complete configuration for a simulated virtual DNIe smart card.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CardConfig {
    /// Base preset name.
    #[serde(default)]
    pub preset: Preset,
    /// Token display label (max 32 ASCII bytes in PKCS#11).
    #[serde(default = "default_label")]
    pub label: String,
    /// Manufacturer string (max 32 ASCII bytes in PKCS#11).
    #[serde(default = "default_manufacturer")]
    pub manufacturer: String,
    /// Hardware model string (max 16 ASCII bytes in PKCS#11).
    #[serde(default = "default_model")]
    pub model: String,
    /// Token serial string (max 16 ASCII bytes in PKCS#11).
    #[serde(default = "default_serial")]
    pub serial: String,
    /// User PIN (4..=16 ASCII characters).
    #[serde(default = "default_pin")]
    pub pin: String,
    /// Unblocking PUK (8..=16 ASCII characters).
    #[serde(default = "default_puk")]
    pub puk: String,
    /// 6-digit contactless Card Access Number (CAN) for BSI TR-03110 PACE.
    #[serde(default = "default_can")]
    pub can: String,
    /// Require CAN-based PACE Secure Messaging before accessing PKCS#15 or eMRTD files.
    #[serde(default)]
    pub require_pace: bool,
    /// Elliptic curve domain parameters advertised in `EF.CardAccess` for PACE.
    #[serde(default)]
    pub pace_curve: PaceCurve,
    /// Maximum wrong PIN attempts before token lockout (default 3, matching real DNIe).
    #[serde(default = "default_retries")]
    pub max_pin_retries: u8,
    /// Whether the simulated reader has a hardware PIN pad (`CKF_PROTECTED_AUTHENTICATION_PATH`).
    #[serde(default)]
    pub protected_auth_path: bool,
    /// Whether `CertFirma` enforces `CKA_ALWAYS_AUTHENTICATE` / PKCS#15 `userConsent = 1`.
    #[serde(default = "default_true")]
    pub always_authenticate_sign_key: bool,
    /// Opt-in support for legacy `CKM_SHA1_RSA_PKCS` signing (disabled by default).
    #[serde(default)]
    pub allow_legacy_sha1: bool,
    /// Opt-in support for RSA PKCS#1 v1.5 decryption on `CertAutenticacion` (`C_Decrypt`).
    #[serde(default)]
    pub auth_key_decrypt: bool,
    /// Key algorithm used when generating synthetic keys.
    #[serde(default)]
    pub key_algorithm: KeyAlgorithm,
    /// Synthetic citizen identity fields.
    #[serde(default)]
    pub citizen: CitizenIdentity,
    /// Emit an expired `CertFirma` certificate for negative validation testing.
    #[serde(default)]
    pub sign_cert_expired: bool,
    /// Optional CRL Distribution Point URI embedded in `CertFirma` (`2.5.29.31`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crl_distribution_point: Option<String>,
    /// Optional OCSP responder URI embedded in `CertFirma` AIA (`1.3.6.1.5.5.7.1.1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ocsp_url: Option<String>,
    /// Optional deterministic seed for reproducible certificate serial numbers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seed: Option<u64>,
    /// Whether the card starts inserted in the reader slot.
    #[serde(default = "default_true")]
    pub card_present: bool,
    /// Optional custom PEM file paths (resolved relative to config file directory if relative).
    #[serde(default)]
    pub files: CustomPkiFiles,
}

fn default_label() -> String {
    "DNIe SIM".to_owned()
}
fn default_manufacturer() -> String {
    "DGP-FNMT (TEST)".to_owned()
}
fn default_model() -> String {
    "DNIe 3.0 SIM".to_owned()
}
fn default_serial() -> String {
    "DNIESIM00001".to_owned()
}
fn default_pin() -> String {
    "12345678".to_owned()
}
fn default_puk() -> String {
    "1234567890123456".to_owned()
}
fn default_can() -> String {
    "123456".to_owned()
}
fn default_retries() -> u8 {
    3
}
fn default_true() -> bool {
    true
}

impl Default for CardConfig {
    fn default() -> Self {
        Self::from_preset(Preset::Dnie30Rsa2048)
    }
}

impl CardConfig {
    /// Construct a realistic [`CardConfig`] from a built-in [`Preset`].
    pub fn from_preset(preset: Preset) -> Self {
        let mut cfg = Self {
            preset,
            label: default_label(),
            manufacturer: default_manufacturer(),
            model: default_model(),
            serial: default_serial(),
            pin: default_pin(),
            puk: default_puk(),
            can: default_can(),
            require_pace: false,
            pace_curve: PaceCurve::BrainpoolP256r1,
            max_pin_retries: default_retries(),
            protected_auth_path: false,
            always_authenticate_sign_key: true,
            allow_legacy_sha1: false,
            auth_key_decrypt: false,
            key_algorithm: KeyAlgorithm::Rsa2048,
            citizen: CitizenIdentity::default(),
            sign_cert_expired: false,
            crl_distribution_point: None,
            ocsp_url: None,
            seed: None,
            card_present: true,
            files: CustomPkiFiles::default(),
        };
        match preset {
            Preset::Dnie30Rsa2048 => {}
            Preset::Dnie40Rsa3072 => {
                cfg.model = "DNIe 4.0 SIM".to_owned();
                cfg.serial = "DNIESIM04001".to_owned();
                cfg.key_algorithm = KeyAlgorithm::Rsa3072;
            }
            Preset::Dnie40EcdsaP256 => {
                cfg.model = "DNIe 4.0 EC256".to_owned();
                cfg.serial = "DNIESIM04256".to_owned();
                cfg.key_algorithm = KeyAlgorithm::EcdsaP256;
            }
            Preset::Dnie40EcdsaP384 => {
                cfg.model = "DNIe 4.0 EC384".to_owned();
                cfg.serial = "DNIESIM04384".to_owned();
                cfg.key_algorithm = KeyAlgorithm::EcdsaP384;
            }
            Preset::ExpiredSignCert => {
                cfg.model = "DNIe 3.0 EXP".to_owned();
                cfg.serial = "DNIESIM99999".to_owned();
                cfg.sign_cert_expired = true;
            }
            Preset::PinPadReader => {
                cfg.model = "DNIe 3.0 PAD".to_owned();
                cfg.serial = "DNIESIM00PAD".to_owned();
                cfg.protected_auth_path = true;
            }
            Preset::Dnie40PaceNfc => {
                cfg.model = "DNIe 4.0 NFC".to_owned();
                cfg.serial = "DNIESIM04NFC".to_owned();
                cfg.key_algorithm = KeyAlgorithm::Rsa3072;
                cfg.require_pace = true;
                cfg.pace_curve = PaceCurve::BrainpoolP256r1;
            }
            Preset::FnmtCeres => {
                cfg.label = "FNMT CERES SIM".to_owned();
                cfg.manufacturer = "FNMT-RCM (TEST)".to_owned();
                cfg.model = "CERES 4.30 SIM".to_owned();
                cfg.serial = "FNMTCERES001".to_owned();
                cfg.always_authenticate_sign_key = false;
            }
            Preset::Dnie30Revoked => {
                cfg.model = "DNIe 3.0 REV".to_owned();
                cfg.serial = "DNIESIM00REV".to_owned();
                cfg.crl_distribution_point =
                    Some("http://127.0.0.1:18080/crls/dnie-test.crl".to_owned());
                cfg.ocsp_url = Some("http://127.0.0.1:18080/ocsp".to_owned());
            }
        }
        cfg
    }

    /// Validate field bounds and return `Err` if malformed.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.pin.len() < 4 || self.pin.len() > 16 || !self.pin.is_ascii() {
            return Err(ProfileError::InvalidPin);
        }
        if self.puk.len() < 8 || self.puk.len() > 16 || !self.puk.is_ascii() {
            return Err(ProfileError::InvalidPuk);
        }
        if self.can.len() != 6 || !self.can.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ProfileError::InvalidCan);
        }
        if self.max_pin_retries == 0 || self.max_pin_retries > 15 {
            return Err(ProfileError::InvalidRetries);
        }
        Ok(())
    }

    /// Load one or more slot configurations from a `.toml` or `.json` file.
    ///
    /// If the file contains a top-level `slots = [...]` array, every slot entry is loaded
    /// and validated in order; otherwise the file is parsed as a single [`CardConfig`] for slot 0.
    pub fn load_slots_file(path: &Path) -> Result<Vec<Self>, ProfileError> {
        #[derive(Deserialize)]
        struct MultiSlotFile {
            slots: Vec<CardConfig>,
        }
        let raw = fs::read_to_string(path).map_err(|e| ProfileError::Io(e.to_string()))?;
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        let multi: Option<MultiSlotFile> = if is_toml {
            toml::from_str(&raw).ok()
        } else {
            serde_json::from_str(&raw).ok()
        };
        if let Some(m) = multi {
            if !m.slots.is_empty() {
                let mut out = m.slots;
                for cfg in &mut out {
                    cfg.validate()?;
                    resolve_relative_paths(cfg, path);
                }
                return Ok(out);
            }
        }
        Ok(vec![Self::load_file(path)?])
    }

    /// Load a [`CardConfig`] from a `.json` or `.toml` file, resolving relative PEM paths
    /// against the configuration file's parent directory.
    pub fn load_file(path: &Path) -> Result<Self, ProfileError> {
        let raw = fs::read_to_string(path).map_err(|e| ProfileError::Io(e.to_string()))?;
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        let mut cfg: Self = if is_toml {
            toml::from_str(&raw).map_err(|e| ProfileError::Parse(e.to_string()))?
        } else {
            serde_json::from_str(&raw).map_err(|e| ProfileError::Parse(e.to_string()))?
        };
        cfg.validate()?;
        resolve_relative_paths(&mut cfg, path);
        Ok(cfg)
    }

    /// Save this [`CardConfig`] as `.toml` or `.json` (selected by filename extension).
    pub fn save_file(&self, path: &Path) -> Result<(), ProfileError> {
        self.validate()?;
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        let encoded = if is_toml {
            toml::to_string_pretty(self).map_err(|e| ProfileError::Parse(e.to_string()))?
        } else {
            serde_json::to_string_pretty(self).map_err(|e| ProfileError::Parse(e.to_string()))?
        };
        fs::write(path, encoded).map_err(|e| ProfileError::Io(e.to_string()))
    }
}

fn resolve_relative_paths(cfg: &mut CardConfig, config_path: &Path) {
    if let Some(base) = config_path.parent() {
        let resolve = |opt: &mut Option<PathBuf>| {
            if let Some(p) = opt {
                if p.is_relative() {
                    *p = base.join(&*p);
                }
            }
        };
        resolve(&mut cfg.files.root_ca_cert);
        resolve(&mut cfg.files.sub_ca_cert);
        resolve(&mut cfg.files.sub_ca_key);
        resolve(&mut cfg.files.auth_cert);
        resolve(&mut cfg.files.auth_key);
        resolve(&mut cfg.files.sign_cert);
        resolve(&mut cfg.files.sign_key);
    }
}

/// Errors returned when parsing or validating card profiles.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum ProfileError {
    /// Unknown preset identifier.
    #[error("unknown card preset '{0}'")]
    UnknownPreset(String),
    /// PIN must be 4..=16 ASCII characters.
    #[error("PIN must be 4..=16 ASCII characters")]
    InvalidPin,
    /// PUK must be 8..=16 ASCII characters.
    #[error("PUK must be 8..=16 ASCII characters")]
    InvalidPuk,
    /// CAN must be exactly 6 ASCII digits.
    #[error("CAN must be exactly 6 ASCII digits")]
    InvalidCan,
    /// Max PIN retries must be 1..=15.
    #[error("max_pin_retries must be in 1..=15")]
    InvalidRetries,
    /// Filesystem I/O failure.
    #[error("profile I/O error: {0}")]
    Io(String),
    /// TOML/JSON deserialization or serialization error.
    #[error("profile parse error: {0}")]
    Parse(String),
}
