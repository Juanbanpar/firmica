//! Thread-safe virtual Spanish DNIe smart-card state machine: PIN/PUK retry counters,
//! `CKA_ALWAYS_AUTHENTICATE` / PKCS#15 `userConsent`, real cryptographic signing, and
//! runtime fault injection.

use crate::{
    pki::{CertificateBundle, PkiError},
    profile::{CardConfig, Preset},
};
use openssl::{
    ecdsa::EcdsaSig,
    hash::MessageDigest,
    md::{Md, MdRef},
    nid::Nid,
    pkey::{PKey, Private},
    pkey_ctx::PkeyCtx,
    rsa::{Padding, Rsa},
    sign::{RsaPssSaltlen, Signer},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::{
    collections::BTreeMap,
    str::FromStr,
    sync::{Arc, Condvar, Mutex},
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// RFC 5280 §5.3.1 CRLReason code for simulated certificate revocation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RevocationReason {
    /// Unspecified (`0`).
    Unspecified,
    /// Key compromise (`1`).
    KeyCompromise,
    /// Affiliation changed (`3`).
    AffiliationChanged,
    /// Superseded (`4`).
    Superseded,
    /// Cessation of operation (`5`).
    #[default]
    CessationOfOperation,
    /// Certificate hold (`6`).
    CertificateHold,
}

impl RevocationReason {
    /// RFC 5280 enumerated integer value.
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Unspecified => 0,
            Self::KeyCompromise => 1,
            Self::AffiliationChanged => 3,
            Self::Superseded => 4,
            Self::CessationOfOperation => 5,
            Self::CertificateHold => 6,
        }
    }
}

impl FromStr for RevocationReason {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "unspecified" => Ok(Self::Unspecified),
            "key-compromise" | "key_compromise" => Ok(Self::KeyCompromise),
            "affiliation-changed" | "affiliation_changed" => Ok(Self::AffiliationChanged),
            "superseded" => Ok(Self::Superseded),
            "cessation-of-operation" | "cessation_of_operation" | "cessation" => {
                Ok(Self::CessationOfOperation)
            }
            "certificate-hold" | "certificate_hold" | "hold" => Ok(Self::CertificateHold),
            other => Err(format!("unknown revocation reason '{other}'")),
        }
    }
}

/// Active revocation record for one certificate slot on a [`VirtualCard`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RevocationEntry {
    /// Unix timestamp (seconds since 1970-01-01T00:00:00Z) when the slot was revoked.
    pub revoked_at_unix: u64,
    /// RFC 5280 reason code.
    pub reason: RevocationReason,
}

/// Logical private-key / certificate slot on the simulated DNIe card.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum KeySlot {
    /// `CertAutenticacion` / `KprivAutenticacion` (`ID = 0x01`).
    Authentication = 1,
    /// `CertFirma` / `KprivFirmaDigital` (`ID = 0x02`).
    Signature = 2,
}

/// Digest algorithm for RSA-PSS or pre-hashed signing operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DigestKind {
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-384 (48 bytes).
    Sha384,
    /// SHA-512 (64 bytes).
    Sha512,
}

impl DigestKind {
    fn to_openssl(self) -> MessageDigest {
        match self {
            Self::Sha256 => MessageDigest::sha256(),
            Self::Sha384 => MessageDigest::sha384(),
            Self::Sha512 => MessageDigest::sha512(),
        }
    }

    fn to_md_ref(self) -> &'static MdRef {
        match self {
            Self::Sha256 => Md::sha256(),
            Self::Sha384 => Md::sha384(),
            Self::Sha512 => Md::sha512(),
        }
    }

    /// Expected byte length of a precomputed digest.
    pub const fn byte_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Signing mechanism executed by [`VirtualCard::sign`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SignMechanism {
    /// Raw RSA PKCS#1 v1.5 over caller-supplied ASN.1 `DigestInfo` (`CKM_RSA_PKCS`).
    RsaPkcsRawDigestInfo,
    /// Opt-in legacy RSA PKCS#1 v1.5 with SHA-1 (`CKM_SHA1_RSA_PKCS`, requires `allow_legacy_sha1`).
    RsaPkcsSha1,
    /// RSA PKCS#1 v1.5 hashing the message on-card (`CKM_SHA256_RSA_PKCS`).
    RsaPkcsSha256,
    /// RSA PKCS#1 v1.5 hashing the message on-card (`CKM_SHA384_RSA_PKCS`).
    RsaPkcsSha384,
    /// RSA PKCS#1 v1.5 hashing the message on-card (`CKM_SHA512_RSA_PKCS`).
    RsaPkcsSha512,
    /// Raw RSA-PSS over caller-supplied hash (`CKM_RSA_PKCS_PSS`).
    RsaPssRawHash {
        /// Hash and MGF1 digest algorithm.
        digest: DigestKind,
        /// Salt length in bytes.
        salt_len: usize,
    },
    /// RSA-PSS hashing the message on-card (`CKM_SHA*_RSA_PKCS_PSS`).
    RsaPssMessage {
        /// Hash and MGF1 digest algorithm.
        digest: DigestKind,
        /// Salt length in bytes.
        salt_len: usize,
    },
    /// Raw ECDSA over caller-supplied hash (`CKM_ECDSA`).
    EcdsaRawHash,
    /// ECDSA hashing the message on-card (`CKM_ECDSA_SHA256`).
    EcdsaSha256,
    /// ECDSA hashing the message on-card (`CKM_ECDSA_SHA384`).
    EcdsaSha384,
    /// ECDSA hashing the message on-card (`CKM_ECDSA_SHA512`).
    EcdsaSha512,
}

/// Output wire encoding for ECDSA signatures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EcdsaEncoding {
    /// Fixed-width `r || s` (IEEE P1363), required by OASIS PKCS#11 `CKM_ECDSA*`.
    RawFixed,
    /// ASN.1 DER `SEQUENCE { r INTEGER, s INTEGER }`, used by ISO 7816-4 / X.509.
    Asn1Der,
}

/// Fault-injection mode controlled dynamically via [`crate::control`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum FaultMode {
    /// Normal card behavior.
    #[default]
    None,
    /// Mark the card removed immediately when a sign operation is attempted.
    RemoveOnSign,
    /// Flip a bit in the produced cryptographic signature to test client verification.
    CorruptSignature,
    /// Return a generic hardware/card failure on sign.
    GeneralError,
    /// Sleep `ms` milliseconds before signing (latency / timeout testing).
    DelayMs {
        /// Delay duration in milliseconds (clamped to 30_000 ms).
        ms: u64,
    },
}

/// Observable status snapshot returned by the control protocol.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CardStatus {
    /// Active preset identifier.
    pub preset: Preset,
    /// Token label.
    pub label: String,
    /// Token serial.
    pub serial: String,
    /// Whether the card is currently inserted in the virtual slot.
    pub card_present: bool,
    /// Remaining wrong PIN attempts before lockout.
    pub pin_retries_left: u8,
    /// Maximum configured PIN attempts.
    pub max_pin_retries: u8,
    /// Whether the user PIN is locked (`pin_retries_left == 0`).
    pub pin_locked: bool,
    /// Whether user session authentication is active.
    pub user_logged_in: bool,
    /// Whether PIN-pad protected authentication path is enabled.
    pub protected_auth_path: bool,
    /// Whether `CertFirma` requires per-signature `ALWAYS_AUTHENTICATE` / `userConsent`.
    pub always_authenticate_sign_key: bool,
    /// Active fault-injection mode.
    pub fault: FaultMode,
    /// Total completed signatures in this card's lifetime.
    pub sign_count: u64,
    /// Certificate slots currently marked revoked in the live CRL/OCSP responder.
    #[serde(default)]
    pub revoked_slots: Vec<KeySlot>,
}

/// Errors produced by [`VirtualCard`] operations.
#[derive(Debug, Eq, PartialEq, thiserror::Error)]
pub enum CardError {
    /// Card is not currently inserted (`CKR_DEVICE_REMOVED` / `CKR_TOKEN_NOT_PRESENT`).
    #[error("card is not present in the reader")]
    NotPresent,
    /// PIN is locked after exhausting retry attempts (`CKR_PIN_LOCKED` / `69 83`).
    #[error("user PIN is locked")]
    PinLocked,
    /// Submitted PIN was incorrect; carries remaining retry count (`CKR_PIN_INCORRECT` / `63 Cx`).
    #[error("PIN incorrect ({retries_left} retries remaining)")]
    PinIncorrect {
        /// Remaining attempts before lockout.
        retries_left: u8,
    },
    /// Supplied new PIN violates card length or character constraints (`CKR_PIN_LEN_RANGE` / `67 00`).
    #[error("new PIN must be 4..=16 ASCII characters")]
    InvalidPin,
    /// User login required before accessing private keys (`CKR_USER_NOT_LOGGED_IN` / `69 82`).
    #[error("user authentication required")]
    NotLoggedIn,
    /// `CKA_ALWAYS_AUTHENTICATE` / `userConsent` re-authentication required for this signature.
    #[error("context-specific re-authentication required for signing key")]
    ContextAuthRequired,
    /// Requested mechanism is incompatible with the slot's key type or input length.
    #[error("mechanism or input unsupported for selected key")]
    UnsupportedMechanism,
    /// Simulated or cryptographic hardware failure (`CKR_GENERAL_ERROR` / `6F 00`).
    #[error("card cryptographic operation failed")]
    HardwareFailure,
}

struct CardInner {
    config: CardConfig,
    bundle: CertificateBundle,
    card_present: bool,
    pin_retries_left: u8,
    user_logged_in: bool,
    so_logged_in: bool,
    context_authenticated: bool,
    fault: FaultMode,
    sign_count: u64,
    slot_event_seq: u64,
    revoked: BTreeMap<KeySlot, RevocationEntry>,
    crl_number: u64,
}

/// DER-encoded certificates currently stored on the simulated card.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CardCertificates {
    /// Synthetic Root CA (`AC RAIZ DNIE TEST`) DER bytes.
    pub root_ca_der: Vec<u8>,
    /// Synthetic Sub-CA (`AC DNIE 001 TEST`) DER bytes.
    pub sub_ca_der: Vec<u8>,
    /// `CertAutenticacion` leaf DER bytes.
    pub auth_cert_der: Vec<u8>,
    /// `CertFirma` leaf DER bytes.
    pub sign_cert_der: Vec<u8>,
}

/// Shared, thread-safe virtual DNIe smart card instance.
#[derive(Clone)]
pub struct VirtualCard {
    inner: Arc<Mutex<CardInner>>,
    slot_event_cv: Arc<Condvar>,
}

impl VirtualCard {
    /// Construct a new [`VirtualCard`] from `config` (generating or loading its PKI bundle).
    pub fn new(config: CardConfig) -> Result<Self, PkiError> {
        let bundle = CertificateBundle::from_config(&config)?;
        let card_present = config.card_present;
        let pin_retries_left = config.max_pin_retries;
        let mut revoked = BTreeMap::new();
        if config.preset == Preset::Dnie30Revoked {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(1_700_000_000);
            revoked.insert(
                KeySlot::Signature,
                RevocationEntry {
                    revoked_at_unix: now_unix.saturating_sub(3600),
                    reason: RevocationReason::CessationOfOperation,
                },
            );
        }
        Ok(Self {
            inner: Arc::new(Mutex::new(CardInner {
                config,
                bundle,
                card_present,
                pin_retries_left,
                user_logged_in: false,
                so_logged_in: false,
                context_authenticated: false,
                fault: FaultMode::None,
                sign_count: 0,
                slot_event_seq: 0,
                revoked,
                crl_number: 1,
            })),
            slot_event_cv: Arc::new(Condvar::new()),
        })
    }

    /// Return a non-secret status snapshot of the virtual card.
    pub fn status(&self) -> CardStatus {
        let g = self.inner.lock().unwrap();
        CardStatus {
            preset: g.config.preset,
            label: g.config.label.clone(),
            serial: g.config.serial.clone(),
            card_present: g.card_present,
            pin_retries_left: g.pin_retries_left,
            max_pin_retries: g.config.max_pin_retries,
            pin_locked: g.pin_retries_left == 0,
            user_logged_in: g.user_logged_in,
            protected_auth_path: g.config.protected_auth_path,
            always_authenticate_sign_key: g.config.always_authenticate_sign_key,
            fault: g.fault,
            sign_count: g.sign_count,
            revoked_slots: g.revoked.keys().copied().collect(),
        }
    }

    /// Mark `slot` as revoked in the live CRL/OCSP responder state.
    pub fn revoke(&self, slot: KeySlot, reason: RevocationReason) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000);
        let mut g = self.inner.lock().unwrap();
        g.revoked.insert(
            slot,
            RevocationEntry {
                revoked_at_unix: now_unix,
                reason,
            },
        );
        g.crl_number = g.crl_number.saturating_add(1);
    }

    /// Clear any revocation record for `slot` in the live CRL/OCSP responder state.
    pub fn unrevoke(&self, slot: KeySlot) {
        let mut g = self.inner.lock().unwrap();
        if g.revoked.remove(&slot).is_some() {
            g.crl_number = g.crl_number.saturating_add(1);
        }
    }

    /// Return the current revocation entry for `slot`, if revoked.
    pub fn revocation_entry(&self, slot: KeySlot) -> Option<RevocationEntry> {
        self.inner.lock().unwrap().revoked.get(&slot).copied()
    }

    /// Return all currently revoked slots alongside the current monotonic CRL number.
    pub fn revocation_snapshot(&self) -> (u64, Vec<(KeySlot, RevocationEntry)>) {
        let g = self.inner.lock().unwrap();
        (
            g.crl_number,
            g.revoked.iter().map(|(&k, &v)| (k, v)).collect(),
        )
    }

    /// Clone the current [`CardConfig`].
    pub fn config(&self) -> CardConfig {
        self.inner.lock().unwrap().config.clone()
    }

    /// Whether the card is currently inserted in the reader.
    pub fn is_present(&self) -> bool {
        self.inner.lock().unwrap().card_present
    }

    /// Insert or remove the card; removal resets volatile login and context-auth states.
    pub fn set_present(&self, present: bool) {
        let mut g = self.inner.lock().unwrap();
        let changed = g.card_present != present;
        g.card_present = present;
        if !present {
            g.user_logged_in = false;
            g.so_logged_in = false;
            g.context_authenticated = false;
        }
        if changed {
            g.slot_event_seq = g.slot_event_seq.saturating_add(1);
            self.slot_event_cv.notify_all();
        }
    }

    /// Current monotonically increasing slot insertion/removal event sequence number.
    pub fn slot_event_seq(&self) -> u64 {
        self.inner.lock().unwrap().slot_event_seq
    }

    /// Block until `slot_event_seq()` advances past `last_seen`, or until `cancel_check()` returns true.
    pub fn wait_for_slot_event(
        &self,
        last_seen: u64,
        cancel_check: impl Fn() -> bool,
    ) -> Option<u64> {
        let mut g = self.inner.lock().unwrap();
        while g.slot_event_seq == last_seen {
            if cancel_check() {
                return None;
            }
            let (next, _) = self
                .slot_event_cv
                .wait_timeout(g, Duration::from_millis(50))
                .unwrap();
            g = next;
        }
        Some(g.slot_event_seq)
    }

    /// Wake any thread blocked inside [`Self::wait_for_slot_event`] (e.g. on `C_Finalize`).
    pub fn notify_slot_waiters(&self) {
        self.slot_event_cv.notify_all();
    }

    /// Toggle simulated hardware PIN-pad mode (`CKF_PROTECTED_AUTHENTICATION_PATH`).
    pub fn set_pin_pad(&self, enabled: bool) {
        self.inner.lock().unwrap().config.protected_auth_path = enabled;
    }

    /// Toggle `CKA_ALWAYS_AUTHENTICATE` / PKCS#15 `userConsent` on `CertFirma`.
    pub fn set_always_authenticate(&self, enabled: bool) {
        self.inner
            .lock()
            .unwrap()
            .config
            .always_authenticate_sign_key = enabled;
    }

    /// Set the active fault-injection mode.
    pub fn set_fault(&self, fault: FaultMode) {
        self.inner.lock().unwrap().fault = fault;
    }

    /// Reset PIN retries to `max_pin_retries` and clear lockout.
    pub fn reset_pin(&self) {
        let mut g = self.inner.lock().unwrap();
        g.pin_retries_left = g.config.max_pin_retries;
    }

    /// Immediately lock the PIN (`pin_retries_left = 0`) and clear login state.
    pub fn lock_pin(&self) {
        let mut g = self.inner.lock().unwrap();
        g.pin_retries_left = 0;
        g.user_logged_in = false;
        g.context_authenticated = false;
    }

    /// Return the synthetic ICAO 9303 CSCA certificate DER (`CSCA ESPANA TEST`).
    pub fn csca_cert_der(&self) -> Vec<u8> {
        self.inner.lock().unwrap().bundle.csca_cert_der.clone()
    }

    /// Return the synthetic ICAO 9303 Document Signer certificate DER (`DS DNIE TEST`).
    pub fn ds_cert_der(&self) -> Vec<u8> {
        self.inner.lock().unwrap().bundle.ds_cert_der.clone()
    }

    /// Sign CMS `EF.SOD` signed attributes with the synthetic Document Signer private key
    /// (`RSASSA-PKCS1-v1_5` with SHA-256).
    pub fn sign_ds_pkcs1_sha256(&self, data: &[u8]) -> Result<Vec<u8>, CardError> {
        let g = self.inner.lock().unwrap();
        let mut signer = Signer::new(MessageDigest::sha256(), &g.bundle.ds_key)
            .map_err(|_| CardError::HardwareFailure)?;
        signer
            .update(data)
            .map_err(|_| CardError::HardwareFailure)?;
        signer.sign_to_vec().map_err(|_| CardError::HardwareFailure)
    }

    /// Return the DER `SubjectPublicKeyInfo` of the Active Authentication key (`EF.DG15`).
    pub fn aa_spki_der(&self) -> Result<Vec<u8>, CardError> {
        let g = self.inner.lock().unwrap();
        g.bundle
            .aa_key
            .public_key_to_der()
            .map_err(|_| CardError::HardwareFailure)
    }

    /// Perform ICAO Doc 9303 Part 11 Active Authentication (`INTERNAL AUTHENTICATE` `00 88`)
    /// using ISO/IEC 9796-2 Scheme 1 message recovery with SHA-256 (trailer `0x34 0xCC`).
    pub fn sign_active_auth(&self, challenge: &[u8; 8]) -> Result<Vec<u8>, CardError> {
        let g = self.inner.lock().unwrap();
        if !g.card_present {
            return Err(CardError::NotPresent);
        }
        let rsa = g
            .bundle
            .aa_key
            .rsa()
            .map_err(|_| CardError::HardwareFailure)?;
        let k = rsa.size() as usize;
        if k < 128 {
            return Err(CardError::HardwareFailure);
        }
        // ISO/IEC 9796-2 Scheme 1 with SHA-256 (2-byte trailer 0x34 0xCC):
        // block = 0x6A || M1 (k - 35 bytes) || SHA-256(M1 || RND.IFD) (32 bytes) || 0x34 || 0xCC
        let m1_len = k - 1 - 32 - 2;
        let mut m1 = vec![0u8; m1_len];
        openssl::rand::rand_bytes(&mut m1).map_err(|_| CardError::HardwareFailure)?;
        let mut hasher = Sha256::new();
        hasher.update(&m1);
        hasher.update(challenge);
        let digest = hasher.finalize();

        let mut block = Vec::with_capacity(k);
        block.push(0x6A);
        block.extend_from_slice(&m1);
        block.extend_from_slice(&digest);
        block.push(0x34);
        block.push(0xCC);
        debug_assert_eq!(block.len(), k);

        let mut sig = vec![0u8; k];
        let written = rsa
            .private_encrypt(&block, &mut sig, Padding::NONE)
            .map_err(|_| CardError::HardwareFailure)?;
        sig.truncate(written);
        Ok(sig)
    }

    /// Run a read-only closure against the card's internal [`CertificateBundle`].
    pub fn with_bundle<R>(&self, f: impl FnOnce(&CertificateBundle) -> R) -> R {
        let g = self.inner.lock().unwrap();
        f(&g.bundle)
    }

    /// Hot-swap the virtual card to a different built-in [`Preset`].
    pub fn switch_preset(&self, preset: Preset) -> Result<(), PkiError> {
        let cfg = CardConfig::from_preset(preset);
        let bundle = CertificateBundle::from_config(&cfg)?;
        let mut g = self.inner.lock().unwrap();
        g.pin_retries_left = cfg.max_pin_retries;
        g.card_present = cfg.card_present;
        g.config = cfg;
        g.bundle = bundle;
        g.user_logged_in = false;
        g.context_authenticated = false;
        g.fault = FaultMode::None;
        Ok(())
    }

    /// Reset volatile card state (login + context auth) as on power-off/warm reset.
    pub fn reset_volatile_state(&self) {
        let mut g = self.inner.lock().unwrap();
        g.user_logged_in = false;
        g.context_authenticated = false;
    }

    /// Retrieve the DER-encoded Root CA, Sub-CA, `CertAutenticacion`, and `CertFirma`.
    pub fn certificates_der(&self) -> Result<CardCertificates, CardError> {
        let g = self.inner.lock().unwrap();
        if !g.card_present {
            return Err(CardError::NotPresent);
        }
        Ok(CardCertificates {
            root_ca_der: g.bundle.root_ca_der.clone(),
            sub_ca_der: g.bundle.sub_ca_der.clone(),
            auth_cert_der: g.bundle.auth_cert_der.clone(),
            sign_cert_der: g.bundle.sign_cert_der.clone(),
        })
    }

    /// Export the Root CA PEM (for loading into verifiers/browsers).
    pub fn root_ca_pem(&self) -> Result<String, PkiError> {
        self.inner.lock().unwrap().bundle.root_ca_pem()
    }

    /// Public key metadata for a key slot (`(is_rsa, bits, rsa_n, rsa_e, ec_params_der, ec_point_octet)`).
    pub fn public_key_details(&self, slot: KeySlot) -> Result<PublicKeyDetails, CardError> {
        let g = self.inner.lock().unwrap();
        if !g.card_present {
            return Err(CardError::NotPresent);
        }
        let key = match slot {
            KeySlot::Authentication => &g.bundle.auth_key,
            KeySlot::Signature => &g.bundle.sign_key,
        };
        extract_public_key_details(key).map_err(|_| CardError::HardwareFailure)
    }

    /// Verify user PIN (or accept empty PIN when `protected_auth_path == true`).
    pub fn verify_user_pin(&self, pin: Option<&[u8]>) -> Result<(), CardError> {
        let mut g = self.inner.lock().unwrap();
        check_pin_inner(&mut g, pin)?;
        g.user_logged_in = true;
        Ok(())
    }

    /// Clear user login and context-specific authentication state.
    pub fn logout(&self) {
        let mut g = self.inner.lock().unwrap();
        g.user_logged_in = false;
        g.so_logged_in = false;
        g.context_authenticated = false;
    }

    /// Whether the Security Officer (PUK) session is currently logged in.
    pub fn is_so_logged_in(&self) -> bool {
        self.inner.lock().unwrap().so_logged_in
    }

    /// Authenticate as Security Officer using the PUK (`CKU_SO`).
    pub fn verify_so_puk(&self, puk: &[u8]) -> Result<(), CardError> {
        let mut g = self.inner.lock().unwrap();
        if !g.card_present {
            return Err(CardError::NotPresent);
        }
        if puk.len() == g.config.puk.len() && openssl::memcmp::eq(puk, g.config.puk.as_bytes()) {
            g.so_logged_in = true;
            g.user_logged_in = false;
            g.context_authenticated = false;
            Ok(())
        } else {
            Err(CardError::PinIncorrect { retries_left: 0 })
        }
    }

    /// Set/reset the user PIN while logged in as Security Officer (`C_InitPIN`).
    pub fn set_pin_as_so(&self, new_pin: &[u8]) -> Result<(), CardError> {
        let mut g = self.inner.lock().unwrap();
        if !g.card_present {
            return Err(CardError::NotPresent);
        }
        if !g.so_logged_in {
            return Err(CardError::NotLoggedIn);
        }
        let new_pin_str = validate_new_pin_bytes(new_pin)?;
        g.config.pin = new_pin_str;
        g.pin_retries_left = g.config.max_pin_retries;
        Ok(())
    }

    /// Change the user PIN after verifying `old_pin` (`C_SetPIN` / ISO 7816-4 `CHANGE REFERENCE DATA`).
    pub fn change_user_pin(&self, old_pin: Option<&[u8]>, new_pin: &[u8]) -> Result<(), CardError> {
        let mut g = self.inner.lock().unwrap();
        check_pin_inner(&mut g, old_pin)?;
        let new_pin_str = validate_new_pin_bytes(new_pin)?;
        g.config.pin = new_pin_str;
        g.pin_retries_left = g.config.max_pin_retries;
        Ok(())
    }

    /// Verify context-specific PIN for a single `CKA_ALWAYS_AUTHENTICATE` / `userConsent` signature.
    pub fn verify_context_pin(&self, pin: Option<&[u8]>) -> Result<(), CardError> {
        let mut g = self.inner.lock().unwrap();
        check_pin_inner(&mut g, pin)?;
        g.context_authenticated = true;
        Ok(())
    }

    /// Unblock a locked user PIN using the PUK.
    pub fn unblock_pin(&self, puk: &[u8], new_pin: &str) -> Result<(), CardError> {
        let mut g = self.inner.lock().unwrap();
        if !g.card_present {
            return Err(CardError::NotPresent);
        }
        if puk.len() != g.config.puk.len() || !openssl::memcmp::eq(puk, g.config.puk.as_bytes()) {
            return Err(CardError::PinIncorrect { retries_left: 0 });
        }
        let new_pin_str = validate_new_pin_bytes(new_pin.as_bytes())?;
        g.config.pin = new_pin_str;
        g.pin_retries_left = g.config.max_pin_retries;
        Ok(())
    }

    /// Check whether `slot` requires per-signature context re-authentication.
    pub fn slot_requires_context_auth(&self, slot: KeySlot) -> bool {
        let g = self.inner.lock().unwrap();
        slot == KeySlot::Signature && g.config.always_authenticate_sign_key
    }

    /// Execute a cryptographic signature on `slot` with strict login, `ALWAYS_AUTHENTICATE`,
    /// and fault-injection enforcement.
    pub fn sign(
        &self,
        slot: KeySlot,
        mechanism: SignMechanism,
        input: &[u8],
        ecdsa_encoding: EcdsaEncoding,
    ) -> Result<Vec<u8>, CardError> {
        let delay_ms;
        let corrupt;
        let key_pem;
        {
            let mut g = self.inner.lock().unwrap();
            if !g.card_present {
                return Err(CardError::NotPresent);
            }
            if mechanism == SignMechanism::RsaPkcsSha1 && !g.config.allow_legacy_sha1 {
                return Err(CardError::UnsupportedMechanism);
            }
            if !g.user_logged_in {
                return Err(CardError::NotLoggedIn);
            }
            let needs_context = slot == KeySlot::Signature && g.config.always_authenticate_sign_key;
            if needs_context && !g.context_authenticated {
                return Err(CardError::ContextAuthRequired);
            }
            // Consume single-use context authentication immediately so retries require fresh auth.
            if needs_context {
                g.context_authenticated = false;
            }
            match g.fault {
                FaultMode::RemoveOnSign => {
                    g.card_present = false;
                    g.user_logged_in = false;
                    return Err(CardError::NotPresent);
                }
                FaultMode::GeneralError => return Err(CardError::HardwareFailure),
                FaultMode::DelayMs { ms } => {
                    delay_ms = ms.min(30_000);
                    corrupt = false;
                }
                FaultMode::CorruptSignature => {
                    delay_ms = 0;
                    corrupt = true;
                }
                FaultMode::None => {
                    delay_ms = 0;
                    corrupt = false;
                }
            }
            let key = match slot {
                KeySlot::Authentication => &g.bundle.auth_key,
                KeySlot::Signature => &g.bundle.sign_key,
            };
            key_pem = key
                .private_key_to_pem_pkcs8()
                .map_err(|_| CardError::HardwareFailure)?;
            g.sign_count = g.sign_count.saturating_add(1);
        }

        if delay_ms > 0 {
            thread::sleep(Duration::from_millis(delay_ms));
        }

        let key = PKey::private_key_from_pem(&key_pem).map_err(|_| CardError::HardwareFailure)?;
        let mut sig = sign_with_key(&key, mechanism, input, ecdsa_encoding)?;
        if corrupt && !sig.is_empty() {
            let last = sig.len() - 1;
            sig[last] ^= 0x01;
        }
        Ok(sig)
    }

    /// Verify a signature against the public key of `slot` (`C_Verify`).
    pub fn verify(
        &self,
        slot: KeySlot,
        mechanism: SignMechanism,
        input: &[u8],
        signature: &[u8],
        ecdsa_encoding: EcdsaEncoding,
    ) -> Result<bool, CardError> {
        let cert_der = {
            let g = self.inner.lock().unwrap();
            if !g.card_present {
                return Err(CardError::NotPresent);
            }
            if mechanism == SignMechanism::RsaPkcsSha1 && !g.config.allow_legacy_sha1 {
                return Err(CardError::UnsupportedMechanism);
            }
            match slot {
                KeySlot::Authentication => g.bundle.auth_cert_der.clone(),
                KeySlot::Signature => g.bundle.sign_cert_der.clone(),
            }
        };
        let cert =
            openssl::x509::X509::from_der(&cert_der).map_err(|_| CardError::HardwareFailure)?;
        let pubkey = cert.public_key().map_err(|_| CardError::HardwareFailure)?;
        verify_with_key(&pubkey, mechanism, input, signature, ecdsa_encoding)
    }

    /// Decrypt RSA PKCS#1 v1.5 ciphertext with `slot` (`C_Decrypt`, opt-in on `Authentication`).
    pub fn decrypt_rsa(&self, slot: KeySlot, ciphertext: &[u8]) -> Result<Vec<u8>, CardError> {
        let key_pem = {
            let g = self.inner.lock().unwrap();
            if !g.card_present {
                return Err(CardError::NotPresent);
            }
            if !g.user_logged_in {
                return Err(CardError::NotLoggedIn);
            }
            if slot != KeySlot::Authentication || !g.config.auth_key_decrypt {
                return Err(CardError::UnsupportedMechanism);
            }
            g.bundle
                .auth_key
                .private_key_to_pem_pkcs8()
                .map_err(|_| CardError::HardwareFailure)?
        };
        let key = PKey::private_key_from_pem(&key_pem).map_err(|_| CardError::HardwareFailure)?;
        let rsa = key.rsa().map_err(|_| CardError::UnsupportedMechanism)?;
        let mut out = vec![0u8; rsa.size() as usize];
        let written = rsa
            .private_decrypt(ciphertext, &mut out, Padding::PKCS1)
            .map_err(|_| CardError::HardwareFailure)?;
        out.truncate(written);
        Ok(out)
    }
}

/// Public key material exported for PKCS#11 attributes (`CKA_MODULUS`, `CKA_EC_PARAMS`, etc.).
#[derive(Clone, Debug)]
pub enum PublicKeyDetails {
    /// RSA public key parameters.
    Rsa {
        /// Key size in bits (2048 or 3072).
        bits: u32,
        /// Big-endian modulus `n`.
        modulus: Vec<u8>,
        /// Big-endian public exponent `e`.
        public_exponent: Vec<u8>,
    },
    /// ECDSA public key parameters.
    Ec {
        /// Key size in bits (256 or 384).
        bits: u32,
        /// DER-encoded named curve OID (`CKA_EC_PARAMS`).
        ec_params_der: Vec<u8>,
        /// Uncompressed point `0x04 || X || Y` wrapped as DER OCTET STRING (`CKA_EC_POINT`).
        ec_point_der_octet: Vec<u8>,
    },
}

fn validate_new_pin_bytes(new_pin: &[u8]) -> Result<String, CardError> {
    if new_pin.len() < 4 || new_pin.len() > 16 || !new_pin.is_ascii() {
        return Err(CardError::InvalidPin);
    }
    String::from_utf8(new_pin.to_vec()).map_err(|_| CardError::InvalidPin)
}

fn check_pin_inner(g: &mut CardInner, pin: Option<&[u8]>) -> Result<(), CardError> {
    if !g.card_present {
        return Err(CardError::NotPresent);
    }
    if g.pin_retries_left == 0 {
        return Err(CardError::PinLocked);
    }
    let is_empty = pin.is_none_or(|p| p.is_empty());
    if is_empty && g.config.protected_auth_path {
        g.pin_retries_left = g.config.max_pin_retries;
        return Ok(());
    }
    let supplied = pin.unwrap_or(&[]);
    if supplied.len() == g.config.pin.len()
        && openssl::memcmp::eq(supplied, g.config.pin.as_bytes())
    {
        g.pin_retries_left = g.config.max_pin_retries;
        return Ok(());
    }
    g.pin_retries_left = g.pin_retries_left.saturating_sub(1);
    if g.pin_retries_left == 0 {
        g.user_logged_in = false;
        g.context_authenticated = false;
        Err(CardError::PinLocked)
    } else {
        Err(CardError::PinIncorrect {
            retries_left: g.pin_retries_left,
        })
    }
}

fn extract_public_key_details(
    key: &PKey<Private>,
) -> Result<PublicKeyDetails, openssl::error::ErrorStack> {
    if let Ok(rsa) = key.rsa() {
        return Ok(PublicKeyDetails::Rsa {
            bits: rsa.size() * 8,
            modulus: rsa.n().to_vec(),
            public_exponent: rsa.e().to_vec(),
        });
    }
    if let Ok(ec) = key.ec_key() {
        let group = ec.group();
        let nid = group.curve_name().unwrap_or(Nid::X9_62_PRIME256V1);
        let (bits, oid_str) = match nid {
            Nid::SECP384R1 => (384, "1.3.132.0.34"),
            _ => (256, "1.2.840.10045.3.1.7"),
        };
        let oid = der::asn1::ObjectIdentifier::new_unwrap(oid_str);
        let ec_params_der = der::Encode::to_der(&oid).expect("valid curve OID");
        let mut bn_ctx = openssl::bn::BigNumContext::new()?;
        let uncompressed = ec.public_key().to_bytes(
            group,
            openssl::ec::PointConversionForm::UNCOMPRESSED,
            &mut bn_ctx,
        )?;
        let mut ec_point_der_octet = Vec::with_capacity(uncompressed.len() + 3);
        ec_point_der_octet.push(0x04);
        if uncompressed.len() < 0x80 {
            ec_point_der_octet.push(uncompressed.len() as u8);
        } else {
            ec_point_der_octet.push(0x81);
            ec_point_der_octet.push(uncompressed.len() as u8);
        }
        ec_point_der_octet.extend_from_slice(&uncompressed);
        return Ok(PublicKeyDetails::Ec {
            bits,
            ec_params_der,
            ec_point_der_octet,
        });
    }
    Err(openssl::error::ErrorStack::get())
}

fn sign_with_key(
    key: &PKey<Private>,
    mechanism: SignMechanism,
    input: &[u8],
    ecdsa_encoding: EcdsaEncoding,
) -> Result<Vec<u8>, CardError> {
    match mechanism {
        SignMechanism::RsaPkcsRawDigestInfo => {
            let rsa: Rsa<Private> = key.rsa().map_err(|_| CardError::UnsupportedMechanism)?;
            let mod_len = rsa.size() as usize;
            if input.is_empty() || input.len() + 11 > mod_len {
                return Err(CardError::UnsupportedMechanism);
            }
            let mut out = vec![0u8; mod_len];
            let written = rsa
                .private_encrypt(input, &mut out, Padding::PKCS1)
                .map_err(|_| CardError::HardwareFailure)?;
            out.truncate(written);
            Ok(out)
        }
        SignMechanism::RsaPkcsSha1
        | SignMechanism::RsaPkcsSha256
        | SignMechanism::RsaPkcsSha384
        | SignMechanism::RsaPkcsSha512 => {
            if key.rsa().is_err() {
                return Err(CardError::UnsupportedMechanism);
            }
            let md = match mechanism {
                SignMechanism::RsaPkcsSha1 => MessageDigest::sha1(),
                SignMechanism::RsaPkcsSha256 => MessageDigest::sha256(),
                SignMechanism::RsaPkcsSha384 => MessageDigest::sha384(),
                _ => MessageDigest::sha512(),
            };
            let mut signer = Signer::new(md, key).map_err(|_| CardError::HardwareFailure)?;
            signer
                .set_rsa_padding(Padding::PKCS1)
                .map_err(|_| CardError::HardwareFailure)?;
            signer
                .update(input)
                .map_err(|_| CardError::HardwareFailure)?;
            signer.sign_to_vec().map_err(|_| CardError::HardwareFailure)
        }
        SignMechanism::RsaPssRawHash { digest, salt_len } => {
            if key.rsa().is_err() || input.len() != digest.byte_len() {
                return Err(CardError::UnsupportedMechanism);
            }
            let mut ctx = PkeyCtx::new(key).map_err(|_| CardError::HardwareFailure)?;
            ctx.sign_init().map_err(|_| CardError::HardwareFailure)?;
            ctx.set_signature_md(digest.to_md_ref())
                .map_err(|_| CardError::HardwareFailure)?;
            ctx.set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| CardError::HardwareFailure)?;
            ctx.set_rsa_mgf1_md(digest.to_md_ref())
                .map_err(|_| CardError::HardwareFailure)?;
            ctx.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len as i32))
                .map_err(|_| CardError::HardwareFailure)?;
            let mut out = Vec::new();
            ctx.sign_to_vec(input, &mut out)
                .map_err(|_| CardError::HardwareFailure)?;
            Ok(out)
        }
        SignMechanism::RsaPssMessage { digest, salt_len } => {
            if key.rsa().is_err() {
                return Err(CardError::UnsupportedMechanism);
            }
            let mut signer =
                Signer::new(digest.to_openssl(), key).map_err(|_| CardError::HardwareFailure)?;
            signer
                .set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| CardError::HardwareFailure)?;
            signer
                .set_rsa_mgf1_md(digest.to_openssl())
                .map_err(|_| CardError::HardwareFailure)?;
            signer
                .set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len as i32))
                .map_err(|_| CardError::HardwareFailure)?;
            signer
                .update(input)
                .map_err(|_| CardError::HardwareFailure)?;
            signer.sign_to_vec().map_err(|_| CardError::HardwareFailure)
        }
        SignMechanism::EcdsaRawHash
        | SignMechanism::EcdsaSha256
        | SignMechanism::EcdsaSha384
        | SignMechanism::EcdsaSha512 => {
            let ec = key.ec_key().map_err(|_| CardError::UnsupportedMechanism)?;
            let coord_len = match ec.group().curve_name() {
                Some(openssl::nid::Nid::SECP384R1) => 48usize,
                _ => 32usize,
            };
            let digest_bytes: Vec<u8> = match mechanism {
                SignMechanism::EcdsaRawHash => input.to_vec(),
                SignMechanism::EcdsaSha256 => Sha256::digest(input).to_vec(),
                SignMechanism::EcdsaSha384 => Sha384::digest(input).to_vec(),
                SignMechanism::EcdsaSha512 => Sha512::digest(input).to_vec(),
                _ => unreachable!(),
            };
            let sig = EcdsaSig::sign(&digest_bytes, &ec).map_err(|_| CardError::HardwareFailure)?;
            match ecdsa_encoding {
                EcdsaEncoding::Asn1Der => sig.to_der().map_err(|_| CardError::HardwareFailure),
                EcdsaEncoding::RawFixed => {
                    let r = sig
                        .r()
                        .to_vec_padded(coord_len as i32)
                        .map_err(|_| CardError::HardwareFailure)?;
                    let s = sig
                        .s()
                        .to_vec_padded(coord_len as i32)
                        .map_err(|_| CardError::HardwareFailure)?;
                    let mut raw = Vec::with_capacity(coord_len * 2);
                    raw.extend_from_slice(&r);
                    raw.extend_from_slice(&s);
                    Ok(raw)
                }
            }
        }
    }
}

fn verify_with_key(
    pubkey: &PKey<openssl::pkey::Public>,
    mechanism: SignMechanism,
    input: &[u8],
    signature: &[u8],
    ecdsa_encoding: EcdsaEncoding,
) -> Result<bool, CardError> {
    use openssl::sign::Verifier;
    match mechanism {
        SignMechanism::RsaPkcsRawDigestInfo => {
            let rsa = pubkey.rsa().map_err(|_| CardError::UnsupportedMechanism)?;
            let mut out = vec![0u8; rsa.size() as usize];
            match rsa.public_decrypt(signature, &mut out, Padding::PKCS1) {
                Ok(n) => Ok(&out[..n] == input),
                Err(_) => Ok(false),
            }
        }
        SignMechanism::RsaPkcsSha1
        | SignMechanism::RsaPkcsSha256
        | SignMechanism::RsaPkcsSha384
        | SignMechanism::RsaPkcsSha512 => {
            if pubkey.rsa().is_err() {
                return Err(CardError::UnsupportedMechanism);
            }
            let md = match mechanism {
                SignMechanism::RsaPkcsSha1 => MessageDigest::sha1(),
                SignMechanism::RsaPkcsSha256 => MessageDigest::sha256(),
                SignMechanism::RsaPkcsSha384 => MessageDigest::sha384(),
                _ => MessageDigest::sha512(),
            };
            let mut v = Verifier::new(md, pubkey).map_err(|_| CardError::HardwareFailure)?;
            v.set_rsa_padding(Padding::PKCS1)
                .map_err(|_| CardError::HardwareFailure)?;
            v.update(input).map_err(|_| CardError::HardwareFailure)?;
            v.verify(signature).map_err(|_| CardError::HardwareFailure)
        }
        SignMechanism::RsaPssRawHash { digest, salt_len } => {
            if pubkey.rsa().is_err() || input.len() != digest.byte_len() {
                return Err(CardError::UnsupportedMechanism);
            }
            let mut ctx = PkeyCtx::new(pubkey).map_err(|_| CardError::HardwareFailure)?;
            ctx.verify_init().map_err(|_| CardError::HardwareFailure)?;
            ctx.set_signature_md(digest.to_md_ref())
                .map_err(|_| CardError::HardwareFailure)?;
            ctx.set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| CardError::HardwareFailure)?;
            ctx.set_rsa_mgf1_md(digest.to_md_ref())
                .map_err(|_| CardError::HardwareFailure)?;
            ctx.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len as i32))
                .map_err(|_| CardError::HardwareFailure)?;
            ctx.verify(input, signature)
                .map_err(|_| CardError::HardwareFailure)
        }
        SignMechanism::RsaPssMessage { digest, salt_len } => {
            if pubkey.rsa().is_err() {
                return Err(CardError::UnsupportedMechanism);
            }
            let mut v = Verifier::new(digest.to_openssl(), pubkey)
                .map_err(|_| CardError::HardwareFailure)?;
            v.set_rsa_padding(Padding::PKCS1_PSS)
                .map_err(|_| CardError::HardwareFailure)?;
            v.set_rsa_mgf1_md(digest.to_openssl())
                .map_err(|_| CardError::HardwareFailure)?;
            v.set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt_len as i32))
                .map_err(|_| CardError::HardwareFailure)?;
            v.update(input).map_err(|_| CardError::HardwareFailure)?;
            v.verify(signature).map_err(|_| CardError::HardwareFailure)
        }
        SignMechanism::EcdsaRawHash
        | SignMechanism::EcdsaSha256
        | SignMechanism::EcdsaSha384
        | SignMechanism::EcdsaSha512 => {
            let ec = pubkey
                .ec_key()
                .map_err(|_| CardError::UnsupportedMechanism)?;
            let digest_bytes: Vec<u8> = match mechanism {
                SignMechanism::EcdsaRawHash => input.to_vec(),
                SignMechanism::EcdsaSha256 => Sha256::digest(input).to_vec(),
                SignMechanism::EcdsaSha384 => Sha384::digest(input).to_vec(),
                SignMechanism::EcdsaSha512 => Sha512::digest(input).to_vec(),
                _ => unreachable!(),
            };
            let sig = match ecdsa_encoding {
                EcdsaEncoding::Asn1Der => match EcdsaSig::from_der(signature) {
                    Ok(s) => s,
                    Err(_) => return Ok(false),
                },
                EcdsaEncoding::RawFixed => {
                    if signature.len() < 2 || !signature.len().is_multiple_of(2) {
                        return Ok(false);
                    }
                    let half = signature.len() / 2;
                    let Ok(r) = openssl::bn::BigNum::from_slice(&signature[..half]) else {
                        return Ok(false);
                    };
                    let Ok(s) = openssl::bn::BigNum::from_slice(&signature[half..]) else {
                        return Ok(false);
                    };
                    match EcdsaSig::from_private_components(r, s) {
                        Ok(sig) => sig,
                        Err(_) => return Ok(false),
                    }
                }
            };
            sig.verify(&digest_bytes, &ec)
                .map_err(|_| CardError::HardwareFailure)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::sign::Verifier;
    use openssl::x509::X509;

    #[test]
    fn enforces_pin_retries_lockout_puk_unblock_and_always_authenticate() {
        let card = VirtualCard::new(CardConfig::default()).unwrap();

        // Wrong PIN decrements 3 -> 2 -> 1 -> locked
        assert_eq!(
            card.verify_user_pin(Some(b"wrong")),
            Err(CardError::PinIncorrect { retries_left: 2 })
        );
        assert_eq!(
            card.verify_user_pin(Some(b"wrong")),
            Err(CardError::PinIncorrect { retries_left: 1 })
        );
        assert_eq!(
            card.verify_user_pin(Some(b"wrong")),
            Err(CardError::PinLocked)
        );
        assert!(card.status().pin_locked);

        // Unblock with PUK
        card.unblock_pin(b"1234567890123456", "87654321").unwrap();
        assert!(!card.status().pin_locked);
        card.verify_user_pin(Some(b"87654321")).unwrap();

        // Signing on CertFirma requires ALWAYS_AUTHENTICATE context login
        assert_eq!(
            card.sign(
                KeySlot::Signature,
                SignMechanism::RsaPkcsSha256,
                b"hello",
                EcdsaEncoding::RawFixed
            ),
            Err(CardError::ContextAuthRequired)
        );

        // Context login allows exactly ONE signature, then resets
        card.verify_context_pin(Some(b"87654321")).unwrap();
        let sig = card
            .sign(
                KeySlot::Signature,
                SignMechanism::RsaPkcsSha256,
                b"hello",
                EcdsaEncoding::RawFixed,
            )
            .unwrap();
        let certs = card.certificates_der().unwrap();
        let pubkey = X509::from_der(&certs.sign_cert_der)
            .unwrap()
            .public_key()
            .unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &pubkey).unwrap();
        verifier.update(b"hello").unwrap();
        assert!(verifier.verify(&sig).unwrap());

        assert_eq!(
            card.sign(
                KeySlot::Signature,
                SignMechanism::RsaPkcsSha256,
                b"hello again",
                EcdsaEncoding::RawFixed
            ),
            Err(CardError::ContextAuthRequired)
        );
    }

    #[test]
    fn pin_pad_and_ecdsa_p256_and_fault_injection_work() {
        let mut cfg = CardConfig::from_preset(Preset::Dnie40EcdsaP256);
        cfg.protected_auth_path = true;
        let card = VirtualCard::new(cfg).unwrap();

        // Empty PIN accepted in PIN-pad mode
        card.verify_user_pin(None).unwrap();
        card.verify_context_pin(None).unwrap();

        let raw_sig = card
            .sign(
                KeySlot::Signature,
                SignMechanism::EcdsaSha256,
                b"ecdsa payload",
                EcdsaEncoding::RawFixed,
            )
            .unwrap();
        assert_eq!(raw_sig.len(), 64);

        // Fault: corrupt signature fails verification
        card.set_fault(FaultMode::CorruptSignature);
        card.verify_context_pin(None).unwrap();
        let bad = card
            .sign(
                KeySlot::Signature,
                SignMechanism::EcdsaSha256,
                b"ecdsa payload",
                EcdsaEncoding::Asn1Der,
            )
            .unwrap();
        let certs = card.certificates_der().unwrap();
        let pubkey = X509::from_der(&certs.sign_cert_der)
            .unwrap()
            .public_key()
            .unwrap();
        let mut verifier = Verifier::new(MessageDigest::sha256(), &pubkey).unwrap();
        verifier.update(b"ecdsa payload").unwrap();
        assert!(!verifier.verify(&bad).unwrap_or(false));

        // Fault: remove on sign marks card absent
        card.set_fault(FaultMode::RemoveOnSign);
        card.verify_context_pin(None).unwrap();
        assert_eq!(
            card.sign(
                KeySlot::Signature,
                SignMechanism::EcdsaSha256,
                b"x",
                EcdsaEncoding::RawFixed
            ),
            Err(CardError::NotPresent)
        );
        assert!(!card.is_present());
    }
}
