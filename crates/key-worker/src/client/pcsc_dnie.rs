use crate::WorkerError;
use secrecy::SecretString;
use std::path::Path;

/// Smart-card protocol family detected on a PC/SC reader.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PcscCardProtocol {
    /// Physical contact Spanish DNIe 2.0 / 3.0 / 4.0 (CEN CWA-14890 Secure Messaging).
    DnieCwa14890,
    /// Contactless NFC Spanish DNIe 3.0 / 4.0 (6-digit CAN + BSI TR-03110 PACE Secure Messaging).
    DnieNfcPace,
    /// Standard ISO/IEC 7816-4 / PKCS#15 (`IsoApplet`) smart card without OpenSC.
    Iso7816Pkcs15,
    /// Physical contact FNMT-RCM CERES 4.30+ (`CeresSc`, CEN CWA-14890 Secure Messaging).
    FnmtCeres430,
}

/// One publicly visible certificate discovered on a PC/SC smart card.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PcscDiscoveredCertificate {
    /// PKCS#15 label (for example `CertAutenticacion` or `CertFirma`).
    pub label: String,
    /// Card private-key reference (`keyReference`) matched via PKCS#15 `EF.PrKDF`.
    pub key_ref: u8,
    /// Whether the card requires per-signature PIN confirmation (`userConsent`).
    pub requires_consent: bool,
    /// DER-encoded X.509 certificate bytes (decompressed when stored zlib-compressed on DNIe).
    pub der: Vec<u8>,
}

/// One PC/SC reader holding an identified DNIe or ISO 7816-4 smart card.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PcscDiscoveredCard {
    /// PC/SC reader name reported by the operating system.
    pub reader_name: String,
    /// Detected card protocol family.
    pub protocol: PcscCardProtocol,
    /// Remaining PIN verification attempts reported by the card, when available.
    pub pin_retries_left: Option<u8>,
    /// Certificates readable from the card's PKCS#15 directory.
    pub certificates: Vec<PcscDiscoveredCertificate>,
}

/// A contactless NFC DNIe reader awaiting a 6-digit CAN before certificates can be enumerated.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PcscPacePrompt {
    /// PC/SC contactless reader name reported by the operating system.
    pub reader_name: String,
    /// BSI TR-03110 standardized domain parameter ID advertised in `EF.CardAccess`.
    pub parameter_id: u8,
}

/// Complete PC/SC DNIe discovery result from one worker invocation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PcscDiscoveryResult {
    /// Cards whose certificates were enumerated directly (contact DNIe, ISO 7816-4, or PACE-unlocked NFC).
    pub cards: Vec<PcscDiscoveredCard>,
    /// Contactless NFC DNIe cards requiring a 6-digit CAN before PACE certificate enumeration.
    pub pace_prompts: Vec<PcscPacePrompt>,
}

/// Explicit credentials used to open a PC/SC DNIe signing key inside the worker.
pub struct PcscDnieCredentials {
    /// Card PIN.
    pub pin: SecretString,
    /// Optional 6-digit Card Access Number (CAN) required for contactless NFC PACE cards.
    pub can: Option<SecretString>,
}

/// Discover DNIe and ISO 7816-4 PKCS#15 cards across PC/SC readers in a controlled worker.
///
/// Never triggers PIN verification. When `can` is `None`, contactless NFC PACE cards are
/// reported in [`PcscDiscoveryResult::pace_prompts`] so the caller can prompt for the
/// 6-digit CAN and invoke discovery again.
///
/// # Errors
/// Fails on invalid worker path, wrong contactless CAN (`WorkerError::TokenCanIncorrect`),
/// oversized replies, cancellation, or unconfirmed worker shutdown.
pub fn discover_pcsc_dnie(
    executable: &Path,
    can: Option<&SecretString>,
    cancelled: &dyn Fn() -> bool,
) -> Result<PcscDiscoveryResult, WorkerError> {
    if cancelled() {
        return Err(WorkerError::Cancelled);
    }
    if !executable.is_absolute() {
        return Err(WorkerError::InvalidInput);
    }
    let request = crate::wire::pcsc_dnie::discovery_request(can)?;
    super::discover(
        || crate::process::Process::spawn(executable),
        request,
        cancelled,
        crate::wire::pcsc_dnie::decode_reply,
    )
}

impl crate::WorkerKey {
    /// Open and authenticate an explicitly selected PC/SC DNIe signing key inside the worker.
    ///
    /// Revalidates that the exact certificate SHA-256 fingerprint and `key_ref` are still
    /// present on `reader_name`, establishes CWA-14890 or PACE Secure Messaging as required,
    /// and verifies the PIN before returning. Call [`Self::close`] and check its result before
    /// publishing any signature.
    ///
    /// # Errors
    /// Fails for invalid inputs, removed card (`WorkerError::TokenRemoved`), wrong CAN
    /// (`WorkerError::TokenCanIncorrect`), wrong or locked PIN (`WorkerError::TokenPinIncorrect` /
    /// `WorkerError::TokenPinLocked`), stale identity, cancellation, or worker IPC errors.
    pub fn open_pcsc_dnie(
        executable: &Path,
        reader_name: &str,
        cert_sha256: [u8; 32],
        key_ref: u8,
        credentials: PcscDnieCredentials,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, WorkerError> {
        if cancelled() {
            return Err(WorkerError::Cancelled);
        }
        if !executable.is_absolute() {
            return Err(WorkerError::InvalidInput);
        }
        let frame =
            crate::wire::pcsc_dnie::open_request(reader_name, &cert_sha256, key_ref, &credentials)?;
        drop(credentials);
        Self::connect(
            || crate::process::Process::spawn(executable),
            frame,
            crate::TOKEN_INTERACTION_TIMEOUT,
            cancelled,
        )
    }
}
