//! Transport-agnostic Spanish DNIe 2.0 / 3.0 / 4.0, FNMT-RCM CERES 4.30+, and
//! ISO/IEC 7816-4 / PKCS#15 protocol engine shared by desktop (`firmica-key-worker`
//! over `pcsc`), Android (`IsoDep`), and iOS (`CoreNFC`).
//!
//! All features (including `cwa14890`) use 100% pure-Rust cryptography (`bp256`,
//! `bp384`, `p256`, `p384`, `aes`, `cbc`, `rsa`, `crypto-bigint`, `sha1`, `sha2`,
//! `flate2`, `x509-cert`, and pure-Rust FIPS 46-3 DES/3DES/Retail MAC) with zero
//! C/OpenSSL or PC/SC dependencies.
//!
//! The `cwa14890` feature is enabled by default to include CEN CWA-14890 contact Spanish
//! DNIe and FNMT CERES 4.30+ mutual authentication and 2-key 3DES-CBC / Retail MAC
//! Secure Messaging (disable default features for a minimal NFC-only PACE build).
//!
//! # Example
//! ```
//! use firmica_dnie::validate_can;
//!
//! assert!(validate_can("123456").is_ok());
//! assert!(validate_can("12345").is_err());
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "ccid")]
pub mod ccid_transport;
#[cfg(feature = "cwa14890")]
pub mod cwa14890;
#[cfg(feature = "cwa14890")]
mod cwa_keys;
#[cfg(feature = "cwa14890")]
mod des;
mod error;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
pub mod nfc;
pub mod pace;
#[cfg(feature = "pcsc")]
pub mod pcsc_transport;
pub mod pkcs15;
pub mod session;
pub mod transport;

#[cfg(feature = "ccid")]
pub use ccid_transport::CcidApduTransport;
pub use error::DnieError;
pub use pace::{
    derive_mrz_key_seed, icao_check_digit, parse_ef_card_access, parse_ef_card_access_all,
    parse_ef_card_access_info, probe_card_access, probe_card_access_info, PaceCipher, PaceCurve,
    PaceInfo, PacePassword, PaceSecureChannel,
};
#[cfg(feature = "pcsc")]
pub use pcsc_transport::{PcscTransaction, PcscTransport};
pub use pkcs15::{
    discover_pkcs15_certificates, maybe_decompress_dnie_cert, parse_cdf, parse_odf, parse_prkdf,
    ChannelOps, OdfPaths, ParsedCertRef, ParsedPrk, Pkcs15CertEntry,
};
pub use secrecy::SecretString;
pub use session::{
    ceres_version, discover_on_transport, is_ceres_430_atr, is_dnie_atr,
    open_signing_key_on_transport, CardProtocol, DiscoveredCard, DiscoveredCertificate,
    DiscoveryResult, DnieSigningKey, PaceCardPrompt,
};
pub use transport::{
    decode_pin_retry_sw, encode_apdu, probe_pin_retries_plain, transmit_apdu, transmit_single,
    ApduResponse, ApduTransport, MAX_CERTIFICATE_BYTES,
};

/// Validate a 6-digit Spanish DNIe Card Access Number (CAN) used for contactless
/// BSI TR-03110 PACE authentication.
pub fn validate_can(can: &str) -> Result<(), DnieError> {
    if can.len() == 6 && can.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err(DnieError::TokenCanIncorrect)
    }
}
