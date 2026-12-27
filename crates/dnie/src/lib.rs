//! Transport-agnostic Spanish DNIe 2.0 / 3.0 / 4.0 and ISO/IEC 7816-4 / PKCS#15
//! protocol engine shared by desktop (`firmica-key-worker` over `pcsc`), Android
//! (`IsoDep`), and iOS (`CoreNFC`).
//!
//! Default features use 100% pure-Rust cryptography (`bp256`, `p256`, `p384`, `aes`,
//! `cbc`, `rsa`, `sha1`, `sha2`, `flate2`, `x509-cert`) with zero C/OpenSSL or PC/SC
//! dependencies so mobile targets compile cleanly without cross-compiling OpenSSL.
//!
//! Enable the optional `cwa14890` feature on desktop to include CEN CWA-14890 contact
//! Spanish DNIe mutual authentication and 2-key 3DES-CBC / Retail MAC Secure Messaging.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "cwa14890")]
pub mod cwa14890;
#[cfg(feature = "cwa14890")]
mod cwa_keys;
mod error;
#[cfg(feature = "fuzzing")]
pub mod fuzzing;
pub mod pace;
pub mod pkcs15;
pub mod session;
pub mod transport;

pub use error::DnieError;
pub use pace::{
    derive_mrz_key_seed, icao_check_digit, parse_ef_card_access, parse_ef_card_access_all,
    parse_ef_card_access_info, probe_card_access, probe_card_access_info, PaceCipher, PaceCurve,
    PaceInfo, PacePassword, PaceSecureChannel,
};
pub use pkcs15::{
    discover_pkcs15_certificates, maybe_decompress_dnie_cert, parse_cdf, parse_odf, parse_prkdf,
    ChannelOps, OdfPaths, ParsedCertRef, ParsedPrk, Pkcs15CertEntry,
};
pub use session::{
    discover_on_transport, is_dnie_atr, open_signing_key_on_transport, CardProtocol,
    DiscoveredCard, DiscoveredCertificate, DiscoveryResult, DnieSigningKey, PaceCardPrompt,
};
pub use transport::{
    decode_pin_retry_sw, encode_apdu, probe_pin_retries_plain, transmit_apdu, transmit_single,
    ApduResponse, ApduTransport, MAX_CERTIFICATE_BYTES,
};
