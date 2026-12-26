//! Reusable ISO/IEC 7816-4 + ISO/IEC 7816-15 (PKCS#15) virtual smart card over the
//! Frank Morgner `vsmartcard` (`vpcd`) TCP protocol.
//!
//! Designed to work with stock unpatched `pcscd` + `ifd-vpcd` + `opensc-pkcs11.so`
//! using the `IsoApplet` PKCS#15 profile (`F276A288BCFBA69D34F31001`) loaded with
//! authentic synthetic Spanish DNIe certificates, policies, QCStatements, and
//! `userConsent = 1` (`CKA_ALWAYS_AUTHENTICATE`).

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod apdu;
pub mod cwa14890;
pub mod emrtd;
pub mod iso7816;
pub mod nfc_bridge;
pub mod pace;
pub mod pkcs15;
pub mod vpcd_wire;

pub use apdu::{CommandApdu, ResponseApdu};
pub use cwa14890::{
    compress_dnie_cert, decompress_dnie_cert, CwaCardState, CwaClient, CwaSmSession, TestCwaKeySet,
};
pub use iso7816::{ApduProfile, Iso7816Card};
pub use nfc_bridge::{
    run_nfc_bridge, serve_nfc_stream, transceive_length_prefixed, NfcFraming,
    DEFAULT_NFC_BRIDGE_PORT,
};
pub use pace::{PaceCardState, PaceClient, SecureMessagingSession};
pub use vpcd_wire::{connect_and_serve, serve_stream, VpcdCommand, DEFAULT_VPCD_PORT};
