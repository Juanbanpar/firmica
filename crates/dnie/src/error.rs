//! Typed errors returned by the transport-agnostic Spanish DNIe / ISO 7816-4 engine.

use thiserror::Error;

/// Static failures from APDU transport, PACE/CWA-14890 secure messaging, PKCS#15
/// parsing, PIN/CAN verification, or card signing operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Error)]
#[non_exhaustive]
pub enum DnieError {
    /// Smart card was removed, lifted from the NFC field, or reset mid-operation.
    #[error("smart card was removed or lost contact")]
    TokenRemoved,
    /// Contactless 6-digit CAN was missing or rejected during PACE authentication.
    #[error("contactless DNIe CAN is incorrect")]
    TokenCanIncorrect,
    /// User PIN was rejected by the card; `retries_left` reports the card's remaining counter when known.
    #[error("DNIe PIN is incorrect")]
    TokenPinIncorrect {
        /// Remaining PIN attempts reported by the card (`63 CX`), when available.
        retries_left: Option<u8>,
    },
    /// User PIN is blocked (`69 83`, 0 attempts remaining) and requires PUK unblock.
    #[error("DNIe PIN is locked")]
    TokenPinLocked,
    /// Generic card authentication failure outside standard PIN retry status words.
    #[error("DNIe authentication failed")]
    TokenAuthentication,
    /// Card identity or certificate could not be matched or parsed.
    #[error("DNIe identity could not be read or matched")]
    TokenIdentity,
    /// Card key type or requested signing algorithm is unsupported.
    #[error("DNIe key or algorithm is unsupported")]
    TokenUnsupported,
    /// Malformed APDU, Secure Messaging MAC mismatch, or unexpected TLV/ASN.1 framing.
    #[error("invalid ISO/IEC 7816-4 or Secure Messaging response")]
    Protocol,
    /// Card service, reader, or platform cryptographic primitive is unavailable.
    #[error("DNIe transport or cryptographic backend unavailable")]
    Unavailable,
}
