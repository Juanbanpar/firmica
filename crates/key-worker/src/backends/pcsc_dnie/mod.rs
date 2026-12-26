//! Direct PC/SC Spanish DNIe 3.0 / 4.0 and ISO/IEC 7816-4 / PKCS#15 backend
//! executed inside the resource-controlled `firmica-key-worker` process.
//!
//! Supports:
//! - Contact Spanish DNIe 3.0 / 4.0 via CEN CWA-14890 Secure Messaging (3DES-CBC + Retail MAC)
//! - Contactless NFC Spanish DNIe 3.0 / 4.0 via 6-digit CAN + BSI TR-03110 PACE-ECDH-GM
//!   (`brainpoolP256r1` & `secp256r1`) + ISO/IEC 7816-4 AES-128-CBC / AES-128-CMAC Secure Messaging
//! - Standard ISO/IEC 7816-4 / PKCS#15 (`IsoApplet`) smart cards without OpenSC

mod cwa14890;
mod cwa_keys;
mod pace;
mod pkcs15;
mod session;
mod transport;

pub(crate) use session::{discover, open_signing_key, CardProtocol};
