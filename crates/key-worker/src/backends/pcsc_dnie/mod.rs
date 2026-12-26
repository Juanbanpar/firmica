//! Direct PC/SC Spanish DNIe 2.0/3.0/4.0 and ISO/IEC 7816-4 / PKCS#15 backend
//! backed by `pcsc` (`libpcsclite` / `WinSCard` / `PCSC.framework`) and the shared
//! `firmica-dnie` protocol engine.

mod session;
mod transport;

pub(crate) use firmica_dnie::CardProtocol;
pub(crate) use session::{discover, open_signing_key};
