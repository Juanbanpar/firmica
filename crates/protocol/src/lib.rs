//! Bounded AutoFirma `afirma://` URI parsing and protocol encoding.
//!
//! Covers URI envelopes, protocol 4.x WebSocket bootstrap parameters, signing
//! request/response payloads (`signing`), and mobile intermediate-servlet
//! envelopes (`mobile` feature). Parsing validates size and structural bounds
//! without authorizing or executing any operation.

mod bootstrap;
mod envelope;
#[cfg(feature = "mobile")]
pub mod mobile;
mod operation;
pub mod signing;

pub use bootstrap::WebSocketBootstrap;
pub use envelope::{
    parse_query, ParseError, ProtocolRequest, MAX_INLINE_BASE64_BYTES, MAX_URI_BYTES,
    MAX_WEBSOCKET_REQUEST_BYTES,
};
pub use operation::{Operation, ProtocolVersion};
