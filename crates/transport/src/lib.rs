//! Browser transports and explicit-consent RFC 3161 TSA client.
//!
//! - `desktop` feature: loopback TLS WebSocket server (`127.0.0.1`) with
//!   explicit origin allowlisting, session verification, and request deadlines.
//! - `mobile` feature: HTTPS retrieval and delivery against user-approved
//!   intermediate storage/retrieval servlets.
//! - `tsa` feature: explicit-consent HTTPS RFC 3161 timestamp transport with
//!   DNS-pinned public-IP validation and bounded responses.

#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "mobile")]
pub mod mobile;
#[cfg(any(feature = "mobile", feature = "tsa"))]
pub mod proxy;
#[cfg(any(feature = "mobile", feature = "tsa"))]
mod public_ip;
#[cfg(feature = "tsa")]
pub mod revocation;
#[cfg(feature = "tsa")]
pub mod tsa;

#[cfg(all(test, any(feature = "mobile", feature = "tsa")))]
#[path = "../tests/support/tls.rs"]
mod test_tls;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use desktop::fuzzing;
#[cfg(feature = "desktop")]
pub use desktop::{
    load_tls, validate_origin, Decision, PendingRequest, ProtocolError, Server, ServerConfig,
    ServerControl, TransportError,
};
#[cfg(any(feature = "mobile", feature = "tsa"))]
pub use proxy::{ProxyConfig, ProxyError};
