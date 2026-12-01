//! Firmica browser transports. Enable `desktop` for local WebSocket sessions
//! or `mobile` for intermediate-server HTTPS exchanges.

#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "mobile")]
pub mod mobile;

#[cfg(all(test, any(feature = "desktop", feature = "mobile")))]
#[path = "../tests/support/tls.rs"]
mod test_tls;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use desktop::fuzzing;
#[cfg(feature = "desktop")]
pub use desktop::{
    load_tls, validate_origin, Decision, PendingRequest, ProtocolError, Server, ServerConfig,
    TransportError,
};
