//! Browser transports and re-exports of the SSRF-hardened RFC 3161 / OCSP / CRL client.
//!
//! - `desktop` feature: loopback TLS WebSocket server (`127.0.0.1`) with
//!   explicit origin allowlisting, session verification, and request deadlines.
//! - `mobile` feature: HTTPS retrieval and delivery against user-approved
//!   intermediate storage/retrieval servlets.
//! - `tsa` feature: re-exports `firmica_net::NetClient`, `NetClientBuilder`, `NetClientError`,
//!   `RevocationCache`, `firmica_net::tsa`, `firmica_net::revocation`, `firmica_net::tsl`, and
//!   `firmica_net::proxy` for explicit-consent RFC 3161 timestamping, OCSP/CRL fetches, and
//!   EU LOTL/TSL synchronization.
//!
//! # Example
//! ```
//! # #[cfg(feature = "desktop")]
//! # {
//! use firmica_transport::validate_origin;
//!
//! assert!(validate_origin("https://sede.example.gob.es").is_ok());
//! assert!(validate_origin("javascript:alert(1)").is_err());
//! # }
//! ```

#[cfg(feature = "desktop")]
mod desktop;
#[cfg(feature = "mobile")]
pub mod mobile;

#[cfg(all(test, feature = "mobile"))]
#[path = "../tests/support/tls.rs"]
mod test_tls;

#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub use desktop::fuzzing;
#[cfg(feature = "desktop")]
pub use desktop::{
    load_tls, load_tls_pem, validate_origin, Decision, PendingRequest, ProtocolError, Server,
    ServerConfig, ServerControl, TransportError,
};
#[cfg(any(feature = "mobile", feature = "tsa"))]
pub use firmica_net::{proxy, ProxyConfig, ProxyError};
#[cfg(feature = "tsa")]
pub use firmica_net::{
    revocation, tsa, tsl, NetClient, NetClientBuilder, NetClientError, RevocationCache,
};
