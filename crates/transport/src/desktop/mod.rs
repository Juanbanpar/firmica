//! Bounded local WSS service. The application supplies the authorized results.

mod connection;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod server;
mod session;
mod tls;
mod types;
mod wire;

pub use server::{Server, ServerControl};
pub use tls::{load_tls, load_tls_pem, validate_origin};
pub use tokio_rustls::rustls::ServerConfig;
pub use types::{Decision, PendingRequest, TransportError};
pub use wire::ProtocolError;
