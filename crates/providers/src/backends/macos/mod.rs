//! Read-only macOS Keychain identity discovery and signing through Security.framework.
//!
//! Discovery and review use certificates and persistent item references. The private
//! key is opened by Security.framework only during the authorized signing operation,
//! which may display native authentication UI. Handles are released on that thread.

mod key;
#[allow(unsafe_code)]
mod native;
mod provider;

pub use provider::KeychainProvider;
