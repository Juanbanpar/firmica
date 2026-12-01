//! Read-only Windows certificate stores and CAPI/CNG document-signing keys.
//!
//! Candidate discovery reads public certificates and persisted key-provider
//! metadata. Native authentication and key acquisition occur during the authorized
//! signing operation. Auxiliary stores are exposed for certificate inspection.

#[allow(unsafe_code)]
mod key;
mod provider;
mod signer;
#[allow(unsafe_code)]
mod store;

pub use provider::{SystemStore, WindowsProvider};
