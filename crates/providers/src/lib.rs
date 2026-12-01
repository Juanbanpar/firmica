//! Certificate provider discovery, selection and checked signing-session cleanup.
//!
//! Discovery is non-interactive. Opening may require explicit user interaction.
//! The caller applies certificate policy and obtains consent before signing, then
//! checks session cleanup before publishing output. Provider operations can block.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]
#![deny(unsafe_code)]
#![deny(missing_docs)]

mod backends;
mod candidate;
mod credentials;
mod error;
mod provider;
mod registry;
mod session;

#[cfg(target_os = "macos")]
pub use backends::macos;
pub use backends::public_file;
#[cfg(windows)]
pub use backends::windows;
pub use backends::{keystore, nss, pkcs11, pkcs8};
pub use candidate::{
    Authentication, Availability, CertificateCandidate, IdentityReference, ProviderId,
};
pub use credentials::Credentials;
pub use error::Error;
pub use firmica_key_worker::WorkerError;
pub use provider::{Provider, ProviderKey, Selection};
pub use registry::Registry;
pub use session::SigningSession;
