//! Certificate provider discovery, selection, and checked signing-session cleanup.
//!
//! Backends cover worker-isolated keystores (PKCS#12, JKS, CaseExactJKS,
//! JCEKS), encrypted PKCS#8, Mozilla NSS databases, and PKCS#11 modules, plus
//! platform stores (macOS Keychain, Windows CAPI/CNG) and public certificate
//! files.
//!
//! Discovery is non-interactive; opening a key may require explicit user
//! interaction. Callers apply certificate policy and obtain consent before
//! signing, then confirm [`SigningSession::close`] succeeds before publishing
//! output. Provider operations can block.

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

#[cfg(feature = "csc")]
pub use backends::csc;
#[cfg(all(feature = "os-store", target_os = "macos"))]
pub use backends::macos;
#[cfg(feature = "dnie")]
pub use backends::pcsc_dnie;
#[cfg(feature = "pkcs11")]
pub use backends::pkcs11;
pub use backends::public_file;
#[cfg(all(feature = "os-store", windows))]
pub use backends::windows;
pub use backends::{keystore, nss, pkcs8};
pub use candidate::{
    Authentication, Availability, CertificateCandidate, IdentityReference, ProviderId,
};
pub use credentials::Credentials;
pub use error::Error;
pub use firmica_key_worker::WorkerError;
pub use provider::{Provider, ProviderKey, Selection};
pub use registry::Registry;
pub use session::SigningSession;
