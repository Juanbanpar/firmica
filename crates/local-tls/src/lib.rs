//! Per-user `NameConstraints`-locked loopback HTTPS identity provisioning,
//! Firefox/NSS SQL profile discovery, and cross-platform per-user browser/OS
//! trust-store management.
//!
//! # Security Model
//!
//! - The per-user issuing CA embeds a **critical** `NameConstraints` extension
//!   permitting only `DNS:localhost` and `IP:127.0.0.1/255.255.255.255`.
//! - The issuing CA private key is discarded immediately after signing the
//!   loopback server certificate; only the server key is persisted with private
//!   user permissions (`0600` / protected user DACL, rejecting symlinks and
//!   macOS extended ACLs).
//! - Trust-store installation ([`browser_trust`]) operates strictly on per-user
//!   stores (no root or Administrator privileges) and verifies the critical
//!   loopback `NameConstraints` before installing any CA certificate.
//!
//! # Example
//! ```
//! use firmica_local_tls::browser_trust::TrustReport;
//!
//! let report = TrustReport::default();
//! assert!(!report.all_trusted());
//! assert!(!report.any_trusted());
//! ```

#![cfg(any(target_os = "linux", target_os = "macos", windows))]

/// Per-user browser and OS trust-store inspection, installation, and removal.
pub mod browser_trust;
/// Loopback TLS identity generation, renewal, private storage, and origin allowlists.
pub mod local_tls;
/// Firefox / Gecko NSS SQL profile discovery and active-profile selection.
pub mod nss_config;
/// macOS extended-ACL rejection helper for private files and directories.
#[cfg(target_os = "macos")]
pub mod private_fs;

pub use local_tls::{validate_origin, AppIdentity};
