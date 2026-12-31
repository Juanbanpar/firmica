//! Local desktop signing, provider configuration, and browser trust setup.

#[cfg(target_os = "macos")]
pub(crate) use firmica_local_tls::private_fs;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use firmica_local_tls::{browser_trust, local_tls, nss_config};
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod cert_import;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod cli;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod cli_eidas2;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod csc_config;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod csc_session;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod handler_status;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod ltv;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod module_config;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod signing;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod signing_config;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod tsa_config;
