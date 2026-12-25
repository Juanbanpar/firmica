//! Local desktop signing, provider configuration, and browser trust setup.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod browser_trust;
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
pub mod local_tls;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod ltv;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod module_config;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod nss_config;
#[cfg(target_os = "macos")]
mod private_fs;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod signing;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod signing_config;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub mod tsa_config;
