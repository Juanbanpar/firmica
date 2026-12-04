mod home;
pub use home::Home;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod nss_setup;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use nss_setup::NssSetup;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod browser_setup;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use browser_setup::BrowserSetup;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod pkcs11_setup;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod public_certificates;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod signing;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use pkcs11_setup::Pkcs11Setup;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use public_certificates::PublicCertificates;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub use signing::LocalSigning;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) use signing::{form::file_dialog, SigningDrafts};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod signing_unavailable;
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub use signing_unavailable::LocalSigning;
