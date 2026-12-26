//! Native provider adapters, persisted preferences, and pure-Rust verification helpers
//! for the Firmica mobile application.

#[cfg(feature = "mobile")]
pub mod config;
#[cfg(target_os = "ios")]
pub mod ios;
pub mod nfc_dnie;
#[cfg(any(target_os = "android", target_os = "ios", test))]
pub mod verify;
