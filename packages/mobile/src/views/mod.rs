mod home;
#[cfg(target_os = "android")]
pub(crate) mod signing;
#[cfg(target_os = "ios")]
#[path = "ios_signing.rs"]
pub(crate) mod signing;
pub use home::Home;
#[cfg(any(target_os = "android", target_os = "ios"))]
mod nfc_dnie;
#[cfg(any(target_os = "android", target_os = "ios"))]
mod signing_review;

#[cfg(any(target_os = "android", target_os = "ios"))]
mod browser_signing;
