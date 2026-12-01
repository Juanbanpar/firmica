#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

#[cfg(target_os = "linux")]
pub(crate) use linux::install_controls;
#[cfg(target_os = "macos")]
pub(crate) use macos::install_controls;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub(crate) use unix::Process;
#[cfg(windows)]
pub(crate) use windows::{install_controls, Process};
