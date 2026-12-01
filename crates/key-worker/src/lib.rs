//! Resource-controlled PKCS#12 and PKCS#11 signing in a separate native process.
//!
//! Linux workers set a 256 MiB address-space limit, a cumulative five-second CPU
//! limit and non-dumpable status before reading credentials. Parent pipe I/O uses
//! nonblocking descriptors with operation-specific absolute deadlines. These are
//! resource controls, not a filesystem/network sandbox or a trust decision.
//! Windows starts workers suspended, assigns a kill-on-close job with 256 MiB
//! committed-memory, five-second user CPU and one-process limits, then resumes.
//! Owned pipe I/O threads have the same operation deadlines; failure terminates
//! and reaps the worker before releasing IPC buffers. Cleanup has a separate
//! ten-second deadline. Windows requests WER no-heap/no-UI reporting; privileged
//! dumps and machine LocalDumps policies are outside this guarantee.
//! macOS installs CPU/core limits and denies debugger attachment before reading
//! credentials. A parent watchdog samples physical footprint every 50 ms and kills
//! workers above 256 MiB, including while idle. This threshold permits brief
//! overshoot; it is not a hard allocation cap. Native crash reports and privileged
//! inspection remain outside this guarantee.
//! The worker runs on Linux, macOS and Windows.
//!
//! The worker keeps the unlocked private key until explicit close or abandonment.
//! Only public identity metadata and verified signatures return over anonymous
//! pipes. Passwords/containers are never command arguments or temporary files.
//! Rust-owned IPC buffers are cleared on drop; native OpenSSL copies, swap and
//! privileged process inspection remain subject to the host's protections.
//!
//! Operations block. Call outside the UI loop. Obtain consent and apply certificate
//! policy separately, then **close successfully before publishing any signature**.

#![cfg(any(target_os = "linux", target_os = "macos", windows))]
#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(all(test, any(target_os = "linux", windows)))]
#[path = "../tests/support/mod.rs"]
mod test_support;

mod backends;
mod client;
mod deadline;
mod error;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod keystore;
mod limits;
mod process;
mod server;
mod wire;

pub use backends::{
    pkcs11::fingerprint_pkcs11_module,
    pkcs8::{Pkcs8Certificates, MAX_PKCS8_CHAIN_BYTES, MAX_PKCS8_KEY_BYTES, MAX_PKCS8_LEAF_BYTES},
};
pub use client::nss::{discover_nss, NssCertificate};
pub use client::{
    pkcs11::{discover_pkcs11, Pkcs11Certificate, Pkcs11Pins, Pkcs11Token},
    WorkerKey,
};
pub use error::{ImportError, WorkerError};
use firmica_signing::limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES};
pub use keystore::{
    JavaFormat, KeyStore, KeyStoreEntry, KeyStoreFormat, MAX_JAVA_STORE_BYTES, MAX_PKCS12_BYTES,
};
#[cfg(target_os = "linux")]
pub use limits::MAX_ADDRESS_SPACE_BYTES;
#[cfg(windows)]
use limits::MAX_COMMITTED_MEMORY_BYTES;
#[cfg(target_os = "macos")]
use limits::MAX_PHYSICAL_FOOTPRINT_BYTES;
use limits::TOKEN_INTERACTION_TIMEOUT;
pub use limits::{MAX_CPU_SECONDS, MAX_PASSWORD_BYTES, MAX_SIGNING_INPUT_BYTES, OPERATION_TIMEOUT};

/// Run the worker's stdio protocol; only call from a dedicated child-process entry point.
///
/// Linux installs resource controls and non-dumpable status. Windows verifies
/// its parent-installed job limits and requests WER no-heap/no-UI reporting.
/// macOS installs CPU/core limits and denies debugger attachment.
/// All complete before reading credentials. Do not call from the application process or UI.
///
/// # Errors
/// Fails if native controls cannot be installed or input is malformed or oversized.
/// EOF destroys any imported key. No diagnostics are
/// written to stdout/stderr. The binary exits nonzero on protocol/system failures.
pub fn serve() -> Result<(), WorkerError> {
    server::serve()
}
