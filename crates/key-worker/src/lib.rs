//! Resource-controlled signing in a separate native process.
//!
//! Supports PKCS#12, Java keystores (JKS, CaseExactJKS, JCEKS), encrypted
//! PKCS#8, Mozilla NSS software databases, and PKCS#11 modules on Linux, macOS,
//! and Windows.
//!
//! The worker holds unlocked private keys until explicit close or abandonment.
//! Only public identity metadata and verified signatures cross the anonymous
//! stdio pipes; passwords and containers are never passed as arguments or
//! temporary files. Rust-owned IPC buffers are cleared on drop, though native
//! library copies, swap, and privileged process inspection remain subject to
//! host protections.
//!
//! ## Platform resource controls
//!
//! These are resource controls, not a filesystem/network sandbox or a trust
//! decision:
//!
//! - **Linux**: 256 MiB address-space limit, 5 s cumulative CPU limit, and
//!   non-dumpable status installed before reading credentials; nonblocking pipe
//!   I/O with per-operation deadlines.
//! - **Windows**: started suspended and assigned to a kill-on-close job object
//!   (256 MiB committed memory, 5 s user CPU, 1 process) with WER no-heap/no-UI
//!   reporting; owned pipe threads enforce deadlines and reap the worker on
//!   failure (10 s cleanup deadline). Privileged dumps and machine `LocalDumps`
//!   policies remain outside this guarantee.
//! - **macOS**: CPU/core limits and `PT_DENY_ATTACH` installed before reading
//!   credentials; parent watchdog samples physical footprint every 50 ms and
//!   kills workers above 256 MiB (permits brief overshoot). Native crash
//!   reports and privileged inspection remain outside this guarantee.
//!
//! Operations block; run them off the main thread. Obtain consent and apply
//! certificate policy separately, and **confirm [`WorkerKey::close`] succeeds
//! before publishing any signature**.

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
    pcsc_dnie::{
        discover_pcsc_dnie, PcscCardProtocol, PcscDiscoveredCard, PcscDiscoveredCertificate,
        PcscDiscoveryResult, PcscDnieCredentials, PcscPacePrompt,
    },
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

/// Run the worker's stdio protocol from a dedicated child-process entry point.
///
/// Installs platform resource and dumpability controls before reading any
/// credentials. Writes no diagnostics to stdout or stderr; EOF destroys any
/// imported key.
///
/// # Errors
/// Fails if native controls cannot be installed or input is malformed or
/// oversized. The binary exits nonzero on protocol or system failures.
pub fn serve() -> Result<(), WorkerError> {
    server::serve()
}
