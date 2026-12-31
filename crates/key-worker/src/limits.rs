use std::time::Duration;

/// Maximum encoded PKCS#12 size (8 MiB).
pub const MAX_PKCS12_BYTES: usize = 8 * 1024 * 1024;
/// Maximum UTF-8 password length accepted before launching a worker.
pub const MAX_PASSWORD_BYTES: usize = 4096;
/// Maximum signing operations permitted inside one opened worker session.
pub const MAX_SESSION_SIGNS: usize = 64;
/// Maximum message length sent through [`firmica_signing::SigningKey::sign`] (1 MiB).
/// Larger messages can use the fixed-size SHA-256 digest input.
pub const MAX_SIGNING_INPUT_BYTES: usize = 1024 * 1024;
/// Hard Linux address-space limit for each worker (256 MiB).
#[cfg(target_os = "linux")]
pub const MAX_ADDRESS_SPACE_BYTES: u64 = 256 * 1024 * 1024;
/// Windows per-worker committed-memory limit (256 MiB), not virtual address space.
#[cfg(windows)]
pub const MAX_COMMITTED_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
/// macOS supervised physical-footprint threshold (256 MiB); brief overshoot is possible.
#[cfg(target_os = "macos")]
pub const MAX_PHYSICAL_FOOTPRINT_BYTES: u64 = 256 * 1024 * 1024;
/// Hard cumulative CPU-time limit, not per operation (Windows: user-mode time only).
pub const MAX_CPU_SECONDS: u64 = 5;
/// Deadline for starting the worker, non-interactive work and checked close.
pub const OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum wait for a combined PKCS#11 authentication or signing call.
#[cfg(any(feature = "pkcs11", feature = "dnie"))]
pub(crate) const TOKEN_INTERACTION_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const TERMINATION_TIMEOUT: Duration = Duration::from_secs(10);
