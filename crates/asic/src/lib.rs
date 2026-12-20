//! ETSI EN 319 162-1 ASiC-S (`.asics`) and ASiC-E (`.asice`) signature container
//! encoding and offline cryptographic verification.
//!
//! Supports:
//! - **ASiC-S (Simple)**: uncompressed `mimetype` (`application/vnd.etsi.asic-s+zip`)
//!   as the first ZIP entry, one root payload file, and either `META-INF/signature.p7s`
//!   (detached CAdES) or `META-INF/signatures.xml` (`<asic:XAdESSignatures>`).
//! - **ASiC-E (Extended)**: uncompressed `mimetype` (`application/vnd.etsi.asic-e+zip`)
//!   as the first ZIP entry, multiple payload files, and either
//!   `META-INF/ASiCManifest001.xml` + `META-INF/signature001.p7s` (CAdES) or
//!   `META-INF/signatures001.xml` (`<asic:XAdESSignatures>`).
//!
//! Enforces strict ZIP container bounds (no symlinks, no path traversal, bounded entry
//! count and streaming decompressed byte total) and performs offline cryptographic
//! integrity checks without certificate-chain, revocation, or legal-qualification claims.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod encoding;
mod error;
pub mod ers;
mod ltv;
mod manifest;
mod verification;
mod xades_container;
mod zip_io;

pub use encoding::{
    sign_asic_e, sign_asic_s, AsicKind, AsicPayload, AsicSignatureKind, AsicSigningOptions,
};
pub use error::AsicError;
pub use ltv::{
    add_archive_timestamp, add_signature_timestamp, add_validation_data, extract_validation_data,
    inspect_ltv, signature_timestamp_input, AsicLtvSummary, AsicValidationData,
};
pub use verification::{verify, AsicSignatureCheck, AsicVerification};

/// ETSI EN 319 162-1 ASiC-S MIME type (`application/vnd.etsi.asic-s+zip`).
pub const ASIC_S_MIMETYPE: &str = "application/vnd.etsi.asic-s+zip";
/// ETSI EN 319 162-1 ASiC-E MIME type (`application/vnd.etsi.asic-e+zip`).
pub const ASIC_E_MIMETYPE: &str = "application/vnd.etsi.asic-e+zip";
/// ETSI TS 102 918 / EN 319 162-1 ASiC XML namespace.
pub const ASIC_NS: &str = "http://uri.etsi.org/02918/v1.2.1#";

/// Maximum accepted ASiC ZIP archive size (32 MiB).
pub const MAX_CONTAINER_BYTES: usize = 32 * 1024 * 1024;
/// Maximum number of entries in an ASiC ZIP archive.
pub const MAX_ENTRIES: usize = 64;
/// Maximum total decompressed byte budget across all entries (32 MiB).
pub const MAX_DECOMPRESSED_TOTAL_BYTES: usize = 32 * 1024 * 1024;
/// Maximum UTF-8 byte length for a single ZIP entry name.
pub const MAX_ENTRY_NAME_BYTES: usize = 256;
