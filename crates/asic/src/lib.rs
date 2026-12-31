//! ETSI EN 319 162-1 ASiC-S (`.asics`) and ASiC-E (`.asice`) signature, timestamp,
//! and Evidence Record container encoding and offline cryptographic verification.
//!
//! Supports:
//! - **ASiC-S (Simple)**: uncompressed `mimetype` (`application/vnd.etsi.asic-s+zip`)
//!   as the first ZIP entry (or ZIP comment / `META-INF/` fallback on verify), one root
//!   payload file, and `META-INF/signature.p7s` (CAdES), `META-INF/signatures.xml`
//!   (`<asic:XAdESSignatures>`), `META-INF/timestamp.tst`, or `META-INF/evidencerecord.{ers,xml}`.
//! - **ASiC-E (Extended)**: uncompressed `mimetype` (`application/vnd.etsi.asic-e+zip`),
//!   multiple payload files, CAdES manifests + signatures, XAdES `<asic:XAdESSignatures>`,
//!   standalone timestamp/archive-timestamp manifests, co-signing, counter-signing,
//!   per-entry LTV upgrades, and embedded ASN.1 / XML Evidence Records with in-place renewal.
//!
//! # Example
//! ```
//! use firmica_asic::{verify, AsicError};
//!
//! assert_eq!(verify(b"not a zip container"), Err(AsicError::InvalidContainer));
//! ```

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
    cosign_asic_e, cosign_asic_s, countersign_asic, create_asic_e_archive_timestamp,
    create_asic_e_timestamp, create_asic_s_timestamp, sign_asic_e, sign_asic_s, AsicKind,
    AsicPayload, AsicSignatureKind, AsicSigningOptions,
};
pub use error::AsicError;
pub use ltv::{
    add_archive_timestamp, add_archive_timestamp_for_entry, add_signature_timestamp,
    add_signature_timestamp_for_entry, add_validation_data, add_validation_data_for_entry,
    extract_validation_data, inspect_ltv, signature_timestamp_input,
    signature_timestamp_input_for_entry, AsicLtvSummary, AsicValidationData,
};

/// Consistent format-crate alias for [`AsicValidationData`].
pub type ValidationData = AsicValidationData;
pub use verification::{verify, AsicSignatureCheck, AsicTimestampCheck, AsicVerification};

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
