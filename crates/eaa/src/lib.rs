//! Pure-Rust eIDAS 2.0 Electronic Attestation of Attributes (EAA / QEAA / PuB-EAA) and
//! Person Identification Data (PID) cryptographic formats:
//!
//! - [`sd_jwt`]: **RFC 9901 SD-JWT** & `dc+sd-jwt` (SD-JWT VC) verification, selective disclosure
//!   reconstruction, Holder Key Binding JWT (`kb+jwt`), and opt-in issuance/presentation.
//! - [`mdoc`]: **ISO/IEC 18013-5 mdoc / mDL** `IssuerSigned` (`MobileSecurityObject` `COSE_Sign1`
//!   + `IssuerSignedItem` Tag-24 digest verification), `DeviceSigned` verification, and opt-in issuance.
//! - [`status_list`]: **IETF Token Status List** (`draft-ietf-oauth-status-list`) JWT
//!   (`statuslist+jwt`) and CWT (`application/statuslist+cwt`) zlib-compressed bitstring
//!   revocation/suspension lists with bounded decompression (zip-bomb protection) and opt-in creation.
//!
//! Strictly sans-IO and offline: performs no network or filesystem access. Pair with
//! `firmica-validation::eaa` for LoTE/TSL qualification (`EU_QEAA`, `EU_PUBEAA`, `PID`) and
//! `firmica-net::status_list` for opt-in SSRF-hardened status list retrieval.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod error;
pub mod mdoc;
pub mod sd_jwt;
pub mod status_list;

pub use error::EaaError;
pub use mdoc::{
    issue_mdoc, issue_mdoc_device_response, issue_mdoc_issuer_signed, verify_mdoc, MdocAttribute,
    MdocIssueOptions, MdocValidityInfo, VerifiedMdoc,
};
pub use sd_jwt::{
    issue_sd_jwt, present_sd_jwt, verify_sd_jwt, SdJwtDisclosure, SdJwtIssueOptions,
    SdJwtStatusReference, VerifiedKeyBinding, VerifiedSdJwt,
};
pub use status_list::{
    create_cwt_status_list, create_jwt_status_list, verify_status_list, TokenStatusList,
    TokenStatusListFormat, TokenStatusValue, MAX_STATUS_LIST_DECOMPRESSED_BYTES,
};

/// Maximum accepted EAA / PID credential or status-list input size (8 MiB).
pub const MAX_EAA_INPUT_BYTES: usize = 8 * 1024 * 1024;
