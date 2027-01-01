//! ETSI TS 119 152-1 **CB-AdES** (CBOR/COSE Advanced Electronic Signatures)
//! B-B, B-T, B-LT, and B-LTA signing, LTV upgrading, counter-signing, and offline
//! verification built on RFC 9052 (`COSE_Sign1` / `COSE_Sign`), RFC 9360 (`x5chain`/`x5t`),
//! and RFC 9964 (post-quantum ML-DSA in COSE).
//!
//! Offline verification checks CBOR framing, `Sig_structure` integrity, `x5chain`/`x5t`
//! certificate binding, public-key signatures (RSA-PKCS1, RSA-PSS, ECDSA, EdDSA, ML-DSA),
//! recursive `cSig` counter-signatures, and embedded RFC 3161 `sigTst`/`arcTst` tokens.
//! It does not establish certificate-chain trust, revocation, or legal qualification.
//!
//! # Example
//! ```
//! use firmica_cbades::{verify, CbadesError};
//!
//! assert_eq!(verify(b"not cbor"), Err(CbadesError::InvalidCbor));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod cose;
mod encoding;
mod error;
mod verification;

pub use encoding::{
    add_archive_timestamp, add_signature_timestamp, add_validation_data, archive_timestamp_input,
    cosign_multi, countersign_sign1, sign_multi, sign_sign1, sign_sign1_with_timestamp,
    CbadesOptions, CbadesValidationData,
};

/// Consistent format-crate alias for [`CbadesValidationData`].
pub type ValidationData = CbadesValidationData;
pub use error::CbadesError;
pub use verification::{
    extract_signature_details, extract_validation_data, inspect_ltv, verify, verify_detached,
    CbadesLtvSummary, CbadesSignatureDetails,
};

use firmica_signing::limits::MAX_CONTENT_BYTES;

/// Maximum CB-AdES CBOR signature byte length accepted for signing output and verification.
pub const MAX_SIGNATURE_BYTES: usize = MAX_CONTENT_BYTES + 5 * 1024 * 1024;
