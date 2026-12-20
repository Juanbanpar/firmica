//! ETSI TS 119 182-1 JAdES-B-B and JAdES-B-T signing and offline verification.
//!
//! Encodes and verifies RFC 7515 JWS Compact Serialization and JWS JSON
//! Serialization (Flattened and General) carrying mandatory JAdES protected
//! header claims (`alg`, `x5t#S256`, `x5c`, `iat`, `crit`), optional `sigPId`,
//! `sigPl`, and `cty`, and optional `etsiU` `sigTst` RFC 3161 signature
//! timestamps (JAdES-B-T). Offline verification also accepts historical `sigT`
//! headers from pre-2025-07-15 JAdES signatures.
//!
//! Offline verification checks JWS structure, strict Base64URL encoding,
//! certificate thumbprint binding, public-key signature integrity, and any
//! embedded `sigTst` RFC 3161 token over the Base64URL JWS signature bytes.
//! It does not establish certificate-chain trust, revocation, or legal
//! qualification.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod encoding;
mod error;
mod header;
mod verification;

pub use encoding::{add_signature_timestamp, sign_compact, sign_json, sign_json_with_timestamp};
pub use error::{JadesError, VerificationError};
pub use header::JadesOptions;
pub use verification::verify;

use firmica_signing::limits::MAX_CONTENT_BYTES;

/// Maximum JAdES document size accepted for signing output and offline verification.
pub const MAX_SIGNATURE_BYTES: usize = MAX_CONTENT_BYTES * 2 + 5 * 1024 * 1024;
