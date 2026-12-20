//! ETSI TS 119 182-1 JAdES-B-B, JAdES-B-T, JAdES-B-LT, and JAdES-B-LTA signing
//! and offline verification.
//!
//! Encodes and verifies RFC 7515 JWS Compact Serialization and JWS JSON
//! Serialization (Flattened and General) carrying mandatory JAdES protected
//! header claims (`alg`, `x5t#S256`, `x5c`, `iat`, `crit`), optional `sigPId`,
//! `sigPl`, and `cty`, and Base64URL-encoded `etsiU` unsigned properties
//! (`sigTst`, `xVals`, `rVals`, and `arcTst`). Offline verification also accepts
//! historical `sigT` headers from pre-2025-07-15 JAdES signatures.
//!
//! Offline verification checks JWS structure, strict Base64URL encoding,
//! certificate thumbprint binding, public-key signature integrity, and any
//! embedded `sigTst` / `arcTst` RFC 3161 tokens. It does not establish
//! certificate-chain trust, revocation, or legal qualification.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod encoding;
mod error;
mod header;
mod ltv;
mod verification;

pub use encoding::{
    add_signature_timestamp, cosign_general_json, sign_compact, sign_detached_http_headers_json,
    sign_detached_uri_hash_json, sign_general_json, sign_general_json_with_timestamp, sign_json,
    sign_json_with_timestamp,
};
pub use error::{JadesError, VerificationError};
pub use header::{
    JadesDetachedDocument, JadesHttpHeader, JadesOptions, SIG_D_HTTP_HEADERS,
    SIG_D_OBJECT_ID_BY_URI_HASH,
};
pub use ltv::{
    add_archive_timestamp, add_validation_data, archive_timestamp_input, extract_validation_data,
    inspect_ltv, JadesLtvSummary, JadesValidationData,
};
pub use verification::{verify, verify_detached_http_headers, verify_detached_uri_hash};

use firmica_signing::limits::MAX_CONTENT_BYTES;

/// Maximum JAdES document size accepted for signing output and offline verification.
pub const MAX_SIGNATURE_BYTES: usize = MAX_CONTENT_BYTES * 2 + 5 * 1024 * 1024;
