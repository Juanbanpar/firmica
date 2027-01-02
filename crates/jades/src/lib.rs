//! ETSI TS 119 182-1 / TS 119 182-3 JAdES-B-B, JAdES-B-T, JAdES-B-LT, JAdES-B-LTA,
//! detached (`sigD` `ObjectIdByURI`, `ObjectIdByURIHash`, `HttpHeaders`, RFC 7515 Appendix F),
//! counter-signatures (`cSig`), embedded Evidence Records (`ers`), and extended `-C`/`-X`
//! signing and offline verification.
//!
//! Offline verification checks JWS structure, strict Base64URL encoding,
//! certificate thumbprint binding (`x5t#S256`, `x5t#o`, `x5t`, `sigX5ts`, `kid`),
//! public-key signature integrity, recursive `cSig` counter-signatures, and any
//! embedded `sigTst` / `adoTst` / `arcTst` RFC 3161 tokens. It does not establish
//! certificate-chain trust, revocation, or legal qualification.
//!
//! # Example
//! ```
//! use firmica_jades::{verify, VerificationError};
//!
//! assert_eq!(verify(b"not a jws"), Err(VerificationError::Unsupported));
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod encoding;
mod error;
pub mod ers;
mod header;
pub mod jcs;
pub mod legacy;
mod ltv;
pub mod qwac;
mod verification;

pub use encoding::{
    add_signature_timestamp, add_signature_timestamp_for_signature,
    all_data_objects_timestamp_input, cosign_detached_general_json, cosign_general_json,
    countersign_json, countersign_signature_at, sign_attached_unencoded_json, sign_compact,
    sign_compact_bytes, sign_detached_http_headers_json, sign_detached_rfc7515,
    sign_detached_rfc7515_with_timestamp, sign_detached_uri, sign_detached_uri_hash_json,
    sign_detached_uri_hash_with_options, sign_general_json, sign_general_json_with_timestamp,
    sign_json, sign_json_bytes, sign_json_with_timestamp, sign_with_extended_options,
    JadesDetachedInput,
};
pub use error::{JadesError, VerificationError};
pub use header::{
    JadesDetachedDocument, JadesExtendedOptions, JadesHttpHeader, JadesOptions,
    JadesSerializationKind, JadesSignerAttributes, SIG_D_HTTP_HEADERS, SIG_D_OBJECT_ID_BY_URI,
    SIG_D_OBJECT_ID_BY_URI_HASH,
};
pub use ltv::{
    add_any_validation_data, add_archive_timestamp, add_archive_timestamp_detached,
    add_archive_timestamp_for_signature, add_signature_policy_store, add_timestamp_validation_data,
    add_validation_data, add_validation_data_for_signature, archive_timestamp_input,
    archive_timestamp_input_detached, archive_timestamp_input_for_signature,
    extract_validation_data, extract_validation_data_detached, inspect_ltv, inspect_ltv_detached,
    JadesLtvSummary, JadesPolicyStoreInput, JadesValidationData,
};

/// Consistent format-crate alias for [`JadesValidationData`].
pub type ValidationData = JadesValidationData;
pub use qwac::{
    sign_tls_certificate_binding, verify_tls_certificate_binding, TlsCertificateBinding,
    MAX_BOUND_TLS_CERTS, MAX_TLS_BINDING_BYTES, QWAC2_TLS_BINDING_CTY,
};
pub use verification::{
    extract_signature_details, verify, verify_detached_http_headers, verify_detached_payload,
    verify_detached_uri, verify_detached_uri_hash, verify_with_certificates, JadesSignatureDetails,
};

use firmica_signing::limits::MAX_CONTENT_BYTES;

/// Maximum JAdES document size accepted for signing output and offline verification.
pub const MAX_SIGNATURE_BYTES: usize = MAX_CONTENT_BYTES * 2 + 5 * 1024 * 1024;
