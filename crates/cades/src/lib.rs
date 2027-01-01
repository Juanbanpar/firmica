//! CAdES (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A v2`),
//! RFC 3161 timestamps, and RFC 4998 ASN.1 Evidence Records encoding and offline verification.
//!
//! Produces and verifies DER `SignedData` (normalizing bounded BER inputs on decode) with
//! RSA PKCS#1 v1.5 / RSASSA-PSS (SHA-2 & SHA-3), ECDSA (NIST, Brainpool, PLAIN-ECDSA),
//! Ed25519, Ed448 (RFC 8419 `SHAKE256`), and strictly opt-in legacy algorithms, together
//! with `content-type`, `message-digest`, `signing-time`, `SigningCertificateV2`, extended
//! signed/unsigned attributes, attached/detached co-signing and recursive countersigning,
//! RFC 5652 §10.2.1 OCSP/CRL embedding, and `ATSHashIndexV3` archive timestamps following
//! [CMS (RFC 5652)](https://www.rfc-editor.org/rfc/rfc5652),
//! [ESSCertIDv2 (RFC 5035)](https://www.rfc-editor.org/rfc/rfc5035), and
//! [ETSI EN 319 122-1](https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf).
//!
//! Scope limits: does not perform certificate trust/revocation checks or network access
//! (callers pair with `firmica-validation` / `firmica-net`). Signing time is an
//! unauthenticated caller claim until corroborated by a trusted timestamp or Evidence Record.
//!
//! Signing providers may block; run encoding off the main thread and confirm
//! provider cleanup succeeds before publishing output.
//!
//! # Example
//! ```
//! use firmica_cades::verify;
//!
//! assert!(verify(b"not a cms signature", None).is_err());
//! ```
//!
//! # Signing Example
//! ```no_run
//! use firmica_cades::{sign, CadesSigningOptions, ContentMode};
//! use firmica_signing::{SignatureAlgorithm, SigningKey};
//! use std::time::SystemTime;
//!
//! fn encode(key: &mut dyn SigningKey, document: &[u8]) -> Result<Vec<u8>, firmica_cades::CadesError> {
//!     // The caller has already selected an identity and authorized this operation.
//!     sign(key, document, CadesSigningOptions {
//!         algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
//!         mode: ContentMode::Detached,
//!         signing_time: SystemTime::now(),
//!         policy: None,
//!         claimed_roles: Vec::new(),
//!     })
//! }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod attributes;
mod ber;
mod encoding;
mod error;
pub mod ers;
pub mod legacy;
mod ltv;
mod rfc5652;
mod timestamp;
mod verification;

use der::asn1::ObjectIdentifier;

pub use encoding::{
    cosign, cosign_detached, cosign_detached_digest, cosign_detached_reader,
    cosign_detached_with_signature_value, cosign_with_ext, cosign_with_signature_value,
    countersign, countersign_signer, countersign_with_ext, countersign_with_signature_values,
    countersign_with_target, preflight_cosign, preflight_countersign, sign, sign_detached_digest,
    sign_detached_reader, sign_pdf_digest, sign_pdf_digest_extended, sign_pdf_digest_with_options,
    sign_with_extended_options, sign_with_location, CadesExtendedOptions, SigningOptions,
};
pub use error::CadesError;
pub use firmica_signing::format::{
    CadesContentHints, CommitmentType, ContentMode, CountersignTarget, SignaturePolicy,
    SignatureProductionPlace, SignerIdentifierMode, SpDocSpecification, SpUserNotice,
};
pub use firmica_signing::limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES};
pub use ltv::{
    add_archive_timestamp_v3, add_archive_timestamp_v3_for_signer, add_signature_policy_store,
    add_validation_data, build_archive_timestamp_v3_input,
    build_archive_timestamp_v3_input_for_signer, extract_all_timestamps,
    extract_embedded_certificates, extract_validation_data, extract_validation_data_per_signer,
    inspect_ltv, CadesLtvSummary, CadesPolicyStoreInput, CadesSignerTimestamps,
    CadesValidationData,
};

/// Consistent format-crate alias for [`SigningOptions`].
pub type CadesSigningOptions = SigningOptions;
/// Consistent format-crate alias for [`CadesValidationData`].
pub type ValidationData = CadesValidationData;
pub use timestamp::{
    add_timestamp_token, add_timestamp_token_for_signature, build_content_timestamp_request,
    build_timestamp_request, build_timestamp_request_digest, build_timestamp_request_slices,
    extract_verified_timestamp_token, extract_verified_timestamp_token_digest,
    extract_verified_timestamp_token_slices, latest_signature_value, verify_pdf_timestamp_slices,
    verify_standalone_timestamp_token, verify_timestamp_token, verify_timestamp_token_digest,
    MAX_TIMESTAMP_TOKEN_BYTES,
};
pub use verification::{
    extract_signature_details, verify, verify_detached_reader, verify_pdf_digest,
    verify_pdf_pkcs7_sha1, verify_pdf_slices, verify_pdf_x509_rsa_sha1, CadesSignatureDetails,
    Verification, VerificationError,
};

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.4");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2");
const SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.3");
const SHA3_224: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.7");
const SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.8");
const SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.9");
const SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.10");
const SHAKE256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.12");
const SHAKE256_LEN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.18");
const RIPEMD160: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.36.3.2.1");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
const COUNTERSIGNATURE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.6");
const ID_CT_TST_INFO: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.1.4");
const ID_AA_ETS_CONTENT_HINTS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.4");
const ID_AA_ETS_CONTENT_IDENTIFIER: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.7");
const SIGNING_CERTIFICATE_V1: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.12");
const ID_AA_SIGNATURE_TIMESTAMP_TOKEN: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.14");
const SIG_POLICY_ID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.15");
const ID_AA_ETS_COMMITMENT_TYPE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.16");
const SIGNER_LOCATION: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.17");
const SIGNER_ATTR: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.18");
const ID_AA_ETS_CONTENT_TIMESTAMP: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.20");
const ID_AA_ETS_CERTIFICATE_REFS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.21");
const ID_AA_ETS_REVOCATION_REFS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.22");
const ID_AA_ETS_CERT_VALUES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.23");
const ID_AA_ETS_REVOCATION_VALUES: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.24");
const ID_AA_ETS_ESC_TIMESTAMP: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.25");
const ID_AA_ETS_CERT_CRL_TIMESTAMP: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.26");
const ID_AA_ETS_ATTR_CERTIFICATE_REFS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.44");
const ID_AA_ETS_ATTR_REVOCATION_REFS: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.45");
const ID_AA_ETS_ARCHIVE_TIMESTAMP_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.48");
const SIGNER_ATTR_V2: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.19122.1.1");
const SPQ_ETS_DOC_SPEC: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.19122.1.2");
const ID_AA_ETS_SIG_POLICY_STORE: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.19122.1.3");
const ID_AA_ETS_MIME_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1733.2.1");
const ID_AA_ETS_ARCHIVE_TIMESTAMP_V3: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.1733.2.4");
const ID_AA_ATS_HASH_INDEX_V1: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.1733.2.5");
const ID_AA_ATS_HASH_INDEX_V2: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.19122.1.4");
const ID_AA_ATS_HASH_INDEX_V3: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.19122.1.5");
const ID_RI_OCSP_RESPONSE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.16.2");
const SPQ_ETS_URI: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.5.1");
const SPQ_ETS_UNOTICE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.5.2");
const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const ID_KP_TIMESTAMPING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.8");
const ID_AT_TITLE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.12");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.5");
const MGF1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
const RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const RSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.14");
const RSA_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.14");
const RSA_SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.15");
const RSA_SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.16");
const ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.1");
const ECDSA_SHA224: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.1");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");
const ECDSA_SHA3_256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.10");
const ECDSA_SHA3_384: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.11");
const ECDSA_SHA3_512: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.12");
// BSI TR-03111 PLAIN-ECDSA signature algorithm OIDs
const PLAIN_ECDSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.1");
const PLAIN_ECDSA_SHA224: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.2");
const PLAIN_ECDSA_SHA256: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.3");
const PLAIN_ECDSA_SHA384: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.4");
const PLAIN_ECDSA_SHA512: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.5");
const PLAIN_ECDSA_RIPEMD160: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("0.4.0.127.0.7.1.1.4.1.6");
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
const DSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.1");
const DSA_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10040.4.3");
const DSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.2");

pub(crate) fn digest_to_oid(alg: firmica_signing::DigestAlgorithm) -> ObjectIdentifier {
    use firmica_signing::DigestAlgorithm;
    match alg {
        DigestAlgorithm::Sha1 => SHA1,
        DigestAlgorithm::Sha224 => SHA224,
        DigestAlgorithm::Sha256 => SHA256,
        DigestAlgorithm::Sha384 => SHA384,
        DigestAlgorithm::Sha512 => SHA512,
        DigestAlgorithm::Sha3_224 => SHA3_224,
        DigestAlgorithm::Sha3_256 => SHA3_256,
        DigestAlgorithm::Sha3_384 => SHA3_384,
        DigestAlgorithm::Sha3_512 => SHA3_512,
        DigestAlgorithm::Shake256 => SHAKE256,
        DigestAlgorithm::Ripemd160 => RIPEMD160,
    }
}

pub(crate) fn oid_to_digest(oid: ObjectIdentifier) -> Option<firmica_signing::DigestAlgorithm> {
    use firmica_signing::DigestAlgorithm;
    if oid == SHA1 {
        Some(DigestAlgorithm::Sha1)
    } else if oid == SHA224 {
        Some(DigestAlgorithm::Sha224)
    } else if oid == SHA256 {
        Some(DigestAlgorithm::Sha256)
    } else if oid == SHA384 {
        Some(DigestAlgorithm::Sha384)
    } else if oid == SHA512 {
        Some(DigestAlgorithm::Sha512)
    } else if oid == SHA3_224 {
        Some(DigestAlgorithm::Sha3_224)
    } else if oid == SHA3_256 {
        Some(DigestAlgorithm::Sha3_256)
    } else if oid == SHA3_384 {
        Some(DigestAlgorithm::Sha3_384)
    } else if oid == SHA3_512 {
        Some(DigestAlgorithm::Sha3_512)
    } else if oid == SHAKE256 || oid == SHAKE256_LEN {
        Some(DigestAlgorithm::Shake256)
    } else if oid == RIPEMD160 {
        Some(DigestAlgorithm::Ripemd160)
    } else {
        None
    }
}
