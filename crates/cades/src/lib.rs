//! Single-signer CMS/CAdES encoding through opaque signing keys.
//!
//! Produces DER SignedData with SHA-256, content-type, message-digest, signing-time
//! and SigningCertificateV2 attributes. The attribute set follows the minimal
//! CAdES-B-B structure in ETSI EN 319 122-1 V1.3.1, clauses 5 and 6.3. This is an
//! encoder, not a certificate validator or a baseline conformance assessment.
//! Trust, validity, revocation, key usage and consent remain caller responsibilities.
//! Signing time is a caller's claim, not a trusted timestamp. No policy identifier,
//! revocation evidence, timestamp, co-signature or countersignature is added.
//!
//! Encoding references: [CMS](https://www.rfc-editor.org/rfc/rfc5652),
//! [ESSCertIDv2](https://www.rfc-editor.org/rfc/rfc5035), and
//! [CAdES](https://www.etsi.org/deliver/etsi_en/319100_319199/31912201/01.03.01_60/en_31912201v010301p.pdf).
//!
//! Providers may block for cryptography or token I/O. Call outside the UI loop and
//! complete the provider's required cleanup before publishing the returned bytes.
//!
//! # Example
//! ```no_run
//! use firmica_cades::{sign, ContentMode, SigningOptions};
//! use firmica_signing::{SignatureAlgorithm, SigningKey};
//! use std::time::SystemTime;
//!
//! fn encode(key: &mut dyn SigningKey, document: &[u8]) -> Result<Vec<u8>, firmica_cades::CadesError> {
//!     // The caller has already selected an identity and authorized this operation.
//!     sign(key, document, SigningOptions {
//!         algorithm: SignatureAlgorithm::RsaPkcs1v15Sha256,
//!         mode: ContentMode::Detached,
//!         signing_time: SystemTime::now(),
//!     })
//! }
//! ```

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod attributes;
mod encoding;
mod error;
mod verification;

use der::asn1::ObjectIdentifier;

pub use encoding::{sign, sign_pdf_digest, SigningOptions};
pub use error::CadesError;
pub use firmica_signing::format::ContentMode;
pub use firmica_signing::limits::{MAX_CERTIFICATES, MAX_CERTIFICATE_BYTES, MAX_CONTENT_BYTES};
pub use verification::{verify, verify_pdf_digest, Verification, VerificationError};

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const SIGNED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.2");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const CONTENT_TYPE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.3");
const MESSAGE_DIGEST: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.4");
const SIGNING_TIME: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.5");
const SIGNING_CERTIFICATE_V2: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.16.2.47");
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
