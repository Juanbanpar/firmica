//! XAdES B-B building blocks with local references and opaque signing keys.
//!
//! Uses W3C XMLDSig, exclusive C14N without comments, SHA-256, SigningTime and
//! SigningCertificateV2 (ETSI EN 319 132-1 §6.3). No conformance, trust, timestamp,
//! signature-policy or revocation claim is made. Enveloped signatures cover the
//! canonical XML document (comments excluded); other modes cover exact binary
//! bytes through a base64 transform. Never resolves external entities, files,
//! URLs, XPath or XSLT. Enveloped input rejects existing XML signatures and
//! ambiguous IDs; binary placements treat the original bytes as opaque content.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod canonical;
mod encoding;
mod error;
mod markup;
mod preflight;
mod verification;

pub use encoding::sign;
pub use error::XadesError;
pub use firmica_signing::format::XmlMode;
use firmica_signing::limits::MAX_CONTENT_BYTES;
pub use preflight::preflight;
pub use verification::{verify, VerificationError};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

/// Bound including base64 content, certificates and XML markup.
pub const MAX_SIGNATURE_BYTES: usize = 26 * 1024 * 1024;
