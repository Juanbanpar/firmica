//! Local restrictions on using a leaf X.509 certificate for document signing.
//!
//! Pure offline assessment: accesses no files, network, native crypto
//! libraries, or system trust stores, and does not authorize private-key use.
//!
//! ## Checked locally
//!
//! - Validity window and private-key usage period against the supplied clock.
//! - Key Usage (if present, must allow `digitalSignature` or `contentCommitment`;
//!   excludes `keyCertSign`) and Basic Constraints (excludes CA certificates).
//! - Extended Key Usage (if present, must include `id-kp-documentSigning`,
//!   Microsoft Document Signing used by FNMT citizen certificates, or
//!   `anyExtendedKeyUsage`; see [RFC 5280 §4.2.1.12](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12),
//!   [RFC 9336](https://www.rfc-editor.org/rfc/rfc9336), and
//!   [FNMT citizen profiles §§3, 5](https://www.sede.fnmt.gob.es/documents/10445900/10575386/perfiles_certificados_ac_usuarios.pdf)).
//! - DNIe authentication policy OID (blocks signing even when EKU is absent; see
//!   [DNIe CPS v3.4 §§7.1.2, 7.1.9](https://www.dnielectronico.es/PDFs/Politicas_de_certificacion_v3.4.pdf)).
//! - Unhandled critical extensions (fail closed).
//!
//! ## Left unchecked
//!
//! Certificate signatures, issuer chains, trust anchors, revocation (CRL/OCSP),
//! and legal qualification. Subject and issuer names are unauthenticated claims.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod assessment;
mod restrictions;

pub use assessment::{
    assess_document_signing, AssessmentError, CertificateAssessment, KeyUsageFlags, QcType,
    Restriction, UncheckedCheck,
};
