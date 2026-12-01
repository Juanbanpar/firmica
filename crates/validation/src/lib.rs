//! Local restrictions on using a leaf certificate for document signing.
//!
//! Checks validity, key usage, extended key usage, basic constraints, the DNIe
//! authentication policy and private-key usage periods. Unhandled critical
//! extensions block signing. The assessment leaves certificate signatures, issuer
//! chains, trust anchors, revocation and legal qualification unchecked. Subject and
//! issuer names are untrusted certificate claims.
//!
//! Firmica applies KU and EKU independently. If present, KU must allow
//! digitalSignature or contentCommitment. If present, EKU must include
//! id-kp-documentSigning, Microsoft Document Signing (used by FNMT citizen
//! certificates), or anyExtendedKeyUsage.
//! [RFC 5280 §4.2.1.12](https://www.rfc-editor.org/rfc/rfc5280#section-4.2.1.12),
//! [RFC 9336](https://www.rfc-editor.org/rfc/rfc9336), and
//! [FNMT citizen profiles, §§3 and 5](https://www.sede.fnmt.gob.es/documents/10445900/10575386/perfiles_certificados_ac_usuarios.pdf).
//!
//! Application policy excludes CA certificates and keys marked keyCertSign. The
//! DNIe authentication policy OID also blocks signing, including when EKU is absent.
//! This uses the claimed policy only as a restriction.
//! [DNIe certification practices v3.4, §§7.1.2 and 7.1.9](https://www.dnielectronico.es/PDFs/Politicas_de_certificacion_v3.4.pdf).
//!
//! No files, network, native crypto libraries or system trust stores are accessed.
//! The selected signing provider remains responsible for key/algorithm support and
//! verification of its output. These checks do not authorize use of a private key.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod assessment;
mod restrictions;

pub use assessment::{
    assess_document_signing, AssessmentError, CertificateAssessment, Restriction, UncheckedCheck,
};
