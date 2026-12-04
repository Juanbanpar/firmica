//! Format dispatch for offline, read-only document signature verification.

use firmica_signing::verification::SignatureCheck;

/// Largest signed document accepted by the verifier.
pub const MAX_SIGNED_DOCUMENT_BYTES: usize = firmica_xades::MAX_SIGNATURE_BYTES;

/// Largest detached original accepted by the verifier.
pub const MAX_ORIGINAL_BYTES: usize = firmica_signing::limits::MAX_CONTENT_BYTES;

/// A check and, for PDF, coverage of the opened file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentSignature {
    /// Integrity check against the embedded signing certificate.
    pub check: SignatureCheck,
    /// Whether a PDF has content after the signed revision, if determined.
    pub later_pdf_revision: Option<bool>,
}

/// Outcome of inspecting a signed document.
#[derive(Debug, PartialEq, Eq)]
pub enum Verification {
    /// A valid PDF or XML document without a signature.
    Unsigned,
    /// A detached CMS signature requiring the exact original bytes.
    NeedsOriginal,
    /// One or more signature records.
    Signatures(Vec<DocumentSignature>),
    /// Malformed document or signature envelope.
    Invalid,
    /// Unrecognized format or unsupported document profile.
    Unsupported,
}

/// Inspect the selected bytes by format. The original, when supplied, is used
/// only for detached CMS. No files, network or platform certificate stores are accessed.
pub fn verify(bytes: &[u8], original: Option<&[u8]>) -> Verification {
    use firmica_signing::verification::Integrity;
    if bytes.starts_with(b"%PDF-") {
        return match firmica_pades::verify(bytes) {
            Ok(signatures) if signatures.is_empty() => Verification::Unsigned,
            Ok(signatures) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|pdf| DocumentSignature {
                        later_pdf_revision: (pdf.signature.status == Integrity::Valid)
                            .then_some(pdf.later_revision),
                        check: pdf.signature,
                    })
                    .collect(),
            ),
            Err(firmica_pades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_pades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }
    let text = bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(bytes)
        .trim_ascii_start();
    if text.starts_with(b"<") {
        return match firmica_xades::verify(bytes) {
            Ok(None) => Verification::Unsigned,
            Ok(Some(check)) => Verification::Signatures(vec![DocumentSignature {
                check,
                later_pdf_revision: None,
            }]),
            Err(firmica_xades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_xades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }
    if bytes.starts_with(b"0") {
        return match firmica_cades::verify(bytes, original) {
            Ok(firmica_cades::Verification::NeedsOriginal) => Verification::NeedsOriginal,
            Ok(firmica_cades::Verification::Signatures(signatures)) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|check| DocumentSignature {
                        check,
                        later_pdf_revision: None,
                    })
                    .collect(),
            ),
            Err(firmica_cades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_cades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }
    Verification::Unsupported
}
