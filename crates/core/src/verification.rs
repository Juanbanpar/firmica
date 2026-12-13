//! Format dispatch for offline, read-only document signature verification.

use firmica_pades::LaterRevisionKind;
use firmica_signing::verification::{Integrity, SignatureCheck};
use firmica_validation::{assess_document_signing, Restriction};
use std::time::SystemTime;

/// Largest signed document accepted by the verifier.
pub const MAX_SIGNED_DOCUMENT_BYTES: usize = firmica_xades::MAX_SIGNATURE_BYTES;

/// Largest detached original accepted by the verifier.
pub const MAX_ORIGINAL_BYTES: usize = firmica_signing::limits::MAX_CONTENT_BYTES;

/// Recognized electronic signature container format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignatureFormat {
    /// PDF Advanced Electronic Signature (PAdES / CMS in PDF).
    Pades,
    /// CMS Advanced Electronic Signature (CAdES / PKCS#7).
    Cades,
    /// XML Advanced Electronic Signature (XAdES / FacturaE).
    Xades,
    /// Associated Signature Container — Simple (ETSI EN 319 162-1 ASiC-S).
    AsicS,
    /// Associated Signature Container — Extended (ETSI EN 319 162-1 ASiC-E).
    AsicE,
    /// JSON Advanced Electronic Signature (ETSI TS 119 182-1 JAdES).
    Jades,
}

impl SignatureFormat {
    /// Short display label for the signature format.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Pades => "PAdES",
            Self::Cades => "CAdES",
            Self::Xades => "XAdES",
            Self::AsicS => "ASiC-S",
            Self::AsicE => "ASiC-E",
            Self::Jades => "JAdES",
        }
    }
}

/// Unverified X.509 certificate claims parsed locally from a verified signature's
/// embedded signing certificate. Never establishes trust-chain, revocation, or legal status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateSummary {
    /// Common name or organization claimed by the subject, when present.
    pub holder_name: Option<String>,
    /// Common name or organization claimed by the issuer, when present.
    pub issuer_name: Option<String>,
    /// Uppercase hexadecimal certificate serial number.
    pub serial_hex: String,
    /// Uppercase hexadecimal SHA-256 certificate fingerprint.
    pub fingerprint_hex: String,
    /// Claimed validity start formatted as `YYYY-MM-DD`.
    pub not_before: String,
    /// Claimed validity end formatted as `YYYY-MM-DD`.
    pub not_after: String,
    /// True if the certificate's `notAfter` precedes the current device clock.
    /// Does not invalidate historical signatures (no trusted timestamp is verified here).
    pub expired_now: bool,
    /// True when the certificate declares the unverified `id-etsi-qcs-QcCompliance` QCStatement.
    pub claims_qualified: bool,
    /// True when the certificate declares the unverified `id-etsi-qcs-QcSSCD` QCStatement.
    pub claims_qscd: bool,
}

impl CertificateSummary {
    fn from_der(der: &[u8], now: SystemTime) -> Option<Self> {
        let assessment = assess_document_signing(der, now).ok()?;
        Some(Self {
            holder_name: assessment.subject_name().map(ToOwned::to_owned),
            issuer_name: assessment.issuer_name().map(ToOwned::to_owned),
            serial_hex: upper_hex(assessment.serial()),
            fingerprint_hex: upper_hex(assessment.fingerprint()),
            not_before: format_date(assessment.not_before()),
            not_after: format_date(assessment.not_after()),
            expired_now: assessment.restrictions().contains(&Restriction::Expired),
            claims_qualified: assessment.is_qualified(),
            claims_qscd: assessment.is_qscd(),
        })
    }
}

/// Re-exported PDF incremental-update classification (shadow-attack / LTV / co-signature).
pub use firmica_pades::LaterRevisionKind as PdfLaterRevisionKind;

/// A check and, for PDF, coverage and dictionary metadata of the opened file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocumentSignature {
    /// Signature container format.
    pub format: SignatureFormat,
    /// Integrity check against the embedded signing certificate.
    pub check: SignatureCheck,
    /// Parsed local claims from the signing certificate, when available.
    pub certificate: Option<CertificateSummary>,
    /// Whether a PDF has content after the signed revision, if determined.
    pub later_pdf_revision: Option<bool>,
    /// Classification of any incremental PDF updates after this signature (LTV, co-signature, or suspicious).
    pub pdf_later_revision_kind: Option<LaterRevisionKind>,
    /// True when the PDF catalog contains a Document Security Store (`/DSS`) for LTV.
    pub pdf_has_dss: bool,
    /// Optional `/Reason` claimed in a PDF `/Sig` dictionary.
    pub pdf_reason: Option<String>,
    /// Optional `/Location` claimed in a PDF `/Sig` dictionary.
    pub pdf_location: Option<String>,
    /// Optional `/ContactInfo` claimed in a PDF `/Sig` dictionary.
    pub pdf_contact_info: Option<String>,
}

/// Outcome of inspecting a signed document.
#[derive(Clone, Debug, PartialEq, Eq)]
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
    let now = SystemTime::now();
    if bytes.starts_with(b"%PDF-") {
        return match firmica_pades::verify(bytes) {
            Ok(signatures) if signatures.is_empty() => Verification::Unsigned,
            Ok(signatures) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|pdf| {
                        let certificate = pdf
                            .signature
                            .certificate_der
                            .as_deref()
                            .and_then(|der| CertificateSummary::from_der(der, now));
                        DocumentSignature {
                            format: SignatureFormat::Pades,
                            later_pdf_revision: (pdf.signature.status == Integrity::Valid)
                                .then_some(pdf.later_revision),
                            pdf_later_revision_kind: (pdf.signature.status == Integrity::Valid)
                                .then_some(pdf.later_revision_kind),
                            pdf_has_dss: pdf.has_dss,
                            certificate,
                            check: pdf.signature,
                            pdf_reason: pdf.reason,
                            pdf_location: pdf.location,
                            pdf_contact_info: pdf.contact_info,
                        }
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
        return match firmica_xades::verify_all_with_timestamps(bytes) {
            Ok(signatures) if signatures.is_empty() => Verification::Unsigned,
            Ok(signatures) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|(mut check, raw_ts)| {
                        if let Some(ts) = raw_ts {
                            check.timestamp = Some(firmica_cades::verify_timestamp_token(
                                &ts.token_der,
                                &[&ts.target_bytes],
                            ));
                        }
                        let certificate = check
                            .certificate_der
                            .as_deref()
                            .and_then(|der| CertificateSummary::from_der(der, now));
                        DocumentSignature {
                            format: SignatureFormat::Xades,
                            check,
                            certificate,
                            later_pdf_revision: None,
                            pdf_later_revision_kind: None,
                            pdf_has_dss: false,
                            pdf_reason: None,
                            pdf_location: None,
                            pdf_contact_info: None,
                        }
                    })
                    .collect(),
            ),
            Err(firmica_xades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_xades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }
    if bytes.starts_with(b"PK\x03\x04") {
        return match firmica_asic::verify(bytes) {
            Ok(asic) => {
                let format = match asic.kind {
                    firmica_asic::AsicKind::Simple => SignatureFormat::AsicS,
                    firmica_asic::AsicKind::Extended => SignatureFormat::AsicE,
                };
                Verification::Signatures(
                    asic.signatures
                        .into_iter()
                        .map(|entry| {
                            let certificate = entry
                                .signature
                                .certificate_der
                                .as_deref()
                                .and_then(|der| CertificateSummary::from_der(der, now));
                            DocumentSignature {
                                format,
                                check: entry.signature,
                                certificate,
                                later_pdf_revision: None,
                                pdf_later_revision_kind: None,
                                pdf_has_dss: false,
                                pdf_reason: None,
                                pdf_location: None,
                                pdf_contact_info: None,
                            }
                        })
                        .collect(),
                )
            }
            Err(firmica_asic::AsicError::UnsupportedContainer) => Verification::Unsupported,
            Err(_) => Verification::Invalid,
        };
    }
    if bytes.starts_with(b"0") {
        return match firmica_cades::verify(bytes, original) {
            Ok(firmica_cades::Verification::NeedsOriginal) => Verification::NeedsOriginal,
            Ok(firmica_cades::Verification::Signatures(signatures)) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|check| {
                        let certificate = check
                            .certificate_der
                            .as_deref()
                            .and_then(|der| CertificateSummary::from_der(der, now));
                        DocumentSignature {
                            format: SignatureFormat::Cades,
                            check,
                            certificate,
                            later_pdf_revision: None,
                            pdf_later_revision_kind: None,
                            pdf_has_dss: false,
                            pdf_reason: None,
                            pdf_location: None,
                            pdf_contact_info: None,
                        }
                    })
                    .collect(),
            ),
            Err(firmica_cades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_cades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }
    if text.starts_with(b"{") || text.starts_with(b"eyJ") {
        return match firmica_jades::verify(bytes) {
            Ok(signatures) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|check| {
                        let certificate = check
                            .certificate_der
                            .as_deref()
                            .and_then(|der| CertificateSummary::from_der(der, now));
                        DocumentSignature {
                            format: SignatureFormat::Jades,
                            check,
                            certificate,
                            later_pdf_revision: None,
                            pdf_later_revision_kind: None,
                            pdf_has_dss: false,
                            pdf_reason: None,
                            pdf_location: None,
                            pdf_contact_info: None,
                        }
                    })
                    .collect(),
            ),
            Err(firmica_jades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_jades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }
    Verification::Unsupported
}

fn upper_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02X}");
    }
    out
}

fn format_date(time: SystemTime) -> String {
    match der::DateTime::from_system_time(time) {
        Ok(dt) => format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day()),
        Err(_) => String::new(),
    }
}
