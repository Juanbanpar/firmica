//! Format dispatch for offline, read-only document signature verification.

use firmica_signing::{
    format::{DocMdpPermission, PdfFieldLock},
    verification::{Integrity, SignatureCheck},
};
use firmica_validation::{
    assess_document_signing, verify_certificate_chain_with_pool, verify_crl, verify_ocsp_response,
    Restriction, TrustAnchorPool,
};
use std::sync::Arc;
use std::time::SystemTime;

pub use firmica_validation::{
    parse_trusted_list, ChainStatus, RevocationSource, RevocationStatus, TrustAnchor,
    TrustedListSummary, SERVICE_TYPE_CA_QC, SERVICE_TYPE_QTST,
};

/// Largest signed document accepted by the verifier (26 MiB).
pub const MAX_SIGNED_DOCUMENT_BYTES: usize = 26 * 1024 * 1024;

#[cfg(feature = "xades")]
const _: () = assert!(MAX_SIGNED_DOCUMENT_BYTES == firmica_xades::MAX_SIGNATURE_BYTES);

/// Largest detached original accepted by the verifier.
pub const MAX_ORIGINAL_BYTES: usize = firmica_signing::limits::MAX_CONTENT_BYTES;

/// Classification of incremental PDF updates following a signed revision
/// (LTV/timestamp updates, legitimate co-signatures, or suspicious shadow modifications).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PdfLaterRevisionKind {
    /// Signature covers the entire PDF (no bytes other than trailing whitespace follow).
    None,
    /// Later incremental updates only add `/DSS` validation data and/or `/DocTimeStamp` (`ETSI.RFC3161`) revisions.
    PermittedLtvOrTimestamp,
    /// Later incremental updates add another signature (plus optional `/DSS`/`/DocTimeStamp`) without modifying existing page content or resources.
    Cosignature,
    /// Later incremental updates modify existing page content, resources, non-signature annotations, or unrecognized objects.
    SuspiciousContentChange,
}

#[cfg(feature = "pades")]
impl From<firmica_pades::LaterRevisionKind> for PdfLaterRevisionKind {
    fn from(kind: firmica_pades::LaterRevisionKind) -> Self {
        match kind {
            firmica_pades::LaterRevisionKind::None => Self::None,
            firmica_pades::LaterRevisionKind::PermittedLtvOrTimestamp => {
                Self::PermittedLtvOrTimestamp
            }
            firmica_pades::LaterRevisionKind::Cosignature => Self::Cosignature,
            firmica_pades::LaterRevisionKind::SuspiciousContentChange => {
                Self::SuspiciousContentChange
            }
        }
    }
}

/// Recognized electronic signature container format.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    /// CBOR/COSE Advanced Electronic Signature (ETSI TS 119 152-1 CB-AdES).
    Cbades,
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
            Self::Cbades => "CB-AdES",
        }
    }
}

/// Unverified X.509 certificate claims parsed locally from a verified signature's
/// embedded signing certificate. Never establishes trust-chain, revocation, or legal status.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    /// HTTP(S) OCSP responder URLs extracted read-only from `AuthorityInfoAccess`.
    pub ocsp_urls: Vec<String>,
    /// HTTP(S) CA Issuers URLs extracted read-only from `AuthorityInfoAccess`.
    pub ca_issuer_urls: Vec<String>,
    /// HTTP(S) CRL distribution point URLs extracted read-only from `CRLDistributionPoints`.
    pub crl_urls: Vec<String>,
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
            ocsp_urls: assessment.ocsp_urls().to_vec(),
            ca_issuer_urls: assessment.ca_issuer_urls().to_vec(),
            crl_urls: assessment.crl_urls().to_vec(),
        })
    }
}

/// Qualified trust status against a caller-supplied ETSI TS 119 612 Trusted List (TSL).
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum QualifiedTrustStatus {
    /// No Trusted List evaluation was requested.
    #[default]
    NotChecked,
    /// Chain terminates at a granted `CA/QC` trust anchor from a supplied Trusted List.
    GrantedCaQc {
        /// Provider or service name from the Trusted List, when available.
        provider_label: Option<String>,
    },
    /// Chain terminates at a granted `TSA/QTST` trust anchor from a supplied Trusted List.
    GrantedQtst {
        /// Provider or service name from the Trusted List, when available.
        provider_label: Option<String>,
    },
    /// A Trusted List was supplied, but the certificate did not chain to a granted qualified anchor.
    NotInTrustedList,
}

/// Optional chain trust, revocation, and eIDAS Trusted List evaluation attached to a
/// [`DocumentSignature`]. Always defaults to unchecked in pure offline [`verify`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct TrustEvaluation {
    /// RFC 5280 certificate path validation result, when trust evaluation was run.
    pub chain: Option<ChainStatus>,
    /// Cryptographically verified OCSP/CRL revocation status, when evidence was supplied.
    pub revocation: Option<RevocationStatus>,
    /// Qualified status against a supplied ETSI TS 119 612 Trusted List.
    pub qualified_trust: QualifiedTrustStatus,
}

/// Caller-supplied offline trust anchors and revocation evidence for [`verify_with_trust`].
#[derive(Clone, Debug)]
pub struct TrustVerificationOptions {
    /// Explicit trust anchors (from PEM/DER bundles or [`parse_trusted_list`]).
    pub trust_anchors: Vec<TrustAnchor>,
    /// Optional pre-parsed, subject-indexed [`TrustAnchorPool`] shared across requests.
    ///
    /// When `Some`, chain verification reuses this pool directly instead of re-parsing
    /// `trust_anchors` on every call.
    pub trust_anchor_pool: Option<Arc<TrustAnchorPool>>,
    /// Optional additional intermediate CA DER certificates.
    pub extra_certificates_der: Vec<Vec<u8>>,
    /// Optional DER-encoded RFC 6960 `OCSPResponse` blobs to verify against the chain.
    pub ocsp_responses_der: Vec<Vec<u8>>,
    /// Optional DER-encoded RFC 5280 `CertificateList` CRL blobs to verify against the chain.
    pub crls_der: Vec<Vec<u8>>,
    /// Reference timestamp for certificate validity and revocation freshness checks.
    pub reference_time: SystemTime,
}

impl Default for TrustVerificationOptions {
    fn default() -> Self {
        Self {
            trust_anchors: Vec::new(),
            trust_anchor_pool: None,
            extra_certificates_der: Vec::new(),
            ocsp_responses_der: Vec::new(),
            crls_der: Vec::new(),
            reference_time: firmica_validation::current_time(),
        }
    }
}

/// A check and, for PDF, coverage and dictionary metadata of the opened file.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
    pub pdf_later_revision_kind: Option<PdfLaterRevisionKind>,
    /// True when the PDF catalog contains a Document Security Store (`/DSS`) for LTV.
    pub pdf_has_dss: bool,
    /// Optional `/Reason` claimed in a PDF `/Sig` dictionary.
    pub pdf_reason: Option<String>,
    /// Optional `/Location` claimed in a PDF `/Sig` dictionary.
    pub pdf_location: Option<String>,
    /// Optional `/ContactInfo` claimed in a PDF `/Sig` dictionary.
    pub pdf_contact_info: Option<String>,
    /// Optional ISO 32000 `/DocMDP` certification permission level (`/P 1`/`2`/`3`), when certified.
    pub pdf_certification_level: Option<DocMdpPermission>,
    /// Optional ISO 32000 §12.8.2.3 `/FieldMDP` form-field lock action, when present.
    pub pdf_field_lock: Option<PdfFieldLock>,
    /// Optional chain trust, OCSP/CRL revocation, and Trusted List evaluation.
    pub trust: TrustEvaluation,
}

/// Outcome of inspecting a signed document.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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

/// Inspect the selected bytes by format using the current wall clock. The original,
/// when supplied, is used only for detached CMS. No files, network or platform
/// certificate stores are accessed.
pub fn verify(bytes: &[u8], original: Option<&[u8]>) -> Verification {
    verify_at_with_password(bytes, original, firmica_validation::current_time(), None)
}

/// Password-aware variant of [`verify`] supporting user-password-encrypted PDFs.
pub fn verify_with_password(
    bytes: &[u8],
    original: Option<&[u8]>,
    pdf_password: Option<&secrecy::SecretString>,
) -> Verification {
    verify_at_with_password(
        bytes,
        original,
        firmica_validation::current_time(),
        pdf_password,
    )
}

/// Deterministic variant of [`verify`] evaluating leaf-certificate validity at `now`.
pub fn verify_at(bytes: &[u8], original: Option<&[u8]>, now: SystemTime) -> Verification {
    verify_at_with_password(bytes, original, now, None)
}

/// Stream-verify a detached CAdES CMS signature against an arbitrarily large original
/// document read from `original_reader` in 64 KiB chunks (O(1) RAM, lifting the 16 MiB
/// [`MAX_ORIGINAL_BYTES`] bound).
#[cfg(feature = "cades")]
pub fn verify_detached_cades_reader<R: std::io::Read>(
    signature_bytes: &[u8],
    original_reader: &mut R,
    max_bytes: Option<u64>,
) -> Verification {
    verify_detached_cades_reader_at(
        signature_bytes,
        original_reader,
        max_bytes,
        firmica_validation::current_time(),
    )
}

/// Deterministic-clock variant of [`verify_detached_cades_reader`].
#[cfg(feature = "cades")]
pub fn verify_detached_cades_reader_at<R: std::io::Read>(
    signature_bytes: &[u8],
    original_reader: &mut R,
    max_bytes: Option<u64>,
    now: SystemTime,
) -> Verification {
    match firmica_cades::verify_detached_reader(signature_bytes, original_reader, max_bytes) {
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
                        pdf_certification_level: None,
                        pdf_field_lock: None,
                        trust: TrustEvaluation::default(),
                    }
                })
                .collect(),
        ),
        Err(firmica_cades::VerificationError::Invalid) => Verification::Invalid,
        Err(firmica_cades::VerificationError::Unsupported) => Verification::Unsupported,
    }
}

/// Deterministic, password-aware variant of [`verify`] supporting user-password-encrypted PDFs.
pub fn verify_at_with_password(
    bytes: &[u8],
    original: Option<&[u8]>,
    now: SystemTime,
    pdf_password: Option<&secrecy::SecretString>,
) -> Verification {
    let _ = (now, original, pdf_password);

    #[cfg(feature = "pades")]
    if bytes.starts_with(b"%PDF-") {
        return match firmica_pades::verify_with_password(bytes, pdf_password) {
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
                                .then_some(pdf.later_revision_kind.into()),
                            pdf_has_dss: pdf.has_dss,
                            certificate,
                            check: pdf.signature,
                            pdf_reason: pdf.reason,
                            pdf_location: pdf.location,
                            pdf_contact_info: pdf.contact_info,
                            pdf_certification_level: pdf.doc_mdp_permission,
                            pdf_field_lock: pdf.field_lock,
                            trust: TrustEvaluation::default(),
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
    let _ = text;

    #[cfg(feature = "xades")]
    if text.starts_with(b"<") {
        let xades_res = if let Some(orig) = original {
            let ext = [firmica_xades::XadesExternalDocument {
                uri: "",
                bytes: orig,
                mime_type: None,
            }];
            firmica_xades::verify_detached_with_timestamps(bytes, &ext)
        } else {
            firmica_xades::verify_all_with_timestamps(bytes)
        };
        return match xades_res {
            Ok(signatures) if signatures.is_empty() => Verification::Unsigned,
            Ok(signatures) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|(check, raw_ts)| {
                        #[cfg(feature = "cades")]
                        let mut check = check;
                        #[cfg(feature = "cades")]
                        if let Some(ts) = raw_ts {
                            check.timestamp = Some(firmica_cades::verify_timestamp_token(
                                &ts.token_der,
                                &[&ts.target_bytes],
                            ));
                        }
                        #[cfg(not(feature = "cades"))]
                        let _ = raw_ts;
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
                            pdf_certification_level: None,
                            pdf_field_lock: None,
                            trust: TrustEvaluation::default(),
                        }
                    })
                    .collect(),
            ),
            Err(firmica_xades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_xades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }

    #[cfg(feature = "asic")]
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
                                pdf_certification_level: None,
                                pdf_field_lock: None,
                                trust: TrustEvaluation::default(),
                            }
                        })
                        .collect(),
                )
            }
            Err(firmica_asic::AsicError::UnsupportedContainer) => Verification::Unsupported,
            Err(_) => Verification::Invalid,
        };
    }

    #[cfg(feature = "cades")]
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
                            pdf_certification_level: None,
                            pdf_field_lock: None,
                            trust: TrustEvaluation::default(),
                        }
                    })
                    .collect(),
            ),
            Err(firmica_cades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_cades::VerificationError::Unsupported) => Verification::Unsupported,
        };
    }

    #[cfg(feature = "jades")]
    if text.starts_with(b"{") || text.starts_with(b"eyJ") {
        let jades_res = if let Some(orig) = original {
            let ext = [firmica_jades::JadesDetachedDocument {
                uri: "",
                bytes: orig,
                content_type: None,
            }];
            let is_resolved = |res: &Result<
                Vec<firmica_signing::verification::SignatureCheck>,
                firmica_jades::VerificationError,
            >| {
                matches!(
                    res,
                    Ok(sigs)
                        if !sigs.is_empty()
                            && sigs.iter().all(|s| {
                                s.status == firmica_signing::verification::Integrity::Valid
                            })
                )
            };
            let detached_payload = firmica_jades::verify_detached_payload(bytes, orig);
            if is_resolved(&detached_payload) {
                detached_payload
            } else {
                let uri_hash = firmica_jades::verify_detached_uri_hash(bytes, &ext);
                if is_resolved(&uri_hash) {
                    uri_hash
                } else {
                    let uri = firmica_jades::verify_detached_uri(bytes, &ext);
                    if is_resolved(&uri) {
                        uri
                    } else if detached_payload.is_ok() {
                        detached_payload
                    } else {
                        firmica_jades::verify(bytes)
                    }
                }
            }
        } else {
            firmica_jades::verify(bytes)
        };
        return match jades_res {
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
                            pdf_certification_level: None,
                            pdf_field_lock: None,
                            trust: TrustEvaluation::default(),
                        }
                    })
                    .collect(),
            ),
            Err(firmica_jades::VerificationError::Invalid) => Verification::Invalid,
            Err(firmica_jades::VerificationError::Unsupported) | Err(_) => {
                Verification::Unsupported
            }
        };
    }

    // CBOR Tag 18 (0xD2 = COSE_Sign1) or Tag 98 (0xD8 0x62 = COSE_Sign) CB-AdES signatures.
    #[cfg(feature = "cbades")]
    if bytes.starts_with(&[0xD2]) || bytes.starts_with(&[0xD8, 0x62]) {
        return match firmica_cbades::verify_detached(bytes, original) {
            Ok(signatures) => Verification::Signatures(
                signatures
                    .into_iter()
                    .map(|check| {
                        let certificate = check
                            .certificate_der
                            .as_deref()
                            .and_then(|der| CertificateSummary::from_der(der, now));
                        DocumentSignature {
                            format: SignatureFormat::Cbades,
                            check,
                            certificate,
                            later_pdf_revision: None,
                            pdf_later_revision_kind: None,
                            pdf_has_dss: false,
                            pdf_reason: None,
                            pdf_location: None,
                            pdf_contact_info: None,
                            pdf_certification_level: None,
                            pdf_field_lock: None,
                            trust: TrustEvaluation::default(),
                        }
                    })
                    .collect(),
            ),
            Err(firmica_cbades::CbadesError::InvalidOptions) if original.is_none() => {
                Verification::NeedsOriginal
            }
            Err(firmica_cbades::CbadesError::UnsupportedAlgorithm) => Verification::Unsupported,
            Err(_) => Verification::Invalid,
        };
    }

    Verification::Unsupported
}

/// Inspect `bytes` offline and evaluate certificate-chain trust, optional OCSP/CRL revocation,
/// and eIDAS Trusted List qualification against `options`.
///
/// Parses and verifies the document **once**, then merges embedded intermediate certificates
/// (e.g. PDF `/DSS`, CMS `SignedData.certificates`, XAdES `CertificateValues`, JAdES
/// `x5c`/`xVals`, CB-AdES `x5chain`/`valData`) with `options.extra_certificates_der`.
/// For full ETSI EN 319 102-1 policy validation (including `constraint.xml`, timestamps,
/// POE, and standardized reports), prefer [`crate::validate_document`].
pub fn verify_with_trust(
    bytes: &[u8],
    original: Option<&[u8]>,
    options: &TrustVerificationOptions,
) -> Verification {
    verify_with_trust_and_password(bytes, original, options, None)
}

/// Password-aware variant of [`verify_with_trust`] supporting user-password-encrypted PDFs.
pub fn verify_with_trust_and_password(
    bytes: &[u8],
    original: Option<&[u8]>,
    options: &TrustVerificationOptions,
    pdf_password: Option<&secrecy::SecretString>,
) -> Verification {
    let mut outcome =
        verify_at_with_password(bytes, original, options.reference_time, pdf_password);
    if let Verification::Signatures(ref mut signatures) = outcome {
        let embedded = crate::etsi_validation::extract_embedded_certificates_for_verified(
            signatures,
            bytes,
            original,
            pdf_password,
        );
        // Build or merge the TrustAnchorPool once for all signatures without cloning `options`.
        let mut owned_pool = None;
        let pool = resolve_anchor_pool(options, &mut owned_pool);
        if embedded.is_empty() {
            for sig in signatures.iter_mut() {
                sig.trust = evaluate_signature_trust_inner(
                    sig,
                    options,
                    pool,
                    &options.extra_certificates_der,
                );
            }
        } else {
            let mut extra_certs = options.extra_certificates_der.clone();
            for cert in embedded {
                if !extra_certs.contains(&cert) {
                    extra_certs.push(cert);
                }
            }
            for sig in signatures.iter_mut() {
                sig.trust = evaluate_signature_trust_inner(sig, options, pool, &extra_certs);
            }
        }
    }
    outcome
}

/// Evaluate certificate-chain trust, optional OCSP/CRL revocation evidence, and
/// Trusted List qualification for a single already-verified [`DocumentSignature`].
pub fn evaluate_signature_trust(
    signature: &DocumentSignature,
    options: &TrustVerificationOptions,
) -> TrustEvaluation {
    let mut owned_pool = None;
    let pool = resolve_anchor_pool(options, &mut owned_pool);
    evaluate_signature_trust_inner(signature, options, pool, &options.extra_certificates_der)
}

fn resolve_anchor_pool<'a>(
    options: &'a TrustVerificationOptions,
    owned_pool: &'a mut Option<TrustAnchorPool>,
) -> &'a TrustAnchorPool {
    match options.trust_anchor_pool.as_deref() {
        Some(p) if options.trust_anchors.is_empty() => p,
        Some(p) => {
            let mut merged = p.clone();
            merged.extend(options.trust_anchors.iter().cloned());
            owned_pool.insert(merged)
        }
        None => owned_pool.insert(TrustAnchorPool::from_anchors(&options.trust_anchors)),
    }
}

fn evaluate_signature_trust_inner(
    signature: &DocumentSignature,
    options: &TrustVerificationOptions,
    pool: &TrustAnchorPool,
    extra_certificates_der: &[Vec<u8>],
) -> TrustEvaluation {
    if signature.check.status != Integrity::Valid {
        return TrustEvaluation::default();
    }
    let Some(leaf_der) = signature.check.certificate_der.as_deref() else {
        return TrustEvaluation::default();
    };

    let has_tsl_anchors = pool.has_qualified_anchors();

    let chain_res = verify_certificate_chain_with_pool(
        leaf_der,
        extra_certificates_der,
        pool,
        options.reference_time,
        firmica_validation::ValidationModel::Shell,
    );

    let qualified_trust = if let Some(anchor) = &chain_res.matched_anchor {
        match anchor.qualified_service_type.as_deref() {
            Some(SERVICE_TYPE_CA_QC) => QualifiedTrustStatus::GrantedCaQc {
                provider_label: anchor.label.clone(),
            },
            Some(SERVICE_TYPE_QTST) => QualifiedTrustStatus::GrantedQtst {
                provider_label: anchor.label.clone(),
            },
            _ if has_tsl_anchors => QualifiedTrustStatus::NotInTrustedList,
            _ => QualifiedTrustStatus::NotChecked,
        }
    } else if has_tsl_anchors {
        QualifiedTrustStatus::NotInTrustedList
    } else {
        QualifiedTrustStatus::NotChecked
    };

    let revocation = if let Some(issuer_der) = chain_res.issuer_der.as_deref() {
        if options.ocsp_responses_der.is_empty() && options.crls_der.is_empty() {
            None
        } else {
            let mut best: Option<RevocationStatus> = None;
            for ocsp in &options.ocsp_responses_der {
                let st = verify_ocsp_response(ocsp, leaf_der, issuer_der, options.reference_time);
                match &st {
                    RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. } => {
                        best = Some(st);
                        break;
                    }
                    RevocationStatus::Good { .. } => {
                        best = Some(st);
                    }
                    RevocationStatus::Unknown | RevocationStatus::Invalid | _ => {
                        if best.is_none() {
                            best = Some(st);
                        }
                    }
                }
            }
            if !matches!(
                best,
                Some(
                    RevocationStatus::Revoked { .. }
                        | RevocationStatus::OnHold { .. }
                        | RevocationStatus::Good { .. }
                )
            ) {
                for crl in &options.crls_der {
                    let st = verify_crl(crl, leaf_der, issuer_der, options.reference_time);
                    match &st {
                        RevocationStatus::Revoked { .. } | RevocationStatus::OnHold { .. } => {
                            best = Some(st);
                            break;
                        }
                        RevocationStatus::Good { .. } => {
                            best = Some(st);
                        }
                        RevocationStatus::Unknown | RevocationStatus::Invalid | _ => {
                            if best.is_none() {
                                best = Some(st);
                            }
                        }
                    }
                }
            }
            best
        }
    } else {
        None
    };

    TrustEvaluation {
        chain: Some(chain_res.status),
        revocation,
        qualified_trust,
    }
}

fn upper_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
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
