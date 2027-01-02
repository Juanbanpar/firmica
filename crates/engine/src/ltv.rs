//! Format-agnostic, sans-IO Long-Term Validation (B-LT / B-LTA) and trust-anchor helpers.
//!
//! Performs zero network I/O. Callers supply certificates, verified OCSP/CRL
//! evidence, and (for B-LTA archive timestamps) an explicit RFC 3161 TSA callback.

use crate::verification::{DocumentSignature, SignatureFormat, Verification};
use firmica_signing::{verification::Integrity, DigestAlgorithm};
use firmica_validation::{parse_trusted_list, TrustAnchor};

/// Failures from offline trust-anchor loading or LTV (B-LT / B-LTA) upgrades.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum LtvError {
    /// Trust anchor or ETSI TS 119 612 Trusted List file could not be parsed.
    #[error("invalid trust anchor or Trusted List file")]
    InvalidAnchors,
    /// Document has no valid signature eligible for LTV upgrade.
    #[error("no valid signature eligible for LTV upgrade")]
    NoEligibleSignature,
    /// Format does not support LTV embedding or its Cargo feature is disabled.
    #[error(
        "LTV upgrade is supported for enabled PAdES, CAdES, XAdES, ASiC, JAdES, and CB-AdES formats only"
    )]
    UnsupportedFormat,
    /// Document exceeds maximum resource bounds during LTV upgrade.
    #[error("document exceeds resource limits for LTV upgrade")]
    InputTooLarge,
    /// Document has restrictions (e.g. encrypted PDF without password or DocMDP /P 1) blocking LTV upgrade.
    #[error("document restrictions or encryption prevent LTV upgrade")]
    UnsupportedProfile,
    /// Outbound TSA exchange callback failed or returned an unverified token.
    #[error("timestamp request or token verification failed")]
    TimestampFailed,
    /// Embedding LTV validation data or archive timestamp failed.
    #[error("failed to embed LTV validation data")]
    EncodingFailed,
}

/// Offline validation material (certificates, CRLs, OCSP responses) to embed
/// into a signed document when upgrading to **B-LT**.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidationMaterial {
    /// DER-encoded X.509 certificates (signer, intermediates, CA/TSA certs).
    pub certificates: Vec<Vec<u8>>,
    /// DER-encoded RFC 5280 Certificate Revocation Lists (`CertificateList`).
    pub crls: Vec<Vec<u8>>,
    /// DER-encoded RFC 6960 `OCSPResponse` blobs.
    pub ocsps: Vec<Vec<u8>>,
}

/// Load [`TrustAnchor`]s from a local ETSI TS 119 612 TSL XML document, a PEM
/// certificate bundle, or a single DER-encoded X.509 certificate.
pub fn load_trust_anchors(bytes: &[u8]) -> Result<Vec<TrustAnchor>, LtvError> {
    let trimmed = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let start = trimmed.trim_ascii_start();
    if start.starts_with(b"<") {
        let summary = parse_trusted_list(bytes).map_err(|_| LtvError::InvalidAnchors)?;
        if summary.anchors.is_empty() {
            return Err(LtvError::InvalidAnchors);
        }
        return Ok(summary.anchors);
    }
    if start.starts_with(b"-----BEGIN") {
        let anchors = TrustAnchor::from_pem_bundle(bytes);
        if anchors.is_empty() {
            return Err(LtvError::InvalidAnchors);
        }
        return Ok(anchors);
    }
    let anchor = TrustAnchor::from_der(bytes.to_vec()).ok_or(LtvError::InvalidAnchors)?;
    Ok(vec![anchor])
}

/// Collect unique HTTP(S) OCSP and CRL URLs advertised by valid signatures in
/// `signatures`, allowing callers to display exact destinations before consent.
pub fn collect_revocation_urls(signatures: &[DocumentSignature]) -> (Vec<String>, Vec<String>) {
    let mut ocsp_urls = Vec::new();
    let mut crl_urls = Vec::new();
    for sig in signatures {
        if sig.check.status != Integrity::Valid {
            continue;
        }
        if let Some(cert) = &sig.certificate {
            for url in &cert.ocsp_urls {
                if !ocsp_urls.contains(url) {
                    ocsp_urls.push(url.clone());
                }
            }
            for url in &cert.crl_urls {
                if !crl_urls.contains(url) {
                    crl_urls.push(url.clone());
                }
            }
        }
    }
    (ocsp_urls, crl_urls)
}

/// Embed offline [`ValidationMaterial`] (certificates, CRLs, OCSP responses) into
/// a valid PAdES (`/DSS`), CAdES (`SignedData`), XAdES (`CertificateValues` /
/// `RevocationValues`), ASiC-S/E, JAdES (`xVals` / `rVals`), or CB-AdES (`valData`)
/// signature to produce a **B-LT** document.
pub fn embed_validation_data(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    material: &ValidationMaterial,
) -> Result<Vec<u8>, LtvError> {
    embed_validation_data_with_pdf_password(document_bytes, original_bytes, material, None)
}

/// Password-aware variant of [`embed_validation_data`] supporting encrypted PDFs.
pub fn embed_validation_data_with_pdf_password(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    material: &ValidationMaterial,
    pdf_password: Option<&secrecy::SecretString>,
) -> Result<Vec<u8>, LtvError> {
    #[cfg(not(feature = "pades"))]
    let _ = pdf_password;
    let format = eligible_ltv_format(document_bytes, original_bytes, pdf_password)?;
    match format {
        #[cfg(feature = "pades")]
        SignatureFormat::Pades => firmica_pades::add_dss_with_password(
            document_bytes,
            &firmica_pades::ValidationData {
                certificates: material.certificates.clone(),
                crls: material.crls.clone(),
                ocsps: material.ocsps.clone(),
            },
            pdf_password,
        )
        .map_err(|err| match err {
            firmica_pades::PadesError::InputTooLarge => LtvError::InputTooLarge,
            firmica_pades::PadesError::UnsupportedPdf => LtvError::UnsupportedProfile,
            _ => LtvError::EncodingFailed,
        }),
        #[cfg(feature = "cades")]
        SignatureFormat::Cades => firmica_cades::add_validation_data(
            document_bytes,
            &firmica_cades::CadesValidationData {
                certificates: material.certificates.clone(),
                crls: material.crls.clone(),
                ocsps: material.ocsps.clone(),
            },
        )
        .map_err(|_| LtvError::EncodingFailed),
        #[cfg(feature = "xades")]
        SignatureFormat::Xades => firmica_xades::add_validation_data(
            document_bytes,
            &firmica_xades::XadesValidationData {
                certificates: material.certificates.clone(),
                crls: material.crls.clone(),
                ocsps: material.ocsps.clone(),
            },
        )
        .map_err(|_| LtvError::EncodingFailed),
        #[cfg(feature = "asic")]
        SignatureFormat::AsicS | SignatureFormat::AsicE => firmica_asic::add_validation_data(
            document_bytes,
            &firmica_asic::AsicValidationData {
                certificates: material.certificates.clone(),
                crls: material.crls.clone(),
                ocsps: material.ocsps.clone(),
            },
        )
        .map_err(|_| LtvError::EncodingFailed),
        #[cfg(feature = "jades")]
        SignatureFormat::Jades => firmica_jades::add_validation_data(
            document_bytes,
            &firmica_jades::JadesValidationData {
                certificates: material.certificates.clone(),
                crls: material.crls.clone(),
                ocsps: material.ocsps.clone(),
            },
        )
        .map_err(|_| LtvError::EncodingFailed),
        #[cfg(feature = "cbades")]
        SignatureFormat::Cbades => firmica_cbades::add_validation_data(
            document_bytes,
            &firmica_cbades::CbadesValidationData {
                certificates: material.certificates.clone(),
                crls: material.crls.clone(),
                ocsps: material.ocsps.clone(),
            },
        )
        .map_err(|_| LtvError::EncodingFailed),
        #[allow(unreachable_patterns)]
        _ => Err(LtvError::UnsupportedFormat),
    }
}

/// Append a cryptographically verified RFC 3161 archive or document timestamp
/// (**B-LTA**) to a valid PAdES, CAdES, XAdES, ASiC-S/E, JAdES, or CB-AdES document
/// using a caller-supplied sans-IO TSA exchange callback.
///
/// `exchange_tsa` receives only the DER-encoded RFC 3161 `TimeStampReq` containing
/// the hash imprint (never raw document bytes) and returns the DER `TimeStampResp`.
pub fn upgrade_archive_timestamp<F>(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, LtvError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, LtvError>,
{
    upgrade_archive_timestamp_with_pdf_password(
        document_bytes,
        original_bytes,
        tsa_digest,
        nonce,
        None,
        exchange_tsa,
    )
}

/// Password-aware variant of [`upgrade_archive_timestamp`] supporting encrypted PDFs.
pub fn upgrade_archive_timestamp_with_pdf_password<F>(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    pdf_password: Option<&secrecy::SecretString>,
    exchange_tsa: F,
) -> Result<Vec<u8>, LtvError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, LtvError>,
{
    if nonce == 0 {
        return Err(LtvError::TimestampFailed);
    }
    let format = eligible_ltv_format(document_bytes, original_bytes, pdf_password)?;
    #[cfg(not(feature = "pades"))]
    let _ = pdf_password;
    #[cfg(not(any(feature = "pades", feature = "cades")))]
    let _ = (tsa_digest, exchange_tsa);
    match format {
        #[cfg(feature = "pades")]
        SignatureFormat::Pades => {
            let mut tsa_err: Option<LtvError> = None;
            let res = firmica_pades::timestamp_pdf_with_digest_and_password(
                document_bytes,
                tsa_digest,
                nonce,
                pdf_password,
                |req_der| match exchange_tsa(req_der) {
                    Ok(resp) => Ok(resp),
                    Err(e) => {
                        tsa_err = Some(e);
                        Err(firmica_pades::PadesError::Encoding)
                    }
                },
            );
            if let Some(e) = tsa_err {
                return Err(e);
            }
            res.map_err(|_| LtvError::TimestampFailed)
        }
        #[cfg(feature = "cades")]
        SignatureFormat::Cades => {
            let imprint = firmica_cades::build_archive_timestamp_v3_input(
                document_bytes,
                original_bytes,
                tsa_digest,
            )
            .map_err(|_| LtvError::EncodingFailed)?;
            let req = firmica_cades::build_timestamp_request(tsa_digest, &imprint, nonce)
                .map_err(|_| LtvError::EncodingFailed)?;
            let resp = exchange_tsa(&req)?;
            let token = firmica_cades::extract_verified_timestamp_token(&resp, &imprint, nonce)
                .map_err(|_| LtvError::TimestampFailed)?;
            firmica_cades::add_archive_timestamp_v3(document_bytes, &token)
                .map_err(|_| LtvError::EncodingFailed)
        }
        #[cfg(all(feature = "xades", feature = "cades"))]
        SignatureFormat::Xades => {
            let imprint = firmica_xades::archive_timestamp_input(document_bytes)
                .map_err(|_| LtvError::EncodingFailed)?;
            let req = firmica_cades::build_timestamp_request(tsa_digest, &imprint, nonce)
                .map_err(|_| LtvError::EncodingFailed)?;
            let resp = exchange_tsa(&req)?;
            let token = firmica_cades::extract_verified_timestamp_token(&resp, &imprint, nonce)
                .map_err(|_| LtvError::TimestampFailed)?;
            firmica_xades::add_archive_timestamp(document_bytes, &token)
                .map_err(|_| LtvError::EncodingFailed)
        }
        #[cfg(all(feature = "asic", feature = "cades"))]
        SignatureFormat::AsicS | SignatureFormat::AsicE => {
            let mut tsa_err: Option<LtvError> = None;
            let res = firmica_asic::add_archive_timestamp(document_bytes, tsa_digest, |imprint| {
                let req = firmica_cades::build_timestamp_request(tsa_digest, imprint, nonce)
                    .map_err(|_| LtvError::EncodingFailed)?;
                let resp = match exchange_tsa(&req) {
                    Ok(r) => r,
                    Err(e) => {
                        tsa_err = Some(e);
                        return Err(e);
                    }
                };
                firmica_cades::extract_verified_timestamp_token(&resp, imprint, nonce)
                    .map_err(|_| LtvError::TimestampFailed)
            });
            if let Some(e) = tsa_err {
                return Err(e);
            }
            res.map_err(|_| LtvError::EncodingFailed)
        }
        #[cfg(all(feature = "jades", feature = "cades"))]
        SignatureFormat::Jades => {
            let imprint = firmica_jades::archive_timestamp_input(document_bytes)
                .map_err(|_| LtvError::EncodingFailed)?;
            let req = firmica_cades::build_timestamp_request(tsa_digest, &imprint, nonce)
                .map_err(|_| LtvError::EncodingFailed)?;
            let resp = exchange_tsa(&req)?;
            let token = firmica_cades::extract_verified_timestamp_token(&resp, &imprint, nonce)
                .map_err(|_| LtvError::TimestampFailed)?;
            firmica_jades::add_archive_timestamp(document_bytes, &token)
                .map_err(|_| LtvError::EncodingFailed)
        }
        #[cfg(all(feature = "cbades", feature = "cades"))]
        SignatureFormat::Cbades => {
            let imprint = firmica_cbades::archive_timestamp_input(document_bytes, original_bytes)
                .map_err(|_| LtvError::EncodingFailed)?;
            let req = firmica_cades::build_timestamp_request(tsa_digest, &imprint, nonce)
                .map_err(|_| LtvError::EncodingFailed)?;
            let resp = exchange_tsa(&req)?;
            let token = firmica_cades::extract_verified_timestamp_token(&resp, &imprint, nonce)
                .map_err(|_| LtvError::TimestampFailed)?;
            firmica_cbades::add_archive_timestamp(document_bytes, original_bytes, &token)
                .map_err(|_| LtvError::EncodingFailed)
        }
        #[allow(unreachable_patterns)]
        _ => Err(LtvError::UnsupportedFormat),
    }
}

fn eligible_ltv_format(
    document_bytes: &[u8],
    original_bytes: Option<&[u8]>,
    pdf_password: Option<&secrecy::SecretString>,
) -> Result<SignatureFormat, LtvError> {
    let Verification::Signatures(sigs) = crate::verification::verify_with_options(
        document_bytes,
        original_bytes,
        &crate::verification::VerifyOptions {
            pdf_password,
            ..crate::verification::VerifyOptions::default()
        },
    ) else {
        return Err(LtvError::NoEligibleSignature);
    };
    let Some(first_valid) = sigs.iter().find(|s| s.check.status == Integrity::Valid) else {
        return Err(LtvError::NoEligibleSignature);
    };
    Ok(first_valid.format)
}
