use super::{
    review::{permitted_assessment, require_capability},
    ApprovalError, SigningReview,
};
use firmica_asic::{AsicPayload, AsicSignatureKind, AsicSigningOptions};
use firmica_cades::SigningOptions;
use firmica_jades::JadesOptions;
use firmica_pades::PadesError;
use firmica_signing::{
    format::{AsicContainerKind, AsicSignatureFormat, Format, JadesSerialization, SignOperation},
    DigestAlgorithm, SigningKey,
};
use std::time::SystemTime;

/// Approval for one execution attempt. Has no `Clone` or `Debug` implementation.
pub struct ApprovedSignature(pub(super) SigningReview);

impl ApprovedSignature {
    /// Recheck the selected identity, capability, and certificate constraints, then sign.
    ///
    /// Consumes approval on success or failure. Uses the local clock immediately
    /// before encoding; the resulting claimed signing time is not trusted time.
    /// The provider must honor the [`SigningKey`] contract, including verification
    /// against its selected certificate. Perform this blocking work off the main thread.
    ///
    /// **Before publishing any returned bytes**, complete the provider's required
    /// cleanup and check its result (for example, `WorkerKey::close`). Cleanup failure
    /// must discard the signature. This borrowed-key API does not close the provider.
    ///
    /// # Errors
    /// Identity changes, lost capability, newly applicable restrictions and encoder/
    /// provider errors return no output. Preflight failures do not invoke the key.
    pub fn sign(self, key: &mut dyn SigningKey) -> Result<Vec<u8>, ApprovalError> {
        self.sign_at(key, SystemTime::now())
    }

    /// Recheck identity, capability, and certificate constraints, sign, and upgrade
    /// the signature to **-T** (CAdES-T, PAdES-T, or XAdES-T) using an explicit
    /// RFC 3161 exchange callback.
    ///
    /// `exchange_tsa` receives only a DER-encoded RFC 3161 `TimeStampReq` containing
    /// the SHA-256 digest of the signature value (never raw document bytes) and must
    /// return the DER `TimeStampResp`. The response status, CMS signature,
    /// `messageImprint`, and `nonce` are cryptographically verified before embedding.
    ///
    /// **Before publishing any returned bytes**, complete the provider's required
    /// cleanup and check its result.
    ///
    /// # Errors
    /// Fails closed without invoking the key if `nonce == 0`, if CAdES countersignature
    /// timestamping is requested, or if preflight checks fail. Returns
    /// [`ApprovalError::TimestampFailed`] if the TSA exchange or token verification fails.
    pub fn sign_with_timestamp<F>(
        self,
        key: &mut dyn SigningKey,
        nonce: u64,
        exchange_tsa: F,
    ) -> Result<Vec<u8>, ApprovalError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
    {
        self.sign_with_timestamp_digest(key, DigestAlgorithm::Sha256, nonce, exchange_tsa)
    }

    /// Crypto-agile variant of [`Self::sign_with_timestamp`] allowing SHA-256,
    /// SHA-384, or SHA-512 for the RFC 3161 `TimeStampReq` message imprint digest.
    pub fn sign_with_timestamp_digest<F>(
        self,
        key: &mut dyn SigningKey,
        tsa_digest: DigestAlgorithm,
        nonce: u64,
        exchange_tsa: F,
    ) -> Result<Vec<u8>, ApprovalError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
    {
        self.sign_at_with_timestamp(key, SystemTime::now(), tsa_digest, nonce, exchange_tsa)
    }

    pub(super) fn sign_at(
        self,
        key: &mut dyn SigningKey,
        now: SystemTime,
    ) -> Result<Vec<u8>, ApprovalError> {
        let review = self.0;
        if key.identity() != &review.identity {
            return Err(ApprovalError::IdentityChanged);
        }
        require_capability(key.capabilities(), review.algorithm)?;
        let assessment = permitted_assessment(&review.identity.certificate_der, now)?;
        let doc_name = review.document_name().to_owned();
        Ok(match review.format {
            Format::Cades(options) => {
                let signing_options = SigningOptions {
                    algorithm: review.algorithm,
                    mode: options.mode,
                    signing_time: assessment.assessed_at(),
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                };
                match options.operation {
                    SignOperation::Sign => {
                        firmica_cades::sign(key, &review.document, signing_options)?
                    }
                    SignOperation::Cosign => {
                        firmica_cades::cosign(key, &review.document, signing_options)?
                    }
                    SignOperation::Countersign => firmica_cades::countersign_with_target(
                        key,
                        &review.document,
                        signing_options,
                        options.countersign_target,
                    )?,
                }
            }
            Format::Pades(options) => firmica_pades::sign(
                key,
                &review.document,
                review.algorithm,
                &options,
                assessment.assessed_at(),
            )?,
            Format::Xades(options) => match options.operation {
                SignOperation::Sign => firmica_xades::sign(
                    key,
                    &review.document,
                    review.algorithm,
                    options,
                    assessment.assessed_at(),
                )?,
                SignOperation::Cosign => firmica_xades::cosign(
                    key,
                    &review.document,
                    review.algorithm,
                    options,
                    assessment.assessed_at(),
                )?,
                SignOperation::Countersign => firmica_xades::countersign(
                    key,
                    &review.document,
                    review.algorithm,
                    options,
                    assessment.assessed_at(),
                )?,
            },
            Format::Asic(options) => {
                let entry_name = sanitize_asic_entry_name(&doc_name);
                let payload = AsicPayload {
                    name: &entry_name,
                    mime_type: None,
                    bytes: &review.document,
                };
                let asic_opts = AsicSigningOptions {
                    signature_kind: match options.signature_format {
                        AsicSignatureFormat::Cades => AsicSignatureKind::Cades,
                        AsicSignatureFormat::Xades => AsicSignatureKind::Xades,
                    },
                    algorithm: review.algorithm,
                    signing_time: assessment.assessed_at(),
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                };
                match options.kind {
                    AsicContainerKind::Simple => {
                        firmica_asic::sign_asic_s(key, payload, asic_opts)?
                    }
                    AsicContainerKind::Extended => {
                        firmica_asic::sign_asic_e(key, &[payload], asic_opts)?
                    }
                }
            }
            Format::Jades(options) => {
                let jades_opts = JadesOptions {
                    content_type: options.content_type,
                    policy: options.policy,
                    production_place: options.production_place,
                };
                let encoded = match options.serialization {
                    JadesSerialization::Compact => firmica_jades::sign_compact(
                        key,
                        &review.document,
                        review.algorithm,
                        &jades_opts,
                        assessment.assessed_at(),
                    )?,
                    JadesSerialization::FlattenedJson => firmica_jades::sign_json(
                        key,
                        &review.document,
                        review.algorithm,
                        &jades_opts,
                        assessment.assessed_at(),
                    )?,
                };
                encoded.into_bytes()
            }
            _ => return Err(ApprovalError::UnsupportedAlgorithm),
        })
    }

    fn sign_at_with_timestamp<F>(
        self,
        key: &mut dyn SigningKey,
        now: SystemTime,
        tsa_digest: DigestAlgorithm,
        nonce: u64,
        exchange_tsa: F,
    ) -> Result<Vec<u8>, ApprovalError>
    where
        F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
    {
        let review = self.0;
        if nonce == 0 {
            return Err(ApprovalError::TimestampFailed);
        }
        if matches!(
            &review.format,
            Format::Cades(options) if options.operation == SignOperation::Countersign
        ) || matches!(
            &review.format,
            Format::Xades(options) if options.operation == SignOperation::Countersign
        ) {
            return Err(ApprovalError::TimestampFailed);
        }
        if key.identity() != &review.identity {
            return Err(ApprovalError::IdentityChanged);
        }
        require_capability(key.capabilities(), review.algorithm)?;
        let assessment = permitted_assessment(&review.identity.certificate_der, now)?;
        match review.format {
            Format::Cades(options) => {
                let signing_options = SigningOptions {
                    algorithm: review.algorithm,
                    mode: options.mode,
                    signing_time: assessment.assessed_at(),
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                };
                let (cms, sig_bytes) = match options.operation {
                    SignOperation::Sign => {
                        let cms = firmica_cades::sign(key, &review.document, signing_options)?;
                        let sig = firmica_cades::latest_signature_value(&cms)
                            .map_err(|_| ApprovalError::TimestampFailed)?;
                        (cms, sig)
                    }
                    SignOperation::Cosign => firmica_cades::cosign_with_signature_value(
                        key,
                        &review.document,
                        signing_options,
                    )?,
                    SignOperation::Countersign => return Err(ApprovalError::TimestampFailed),
                };
                let token = fetch_verified_token(tsa_digest, &sig_bytes, nonce, exchange_tsa)?;
                firmica_cades::add_timestamp_token_for_signature(&cms, &sig_bytes, &token)
                    .map_err(|_| ApprovalError::TimestampFailed)
            }
            Format::Pades(options) => {
                let mut tsa_error: Option<ApprovalError> = None;
                let result = firmica_pades::sign_with_timestamp(
                    key,
                    &review.document,
                    review.algorithm,
                    &options,
                    assessment.assessed_at(),
                    |sig_bytes| match fetch_verified_token(
                        tsa_digest,
                        sig_bytes,
                        nonce,
                        exchange_tsa,
                    ) {
                        Ok(token) => Ok(token),
                        Err(error) => {
                            tsa_error = Some(error);
                            Err(PadesError::Encoding)
                        }
                    },
                );
                if let Some(error) = tsa_error {
                    return Err(error);
                }
                Ok(result?)
            }
            Format::Xades(options) => {
                let xml = match options.operation {
                    SignOperation::Sign => firmica_xades::sign(
                        key,
                        &review.document,
                        review.algorithm,
                        options,
                        assessment.assessed_at(),
                    )?,
                    SignOperation::Cosign => firmica_xades::cosign(
                        key,
                        &review.document,
                        review.algorithm,
                        options,
                        assessment.assessed_at(),
                    )?,
                    SignOperation::Countersign => {
                        return Err(firmica_xades::XadesError::InvalidXml.into());
                    }
                };
                let sig_c14n = firmica_xades::latest_signature_value_c14n(&xml)
                    .map_err(|_| ApprovalError::TimestampFailed)?;
                let token = fetch_verified_token(tsa_digest, &sig_c14n, nonce, exchange_tsa)?;
                firmica_xades::add_timestamp_token(&xml, &token)
                    .map_err(|_| ApprovalError::TimestampFailed)
            }
            Format::Asic(_) => Err(ApprovalError::TimestampFailed),
            Format::Jades(options) => {
                if options.serialization != JadesSerialization::FlattenedJson {
                    return Err(ApprovalError::TimestampFailed);
                }
                let jades_opts = JadesOptions {
                    content_type: options.content_type,
                    policy: options.policy,
                    production_place: options.production_place,
                };
                let mut tsa_error: Option<ApprovalError> = None;
                let result = firmica_jades::sign_json_with_timestamp(
                    key,
                    &review.document,
                    review.algorithm,
                    &jades_opts,
                    assessment.assessed_at(),
                    |sig_b64| match fetch_verified_token(tsa_digest, sig_b64, nonce, exchange_tsa) {
                        Ok(token) => Ok(token),
                        Err(error) => {
                            tsa_error = Some(error);
                            Err(())
                        }
                    },
                );
                if let Some(error) = tsa_error {
                    return Err(error);
                }
                Ok(result?.into_bytes())
            }
            _ => Err(ApprovalError::TimestampFailed),
        }
    }
}

fn sanitize_asic_entry_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("document.bin");
    let clean: String = base
        .chars()
        .filter(|ch| !ch.is_control() && !matches!(ch, '/' | '\\' | '\0' | ':'))
        .take(128)
        .collect();
    let trimmed = clean.trim_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("mimetype") {
        "document.bin".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn fetch_verified_token<F>(
    tsa_digest: DigestAlgorithm,
    signature_bytes: &[u8],
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    let request_der = firmica_cades::build_timestamp_request(tsa_digest, signature_bytes, nonce)
        .map_err(|_| ApprovalError::TimestampFailed)?;
    let response_der = exchange_tsa(&request_der)?;
    firmica_cades::extract_verified_timestamp_token(&response_der, signature_bytes, nonce)
        .map_err(|_| ApprovalError::TimestampFailed)
}

/// Append an incremental RFC 3161 Document Timestamp (`/Type /DocTimeStamp`,
/// `/SubFilter /ETSI.RFC3161`) to a PDF (signed or unsigned) using SHA-256.
pub fn timestamp_pdf<F>(pdf: &[u8], nonce: u64, exchange_tsa: F) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    timestamp_pdf_with_digest(pdf, DigestAlgorithm::Sha256, nonce, exchange_tsa)
}

/// Crypto-agile variant of [`timestamp_pdf`] allowing SHA-256, SHA-384, or SHA-512
/// for the RFC 3161 `TimeStampReq` message imprint digest.
pub fn timestamp_pdf_with_digest<F>(
    pdf: &[u8],
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    if nonce == 0 {
        return Err(ApprovalError::TimestampFailed);
    }
    let mut tsa_error: Option<ApprovalError> = None;
    let result = firmica_pades::timestamp_pdf_with_digest(pdf, tsa_digest, nonce, |request_der| {
        match exchange_tsa(request_der) {
            Ok(resp) => Ok(resp),
            Err(error) => {
                tsa_error = Some(error);
                Err(PadesError::Encoding)
            }
        }
    });
    if let Some(error) = tsa_error {
        return Err(error);
    }
    result.map_err(|error| match error {
        PadesError::Cades(_) | PadesError::Encoding => ApprovalError::TimestampFailed,
        other => ApprovalError::Pades(other),
    })
}
