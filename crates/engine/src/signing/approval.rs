use super::{
    review::{permitted_assessment, prepare_format_for_slice, require_capability},
    ApprovalError, SigningReview,
};
#[cfg(feature = "asic")]
use firmica_asic::{AsicPayload, AsicSignatureKind, AsicSigningOptions};
#[cfg(feature = "cades")]
use firmica_cades::SigningOptions;
#[cfg(feature = "jades")]
use firmica_jades::JadesOptions;
#[cfg(feature = "pades")]
use firmica_pades::PadesError;
#[cfg(feature = "jades")]
use firmica_signing::format::JadesSerialization;
#[cfg(any(feature = "cades", feature = "xades"))]
use firmica_signing::format::SignOperation;
#[cfg(feature = "asic")]
use firmica_signing::format::{AsicContainerKind, AsicSignatureFormat};
use firmica_signing::{
    format::Format, limits::MAX_CONTENT_BYTES, DigestAlgorithm, SignatureAlgorithm, SigningKey,
};
use firmica_validation::CertificateAssessment;
use std::time::SystemTime;

/// Programmatically sign `document` in one call for non-interactive server and
/// CLI workflows.
///
/// Enforces the exact same leaf certificate constraints, size limits, and format
/// preflight checks as [`SigningReview::prepare`] followed by [`ApprovedSignature::sign`],
/// without constructing an unused UI PDF preview.
/// Interactive applications should use [`SigningReview::prepare`] directly so the
/// user reviews the frozen document hash and options before approval.
pub fn sign(
    document_name: impl Into<String>,
    document: Vec<u8>,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
) -> Result<Vec<u8>, ApprovalError> {
    let name = document_name.into();
    sign_slice_at_with_pdf_password(
        &name,
        &document,
        key,
        algorithm,
        format,
        firmica_validation::current_time(),
        None,
    )
}

/// Zero-copy borrowed-slice non-interactive signing helper.
///
/// Enforces the exact same leaf certificate constraints, size limits, and format
/// preflight checks as [`SigningReview::prepare`] without copying `document` or
/// generating an unused UI PDF preview.
pub fn sign_bytes(
    document_name: impl Into<String>,
    document: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
) -> Result<Vec<u8>, ApprovalError> {
    let name = document_name.into();
    sign_slice_at_with_pdf_password(
        &name,
        document,
        key,
        algorithm,
        format,
        firmica_validation::current_time(),
        None,
    )
}

/// Zero-copy deterministic-clock, password-aware non-interactive signing helper.
///
/// Avoids copying `document` or allocating an interactive [`SigningReview`] while
/// running the exact same name/size/identity/certificate/format preflight checks.
pub fn sign_slice_at_with_pdf_password(
    document_name: &str,
    document: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
    now: SystemTime,
    pdf_password: Option<&secrecy::SecretString>,
) -> Result<Vec<u8>, ApprovalError> {
    if document_name.len() > 4096 || document_name.trim().is_empty() {
        return Err(ApprovalError::InvalidDocumentName);
    }
    if document.len() > MAX_CONTENT_BYTES || !key.identity().within_limits() {
        return Err(ApprovalError::InputTooLarge);
    }
    require_capability(key.capabilities(), algorithm)?;
    let assessment = permitted_assessment(&key.identity().certificate_der, now)?;
    let mut format = format.into();
    prepare_format_for_slice(document, &assessment, now, &mut format, pdf_password, false)?;
    execute_format_sign(
        document_name,
        document,
        key,
        algorithm,
        format,
        &assessment,
        pdf_password,
    )
}

/// Deterministic-clock, password-aware variant of [`sign`].
pub fn sign_at_with_pdf_password(
    document_name: impl Into<String>,
    document: Vec<u8>,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
    now: SystemTime,
    pdf_password: Option<secrecy::SecretString>,
) -> Result<Vec<u8>, ApprovalError> {
    let name = document_name.into();
    sign_slice_at_with_pdf_password(
        &name,
        &document,
        key,
        algorithm,
        format,
        now,
        pdf_password.as_ref(),
    )
}

/// Stream-sign an arbitrarily large detached document from `reader` in 64 KiB chunks
/// into a detached CAdES CMS `SignedData` container (O(1) RAM, lifting the 16 MiB
/// in-memory `MAX_CONTENT_BYTES` bound).
///
/// Enforces the same leaf-certificate assessment, capability, and identity-limit
/// checks as [`sign`]. When `max_bytes` is `Some(limit)`, rejects streams exceeding
/// `limit` bytes.
#[cfg(feature = "cades")]
pub fn sign_detached_cades_reader<R: std::io::Read>(
    reader: &mut R,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: firmica_signing::format::CadesOptions,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>, ApprovalError> {
    sign_detached_cades_reader_at(
        reader,
        key,
        algorithm,
        options,
        firmica_validation::current_time(),
        max_bytes,
    )
}

/// Deterministic-clock variant of [`sign_detached_cades_reader`].
#[cfg(feature = "cades")]
pub fn sign_detached_cades_reader_at<R: std::io::Read>(
    reader: &mut R,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: firmica_signing::format::CadesOptions,
    now: SystemTime,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>, ApprovalError> {
    if options.operation != SignOperation::Sign {
        return Err(ApprovalError::UnsupportedFormat);
    }
    if !key.identity().within_limits() {
        return Err(ApprovalError::InputTooLarge);
    }
    require_capability(key.capabilities(), algorithm)?;
    let assessment = permitted_assessment(&key.identity().certificate_der, now)?;
    let signing_options = SigningOptions {
        algorithm,
        mode: firmica_signing::format::ContentMode::Detached,
        signing_time: assessment.assessed_at(),
        policy: options.policy,
        claimed_roles: options.claimed_roles,
    };
    let ext = firmica_cades::CadesExtendedOptions {
        production_place: options.production_place,
        ..Default::default()
    };
    Ok(firmica_cades::sign_detached_reader(
        key,
        reader,
        signing_options,
        &ext,
        max_bytes,
    )?)
}

/// Stream-sign an arbitrarily large detached document from `reader` in 64 KiB chunks
/// into a detached **CAdES-T** CMS `SignedData` container (O(1) RAM) by calling
/// `exchange_tsa` with the DER-encoded RFC 3161 `TimeStampReq` over the CMS signature
/// value and embedding the cryptographically verified `TimeStampToken`.
#[cfg(feature = "cades")]
#[allow(clippy::too_many_arguments)]
pub fn sign_detached_cades_reader_with_timestamp<R, F>(
    reader: &mut R,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: firmica_signing::format::CadesOptions,
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    max_bytes: Option<u64>,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    R: std::io::Read,
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    sign_detached_cades_reader_at_with_timestamp(
        reader,
        key,
        algorithm,
        options,
        firmica_validation::current_time(),
        tsa_digest,
        nonce,
        max_bytes,
        exchange_tsa,
    )
}

/// Deterministic-clock variant of [`sign_detached_cades_reader_with_timestamp`].
#[cfg(feature = "cades")]
#[allow(clippy::too_many_arguments)]
pub fn sign_detached_cades_reader_at_with_timestamp<R, F>(
    reader: &mut R,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: firmica_signing::format::CadesOptions,
    now: SystemTime,
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    max_bytes: Option<u64>,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    R: std::io::Read,
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    if nonce == 0 {
        return Err(ApprovalError::TimestampFailed);
    }
    let cms = sign_detached_cades_reader_at(reader, key, algorithm, options, now, max_bytes)?;
    let sig_value = firmica_cades::latest_signature_value(&cms)?;
    let req_der = firmica_cades::build_timestamp_request(tsa_digest, &sig_value, nonce)
        .map_err(|_| ApprovalError::TimestampFailed)?;
    let resp_der = exchange_tsa(&req_der)?;
    let token_der = firmica_cades::extract_verified_timestamp_token(&resp_der, &sig_value, nonce)
        .map_err(|_| ApprovalError::TimestampFailed)?;
    firmica_cades::add_timestamp_token(&cms, &token_der).map_err(Into::into)
}

/// Programmatically sign `document` and attach a verified SHA-256 RFC 3161 (`-T`)
/// timestamp via `exchange_tsa`.
pub fn sign_with_timestamp<F>(
    document_name: impl Into<String>,
    document: Vec<u8>,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    sign_with_timestamp_digest(
        document_name,
        document,
        key,
        algorithm,
        format,
        DigestAlgorithm::Sha256,
        nonce,
        exchange_tsa,
    )
}

/// Borrowed-slice, password-aware non-interactive timestamped (`-T`) signing helper.
///
/// Enforces the exact same leaf certificate constraints, size limits, and format
/// preflight checks as [`sign_with_timestamp_digest`], without constructing an unused
/// UI PDF preview, and supports encrypted PDFs via `pdf_password`.
#[allow(clippy::too_many_arguments)]
pub fn sign_bytes_with_timestamp_and_password<F>(
    document_name: impl Into<String>,
    document: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    pdf_password: Option<&secrecy::SecretString>,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    let now = firmica_validation::current_time();
    let cloned_pw = pdf_password
        .map(|pw| secrecy::SecretString::from(secrecy::ExposeSecret::expose_secret(pw).to_owned()));
    let review = SigningReview::prepare_headless_at(
        document_name.into(),
        document.to_vec(),
        key.identity(),
        key.capabilities(),
        algorithm,
        format,
        now,
        cloned_pw,
    )?;
    review
        .approve()
        .sign_at_with_timestamp(key, now, tsa_digest, nonce, exchange_tsa)
}

/// Borrowed-slice non-interactive SHA-256 RFC 3161 (`-T`) timestamped signing helper.
pub fn sign_bytes_with_timestamp<F>(
    document_name: impl Into<String>,
    document: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    sign_bytes_with_timestamp_and_password(
        document_name,
        document,
        key,
        algorithm,
        format,
        DigestAlgorithm::Sha256,
        nonce,
        None,
        exchange_tsa,
    )
}

/// Crypto-agile variant of [`sign_with_timestamp`] accepting SHA-256, SHA-384, or
/// SHA-512 for the RFC 3161 message imprint digest.
#[allow(clippy::too_many_arguments)]
pub fn sign_with_timestamp_digest<F>(
    document_name: impl Into<String>,
    document: Vec<u8>,
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: impl Into<Format>,
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    let now = firmica_validation::current_time();
    let review = SigningReview::prepare_headless_at(
        document_name.into(),
        document,
        key.identity(),
        key.capabilities(),
        algorithm,
        format,
        now,
        None,
    )?;
    review
        .approve()
        .sign_at_with_timestamp(key, now, tsa_digest, nonce, exchange_tsa)
}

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
        self.sign_at(key, firmica_validation::current_time())
    }

    /// Recheck identity, capability, and certificate constraints, sign, and upgrade
    /// the signature to **-T** (CAdES-T, PAdES-T, XAdES-T, or JAdES-B-T) using an
    /// explicit RFC 3161 exchange callback.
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
    /// Fails closed without invoking the key if `nonce == 0`, if countersignature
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
        self.sign_at_with_timestamp(
            key,
            firmica_validation::current_time(),
            tsa_digest,
            nonce,
            exchange_tsa,
        )
    }

    /// Deterministic-clock variant of [`Self::sign`], using `now` for certificate
    /// constraint checks and claimed signing time.
    pub fn sign_at(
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
        execute_format_sign(
            &review.name,
            &review.document,
            key,
            review.algorithm,
            review.format,
            &assessment,
            review.pdf_password.as_ref(),
        )
    }

    /// Deterministic-clock variant of [`Self::sign_with_timestamp_digest`].
    pub fn sign_at_with_timestamp<F>(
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
        if key.identity() != &review.identity {
            return Err(ApprovalError::IdentityChanged);
        }
        require_capability(key.capabilities(), review.algorithm)?;
        let assessment = permitted_assessment(&review.identity.certificate_der, now)?;
        #[cfg(not(feature = "cades"))]
        let _ = (assessment, tsa_digest, exchange_tsa);
        #[cfg(all(feature = "asic", feature = "cades"))]
        let document_name = review.document_name().to_owned();
        match review.format {
            #[cfg(feature = "cades")]
            Format::Cades(options) => {
                let signing_options = SigningOptions {
                    algorithm: review.algorithm,
                    mode: options.mode,
                    signing_time: assessment.assessed_at(),
                    policy: options.policy,
                    claimed_roles: options.claimed_roles,
                };
                let ext = firmica_cades::CadesExtendedOptions {
                    production_place: options.production_place.clone(),
                    ..Default::default()
                };
                let (cms, sig_bytes) = match options.operation {
                    SignOperation::Sign => {
                        let cms = firmica_cades::sign_with_location(
                            key,
                            &review.document,
                            signing_options,
                            options.production_place.as_ref(),
                        )?;
                        let sig = firmica_cades::latest_signature_value(&cms)
                            .map_err(|_| ApprovalError::TimestampFailed)?;
                        (cms, sig)
                    }
                    SignOperation::Cosign => firmica_cades::cosign_with_ext(
                        key,
                        &review.document,
                        signing_options,
                        &ext,
                    )?,
                    SignOperation::Countersign => {
                        let (cms, sigs) = firmica_cades::countersign_with_ext(
                            key,
                            &review.document,
                            signing_options,
                            options.countersign_target,
                            &ext,
                        )?;
                        let [only_sig]: [Vec<u8>; 1] = sigs
                            .try_into()
                            .map_err(|_| ApprovalError::TimestampFailed)?;
                        (cms, only_sig)
                    }
                };
                let token = fetch_verified_token(tsa_digest, &sig_bytes, nonce, exchange_tsa)?;
                firmica_cades::add_timestamp_token_for_signature(&cms, &sig_bytes, &token)
                    .map_err(|_| ApprovalError::TimestampFailed)
            }
            #[cfg(feature = "pades")]
            Format::Pades(options) => {
                let mut tsa_error: Option<ApprovalError> = None;
                let result = firmica_pades::sign_with_timestamp_and_password(
                    key,
                    &review.document,
                    review.algorithm,
                    &options,
                    assessment.assessed_at(),
                    review.pdf_password.as_ref(),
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
            #[cfg(all(feature = "xades", feature = "cades"))]
            Format::Xades(options) => match options.operation {
                SignOperation::Sign => {
                    let xml = firmica_xades::sign(
                        key,
                        &review.document,
                        review.algorithm,
                        options,
                        assessment.assessed_at(),
                    )?;
                    let sig_c14n = firmica_xades::latest_signature_value_c14n(&xml)
                        .map_err(|_| ApprovalError::TimestampFailed)?;
                    let token = fetch_verified_token(tsa_digest, &sig_c14n, nonce, exchange_tsa)?;
                    firmica_xades::add_timestamp_token(&xml, &token)
                        .map_err(|_| ApprovalError::TimestampFailed)
                }
                SignOperation::Cosign => {
                    let xml = firmica_xades::cosign(
                        key,
                        &review.document,
                        review.algorithm,
                        options,
                        assessment.assessed_at(),
                    )?;
                    let sig_c14n = firmica_xades::latest_signature_value_c14n(&xml)
                        .map_err(|_| ApprovalError::TimestampFailed)?;
                    let token = fetch_verified_token(tsa_digest, &sig_c14n, nonce, exchange_tsa)?;
                    firmica_xades::add_timestamp_token(&xml, &token)
                        .map_err(|_| ApprovalError::TimestampFailed)
                }
                SignOperation::Countersign => {
                    let (xml, new_ids) = firmica_xades::countersign_with_ids(
                        key,
                        &review.document,
                        review.algorithm,
                        options,
                        assessment.assessed_at(),
                    )?;
                    let [only_id]: [String; 1] = new_ids
                        .try_into()
                        .map_err(|_| ApprovalError::TimestampFailed)?;
                    let sig_c14n = firmica_xades::signature_value_c14n_for_id(&xml, Some(&only_id))
                        .map_err(|_| ApprovalError::TimestampFailed)?;
                    let token = fetch_verified_token(tsa_digest, &sig_c14n, nonce, exchange_tsa)?;
                    firmica_xades::add_timestamp_token_for_id(&xml, Some(&only_id), &token)
                        .map_err(|_| ApprovalError::TimestampFailed)
                }
            },
            #[cfg(all(feature = "asic", feature = "cades"))]
            Format::Asic(options) => {
                let entry_name = sanitize_asic_entry_name(&document_name);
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
                let container = match options.kind {
                    AsicContainerKind::Simple => {
                        firmica_asic::sign_asic_s(key, payload, asic_opts)?
                    }
                    AsicContainerKind::Extended => {
                        firmica_asic::sign_asic_e(key, &[payload], asic_opts)?
                    }
                };
                let target = firmica_asic::signature_timestamp_input(&container)
                    .map_err(|_| ApprovalError::TimestampFailed)?;
                let token = fetch_verified_token(tsa_digest, &target, nonce, exchange_tsa)?;
                firmica_asic::add_signature_timestamp(&container, &token)
                    .map_err(|_| ApprovalError::TimestampFailed)
            }
            #[cfg(all(feature = "jades", feature = "cades"))]
            Format::Jades(options) => {
                if options.serialization == JadesSerialization::Compact {
                    return Err(ApprovalError::TimestampFailed);
                }
                let jades_opts = JadesOptions {
                    content_type: options.content_type,
                    policy: options.policy,
                    production_place: options.production_place,
                };
                let mut tsa_error: Option<ApprovalError> = None;
                let ts_cb = |sig_b64: &[u8]| match fetch_verified_token(
                    tsa_digest,
                    sig_b64,
                    nonce,
                    exchange_tsa,
                ) {
                    Ok(token) => Ok(token),
                    Err(error) => {
                        tsa_error = Some(error);
                        Err(())
                    }
                };
                let result = if options.detached {
                    let kind = match options.serialization {
                        JadesSerialization::GeneralJson => {
                            firmica_jades::JadesSerializationKind::GeneralJson
                        }
                        JadesSerialization::FlattenedJson => {
                            firmica_jades::JadesSerializationKind::FlattenedJson
                        }
                        JadesSerialization::Compact => return Err(ApprovalError::TimestampFailed),
                    };
                    firmica_jades::sign_detached_rfc7515_with_timestamp(
                        key,
                        &review.document,
                        review.algorithm,
                        &jades_opts,
                        &firmica_jades::JadesExtendedOptions::default(),
                        assessment.assessed_at(),
                        true,
                        kind,
                        ts_cb,
                    )
                } else {
                    match options.serialization {
                        JadesSerialization::GeneralJson => {
                            firmica_jades::sign_general_json_with_timestamp(
                                key,
                                &review.document,
                                review.algorithm,
                                &jades_opts,
                                assessment.assessed_at(),
                                ts_cb,
                            )
                        }
                        _ => firmica_jades::sign_json_with_timestamp(
                            key,
                            &review.document,
                            review.algorithm,
                            &jades_opts,
                            assessment.assessed_at(),
                            ts_cb,
                        ),
                    }
                };
                if let Some(error) = tsa_error {
                    return Err(error);
                }
                Ok(result?.into_bytes())
            }
            #[cfg(all(feature = "cbades", feature = "cades"))]
            Format::Cbades(options) => {
                let cb_opts = firmica_cbades::CbadesOptions {
                    detached: options.detached,
                    content_type: options.content_type,
                    policy: options.policy,
                    production_place: options.production_place,
                    ..firmica_cbades::CbadesOptions::default()
                };
                let mut tsa_error: Option<ApprovalError> = None;
                let result = firmica_cbades::sign_sign1_with_timestamp(
                    key,
                    &review.document,
                    review.algorithm,
                    &cb_opts,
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
                            Err(firmica_cbades::CbadesError::InvalidTimestamp)
                        }
                    },
                );
                if let Some(error) = tsa_error {
                    return Err(error);
                }
                Ok(result?)
            }
            _ => Err(ApprovalError::TimestampFailed),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn execute_format_sign(
    document_name: &str,
    document: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: Format,
    assessment: &CertificateAssessment,
    pdf_password: Option<&secrecy::SecretString>,
) -> Result<Vec<u8>, ApprovalError> {
    #[cfg(not(feature = "asic"))]
    let _ = document_name;
    #[cfg(not(feature = "pades"))]
    let _ = pdf_password;
    #[cfg(not(any(
        feature = "cades",
        feature = "pades",
        feature = "xades",
        feature = "asic",
        feature = "jades",
        feature = "cbades"
    )))]
    let _ = (document, key, algorithm, assessment);
    Ok(match format {
        #[cfg(feature = "cades")]
        Format::Cades(options) => {
            let signing_options = SigningOptions {
                algorithm,
                mode: options.mode,
                signing_time: assessment.assessed_at(),
                policy: options.policy,
                claimed_roles: options.claimed_roles,
            };
            let ext = firmica_cades::CadesExtendedOptions {
                production_place: options.production_place.clone(),
                ..Default::default()
            };
            match options.operation {
                SignOperation::Sign => firmica_cades::sign_with_location(
                    key,
                    document,
                    signing_options,
                    options.production_place.as_ref(),
                )?,
                SignOperation::Cosign => {
                    firmica_cades::cosign_with_ext(key, document, signing_options, &ext)?.0
                }
                SignOperation::Countersign => {
                    firmica_cades::countersign_with_ext(
                        key,
                        document,
                        signing_options,
                        options.countersign_target,
                        &ext,
                    )?
                    .0
                }
            }
        }
        #[cfg(feature = "pades")]
        Format::Pades(options) => firmica_pades::sign_with_password(
            key,
            document,
            algorithm,
            &options,
            assessment.assessed_at(),
            pdf_password,
        )?,
        #[cfg(feature = "xades")]
        Format::Xades(options) => match options.operation {
            SignOperation::Sign => {
                firmica_xades::sign(key, document, algorithm, options, assessment.assessed_at())?
            }
            SignOperation::Cosign => {
                firmica_xades::cosign(key, document, algorithm, options, assessment.assessed_at())?
            }
            SignOperation::Countersign => firmica_xades::countersign(
                key,
                document,
                algorithm,
                options,
                assessment.assessed_at(),
            )?,
        },
        #[cfg(feature = "asic")]
        Format::Asic(options) => {
            let entry_name = sanitize_asic_entry_name(document_name);
            let payload = AsicPayload {
                name: &entry_name,
                mime_type: None,
                bytes: document,
            };
            let asic_opts = AsicSigningOptions {
                signature_kind: match options.signature_format {
                    AsicSignatureFormat::Cades => AsicSignatureKind::Cades,
                    AsicSignatureFormat::Xades => AsicSignatureKind::Xades,
                },
                algorithm,
                signing_time: assessment.assessed_at(),
                policy: options.policy,
                claimed_roles: options.claimed_roles,
            };
            match options.kind {
                AsicContainerKind::Simple => firmica_asic::sign_asic_s(key, payload, asic_opts)?,
                AsicContainerKind::Extended => {
                    firmica_asic::sign_asic_e(key, &[payload], asic_opts)?
                }
            }
        }
        #[cfg(feature = "jades")]
        Format::Jades(options) => {
            let jades_opts = JadesOptions {
                content_type: options.content_type,
                policy: options.policy,
                production_place: options.production_place,
            };
            let encoded = if options.detached {
                let kind = match options.serialization {
                    JadesSerialization::Compact => firmica_jades::JadesSerializationKind::Compact,
                    JadesSerialization::FlattenedJson => {
                        firmica_jades::JadesSerializationKind::FlattenedJson
                    }
                    JadesSerialization::GeneralJson => {
                        firmica_jades::JadesSerializationKind::GeneralJson
                    }
                };
                firmica_jades::sign_detached_rfc7515(
                    key,
                    document,
                    algorithm,
                    &jades_opts,
                    &firmica_jades::JadesExtendedOptions::default(),
                    assessment.assessed_at(),
                    true,
                    kind,
                )?
            } else {
                match options.serialization {
                    JadesSerialization::Compact => firmica_jades::sign_compact(
                        key,
                        document,
                        algorithm,
                        &jades_opts,
                        assessment.assessed_at(),
                    )?,
                    JadesSerialization::FlattenedJson => firmica_jades::sign_json(
                        key,
                        document,
                        algorithm,
                        &jades_opts,
                        assessment.assessed_at(),
                    )?,
                    JadesSerialization::GeneralJson => firmica_jades::sign_general_json(
                        key,
                        document,
                        algorithm,
                        &jades_opts,
                        assessment.assessed_at(),
                    )?,
                }
            };
            encoded.into_bytes()
        }
        #[cfg(feature = "cbades")]
        Format::Cbades(options) => {
            let cb_opts = firmica_cbades::CbadesOptions {
                detached: options.detached,
                content_type: options.content_type,
                policy: options.policy,
                production_place: options.production_place,
                ..firmica_cbades::CbadesOptions::default()
            };
            firmica_cbades::sign_sign1(
                key,
                document,
                algorithm,
                &cb_opts,
                assessment.assessed_at(),
            )?
        }
        _ => return Err(ApprovalError::UnsupportedFormat),
    })
}

#[cfg(feature = "asic")]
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

#[cfg(feature = "cades")]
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
#[cfg(feature = "pades")]
pub fn timestamp_pdf<F>(pdf: &[u8], nonce: u64, exchange_tsa: F) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    timestamp_pdf_with_digest(pdf, DigestAlgorithm::Sha256, nonce, exchange_tsa)
}

/// Crypto-agile variant of [`timestamp_pdf`] allowing SHA-256, SHA-384, or SHA-512
/// for the RFC 3161 `TimeStampReq` message imprint digest.
#[cfg(feature = "pades")]
pub fn timestamp_pdf_with_digest<F>(
    pdf: &[u8],
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    timestamp_pdf_with_digest_and_password(pdf, tsa_digest, nonce, None, exchange_tsa)
}

/// Password-aware variant of [`timestamp_pdf_with_digest`] supporting user-password-encrypted PDFs.
#[cfg(feature = "pades")]
pub fn timestamp_pdf_with_digest_and_password<F>(
    pdf: &[u8],
    tsa_digest: DigestAlgorithm,
    nonce: u64,
    pdf_password: Option<&secrecy::SecretString>,
    exchange_tsa: F,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    if nonce == 0 {
        return Err(ApprovalError::TimestampFailed);
    }
    let mut tsa_error: Option<ApprovalError> = None;
    let result = firmica_pades::timestamp_pdf_with_digest_and_password(
        pdf,
        tsa_digest,
        nonce,
        pdf_password,
        |request_der| match exchange_tsa(request_der) {
            Ok(resp) => Ok(resp),
            Err(error) => {
                tsa_error = Some(error);
                Err(PadesError::Encoding)
            }
        },
    );
    if let Some(error) = tsa_error {
        return Err(error);
    }
    result.map_err(|error| match error {
        PadesError::Cades(_) | PadesError::Encoding => ApprovalError::TimestampFailed,
        other => ApprovalError::Pades(other),
    })
}

/// Sign 1..=32 payload files into a single ETSI EN 319 162-1 **ASiC-E** container
/// (CAdES or XAdES), enforcing the same local certificate assessment and capability
/// checks as [`sign`].
#[cfg(feature = "asic")]
pub fn sign_asic_e_multi_file(
    files: &[(String, Vec<u8>)],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: firmica_signing::format::AsicFormatOptions,
) -> Result<Vec<u8>, ApprovalError> {
    sign_asic_e_multi_file_inner(
        files,
        key,
        algorithm,
        options,
        None::<(
            DigestAlgorithm,
            u64,
            fn(&[u8]) -> Result<Vec<u8>, ApprovalError>,
        )>,
    )
}

/// Timestamped (**B-T**) variant of [`sign_asic_e_multi_file`].
#[cfg(all(feature = "asic", feature = "cades"))]
pub fn sign_asic_e_multi_file_with_timestamp<F>(
    files: &[(String, Vec<u8>)],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: firmica_signing::format::AsicFormatOptions,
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
    sign_asic_e_multi_file_inner(
        files,
        key,
        algorithm,
        options,
        Some((tsa_digest, nonce, exchange_tsa)),
    )
}

#[cfg(feature = "asic")]
fn sign_asic_e_multi_file_inner<F>(
    files: &[(String, Vec<u8>)],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    options: firmica_signing::format::AsicFormatOptions,
    tsa: Option<(DigestAlgorithm, u64, F)>,
) -> Result<Vec<u8>, ApprovalError>
where
    F: FnOnce(&[u8]) -> Result<Vec<u8>, ApprovalError>,
{
    if files.is_empty() || options.kind != AsicContainerKind::Extended {
        return Err(ApprovalError::UnsupportedFormat);
    }
    require_capability(key.capabilities(), algorithm)?;
    let now = firmica_validation::current_time();
    let assessment = permitted_assessment(&key.identity().certificate_der, now)?;
    let mut sanitized_names = Vec::with_capacity(files.len());
    let mut seen = std::collections::HashSet::with_capacity(files.len());
    for (name, _) in files {
        let clean = sanitize_asic_entry_name(name);
        if !seen.insert(clean.clone()) {
            return Err(firmica_asic::AsicError::InvalidName.into());
        }
        sanitized_names.push(clean);
    }
    let payloads: Vec<AsicPayload<'_>> = sanitized_names
        .iter()
        .zip(files.iter())
        .map(|(name, (_, bytes))| AsicPayload {
            name: name.as_str(),
            mime_type: None,
            bytes: bytes.as_slice(),
        })
        .collect();
    let asic_opts = AsicSigningOptions {
        signature_kind: match options.signature_format {
            AsicSignatureFormat::Cades => AsicSignatureKind::Cades,
            AsicSignatureFormat::Xades => AsicSignatureKind::Xades,
        },
        algorithm,
        signing_time: assessment.assessed_at(),
        policy: options.policy,
        claimed_roles: options.claimed_roles,
    };
    let container = firmica_asic::sign_asic_e(key, &payloads, asic_opts)?;
    match tsa {
        None => Ok(container),
        Some((tsa_digest, nonce, exchange_tsa)) => {
            #[cfg(feature = "cades")]
            {
                let target = firmica_asic::signature_timestamp_input(&container)
                    .map_err(|_| ApprovalError::TimestampFailed)?;
                let token = fetch_verified_token(tsa_digest, &target, nonce, exchange_tsa)?;
                firmica_asic::add_signature_timestamp(&container, &token)
                    .map_err(|_| ApprovalError::TimestampFailed)
            }
            #[cfg(not(feature = "cades"))]
            {
                let _ = (tsa_digest, nonce, exchange_tsa);
                Err(ApprovalError::TimestampFailed)
            }
        }
    }
}
