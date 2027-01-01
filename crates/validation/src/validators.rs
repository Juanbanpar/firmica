//! Standalone offline ETSI EN 319 102-1 validators for individual X.509 certificates
//! (`CertificateValidator`), RFC 3161 timestamps (`TimestampValidator`), and RFC 4998 /
//! RFC 6283 Evidence Records (`EvidenceRecordValidator`).
//!
//! Each standalone validator reuses the exact same chain-building, revocation, crypto-policy,
//! and ETSI TS 119 612 / MRA qualification engine as [`crate::validate_signature_etsi`] with
//! zero network I/O and zero OS trust-store access.

use crate::{
    assessment::assess_document_signing,
    chain::{verify_certificate_chain_with_pool, ChainStatus},
    crypto_policy::CryptoAlgorithmStatus,
    etsi_engine::{
        build_anchor_pool_at_time, build_revocation_options_with_pool,
        check_intermediate_revocation, evaluate_cert_revocation, evaluate_revocation_outcome,
        find_tsl_service_at, validate_timestamp_with_poe_at, BuildingBlockResult, ConstraintLevel,
        EtsiValidationPolicy, EvidenceRecordValidationInput, PoeKind, TimestampValidationInput,
        TimestampValidationResult, ValidationIndication, ValidationSubIndication,
    },
    qualification::{
        evaluate_certificate_qualification, CertificateQualification, TimestampQualification,
    },
    revocation::RevocationStatus,
    time::parse_iso8601_time,
};
use firmica_signing::{verification::TimestampCheck, DigestAlgorithm};
use std::{sync::Arc, time::SystemTime};

/// Input for standalone X.509 certificate validation ([`validate_certificate_etsi`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CertificateValidationInput {
    /// DER-encoded target X.509 certificate to validate.
    pub certificate_der: Vec<u8>,
    /// Optional intermediate CA DER certificates accompanying the target.
    pub extra_certificates_der: Vec<Vec<u8>>,
    /// Optional DER CRLs accompanying the target.
    pub crls_der: Vec<Vec<u8>>,
    /// Optional DER OCSP responses accompanying the target.
    pub ocsps_der: Vec<Vec<u8>>,
}

/// Complete standalone ETSI EN 319 102-1 + TS 119 172-4 validation report for a single X.509 certificate.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct CertificateValidationReport {
    /// Validation clock instant used.
    pub validation_time: SystemTime,
    /// ETSI main indication (`TotalPassed`, `TotalFailed`, or `Indeterminate`).
    pub indication: ValidationIndication,
    /// Optional ETSI sub-indication when not `TotalPassed`.
    pub sub_indication: Option<ValidationSubIndication>,
    /// RFC 4514 claimed subject DN, when parseable.
    pub subject: Option<String>,
    /// RFC 4514 claimed issuer DN, when parseable.
    pub issuer: Option<String>,
    /// Certificate validity `notBefore`, when parseable.
    pub not_before: Option<SystemTime>,
    /// Certificate validity `notAfter`, when parseable.
    pub not_after: Option<SystemTime>,
    /// RFC 5280 certification path verification status.
    pub chain_status: ChainStatus,
    /// Ordered DER certificate chain `[target, intermediate..., trust_anchor]`.
    pub verified_chain_der: Vec<Vec<u8>>,
    /// Verified revocation status of the target certificate, when checked.
    pub revocation_status: Option<RevocationStatus>,
    /// ETSI TS 119 172-4 certificate qualification evaluated at issuance (`notBefore`).
    pub qualification_at_issuance: CertificateQualification,
    /// ETSI TS 119 172-4 certificate qualification evaluated at `validation_time`.
    pub qualification_at_validation: CertificateQualification,
    /// KeyUsage bit labels extracted from the certificate.
    pub key_usages: Vec<String>,
    /// ExtendedKeyUsage OIDs extracted from the certificate.
    pub extended_key_usages: Vec<String>,
    /// AIA OCSP responder URLs declared in the certificate.
    pub ocsp_urls: Vec<String>,
    /// CRL Distribution Point URLs declared in the certificate.
    pub crl_urls: Vec<String>,
    /// Per-building-block trace (`ISC`, `XCV`, `SAV`).
    pub building_blocks: Vec<BuildingBlockResult>,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
    /// Fatal or indeterminate error summaries.
    pub errors: Vec<String>,
}

/// Validate a standalone X.509 certificate offline according to RFC 5280, ETSI EN 319 102-1,
/// ETSI TS 119 312, and ETSI TS 119 172-4 (including Trusted Lists & MRA equivalence).
pub fn validate_certificate_etsi(
    input: &CertificateValidationInput,
    policy: &EtsiValidationPolicy,
) -> CertificateValidationReport {
    validate_certificate_etsi_at(input, policy, policy.validation_time)
}

/// Explicit-clock variant of [`validate_certificate_etsi`] that reuses a shared
/// [`EtsiValidationPolicy`] without cloning.
pub fn validate_certificate_etsi_at(
    input: &CertificateValidationInput,
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> CertificateValidationReport {
    let mut blocks = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    let assessment = match assess_document_signing(&input.certificate_der, validation_time) {
        Ok(a) => a,
        Err(_) => {
            let msg = "target X.509 certificate DER is malformed";
            blocks.push(BuildingBlockResult {
                name: "ISC".into(),
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::FormatFailure),
                message: Some(msg.into()),
            });
            errors.push(msg.into());
            return CertificateValidationReport {
                validation_time,
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::FormatFailure),
                subject: None,
                issuer: None,
                not_before: None,
                not_after: None,
                chain_status: ChainStatus::InvalidCertificate,
                verified_chain_der: Vec::new(),
                revocation_status: None,
                qualification_at_issuance: CertificateQualification::NotApplicable,
                qualification_at_validation: CertificateQualification::NotApplicable,
                key_usages: Vec::new(),
                extended_key_usages: Vec::new(),
                ocsp_urls: Vec::new(),
                crl_urls: Vec::new(),
                building_blocks: blocks,
                warnings,
                errors,
            };
        }
    };

    blocks.push(BuildingBlockResult {
        name: "ISC".into(),
        indication: ValidationIndication::TotalPassed,
        sub_indication: None,
        message: None,
    });

    let mut key_usages = Vec::new();
    if let Some(ku) = assessment.key_usage() {
        if ku.digital_signature {
            key_usages.push("digitalSignature".into());
        }
        if ku.non_repudiation {
            key_usages.push("nonRepudiation".into());
        }
        if ku.key_encipherment {
            key_usages.push("keyEncipherment".into());
        }
        if ku.data_encipherment {
            key_usages.push("dataEncipherment".into());
        }
        if ku.key_agreement {
            key_usages.push("keyAgreement".into());
        }
        if ku.key_cert_sign {
            key_usages.push("keyCertSign".into());
        }
        if ku.crl_sign {
            key_usages.push("cRLSign".into());
        }
    }

    let all_certs = merge_vecs(
        &input.extra_certificates_der,
        &policy.extra_certificates_der,
    );
    let all_crls = merge_vecs(&input.crls_der, &policy.extra_crls_der);
    let all_ocsps = merge_vecs(&input.ocsps_der, &policy.extra_ocsps_der);

    let pool = build_anchor_pool_at_time(policy, validation_time, validation_time);
    let chain = verify_certificate_chain_with_pool(
        &input.certificate_der,
        &all_certs,
        &pool,
        validation_time,
        policy.validation_model,
    );

    let enforce_crypto = policy.constraint_levels.crypto_constraints != ConstraintLevel::Ignore;
    let rev_opts = build_revocation_options_with_pool(
        &all_certs,
        &all_ocsps,
        &all_crls,
        Arc::clone(&pool),
        policy,
    );
    let probe_times = [validation_time];

    let mut revocation_status = None;
    let (mut indication, mut sub_indication, matched_anchor) = match &chain.status {
        ChainStatus::Trusted { .. } => {
            let (rev, rev_crypto_fail) = chain
                .issuer_der
                .as_deref()
                .map(|issuer_der| {
                    evaluate_cert_revocation(
                        &input.certificate_der,
                        issuer_der,
                        &all_ocsps,
                        &all_crls,
                        &probe_times,
                        &rev_opts,
                        policy,
                        validation_time,
                        enforce_crypto,
                    )
                })
                .unwrap_or((None, None));
            revocation_status = rev.clone();

            let effective_rev_level = if policy.require_revocation_check {
                policy.constraint_levels.revocation_missing
            } else {
                ConstraintLevel::Ignore
            };
            let outcome = evaluate_revocation_outcome(
                rev.as_ref(),
                rev_crypto_fail.as_ref(),
                validation_time,
                false,
                effective_rev_level,
                false,
                &mut warnings,
                &mut errors,
            );
            let outcome = if outcome.0 == ValidationIndication::TotalPassed {
                check_intermediate_revocation(
                    &chain.verified_chain_der,
                    &all_ocsps,
                    &all_crls,
                    &probe_times,
                    &rev_opts,
                    policy,
                    enforce_crypto,
                    validation_time,
                    false,
                    &mut warnings,
                    &mut errors,
                )
            } else {
                outcome
            };
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: outcome.0,
                sub_indication: outcome.1,
                message: None,
            });
            (outcome.0, outcome.1, chain.matched_anchor.clone())
        }
        ChainStatus::ExpiredOrNotYetValid => {
            let sub = if validation_time < assessment.not_before() {
                ValidationSubIndication::NotYetValid
            } else {
                ValidationSubIndication::Expired
            };
            let msg = if sub == ValidationSubIndication::NotYetValid {
                "certificate is not yet valid at validation time"
            } else {
                "certificate is expired at validation time"
            };
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::Indeterminate,
                sub_indication: Some(sub),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::Indeterminate,
                Some(sub),
                chain.matched_anchor.clone(),
            )
        }
        ChainStatus::ConstraintViolation => {
            let msg = "certificate chain violates RFC 5280 CA constraints";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::ChainConstraintsFailure),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::TotalFailed,
                Some(ValidationSubIndication::ChainConstraintsFailure),
                None,
            )
        }
        ChainStatus::InvalidSignature => {
            let msg = "certificate issuer signature verification failed";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::TotalFailed,
                sub_indication: Some(ValidationSubIndication::SigCryptoFailure),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::TotalFailed,
                Some(ValidationSubIndication::SigCryptoFailure),
                None,
            )
        }
        _ => {
            let msg = "no trusted certification path found for certificate";
            errors.push(msg.into());
            blocks.push(BuildingBlockResult {
                name: "XCV".into(),
                indication: ValidationIndication::Indeterminate,
                sub_indication: Some(ValidationSubIndication::NoCertificateChainFound),
                message: Some(msg.into()),
            });
            (
                ValidationIndication::Indeterminate,
                Some(ValidationSubIndication::NoCertificateChainFound),
                None,
            )
        }
    };

    // Cryptographic policy check on target and intermediate CA certificates.
    if indication == ValidationIndication::TotalPassed && enforce_crypto {
        let mut crypto_err = None;
        match policy
            .crypto_policy
            .check_certificate_crypto(&input.certificate_der, validation_time)
        {
            CryptoAlgorithmStatus::Accepted => {}
            CryptoAlgorithmStatus::Rejected(reason) => {
                crypto_err = Some((
                    ValidationIndication::TotalFailed,
                    ValidationSubIndication::SigConstraintsFailure,
                    reason,
                ));
            }
            CryptoAlgorithmStatus::ExpiredAt { reason, .. } => {
                crypto_err = Some((
                    ValidationIndication::Indeterminate,
                    ValidationSubIndication::CryptoConstraintsFailureNoPoe,
                    reason,
                ));
            }
        }
        if crypto_err.is_none() && chain.verified_chain_der.len() > 2 {
            for inter in &chain.verified_chain_der[1..chain.verified_chain_der.len() - 1] {
                match policy
                    .crypto_policy
                    .check_certificate_crypto(inter, validation_time)
                {
                    CryptoAlgorithmStatus::Accepted => {}
                    CryptoAlgorithmStatus::Rejected(reason) => {
                        crypto_err = Some((
                            ValidationIndication::TotalFailed,
                            ValidationSubIndication::SigConstraintsFailure,
                            reason,
                        ));
                        break;
                    }
                    CryptoAlgorithmStatus::ExpiredAt { reason, .. } => {
                        crypto_err = Some((
                            ValidationIndication::Indeterminate,
                            ValidationSubIndication::CryptoConstraintsFailureNoPoe,
                            reason,
                        ));
                        break;
                    }
                }
            }
        }
        match crypto_err {
            None => blocks.push(BuildingBlockResult {
                name: "SAV".into(),
                indication: ValidationIndication::TotalPassed,
                sub_indication: None,
                message: None,
            }),
            Some((ind, sub, msg)) => match policy.constraint_levels.crypto_constraints {
                ConstraintLevel::Fail => {
                    errors.push(msg.clone());
                    blocks.push(BuildingBlockResult {
                        name: "SAV".into(),
                        indication: ind,
                        sub_indication: Some(sub),
                        message: Some(msg),
                    });
                    indication = ind;
                    sub_indication = Some(sub);
                }
                ConstraintLevel::Warn | ConstraintLevel::Inform => warnings.push(msg),
                ConstraintLevel::Ignore => {}
            },
        }
    }

    let matched_svc = matched_anchor
        .as_ref()
        .and_then(|a| find_tsl_service_at(policy, &a.certificate_der, validation_time));
    let qualification_at_issuance =
        evaluate_certificate_qualification(&assessment, matched_svc, assessment.not_before());
    let qualification_at_validation =
        evaluate_certificate_qualification(&assessment, matched_svc, validation_time);

    CertificateValidationReport {
        validation_time,
        indication,
        sub_indication,
        subject: Some(assessment.subject().to_owned()),
        issuer: Some(assessment.issuer().to_owned()),
        not_before: Some(assessment.not_before()),
        not_after: Some(assessment.not_after()),
        chain_status: chain.status,
        verified_chain_der: chain.verified_chain_der,
        revocation_status,
        qualification_at_issuance,
        qualification_at_validation,
        key_usages,
        extended_key_usages: assessment.extended_key_usages().to_vec(),
        ocsp_urls: assessment.ocsp_urls().to_vec(),
        crl_urls: assessment.crl_urls().to_vec(),
        building_blocks: blocks,
        warnings,
        errors,
    }
}

/// Input for standalone RFC 3161 timestamp validation ([`validate_timestamp_etsi`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandaloneTimestampValidationInput {
    /// Pre-verified RFC 3161 cryptographic timestamp check.
    pub check: TimestampCheck,
    /// Optional additional TSA chain certificates (DER).
    pub extra_certificates_der: Vec<Vec<u8>>,
    /// Optional additional CRLs (DER).
    pub crls_der: Vec<Vec<u8>>,
    /// Optional additional OCSP responses (DER).
    pub ocsps_der: Vec<Vec<u8>>,
    /// Role of the timestamp (defaults to `PoeKind::External` for standalone tokens).
    pub kind: PoeKind,
}

/// Complete standalone ETSI EN 319 102-1 validation report for an RFC 3161 timestamp token.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StandaloneTimestampValidationReport {
    /// Validation clock instant used.
    pub validation_time: SystemTime,
    /// Parsed `TSTInfo.genTime`, when available.
    pub gen_time: Option<SystemTime>,
    /// ETSI main indication.
    pub indication: ValidationIndication,
    /// Optional ETSI sub-indication.
    pub sub_indication: Option<ValidationSubIndication>,
    /// Hash algorithm used in `TSTInfo.messageImprint`.
    pub hash_algorithm: Option<DigestAlgorithm>,
    /// TSA policy OID declared in `TSTInfo.policy`.
    pub policy_oid: Option<String>,
    /// Claimed TSA certificate subject DN.
    pub tsa_subject: Option<String>,
    /// TSA certificate chain status.
    pub tsa_chain_status: Option<ChainStatus>,
    /// Ordered DER TSA certificate chain `[tsa, intermediate..., anchor]`.
    pub verified_chain_der: Vec<Vec<u8>>,
    /// True when the TSA chained to a granted `TSA/QTST` service in a supplied TSL.
    pub tsa_qualified: bool,
    /// eIDAS timestamp qualification (`QTSA`, `TSA`, or `NotApplicable`).
    pub timestamp_qualification: TimestampQualification,
    /// Per-building-block trace.
    pub building_blocks: Vec<BuildingBlockResult>,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
    /// Fatal or indeterminate error summaries.
    pub errors: Vec<String>,
}

/// Validate a standalone RFC 3161 timestamp token offline according to ETSI EN 319 102-1,
/// ETSI TS 119 312, and ETSI TS 119 172-4 (`QTSA`/`TSA` qualification).
pub fn validate_timestamp_etsi(
    input: &StandaloneTimestampValidationInput,
    policy: &EtsiValidationPolicy,
) -> StandaloneTimestampValidationReport {
    validate_timestamp_etsi_at(input, policy, policy.validation_time)
}

/// Explicit-clock variant of [`validate_timestamp_etsi`] that reuses a shared
/// [`EtsiValidationPolicy`] without cloning.
pub fn validate_timestamp_etsi_at(
    input: &StandaloneTimestampValidationInput,
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> StandaloneTimestampValidationReport {
    let all_certs = merge_vecs(
        &input.extra_certificates_der,
        &policy.extra_certificates_der,
    );
    let all_crls = merge_vecs(&input.crls_der, &policy.extra_crls_der);
    let all_ocsps = merge_vecs(&input.ocsps_der, &policy.extra_ocsps_der);

    let ts_in = TimestampValidationInput {
        kind: input.kind,
        check: input.check.clone(),
    };
    let ts_res = validate_timestamp_with_poe_at(
        &ts_in,
        &all_certs,
        &all_crls,
        &all_ocsps,
        policy,
        validation_time,
        None,
    );

    let mut verified_chain_der = Vec::new();
    if let (Some(tsa_cert_der), Some(gen_t)) = (
        input.check.certificate_der.as_deref(),
        input.check.gen_time.as_deref().and_then(parse_iso8601_time),
    ) {
        let pool = build_anchor_pool_at_time(policy, gen_t, validation_time);
        let chain = verify_certificate_chain_with_pool(
            tsa_cert_der,
            &all_certs,
            &pool,
            gen_t,
            policy.validation_model,
        );
        verified_chain_der = chain.verified_chain_der;
    }

    let mut errors = Vec::new();
    let warnings = Vec::new();
    let mut blocks = Vec::new();
    blocks.push(BuildingBlockResult {
        name: "TSV".into(),
        indication: ts_res.indication,
        sub_indication: ts_res.sub_indication,
        message: if ts_res.indication == ValidationIndication::TotalPassed {
            Some("RFC 3161 timestamp validated cleanly".into())
        } else {
            let msg = format!("timestamp validation failed ({:?})", ts_res.sub_indication);
            errors.push(msg.clone());
            Some(msg)
        },
    });

    StandaloneTimestampValidationReport {
        validation_time,
        gen_time: ts_res.gen_time,
        indication: ts_res.indication,
        sub_indication: ts_res.sub_indication,
        hash_algorithm: input.check.hash_algorithm,
        policy_oid: input.check.policy_oid.clone(),
        tsa_subject: input.check.tsa_subject.clone(),
        tsa_chain_status: ts_res.tsa_chain_status,
        verified_chain_der,
        tsa_qualified: ts_res.tsa_qualified,
        timestamp_qualification: ts_res.timestamp_qualification,
        building_blocks: blocks,
        warnings,
        errors,
    }
}

/// Input for standalone RFC 4998 / RFC 6283 Evidence Record validation
/// ([`validate_evidence_record_etsi`]).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StandaloneEvidenceRecordInput {
    /// Pre-parsed Evidence Record hash chain and archive timestamp checks.
    pub evidence_record: EvidenceRecordValidationInput,
    /// Optional additional TSA chain certificates (DER).
    pub extra_certificates_der: Vec<Vec<u8>>,
    /// Optional additional CRLs (DER).
    pub crls_der: Vec<Vec<u8>>,
    /// Optional additional OCSP responses (DER).
    pub ocsps_der: Vec<Vec<u8>>,
}

/// Complete standalone ETSI EN 319 102-1 / RFC 4998 / RFC 6283 Evidence Record validation report.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StandaloneEvidenceRecordReport {
    /// Format label (`"ERS-ASN1"` or `"XMLERS"`).
    pub format_label: String,
    /// Validation clock instant used.
    pub validation_time: SystemTime,
    /// ETSI main indication.
    pub indication: ValidationIndication,
    /// Optional ETSI sub-indication.
    pub sub_indication: Option<ValidationSubIndication>,
    /// Earliest trusted Proof of Existence established by the archive timestamp chain.
    pub lowest_poe: Option<SystemTime>,
    /// Per-archive-timestamp validation results (chronological, oldest first).
    pub timestamps: Vec<TimestampValidationResult>,
    /// Per-building-block trace.
    pub building_blocks: Vec<BuildingBlockResult>,
    /// Non-fatal warnings.
    pub warnings: Vec<String>,
    /// Fatal or indeterminate error summaries.
    pub errors: Vec<String>,
}

/// Validate a standalone RFC 4998 (ASN.1) or RFC 6283 (XMLERS) Evidence Record offline,
/// evaluating its Merkle hash-tree integrity and newest-to-oldest renewal POE chain per
/// RFC 4998 §5.3 and ETSI TS 119 312.
pub fn validate_evidence_record_etsi(
    input: &StandaloneEvidenceRecordInput,
    policy: &EtsiValidationPolicy,
) -> StandaloneEvidenceRecordReport {
    validate_evidence_record_etsi_at(input, policy, policy.validation_time)
}

/// Explicit-clock variant of [`validate_evidence_record_etsi`] that reuses a shared
/// [`EtsiValidationPolicy`] without cloning.
pub fn validate_evidence_record_etsi_at(
    input: &StandaloneEvidenceRecordInput,
    policy: &EtsiValidationPolicy,
    validation_time: SystemTime,
) -> StandaloneEvidenceRecordReport {
    let mut blocks = Vec::new();
    let warnings = Vec::new();
    let mut errors = Vec::new();

    if !input.evidence_record.hash_chain_valid || !input.evidence_record.covers_signature {
        let msg = "evidence record Merkle hash chain or data object coverage verification failed";
        errors.push(msg.into());
        blocks.push(BuildingBlockResult {
            name: "ERV".into(),
            indication: ValidationIndication::TotalFailed,
            sub_indication: Some(ValidationSubIndication::HashFailure),
            message: Some(msg.into()),
        });
        return StandaloneEvidenceRecordReport {
            format_label: input.evidence_record.format_label.clone(),
            validation_time,
            indication: ValidationIndication::TotalFailed,
            sub_indication: Some(ValidationSubIndication::HashFailure),
            lowest_poe: None,
            timestamps: Vec::new(),
            building_blocks: blocks,
            warnings,
            errors,
        };
    }

    if input.evidence_record.archive_timestamps.is_empty() {
        let msg = "evidence record contains no archive timestamps";
        errors.push(msg.into());
        blocks.push(BuildingBlockResult {
            name: "ERV".into(),
            indication: ValidationIndication::TotalFailed,
            sub_indication: Some(ValidationSubIndication::FormatFailure),
            message: Some(msg.into()),
        });
        return StandaloneEvidenceRecordReport {
            format_label: input.evidence_record.format_label.clone(),
            validation_time,
            indication: ValidationIndication::TotalFailed,
            sub_indication: Some(ValidationSubIndication::FormatFailure),
            lowest_poe: None,
            timestamps: Vec::new(),
            building_blocks: blocks,
            warnings,
            errors,
        };
    }

    let all_certs = merge_vecs(
        &input.extra_certificates_der,
        &policy.extra_certificates_der,
    );
    let all_crls = merge_vecs(&input.crls_der, &policy.extra_crls_der);
    let all_ocsps = merge_vecs(&input.ocsps_der, &policy.extra_ocsps_der);

    // Validate newest-to-oldest so newer archive timestamps supply covering POEs for older ones.
    let mut covering_poe: Option<SystemTime> = None;
    let mut results_rev = Vec::with_capacity(input.evidence_record.archive_timestamps.len());
    let mut first_failure: Option<(ValidationIndication, Option<ValidationSubIndication>)> = None;

    for ts_check in input.evidence_record.archive_timestamps.iter().rev() {
        let ts_in = TimestampValidationInput {
            kind: PoeKind::EvidenceRecord,
            check: ts_check.clone(),
        };
        let ts_res = validate_timestamp_with_poe_at(
            &ts_in,
            &all_certs,
            &all_crls,
            &all_ocsps,
            policy,
            validation_time,
            covering_poe,
        );
        if ts_res.indication == ValidationIndication::TotalPassed {
            if let Some(gt) = ts_res.gen_time {
                covering_poe = Some(match covering_poe {
                    Some(prev) => prev.min(gt),
                    None => gt,
                });
            }
        } else if first_failure.is_none() {
            first_failure = Some((ts_res.indication, ts_res.sub_indication));
            errors.push(format!(
                "evidence record archive timestamp failed validation ({:?})",
                ts_res.sub_indication
            ));
        }
        results_rev.push(ts_res);
    }

    let timestamps: Vec<TimestampValidationResult> = results_rev.into_iter().rev().collect();
    let (indication, sub_indication) = match first_failure {
        None => (ValidationIndication::TotalPassed, None),
        Some((ind, sub)) => (ind, sub),
    };
    blocks.push(BuildingBlockResult {
        name: "ERV".into(),
        indication,
        sub_indication,
        message: if indication == ValidationIndication::TotalPassed {
            Some("evidence record hash-tree and archive timestamp chain validated".into())
        } else {
            errors.first().cloned()
        },
    });

    StandaloneEvidenceRecordReport {
        format_label: input.evidence_record.format_label.clone(),
        validation_time,
        indication,
        sub_indication,
        lowest_poe: covering_poe,
        timestamps,
        building_blocks: blocks,
        warnings,
        errors,
    }
}

fn merge_vecs(a: &[Vec<u8>], b: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    for item in a.iter().chain(b.iter()) {
        if !out.iter().any(|existing: &Vec<u8>| existing == item) {
            out.push(item.clone());
        }
    }
    out
}
