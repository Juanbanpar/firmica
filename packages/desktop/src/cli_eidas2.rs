//! Headless eIDAS 2.0 CLI subcommands: `verify-lote`, `verify-qwac`,
//! `create-qwac2-binding`, `verify-eaa`, and `sign-cbades`.

use crate::signing;
use clap::Args;
use firmica_engine::{
    audit_pdfa, audit_pdfa_against,
    cbades::{sign_sign1, CbadesOptions},
    eaa::{verify_mdoc, verify_sd_jwt, verify_status_list, TokenStatusValue},
    export_dss_eaa_report_json, export_dss_eaa_report_xml, export_dss_lote_analysis_json,
    export_dss_lote_analysis_xml, export_dss_qwac_report_json, export_dss_qwac_report_xml,
    parse_lote, parse_trusted_list, parse_verified_lote, sign_tls_certificate_binding,
    validate_eaa_qualification, validate_qwac, AttestationStatus, DigestAlgorithm, EaaFormat,
    EaaQualificationInput, EtsiValidationPolicy, LoTEVerificationPolicy, PdfAFlavor, PdfASeverity,
    QwacValidationInput, TrustAnchor, TrustedListSummary, ValidationIndication, MAX_LOTE_BYTES,
};
use firmica_net::probe_website_qwac;
use firmica_providers::{
    keystore::{KeyStoreFormat, KeyStoreProvider},
    Credentials, Provider, ProviderKey, Selection,
};
use firmica_signing::SignatureAlgorithm;
use secrecy::{ExposeSecretMut, SecretString};
use serde_json::json;
use std::{
    io::{self, BufRead},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::SystemTime,
};
use thiserror::Error;

const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_PASSWORD_BYTES: usize = 1024;

/// Errors returned by eIDAS 2.0 CLI subcommands.
#[derive(Debug, Error)]
pub enum Eidas2CliError {
    /// Could not read an input file.
    #[error("failed to read input file: {0}")]
    ReadInput(String),
    /// Could not write an output file privately (or destination already exists).
    #[error("failed to write output file privately: {0}")]
    WriteOutput(String),
    /// Missing or unreadable passphrase source.
    #[error("specify --password-env <VAR>, --password-stdin, or --empty-password")]
    MissingPassword,
    /// Validation or cryptographic failure.
    #[error("{0}")]
    Operation(String),
}

/// Arguments for `firmica verify-lote`.
#[derive(Args, Debug)]
pub struct VerifyLoteArgs {
    /// Path to an ETSI TS 119 602 JSON or XML LoTE / LoLoTE file.
    pub input: PathBuf,
    /// Optional PEM/DER scheme-operator signing certificate(s) to verify the LoTE signature.
    #[arg(long = "signer")]
    pub signers: Vec<PathBuf>,
    /// Output machine-readable JSON (EU DSS 6.5.2 LoTE analysis format).
    #[arg(long)]
    pub json: bool,
    /// Optional output path for EU DSS 6.5.2 LoTE analysis XML (`.xml`) or JSON (`.json`).
    #[arg(long)]
    pub dss_report: Option<PathBuf>,
}

/// Execute `firmica verify-lote`.
pub fn execute_verify_lote(args: VerifyLoteArgs) -> Result<(), Eidas2CliError> {
    let raw = read_bounded(&args.input, MAX_LOTE_BYTES)?;
    let now = SystemTime::now();
    let summary = if args.signers.is_empty() {
        parse_lote(&raw).map_err(|e| Eidas2CliError::Operation(e.to_string()))?
    } else {
        let mut anchors = Vec::new();
        for p in &args.signers {
            for der in load_certs_from_file(p)? {
                if let Some(a) = TrustAnchor::from_der(der) {
                    anchors.push(a);
                }
            }
        }
        parse_verified_lote(&raw, &anchors, now)
            .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
    };

    let records = vec![firmica_engine::LoTEAnalysisRecord {
        id: args.input.display().to_string(),
        url: args.input.display().to_string(),
        summary: summary.clone(),
        validation_time: now,
    }];
    if let Some(ref out_path) = args.dss_report {
        let content = if out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            serde_json::to_string_pretty(&export_dss_lote_analysis_json(&records))
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        } else {
            export_dss_lote_analysis_xml(&records)
        };
        write_private_new(out_path, content.as_bytes())?;
    }

    if args.json {
        let report = export_dss_lote_analysis_json(&records);
        println!(
            "{}",
            serde_json::to_string_pretty(&report)
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        );
    } else {
        println!(
            "LoTE ({:?}) territory={} seq={} type={:?} entities={} pointers={} sig_verified={}",
            summary.format,
            summary.scheme_territory.as_deref().unwrap_or("?"),
            summary
                .sequence_number
                .map(|n| n.to_string())
                .unwrap_or_else(|| "?".into()),
            summary.lote_type,
            summary.trusted_entities.len(),
            summary.other_pointers.len(),
            summary.signature_verified,
        );
    }
    Ok(())
}

/// Arguments for `firmica verify-qwac`.
#[derive(Args, Debug)]
pub struct VerifyQwacArgs {
    /// Path to a PEM/DER TLS/QWAC certificate file, OR an `https://` website URL when `--online` is passed.
    pub target: String,
    /// Optional website URL / DNS hostname to match against certificate SANs.
    #[arg(long)]
    pub website_url: Option<String>,
    /// Optional path to a 2-QWAC `TLS-Certificate-Binding-v1` Compact JAdES JWS file.
    #[arg(long)]
    pub binding: Option<PathBuf>,
    /// Optional PEM/DER trust anchor CA bundle (repeatable).
    #[arg(long = "trust-anchor")]
    pub trust_anchors: Vec<PathBuf>,
    /// Optional EU Member State TSL XML file (repeatable).
    #[arg(long = "tsl")]
    pub tsls: Vec<PathBuf>,
    /// Explicitly authorize SSRF-hardened online HTTPS TLS + `Link: rel="tls-certificate-binding"` probing.
    #[arg(long)]
    pub online: bool,
    /// Output machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Optional output path for EU DSS 6.5.2 QWAC report XML or JSON.
    #[arg(long)]
    pub dss_report: Option<PathBuf>,
}

/// Execute `firmica verify-qwac`.
pub fn execute_verify_qwac(args: VerifyQwacArgs) -> Result<(), Eidas2CliError> {
    let mut input = QwacValidationInput::default();
    if args.online {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| Eidas2CliError::Operation(e.to_string()))?;
        let probe = rt
            .block_on(probe_website_qwac(&args.target, None))
            .map_err(|e| Eidas2CliError::Operation(e.to_string()))?;
        input.website_url = Some(args.website_url.unwrap_or(probe.website_url));
        input.tls_cert_chain_der = probe.tls_cert_chain_der;
        input.tls_binding_jws = probe.tls_binding_jws;
        input.tls_binding_url = probe.tls_binding_url;
    } else {
        let certs = load_certs_from_file(Path::new(&args.target))?;
        input.tls_cert_chain_der = certs;
        input.website_url = args.website_url;
        if let Some(ref bpath) = args.binding {
            let bytes = read_bounded(bpath, firmica_engine::MAX_TLS_BINDING_BYTES)?;
            let jws = String::from_utf8(bytes)
                .map_err(|_| Eidas2CliError::Operation("binding file is not UTF-8".into()))?;
            input.tls_binding_jws = Some(jws.trim().to_string());
        }
    }

    let policy = build_policy_from_paths(&args.trust_anchors, &args.tsls)?;
    let report = validate_qwac(&input, &policy);

    if let Some(ref out_path) = args.dss_report {
        let content = if out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            serde_json::to_string_pretty(&export_dss_qwac_report_json(&report))
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        } else {
            export_dss_qwac_report_xml(&report)
        };
        write_private_new(out_path, content.as_bytes())?;
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&export_dss_qwac_report_json(&report))
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        );
    } else {
        println!(
            "QWAC Profile: {} ({})",
            report.profile.as_dss_id(),
            report.indication.dss_code()
        );
        if let Some(ref host) = report.hostname {
            println!(
                "  Hostname: {host} (SAN matched: {})",
                report.domain_matched
            );
        }
        for err in &report.errors {
            println!("  Note: {err}");
        }
    }
    Ok(())
}

/// Arguments for `firmica create-qwac2-binding`.
#[derive(Args, Debug)]
pub struct CreateQwac2BindingArgs {
    /// Path to one or more PEM/DER TLS server certificates to bind (repeatable).
    #[arg(long = "tls-cert", required = true)]
    pub tls_certs: Vec<PathBuf>,
    /// Path to the PKCS#12 (`.p12`/`.pfx`) 2-QWAC signing keystore.
    #[arg(long)]
    pub pkcs12: PathBuf,
    /// Output path for the Compact JAdES `TLS-Certificate-Binding-v1` JWS (must not exist).
    #[arg(short, long)]
    pub output: PathBuf,
    /// Environment variable holding the PKCS#12 passphrase.
    #[arg(long, conflicts_with_all = ["password_stdin", "empty_password"])]
    pub password_env: Option<String>,
    /// Read the PKCS#12 passphrase from stdin.
    #[arg(long, conflicts_with_all = ["password_env", "empty_password"])]
    pub password_stdin: bool,
    /// Authorize an empty PKCS#12 passphrase.
    #[arg(long, conflicts_with_all = ["password_env", "password_stdin"])]
    pub empty_password: bool,
    /// Binding validity duration in seconds (default: 86400 = 24 hours).
    #[arg(long, default_value_t = 86_400)]
    pub ttl_secs: u64,
}

/// Execute `firmica create-qwac2-binding` using the isolated key worker.
pub fn execute_create_qwac2_binding(args: CreateQwac2BindingArgs) -> Result<(), Eidas2CliError> {
    let mut tls_ders = Vec::new();
    for p in &args.tls_certs {
        tls_ders.extend(load_certs_from_file(p)?);
    }
    if tls_ders.is_empty() {
        return Err(Eidas2CliError::Operation(
            "no TLS certificates found in --tls-cert".into(),
        ));
    }
    let password = read_passphrase(
        args.password_env.as_deref(),
        args.password_stdin,
        args.empty_password,
    )?;

    let mut session = open_pkcs12_session(&args.pkcs12, password)?;
    let alg = pick_default_algorithm(session.capabilities())?;
    let now = SystemTime::now();
    let tls_slices: Vec<&[u8]> = tls_ders.iter().map(Vec::as_slice).collect();
    let jws = sign_tls_certificate_binding(
        session.as_mut(),
        alg,
        &tls_slices,
        DigestAlgorithm::Sha256,
        now,
        now + std::time::Duration::from_secs(args.ttl_secs),
        None,
    )
    .map_err(|e| Eidas2CliError::Operation(format!("2-QWAC binding failed: {e:?}")))?;
    session
        .close()
        .map_err(|_| Eidas2CliError::Operation("key-worker cleanup failed".into()))?;

    write_private_new(&args.output, jws.as_bytes())?;
    println!(
        "Created 2-QWAC TLS-Certificate-Binding-v1 ({} bytes) -> {}",
        jws.len(),
        args.output.display()
    );
    Ok(())
}

/// Arguments for `firmica verify-eaa`.
#[derive(Args, Debug)]
pub struct VerifyEaaArgs {
    /// Path to an RFC 9901 SD-JWT VC text file or ISO/IEC 18013-5 CBOR mdoc file.
    pub input: PathBuf,
    /// Optional local IETF Token Status List (JWT or CWT) file to check revocation/suspension.
    #[arg(long)]
    pub status_list: Option<PathBuf>,
    /// Optional local ETSI TS 119 602 LoTE file(s) (`EUPIDProvidersList`, `EUPubEAAProvidersList`).
    #[arg(long = "lote")]
    pub lotes: Vec<PathBuf>,
    /// Optional LoTE signer certificate(s) (PEM/DER) used to verify `--lote` files.
    #[arg(long = "lote-signer")]
    pub lote_signers: Vec<PathBuf>,
    /// Optional EU Member State TSL XML file(s) for QEAA qualification.
    #[arg(long = "tsl")]
    pub tsls: Vec<PathBuf>,
    /// Optional PEM/DER trust anchor CA bundle(s).
    #[arg(long = "trust-anchor")]
    pub trust_anchors: Vec<PathBuf>,
    /// Expected `aud` claim for SD-JWT Holder Key Binding JWT (`kb+jwt`).
    #[arg(long)]
    pub kb_aud: Option<String>,
    /// Expected `nonce` claim for SD-JWT Holder Key Binding JWT (`kb+jwt`).
    #[arg(long)]
    pub kb_nonce: Option<String>,
    /// Optional CBOR `SessionTranscript` file for mdoc `DeviceSigned` verification.
    #[arg(long)]
    pub session_transcript: Option<PathBuf>,
    /// Output machine-readable JSON.
    #[arg(long)]
    pub json: bool,
    /// Optional output path for EU DSS 6.5.2 EAA report XML or JSON.
    #[arg(long)]
    pub dss_report: Option<PathBuf>,
}

/// Execute `firmica verify-eaa`.
pub fn execute_verify_eaa(args: VerifyEaaArgs) -> Result<(), Eidas2CliError> {
    let raw = read_bounded(&args.input, MAX_INPUT_BYTES)?;
    let now = SystemTime::now();
    let policy = build_policy_from_paths(&args.trust_anchors, &args.tsls)?;

    let mut lote_anchors = Vec::new();
    for p in &args.lote_signers {
        for der in load_certs_from_file(p)? {
            if let Some(a) = TrustAnchor::from_der(der) {
                lote_anchors.push(a);
            }
        }
    }
    let mut parsed_lotes = Vec::new();
    for p in &args.lotes {
        let lb = read_bounded(p, MAX_LOTE_BYTES)?;
        let lote = if lote_anchors.is_empty() {
            parse_lote(&lb).map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        } else {
            firmica_engine::parse_verified_lote_with_policy(
                &lb,
                &lote_anchors,
                now,
                &LoTEVerificationPolicy::default(),
            )
            .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        };
        parsed_lotes.push(lote);
    }

    let mut parsed_tsls: Vec<TrustedListSummary> = Vec::new();
    for p in &args.tsls {
        let tb = read_bounded(p, MAX_INPUT_BYTES)?;
        if let Ok(tsl) = parse_trusted_list(&tb) {
            parsed_tsls.push(tsl);
        }
    }

    let parsed_status_list = if let Some(ref sl_path) = args.status_list {
        let sl_bytes = read_bounded(sl_path, MAX_INPUT_BYTES)?;
        Some(
            verify_status_list(&sl_bytes, None)
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?,
        )
    } else {
        None
    };

    // Detect SD-JWT (UTF-8 containing '~') vs ISO 18013-5 CBOR mdoc
    let (
        format,
        cred_type,
        issuer_cert,
        issuer_chain,
        issued_at,
        nbf,
        exp,
        status_ref,
        kb_ok,
        claims_json,
    ) = if let Ok(text) = std::str::from_utf8(&raw) {
        if text.trim().contains('~') {
            let sd = verify_sd_jwt(
                text.trim(),
                args.kb_aud.as_deref(),
                args.kb_nonce.as_deref(),
                None,
            )
            .map_err(|e| Eidas2CliError::Operation(e.to_string()))?;
            let claims_val = serde_json::Value::Object(sd.disclosed_claims.clone());
            (
                EaaFormat::SdJwtVc,
                sd.vct.clone().unwrap_or_else(|| "unknown-sd-jwt".into()),
                sd.issuer_cert_der,
                sd.issuer_chain_der,
                sd.issued_at,
                sd.not_before,
                sd.expires_at,
                sd.status_reference,
                sd.key_binding.map(|k| k.sd_hash_matched),
                claims_val,
            )
        } else {
            return Err(Eidas2CliError::Operation(
                "unrecognized attestation format (expected SD-JWT VC or CBOR mdoc)".into(),
            ));
        }
    } else {
        let transcript = match &args.session_transcript {
            Some(p) => Some(read_bounded(p, MAX_INPUT_BYTES)?),
            None => None,
        };
        let docs = verify_mdoc(&raw, transcript.as_deref(), None)
            .map_err(|e| Eidas2CliError::Operation(e.to_string()))?;
        let doc = docs
            .into_iter()
            .next()
            .ok_or_else(|| Eidas2CliError::Operation("empty mdoc DeviceResponse".into()))?;
        let attrs: Vec<serde_json::Value> = doc
            .attributes
            .iter()
            .map(|a| {
                json!({
                    "namespace": a.namespace,
                    "identifier": a.element_identifier,
                    "value": format!("{:?}", a.element_value),
                })
            })
            .collect();
        (
            EaaFormat::Mdoc,
            doc.doc_type,
            doc.issuer_cert_der,
            doc.issuer_chain_der,
            None,
            None,
            None,
            doc.status_reference,
            doc.device_signed_verified,
            serde_json::Value::Array(attrs),
        )
    };

    let attestation_status = match (&parsed_status_list, &status_ref) {
        (Some(sl), Some(sr)) if sl.is_valid_at(now) => match sl.status_at(sr.index) {
            Some(TokenStatusValue::Valid) => AttestationStatus::Valid,
            Some(TokenStatusValue::Invalid) => AttestationStatus::Invalid,
            Some(TokenStatusValue::Suspended) => AttestationStatus::Suspended,
            Some(TokenStatusValue::ApplicationSpecific(v)) => {
                AttestationStatus::ApplicationSpecific(v)
            }
            None => AttestationStatus::Unknown,
        },
        _ => AttestationStatus::Unknown,
    };

    let report = validate_eaa_qualification(
        &EaaQualificationInput {
            format,
            credential_type: cred_type,
            signature_valid: true,
            holder_binding_valid: kb_ok,
            issuer_cert_der: issuer_cert,
            issuer_chain_der: issuer_chain,
            issued_at,
            not_before: nbf,
            expires_at: exp,
            attestation_status,
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            trusted_lists: &parsed_tsls,
            lotes: &parsed_lotes,
        },
        &policy,
        now,
    );

    if let Some(ref out_path) = args.dss_report {
        let content = if out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            serde_json::to_string_pretty(&export_dss_eaa_report_json(&report))
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        } else {
            export_dss_eaa_report_xml(&report)
        };
        write_private_new(out_path, content.as_bytes())?;
    }

    if args.json {
        let out = json!({
            "report": export_dss_eaa_report_json(&report),
            "disclosed": claims_json,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out)
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        );
    } else {
        println!(
            "EAA [{}] {} -> {} ({})",
            report.format.as_dss_label(),
            report.credential_type,
            report.qualification.as_dss_code(),
            report.indication.dss_code()
        );
        println!("  Status: {}", report.attestation_status.as_dss_str());
        if let Some(ref p) = report.matched_provider_name {
            println!("  Trusted Provider: {p}");
        }
        println!("  Disclosed Claims: {claims_json}");
    }

    if report.indication == ValidationIndication::TotalFailed {
        return Err(Eidas2CliError::Operation(
            "attestation validation failed".into(),
        ));
    }
    Ok(())
}

/// Arguments for `firmica sign-cbades`.
#[derive(Args, Debug)]
pub struct SignCbadesArgs {
    /// Input payload file to sign as CB-AdES (`COSE_Sign1`).
    pub input: PathBuf,
    /// Output path for the CB-AdES `.cbor` / `.cose` file (must not already exist).
    #[arg(short, long)]
    pub output: PathBuf,
    /// Path to the PKCS#12 (`.p12`/`.pfx`) signing keystore.
    #[arg(long)]
    pub pkcs12: PathBuf,
    /// Environment variable holding the PKCS#12 passphrase.
    #[arg(long, conflicts_with_all = ["password_stdin", "empty_password"])]
    pub password_env: Option<String>,
    /// Read the PKCS#12 passphrase from stdin.
    #[arg(long, conflicts_with_all = ["password_env", "empty_password"])]
    pub password_stdin: bool,
    /// Authorize an empty PKCS#12 passphrase.
    #[arg(long, conflicts_with_all = ["password_env", "password_stdin"])]
    pub empty_password: bool,
    /// Produce a detached CB-AdES signature (payload omitted from `COSE_Sign1`).
    #[arg(long)]
    pub detached: bool,
}

/// Execute `firmica sign-cbades` using the isolated key worker.
pub fn execute_sign_cbades(args: SignCbadesArgs) -> Result<(), Eidas2CliError> {
    let payload = read_bounded(&args.input, MAX_INPUT_BYTES)?;
    let password = read_passphrase(
        args.password_env.as_deref(),
        args.password_stdin,
        args.empty_password,
    )?;
    let mut session = open_pkcs12_session(&args.pkcs12, password)?;
    let alg = pick_default_algorithm(session.capabilities())?;
    let opts = CbadesOptions {
        detached: args.detached,
        ..CbadesOptions::default()
    };
    let signed = sign_sign1(session.as_mut(), &payload, alg, &opts, SystemTime::now())
        .map_err(|e| Eidas2CliError::Operation(format!("CB-AdES signing failed: {e}")))?;
    session
        .close()
        .map_err(|_| Eidas2CliError::Operation("key-worker cleanup failed".into()))?;
    write_private_new(&args.output, &signed)?;
    println!(
        "Signed CB-AdES ({} bytes) -> {}",
        signed.len(),
        args.output.display()
    );
    Ok(())
}

/// Arguments for `firmica verify-pdfa`.
#[derive(Args, Debug)]
pub struct VerifyPdfaArgs {
    /// Path to the PDF file to audit for ISO 19005-1/-2/-3/-4 PDF/A conformance.
    pub input: PathBuf,
    /// Optional explicit target profile (e.g. `1a`, `1b`, `2a`, `2b`, `2u`, `3a`, `3b`, `3u`, `4`, `4e`, `4f`).
    #[arg(long)]
    pub profile: Option<String>,
    /// Output machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

/// Execute `firmica verify-pdfa` offline.
pub fn execute_verify_pdfa(args: VerifyPdfaArgs) -> Result<(), Eidas2CliError> {
    let raw = read_bounded(&args.input, MAX_INPUT_BYTES)?;
    let report = if let Some(ref prof) = args.profile {
        let flavor = PdfAFlavor::parse_label(prof).ok_or_else(|| {
            Eidas2CliError::Operation(format!(
                "unknown PDF/A profile '{prof}' (expected 1a, 1b, 2a, 2b, 2u, 3a, 3b, 3u, 4, 4e, or 4f)"
            ))
        })?;
        audit_pdfa_against(&raw, flavor)
            .map_err(|e| Eidas2CliError::Operation(format!("PDF/A audit failed: {e}")))?
    } else {
        audit_pdfa(&raw)
            .map_err(|e| Eidas2CliError::Operation(format!("PDF/A audit failed: {e}")))?
    };

    if args.json {
        let findings: Vec<serde_json::Value> = report
            .findings
            .iter()
            .map(|f| {
                json!({
                    "clause": f.clause,
                    "category": f.category.as_str(),
                    "severity": match f.severity {
                        PdfASeverity::Error => "error",
                        PdfASeverity::Warning => "warning",
                    },
                    "object_id": f.object_id.map(|(o, g)| format!("{o} {g} R")),
                    "message": f.message,
                })
            })
            .collect();
        let out = json!({
            "profile": report.profile_label(),
            "compliant": report.compliant,
            "pdf_version": report.pdf_version,
            "checked_objects": report.checked_objects,
            "checked_fonts": report.checked_fonts,
            "checked_annotations": report.checked_annotations,
            "checked_embedded_files": report.checked_embedded_files,
            "error_count": report.error_count(),
            "warning_count": report.warning_count(),
            "findings": findings,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&out)
                .map_err(|e| Eidas2CliError::Operation(e.to_string()))?
        );
    } else {
        println!(
            "PDF/A Audit: {} (PDF {}, compliant={}, errors={}, warnings={})",
            report.profile_label().unwrap_or("NOT_PDFA"),
            report.pdf_version,
            report.compliant,
            report.error_count(),
            report.warning_count(),
        );
        for f in &report.findings {
            let sev = match f.severity {
                PdfASeverity::Error => "ERROR",
                PdfASeverity::Warning => "WARN",
            };
            println!(
                "  [{sev}] {} ({}): {}",
                f.clause,
                f.category.as_str(),
                f.message
            );
        }
    }

    if !report.compliant {
        return Err(Eidas2CliError::Operation(
            "PDF/A conformance audit reported normative violations".into(),
        ));
    }
    Ok(())
}

fn read_bounded(path: &Path, max: usize) -> Result<Vec<u8>, Eidas2CliError> {
    let mut secret = signing::read_bounded(path, max)
        .map_err(|_| Eidas2CliError::ReadInput(path.display().to_string()))?;
    Ok(std::mem::take(secret.expose_secret_mut()))
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Result<(), Eidas2CliError> {
    let cancelled = AtomicBool::new(false);
    signing::save_private_file(path, bytes, &cancelled)
        .map_err(|_| Eidas2CliError::WriteOutput(path.display().to_string()))
}

fn load_certs_from_file(path: &Path) -> Result<Vec<Vec<u8>>, Eidas2CliError> {
    let bytes = read_bounded(path, MAX_INPUT_BYTES)?;
    if let Ok(text) = std::str::from_utf8(&bytes) {
        if text.contains("-----BEGIN CERTIFICATE-----") {
            let mut out = Vec::new();
            let mut rest = text;
            while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
                let after = &rest[start + "-----BEGIN CERTIFICATE-----".len()..];
                let Some(end) = after.find("-----END CERTIFICATE-----") else {
                    break;
                };
                let b64: String = after[..end]
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                use base64::{engine::general_purpose::STANDARD as B64, Engine};
                let der = B64
                    .decode(b64)
                    .map_err(|_| Eidas2CliError::ReadInput(path.display().to_string()))?;
                out.push(der);
                rest = &after[end + "-----END CERTIFICATE-----".len()..];
            }
            return Ok(out);
        }
    }
    Ok(vec![bytes])
}

fn build_policy_from_paths(
    anchors: &[PathBuf],
    tsls: &[PathBuf],
) -> Result<EtsiValidationPolicy, Eidas2CliError> {
    let mut policy = EtsiValidationPolicy {
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };
    for p in anchors {
        for der in load_certs_from_file(p)? {
            if let Some(a) = TrustAnchor::from_der(der) {
                policy.trust_anchors.push(a);
            }
        }
    }
    for p in tsls {
        let bytes = read_bounded(p, MAX_INPUT_BYTES)?;
        if let Ok(tsl) = parse_trusted_list(&bytes) {
            policy.trust_anchors.extend(tsl.anchors.clone());
            policy.trusted_lists.push(tsl);
        }
    }
    Ok(policy)
}

fn read_passphrase(
    password_env: Option<&str>,
    password_stdin: bool,
    empty_password: bool,
) -> Result<SecretString, Eidas2CliError> {
    if empty_password {
        return Ok(SecretString::from(String::new()));
    }
    if let Some(var) = password_env {
        let val = std::env::var(var).map_err(|_| Eidas2CliError::MissingPassword)?;
        if val.len() > MAX_PASSWORD_BYTES {
            return Err(Eidas2CliError::MissingPassword);
        }
        return Ok(SecretString::from(val));
    }
    if password_stdin {
        let mut line = String::new();
        let read = io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|_| Eidas2CliError::MissingPassword)?;
        if read == 0 || line.len() > MAX_PASSWORD_BYTES {
            return Err(Eidas2CliError::MissingPassword);
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        return Ok(SecretString::from(line));
    }
    Err(Eidas2CliError::MissingPassword)
}

fn open_pkcs12_session(
    pkcs12_path: &Path,
    password: SecretString,
) -> Result<Box<dyn ProviderKey>, Eidas2CliError> {
    let container = signing::read_bounded(pkcs12_path, MAX_INPUT_BYTES)
        .map_err(|_| Eidas2CliError::ReadInput(pkcs12_path.display().to_string()))?;
    let worker = signing::packaged_worker()
        .map_err(|_| Eidas2CliError::Operation("firmica-key-worker not found".into()))?;
    let mut provider = KeyStoreProvider::load(
        KeyStoreFormat::Pkcs12,
        &worker,
        container,
        password,
        &|| false,
    )
    .map_err(|_| Eidas2CliError::Operation("failed to load PKCS#12 in key worker".into()))?;
    let candidates = provider
        .discover_if_active(&|| false)
        .map_err(|_| Eidas2CliError::Operation("failed to list PKCS#12 entries".into()))?;
    let first = candidates
        .first()
        .ok_or_else(|| Eidas2CliError::Operation("no certificate found in PKCS#12".into()))?;
    provider
        .open(Selection::Candidate(first), Credentials::None)
        .map_err(|_| Eidas2CliError::Operation("failed to open PKCS#12 key in key worker".into()))
}

fn pick_default_algorithm(
    caps: &[firmica_signing::SigningCapability],
) -> Result<SignatureAlgorithm, Eidas2CliError> {
    for preferred in [
        SignatureAlgorithm::EcdsaP256Sha256,
        SignatureAlgorithm::EcdsaP384Sha384,
        SignatureAlgorithm::RsaPssSha256,
        SignatureAlgorithm::RsaPkcs1v15Sha256,
        SignatureAlgorithm::Ed25519,
    ] {
        if caps.iter().any(|c| c.algorithm == preferred) {
            return Ok(preferred);
        }
    }
    caps.first()
        .map(|c| c.algorithm)
        .ok_or_else(|| Eidas2CliError::Operation("no usable signing algorithm on key".into()))
}
