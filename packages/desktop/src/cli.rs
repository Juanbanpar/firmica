//! Headless CLI subcommands (`firmica sign` and `firmica verify`) for scripted
//! signing and verification workflows.
//!
//! Security boundaries:
//! - Private keys are always loaded and used inside the isolated
//!   `firmica-key-worker` process; worker cleanup is confirmed before any signed
//!   file is published with private (`0600`) non-overwriting permissions.
//! - Passwords are never accepted as command-line arguments (which leak via
//!   process listings); callers must supply `--password-env <VAR>` or
//!   `--password-stdin` (or `--empty-password` for empty-passphrase containers).
//! - Verification is strictly offline by default; online OCSP/CRL revocation
//!   queries run only when `--check-revocation` is explicitly passed alongside
//!   at least one `--trust-anchor` or `--tsl`.

use crate::{
    ltv,
    signing::{
        self,
        keystore::{FileType, KeyStoreSelection},
    },
    signing_config,
};
use clap::{Args, ValueEnum};
use firmica_core::verification::{
    self, export_dss_simple_certificate_report_json, export_dss_simple_certificate_report_xml,
    format_iso8601_time, parse_trusted_list, parse_validation_policy_xml,
    parse_verified_trusted_list, validate_certificate, validate_document_with_evidence_records,
    validate_evidence_record_standalone, validate_timestamp_token, ChainStatus, DocumentSignature,
    DocumentValidationReport, DssReportContext, EtsiSignatureValidation, EtsiValidationPolicy,
    PdfLaterRevisionKind, QualifiedTrustStatus, ReportExportOptions, RevocationStatus,
    TrustVerificationOptions, ValidationIndication, ValidationModel, ValidationReportContext,
    ValidationSubIndication, Verification, MAX_ORIGINAL_BYTES, MAX_SIGNED_DOCUMENT_BYTES,
};
use firmica_signing::{
    format::{
        AsicContainerKind, AsicSignatureFormat, ContentMode, DocMdpPermission, Format,
        JadesSerialization, PdfOptions, XadesOptions, XmlMode,
    },
    verification::Integrity,
    SignatureAlgorithm,
};
use firmica_transport::{
    tsa::validate_tsa_url,
    tsl::{resolve_lotl_pivot_chain, validate_tsl_url, TslDiskCache, TslFetchOptions, EU_LOTL_URL},
};
use secrecy::{ExposeSecretMut, SecretString};
use serde::Serialize;
use std::{
    io::{self, BufRead},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::SystemTime,
};
use thiserror::Error;

const MAX_ANCHOR_FILE_BYTES: usize = 16 * 1024 * 1024;
const MAX_PASSWORD_BYTES: usize = 1024;

/// Output signature format selector for `firmica sign`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum CliFormat {
    /// Detect automatically: PAdES for PDF, FacturaE for Spanish FacturaE XML,
    /// XAdES enveloped for generic XML, CAdES attached otherwise.
    #[default]
    Auto,
    /// PAdES embedded PDF signature (`.pdf`).
    Pades,
    /// CAdES attached CMS signature (`.csig`).
    Cades,
    /// CAdES detached CMS signature (`.csig`).
    CadesDetached,
    /// XAdES enveloped XML signature (`.xsig`).
    Xades,
    /// XAdES enveloping XML signature (`.xsig`).
    XadesEnveloping,
    /// XAdES detached XML signature (`.xsig`).
    XadesDetached,
    /// Spanish FacturaE 3.1 enveloped XAdES invoice signature (`.xsig`).
    Facturae,
    /// ETSI ASiC-S container with CAdES signature (`.asics`).
    Asics,
    /// ETSI ASiC-S container with XAdES signature (`.asics`).
    AsicsXades,
    /// ETSI ASiC-E container with CAdES signature (`.asice`).
    Asice,
    /// ETSI ASiC-E container with XAdES signature (`.asice`).
    AsiceXades,
    /// ETSI JAdES Flattened JSON Serialization (`.json`, supports `--tsa`).
    Jades,
    /// ETSI JAdES General JSON Multi-Signature Serialization (`.json`, supports `--tsa`).
    JadesGeneral,
    /// ETSI JAdES Compact JWS Serialization (`.jws`).
    JadesCompact,
}

impl CliFormat {
    /// Resolve this CLI selector into a concrete [`Format`] for `document`.
    pub fn resolve(self, document: &[u8]) -> Format {
        match self {
            Self::Auto => detect_default_format(document),
            Self::Pades => Format::Pades(PdfOptions::default()),
            Self::Cades => Format::cades(ContentMode::Attached),
            Self::CadesDetached => Format::cades(ContentMode::Detached),
            Self::Xades => Format::xades(XmlMode::Enveloped),
            Self::XadesEnveloping => Format::xades(XmlMode::Enveloping),
            Self::XadesDetached => Format::xades(XmlMode::Detached),
            Self::Facturae => Format::Xades(XadesOptions::facturae()),
            Self::Asics => Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades),
            Self::AsicsXades => Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Xades),
            Self::Asice => Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades),
            Self::AsiceXades => {
                Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades)
            }
            Self::Jades => Format::jades(JadesSerialization::FlattenedJson),
            Self::JadesGeneral => Format::jades(JadesSerialization::GeneralJson),
            Self::JadesCompact => Format::jades(JadesSerialization::Compact),
        }
    }
}

fn detect_default_format(bytes: &[u8]) -> Format {
    if bytes.starts_with(b"%PDF-") {
        return Format::Pades(PdfOptions::default());
    }
    let trimmed = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    if let Ok(text) = std::str::from_utf8(trimmed) {
        let start = text.trim_start();
        if start.starts_with('<') {
            if is_facturae_xml(start) {
                return Format::Xades(XadesOptions::facturae());
            }
            return Format::xades(XmlMode::Enveloped);
        }
    }
    Format::cades(ContentMode::Attached)
}

fn is_facturae_xml(xml: &str) -> bool {
    let prefix = &xml[..xml.len().min(4096)];
    prefix.contains("http://www.facturae.es/Facturae/")
        || prefix.contains("http://www.facturae.gob.es/formato/Versiones/Facturae")
}

/// Optional PAdES DocMDP certification permission level (`ISO 32000-1 §12.8.2.2`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
pub enum CliCertificationLevel {
    /// `/P 1`: no changes permitted.
    NoChanges,
    /// `/P 2`: filling in forms, instantiating page templates, and signing.
    FormFill,
    /// `/P 3`: `/P 2` plus annotation creation, deletion, and modification.
    Annotations,
}

impl From<CliCertificationLevel> for DocMdpPermission {
    fn from(value: CliCertificationLevel) -> Self {
        match value {
            CliCertificationLevel::NoChanges => DocMdpPermission::NoChanges,
            CliCertificationLevel::FormFill => DocMdpPermission::FormFillAndSign,
            CliCertificationLevel::Annotations => DocMdpPermission::FormFillSignAndAnnotate,
        }
    }
}

/// Arguments for `firmica sign`.
#[derive(Args, Debug)]
pub struct SignArgs {
    /// Input document to sign.
    pub input: PathBuf,
    /// Output path for the signed file (must not already exist).
    #[arg(short, long)]
    pub output: PathBuf,
    /// Signature format to produce (defaults to automatic detection).
    #[arg(long, value_enum, default_value_t = CliFormat::Auto)]
    pub format: CliFormat,
    /// Path to the PKCS#12 (`.p12`/`.pfx`) signing keystore.
    #[arg(long)]
    pub pkcs12: PathBuf,
    /// Name of the environment variable holding the PKCS#12 passphrase.
    #[arg(
        long,
        conflicts_with_all = ["password_stdin", "empty_password"]
    )]
    pub password_env: Option<String>,
    /// Read the PKCS#12 passphrase from the first line of standard input.
    #[arg(
        long,
        conflicts_with_all = ["password_env", "empty_password"]
    )]
    pub password_stdin: bool,
    /// Explicitly authorize an empty passphrase for unprotected PKCS#12 containers.
    #[arg(
        long,
        conflicts_with_all = ["password_env", "password_stdin"]
    )]
    pub empty_password: bool,
    /// Optional explicit signature algorithm ID (e.g. `rsa_pss_sha256`, `ecdsa_p256_sha256`, `ed25519`).
    #[arg(long)]
    pub algorithm: Option<String>,
    /// Optional explicit-consent public `https://` RFC 3161 TSA URL for `-T` timestamping.
    #[arg(long)]
    pub tsa: Option<String>,
    /// Optional PAdES DocMDP certification permission level (only applies to PDF/PAdES).
    #[arg(long, value_enum)]
    pub certification_level: Option<CliCertificationLevel>,
    /// Additional payload files to include in a multi-file ASiC-E container (`--format asice` / `asice-xades`).
    #[arg(long = "extra-file")]
    pub extra_files: Vec<PathBuf>,
}

/// Temporal certificate chain validation model selector for CLI commands.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum CliValidationModel {
    /// RFC 5280 Shell model (every certificate valid at control time).
    #[default]
    Shell,
    /// Chain model (each CA valid at its child certificate's `notBefore`).
    Chain,
    /// Hybrid model (Shell for leaf, Chain for CA chain).
    Hybrid,
}

impl From<CliValidationModel> for ValidationModel {
    fn from(value: CliValidationModel) -> Self {
        match value {
            CliValidationModel::Shell => ValidationModel::Shell,
            CliValidationModel::Chain => ValidationModel::Chain,
            CliValidationModel::Hybrid => ValidationModel::Hybrid,
        }
    }
}

/// Arguments for `firmica verify`.
#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Signed document or signature container to inspect.
    pub input: PathBuf,
    /// Optional original document bytes for detached CAdES/XAdES signatures.
    #[arg(long)]
    pub original: Option<PathBuf>,
    /// Optional external detached RFC 4998 (ASN.1) or RFC 6283 (XMLERS) Evidence Record file (repeatable).
    #[arg(long = "er")]
    pub evidence_records: Vec<PathBuf>,
    /// Optional PEM/DER CA certificate bundle or ETSI TS 119 612 TSL XML file (repeatable).
    #[arg(long = "trust-anchor")]
    pub trust_anchors: Vec<PathBuf>,
    /// Optional ETSI TS 119 612 EU eIDAS Trusted List XML file (repeatable).
    #[arg(long = "tsl")]
    pub tsl: Vec<PathBuf>,
    /// Optional PEM/DER signing certificate(s) to verify `--tsl` XMLDSig signatures (repeatable).
    #[arg(long = "tsl-signer")]
    pub tsl_signers: Vec<PathBuf>,
    /// Explicitly opt in to online OCSP/CRL revocation lookup (requires `--trust-anchor` or `--tsl`).
    #[arg(long)]
    pub check_revocation: bool,
    /// Explicitly opt in to SSRF-hardened AIA `caIssuers` intermediate certificate fetching.
    #[arg(long = "aia-fetch")]
    pub aia_fetch: bool,
    /// Certificate path temporal validation model (`shell`, `chain`, or `hybrid`).
    #[arg(long = "validation-model", value_enum)]
    pub validation_model: Option<CliValidationModel>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
    /// Write a standardized ETSI TS 119 102-2 XML validation report to this new file path.
    #[arg(long = "report-xml")]
    pub report_xml: Option<PathBuf>,
    /// Write an ETSI TS 119 102-2 JSON validation report to this new file path.
    #[arg(long = "report-json")]
    pub report_json: Option<PathBuf>,
    /// Write an EU DSS `DiagnosticData` report to this new file path (`.json` for JSON, otherwise XML).
    #[arg(long = "report-diagnostic")]
    pub report_diagnostic: Option<PathBuf>,
    /// Write an EU DSS `DetailedReport` to this new file path (`.json` for JSON, otherwise XML).
    #[arg(long = "report-detailed")]
    pub report_detailed: Option<PathBuf>,
    /// Write an EU DSS `SimpleReport` to this new file path (`.json` for JSON, otherwise XML).
    #[arg(long = "report-simple")]
    pub report_simple: Option<PathBuf>,
    /// Sign the exported `--report-xml` document with an enveloped XAdES-B-B signature using `--report-pkcs12`.
    #[arg(long = "sign-report")]
    pub sign_report: bool,
    /// PKCS#12 keystore used to sign `--report-xml` when `--sign-report` is enabled.
    #[arg(long = "report-pkcs12")]
    pub report_pkcs12: Option<PathBuf>,
    /// Environment variable holding the passphrase for `--report-pkcs12`.
    #[arg(long = "report-password-env")]
    pub report_password_env: Option<String>,
    /// Explicitly authorize an empty passphrase for `--report-pkcs12`.
    #[arg(long = "report-empty-password")]
    pub report_empty_password: bool,
    /// Optional EU DSS / ETSI XML validation policy (`constraint.xml`) overriding constraint levels and crypto rules.
    #[arg(long = "policy")]
    pub policy: Option<PathBuf>,
    /// Optional private disk cache directory for verified EU LOTL / Member State TSLs.
    #[arg(long = "lotl-cache")]
    pub lotl_cache: Option<PathBuf>,
    /// Optional PEM/DER pinned EU Official Journal LOTL signing certificate(s) (repeatable).
    #[arg(long = "lotl-signer")]
    pub lotl_signers: Vec<PathBuf>,
    /// Optional ordered historical pivot LOTL XML file(s) used to rotate `--lotl-signer` per ETSI TS 119 612 (repeatable).
    #[arg(long = "lotl-pivot")]
    pub lotl_pivots: Vec<PathBuf>,
    /// Optional custom LOTL XML URL (defaults to official European Commission EU LOTL).
    #[arg(long = "lotl-url")]
    pub lotl_url: Option<String>,
    /// Optional 2-letter EU/EEA Member State territory code (e.g. `ES`, `FR`, `DE`) to resolve via LOTL.
    #[arg(long = "tsl-territory")]
    pub tsl_territory: Option<String>,
    /// Explicitly authorize HTTPS download/refresh of the EU LOTL and `--tsl-territory` Member State TSL into `--lotl-cache`.
    #[arg(long = "sync-lotl")]
    pub sync_lotl: bool,
}

/// Arguments for `firmica verify-cert`.
#[derive(Args, Debug)]
pub struct VerifyCertArgs {
    /// Path to the X.509 certificate (PEM or DER) to validate.
    pub input: PathBuf,
    /// Optional PEM/DER CA certificate bundle or TSL XML file (repeatable).
    #[arg(long = "trust-anchor")]
    pub trust_anchors: Vec<PathBuf>,
    /// Optional ETSI TS 119 612 Trusted List XML file (repeatable).
    #[arg(long = "tsl")]
    pub tsl: Vec<PathBuf>,
    /// Optional PEM/DER signing certificate(s) to verify `--tsl` XMLDSig signatures (repeatable).
    #[arg(long = "tsl-signer")]
    pub tsl_signers: Vec<PathBuf>,
    /// Optional intermediate CA certificate PEM/DER file(s) (repeatable).
    #[arg(long = "extra-cert")]
    pub extra_certs: Vec<PathBuf>,
    /// Optional DER CRL file(s) (repeatable).
    #[arg(long = "crl")]
    pub crls: Vec<PathBuf>,
    /// Optional DER OCSP response file(s) (repeatable).
    #[arg(long = "ocsp")]
    pub ocsps: Vec<PathBuf>,
    /// Optional EU DSS / ETSI XML validation policy (`constraint.xml`).
    #[arg(long = "policy")]
    pub policy: Option<PathBuf>,
    /// Certificate path temporal validation model (`shell`, `chain`, or `hybrid`).
    #[arg(long = "validation-model", value_enum)]
    pub validation_model: Option<CliValidationModel>,
    /// Explicitly opt in to SSRF-hardened AIA `caIssuers` intermediate certificate fetching.
    #[arg(long = "aia-fetch")]
    pub aia_fetch: bool,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
    /// Write an EU DSS `SimpleCertificateReport` to this new file path (`.json` for JSON, otherwise XML).
    #[arg(long = "report-simple-cert")]
    pub report_simple_cert: Option<PathBuf>,
}

/// Arguments for `firmica verify-timestamp`.
#[derive(Args, Debug)]
pub struct VerifyTimestampArgs {
    /// Path to the RFC 3161 `TimeStampResp` (`.tsr`) or `TimeStampToken` (`.tst`) DER file.
    pub input: PathBuf,
    /// Optional original data file whose digest is checked against `TSTInfo.messageImprint`.
    #[arg(long = "data")]
    pub data: Option<PathBuf>,
    /// Optional PEM/DER CA/TSA trust anchor bundle or TSL XML file (repeatable).
    #[arg(long = "trust-anchor")]
    pub trust_anchors: Vec<PathBuf>,
    /// Optional ETSI TS 119 612 Trusted List XML file (repeatable).
    #[arg(long = "tsl")]
    pub tsl: Vec<PathBuf>,
    /// Optional PEM/DER signing certificate(s) to verify `--tsl` XMLDSig signatures (repeatable).
    #[arg(long = "tsl-signer")]
    pub tsl_signers: Vec<PathBuf>,
    /// Optional EU DSS / ETSI XML validation policy (`constraint.xml`).
    #[arg(long = "policy")]
    pub policy: Option<PathBuf>,
    /// Certificate path temporal validation model (`shell`, `chain`, or `hybrid`).
    #[arg(long = "validation-model", value_enum)]
    pub validation_model: Option<CliValidationModel>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Arguments for `firmica verify-er`.
#[derive(Args, Debug)]
pub struct VerifyErArgs {
    /// Path to the RFC 4998 (ASN.1 `.ers`) or RFC 6283 (XMLERS `.xml`) Evidence Record file.
    pub input: PathBuf,
    /// Covered data object file(s) protected by the Evidence Record (repeatable).
    #[arg(long = "data")]
    pub data: Vec<PathBuf>,
    /// Optional PEM/DER CA/TSA trust anchor bundle or TSL XML file (repeatable).
    #[arg(long = "trust-anchor")]
    pub trust_anchors: Vec<PathBuf>,
    /// Optional ETSI TS 119 612 Trusted List XML file (repeatable).
    #[arg(long = "tsl")]
    pub tsl: Vec<PathBuf>,
    /// Optional PEM/DER signing certificate(s) to verify `--tsl` XMLDSig signatures (repeatable).
    #[arg(long = "tsl-signer")]
    pub tsl_signers: Vec<PathBuf>,
    /// Optional EU DSS / ETSI XML validation policy (`constraint.xml`).
    #[arg(long = "policy")]
    pub policy: Option<PathBuf>,
    /// Certificate path temporal validation model (`shell`, `chain`, or `hybrid`).
    #[arg(long = "validation-model", value_enum)]
    pub validation_model: Option<CliValidationModel>,
    /// Emit machine-readable JSON output.
    #[arg(long)]
    pub json: bool,
}

/// Static error outcomes for headless CLI subcommands (never logs secrets or document bytes).
#[derive(Debug, Error)]
pub enum CliError {
    /// Missing or invalid passphrase input specification.
    #[error(
        "passphrase required: pass --password-env <VAR>, --password-stdin, or --empty-password"
    )]
    MissingPasswordSource,
    /// Configured environment variable is missing or unreadable.
    #[error("password environment variable is not set or not valid UTF-8")]
    PasswordEnvUnreadable,
    /// Standard input passphrase could not be read or exceeded bounds.
    #[error("failed to read passphrase from standard input")]
    PasswordStdinUnreadable,
    /// Requested algorithm identifier is not recognized.
    #[error("unsupported signature algorithm identifier")]
    UnknownAlgorithm,
    /// Configured TSA URL failed public HTTPS validation.
    #[error("TSA URL must be a valid public https:// endpoint without embedded credentials")]
    InvalidTsaUrl,
    /// Online revocation check requested without any trust anchors or TSL.
    #[error("--check-revocation requires at least one --trust-anchor or --tsl file")]
    RevocationRequiresAnchors,
    /// Trust anchor or TSL file could not be read or parsed.
    #[error("failed to load trust anchor or Trusted List file")]
    InvalidTrustAnchor,
    /// XML validation policy file could not be read or parsed.
    #[error("failed to load or parse XML validation policy file")]
    InvalidValidationPolicy,
    /// EU LOTL / Member State TSL resolution or sync failed.
    #[error("{0}")]
    LotlFailed(&'static str),
    /// Input signed document or original file could not be read within bounds.
    #[error("failed to read input file or file exceeds size limit")]
    ReadInput,
    /// Signing failed inside the worker or destination already exists.
    #[error("{0}")]
    Signing(&'static str),
    /// Verification completed with an unsigned, invalid, untrusted, or revoked result.
    #[error("{0}")]
    VerificationFailed(&'static str),
    /// Writing an ETSI TS 119 102-2 XML or JSON report failed or destination exists.
    #[error("{0}")]
    ReportSave(&'static str),
    /// Async runtime could not be initialized.
    #[error("failed to initialize async runtime")]
    Runtime,
}

/// Machine-readable verification status returned by [`verify_document`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CliVerifyStatus {
    /// All signatures are cryptographically valid and satisfied requested trust/revocation checks.
    Valid,
    /// Cryptographic signatures are valid, but one or more failed trust-chain validation.
    Untrusted,
    /// One or more signing certificates are revoked.
    Revoked,
    /// One or more signatures failed cryptographic verification or the container is malformed.
    Invalid,
    /// Document contains no signatures.
    Unsigned,
    /// Detached signature requires `--original <path>`.
    NeedsOriginal,
    /// Unrecognized or unsupported format.
    Unsupported,
}

#[derive(Serialize)]
struct JsonReport {
    status: CliVerifyStatus,
    input: String,
    trust_anchors_loaded: usize,
    online_revocation_checked: bool,
    signatures: Vec<JsonSignature>,
}

#[derive(Serialize)]
struct JsonSignature {
    format: &'static str,
    integrity: &'static str,
    algorithm: Option<String>,
    holder: Option<String>,
    issuer: Option<String>,
    fingerprint_sha256: Option<String>,
    expired_now: Option<bool>,
    claims_qualified: Option<bool>,
    claims_qscd: Option<bool>,
    timestamp_utc: Option<String>,
    policy_id: Option<String>,
    claimed_roles: Vec<String>,
    pdf_has_dss: bool,
    pdf_later_revision: Option<&'static str>,
    chain_status: Option<String>,
    revocation_status: Option<String>,
    qualified_trust: &'static str,
    etsi_indication: Option<&'static str>,
    etsi_sub_indication: Option<&'static str>,
    best_signature_time_utc: Option<String>,
    etsi_qualification: Option<&'static str>,
}

/// Execute `firmica sign` using the packaged companion `firmica-key-worker`.
pub fn execute_sign(args: SignArgs) -> Result<(), CliError> {
    let worker = signing::packaged_worker().map_err(map_signing_error)?;
    let summary = execute_sign_with_worker(args, &worker)?;
    println!("{summary}");
    Ok(())
}

/// Execute `firmica sign` against an explicit `firmica-key-worker` path.
///
/// Returns a concise, secret-free confirmation message on success.
pub fn execute_sign_with_worker(args: SignArgs, worker: &Path) -> Result<String, CliError> {
    let password = read_password(&args)?;
    let algorithm = match args.algorithm.as_deref() {
        Some(raw) => {
            Some(SignatureAlgorithm::from_config_id(raw).ok_or(CliError::UnknownAlgorithm)?)
        }
        None => None,
    };
    if let Some(tsa_url) = args.tsa.as_deref() {
        validate_tsa_url(tsa_url).map_err(|_| CliError::InvalidTsaUrl)?;
    }

    let (doc_name, doc_bytes) = signing::read_document(&args.input).map_err(map_signing_error)?;
    let mut format = args.format.resolve(&doc_bytes);
    if let (Some(level), Format::Pades(ref mut pdf_opts)) = (args.certification_level, &mut format)
    {
        pdf_opts.certification_level = Some(level.into());
    }
    let format_label = format.label();
    let is_asic_e = matches!(
        format,
        Format::Asic(ref o) if o.kind == AsicContainerKind::Extended
    );
    let mut all_asic_files = Vec::new();
    if !args.extra_files.is_empty() {
        if !is_asic_e {
            return Err(CliError::Signing(
                "--extra-file is only supported with --format asice or --format asice-xades",
            ));
        }
        all_asic_files.push((doc_name.clone(), doc_bytes.clone()));
        for path in &args.extra_files {
            all_asic_files.push(signing::read_document(path).map_err(map_signing_error)?);
        }
    }

    let selection = KeyStoreSelection::load(
        worker,
        &args.pkcs12,
        password.clone(),
        FileType::Pkcs12,
        algorithm,
        &|| false,
    )
    .map_err(map_signing_error)?;

    if !selection.ready() {
        let _ = selection.close();
        return Err(CliError::Signing(
            "no eligible signing certificate found in PKCS#12 keystore",
        ));
    }

    let mut prepared = selection
        .prepare((doc_name, doc_bytes), password, format, algorithm, &|| {
            false
        })
        .map_err(map_signing_error)?;

    let chosen_alg = prepared.review().algorithm().as_config_id();

    if let Some(tsa_url) = args.tsa {
        let cfg = signing_config::load().unwrap_or_default();
        let tsa_digest = cfg.crypto_agility_policy().tsa_digest;
        let proxy = cfg.active_proxy();
        prepared = prepared
            .with_tsa_options(Some(tsa_url), tsa_digest, proxy)
            .map_err(map_signing_error)?;
    }

    let cancelled = AtomicBool::new(false);
    if all_asic_files.is_empty() {
        prepared
            .sign_and_save(&args.output, &cancelled)
            .map_err(map_signing_error)?;
    } else {
        prepared
            .sign_asic_e_multi_file_and_save(all_asic_files, &args.output, &cancelled)
            .map_err(map_signing_error)?;
    }

    Ok(format!(
        "Signed {} -> {} ({format_label}, {chosen_alg})",
        args.input.display(),
        args.output.display()
    ))
}

/// Execute `firmica verify`, printing the text or JSON report to stdout and
/// returning an error (non-zero exit code) if validation does not pass.
pub fn execute_verify(args: VerifyArgs) -> Result<(), CliError> {
    let (status, rendered) = verify_document(&args)?;
    println!("{rendered}");
    match status {
        CliVerifyStatus::Valid => Ok(()),
        CliVerifyStatus::Unsigned => Err(CliError::VerificationFailed("document is unsigned")),
        CliVerifyStatus::NeedsOriginal => Err(CliError::VerificationFailed(
            "detached signature requires --original <path>",
        )),
        CliVerifyStatus::Unsupported => Err(CliError::VerificationFailed(
            "unsupported or unrecognized document format",
        )),
        CliVerifyStatus::Untrusted => Err(CliError::VerificationFailed(
            "signature chain is not trusted by supplied anchors",
        )),
        CliVerifyStatus::Revoked => Err(CliError::VerificationFailed(
            "signing certificate is revoked",
        )),
        CliVerifyStatus::Invalid => Err(CliError::VerificationFailed(
            "one or more signatures are invalid",
        )),
    }
}

/// Inspect a document according to [`VerifyArgs`] and return both its
/// machine-checkable [`CliVerifyStatus`] and rendered text/JSON report.
pub fn verify_document(args: &VerifyArgs) -> Result<(CliVerifyStatus, String), CliError> {
    if args.check_revocation
        && args.trust_anchors.is_empty()
        && args.tsl.is_empty()
        && args.tsl_territory.is_none()
    {
        return Err(CliError::RevocationRequiresAnchors);
    }

    let doc_bytes = read_file_bounded(&args.input, MAX_SIGNED_DOCUMENT_BYTES)?;
    let original_bytes = match &args.original {
        Some(path) => Some(read_file_bounded(path, MAX_ORIGINAL_BYTES)?),
        None => None,
    };

    let mut tsl_signer_anchors = Vec::new();
    for path in &args.tsl_signers {
        let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
            .map_err(|_| CliError::InvalidTrustAnchor)?;
        let parsed = ltv::load_trust_anchors(&raw).map_err(|_| CliError::InvalidTrustAnchor)?;
        tsl_signer_anchors.extend(parsed);
    }

    let mut anchors = Vec::new();
    let mut trusted_lists = Vec::new();
    for path in &args.trust_anchors {
        let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
            .map_err(|_| CliError::InvalidTrustAnchor)?;
        let (parsed_anchors, parsed_tsls) =
            ltv::load_trust_anchors_and_tsls(&raw).map_err(|_| CliError::InvalidTrustAnchor)?;
        anchors.extend(parsed_anchors);
        trusted_lists.extend(parsed_tsls);
    }
    for path in &args.tsl {
        let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
            .map_err(|_| CliError::InvalidTrustAnchor)?;
        let summary = if !tsl_signer_anchors.is_empty() {
            parse_verified_trusted_list(&raw, &tsl_signer_anchors, SystemTime::now())
                .map_err(|_| CliError::InvalidTrustAnchor)?
        } else {
            parse_trusted_list(&raw).map_err(|_| CliError::InvalidTrustAnchor)?
        };
        if summary.anchors.is_empty() {
            return Err(CliError::InvalidTrustAnchor);
        }
        anchors.extend(summary.anchors.clone());
        trusted_lists.push(summary);
    }

    if let Some(territory) = &args.tsl_territory {
        if args.lotl_signers.is_empty() {
            return Err(CliError::LotlFailed(
                "--tsl-territory requires at least one pinned --lotl-signer certificate",
            ));
        }
        let mut initial_signers = Vec::new();
        for path in &args.lotl_signers {
            let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
                .map_err(|_| CliError::InvalidTrustAnchor)?;
            let parsed = ltv::load_trust_anchors(&raw).map_err(|_| CliError::InvalidTrustAnchor)?;
            initial_signers.extend(parsed);
        }
        let mut pivot_blobs = Vec::with_capacity(args.lotl_pivots.len());
        for path in &args.lotl_pivots {
            let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
                .map_err(|_| CliError::InvalidTrustAnchor)?;
            pivot_blobs.push(raw);
        }
        let now = SystemTime::now();
        let active_lotl_signers = if pivot_blobs.is_empty() {
            initial_signers
        } else {
            let pivot_slices: Vec<&[u8]> = pivot_blobs.iter().map(Vec::as_slice).collect();
            resolve_lotl_pivot_chain(&initial_signers, &pivot_slices, now).map_err(|_| {
                CliError::LotlFailed("EU LOTL pivot certificate rotation failed verification")
            })?
        };
        let lotl_url_str = args.lotl_url.as_deref().unwrap_or(EU_LOTL_URL);
        let lotl_url = validate_tsl_url(lotl_url_str, false).map_err(|_| {
            CliError::LotlFailed("LOTL URL must be a valid public https:// endpoint")
        })?;
        let cache_dir = match &args.lotl_cache {
            Some(dir) => dir.clone(),
            None => crate::local_tls::default_tsl_cache_dir().map_err(|_| {
                CliError::LotlFailed("unable to resolve default TSL cache directory")
            })?,
        };
        let cache = TslDiskCache::new(cache_dir);
        let ms_tsl = if args.sync_lotl {
            let proxy = signing_config::load().ok().and_then(|c| c.active_proxy());
            let fetch_opts = TslFetchOptions {
                allow_http: true,
                proxy,
                verification_policy: firmica_core::verification::TslVerificationPolicy::default(),
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|_| CliError::Runtime)?;
            let (_, ms_summary) = rt
                .block_on(cache.load_or_fetch_member_state_via_lotl(
                    &lotl_url,
                    &active_lotl_signers,
                    territory,
                    now,
                    &fetch_opts,
                ))
                .map_err(|_| {
                    CliError::LotlFailed("failed to sync or verify EU LOTL / Member State TSL")
                })?;
            ms_summary
        } else {
            let (_, ms_summary) = cache
                .get_member_state_via_lotl_cached(
                    &lotl_url,
                    &active_lotl_signers,
                    territory,
                    now,
                    true,
                    &firmica_core::verification::TslVerificationPolicy::default(),
                )
                .map_err(|_| {
                    CliError::LotlFailed(
                        "cached EU LOTL / Member State TSL missing, stale, or invalid (pass --sync-lotl to fetch online)",
                    )
                })?;
            ms_summary
        };
        if ms_tsl.anchors.is_empty() {
            return Err(CliError::InvalidTrustAnchor);
        }
        anchors.extend(ms_tsl.anchors.clone());
        trusted_lists.push(ms_tsl);
    }

    let mut base_etsi_policy = match &args.policy {
        Some(policy_path) => {
            let raw = read_file_bounded(policy_path, 2 * 1024 * 1024)
                .map_err(|_| CliError::InvalidValidationPolicy)?;
            parse_validation_policy_xml(&raw)
                .map_err(|_| CliError::InvalidValidationPolicy)?
                .policy
        }
        None => EtsiValidationPolicy::default(),
    };
    if let Some(model) = args.validation_model {
        base_etsi_policy.validation_model = model.into();
    }
    base_etsi_policy.trust_anchors = anchors.clone();
    base_etsi_policy.trusted_lists = trusted_lists.clone();

    let mut external_er_blobs: Vec<Vec<u8>> = Vec::with_capacity(args.evidence_records.len());
    for er_path in &args.evidence_records {
        external_er_blobs.push(read_file_bounded(er_path, MAX_SIGNED_DOCUMENT_BYTES)?);
    }
    let external_er_slices: Vec<&[u8]> = external_er_blobs.iter().map(Vec::as_slice).collect();

    let anchors_loaded = anchors.len();
    let (result, etsi_report) = if args.check_revocation || args.aia_fetch {
        let proxy = signing_config::load().ok().and_then(|c| c.active_proxy());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| CliError::Runtime)?;
        rt.block_on(ltv::check_document_trust_with_policy_and_er(
            doc_bytes.clone(),
            original_bytes.clone(),
            &external_er_slices,
            anchors,
            base_etsi_policy.clone(),
            args.check_revocation,
            args.aia_fetch,
            proxy,
        ))
    } else {
        let now = SystemTime::now();
        base_etsi_policy.validation_time = now;
        let etsi = validate_document_with_evidence_records(
            &doc_bytes,
            original_bytes.as_deref(),
            &external_er_slices,
            &base_etsi_policy,
        );
        let verification = if !anchors.is_empty() {
            let opts = TrustVerificationOptions {
                trust_anchors: anchors,
                extra_certificates_der: Vec::new(),
                ocsp_responses_der: Vec::new(),
                crls_der: Vec::new(),
                reference_time: now,
            };
            verification::verify_with_trust(&doc_bytes, original_bytes.as_deref(), &opts)
        } else {
            verification::verify(&doc_bytes, original_bytes.as_deref())
        };
        (verification, etsi)
    };

    let doc_name = args
        .input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned());
    let dss_ctx = DssReportContext {
        document_name: doc_name.clone(),
        policy_name: base_etsi_policy.extended.policy_name.clone(),
        policy_description: base_etsi_policy.extended.policy_description.clone(),
        validation_time: Some(etsi_report.validation_time),
        trusted_lists,
        ..DssReportContext::default()
    };
    let report_opts = ReportExportOptions::default();

    if let Some(xml_path) = &args.report_xml {
        let xml_str = if etsi_report.signatures.is_empty() {
            let vr_ctx = ValidationReportContext {
                document_name: doc_name.clone(),
                policy_identifier: base_etsi_policy.extended.policy_name.clone(),
                validation_time: Some(etsi_report.validation_time),
                ..ValidationReportContext::default()
            };
            etsi_report
                .to_etsi_xml_with_context(&vr_ctx, &report_opts)
                .map_err(|_| {
                    CliError::ReportSave("failed to generate ETSI TS 119 102-2 XML report")
                })?
        } else {
            etsi_report.to_etsi_xml(&report_opts).map_err(|_| {
                CliError::ReportSave("failed to generate ETSI TS 119 102-2 XML report")
            })?
        };
        if args.sign_report {
            sign_and_save_xml_report(args, xml_path, xml_str.into_bytes())?;
        } else {
            write_report_file(xml_path, xml_str.as_bytes())?;
        }
    }
    if let Some(json_path) = &args.report_json {
        let json_bytes = etsi_report.to_etsi_json(&report_opts).map_err(|_| {
            CliError::ReportSave("failed to generate ETSI TS 119 102-2 JSON report")
        })?;
        write_report_file(json_path, json_bytes.as_bytes())?;
    }
    if let Some(diag_path) = &args.report_diagnostic {
        let is_json = diag_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let data = if is_json {
            etsi_report.to_dss_diagnostic_json(&dss_ctx, &report_opts)
        } else {
            etsi_report.to_dss_diagnostic_xml(&dss_ctx, &report_opts)
        }
        .map_err(|_| CliError::ReportSave("failed to generate DSS DiagnosticData report"))?;
        write_report_file(diag_path, data.as_bytes())?;
    }
    if let Some(det_path) = &args.report_detailed {
        let is_json = det_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let data = if is_json {
            etsi_report.to_dss_detailed_json(&dss_ctx, &report_opts)
        } else {
            etsi_report.to_dss_detailed_xml(&dss_ctx, &report_opts)
        }
        .map_err(|_| CliError::ReportSave("failed to generate DSS DetailedReport"))?;
        write_report_file(det_path, data.as_bytes())?;
    }
    if let Some(simple_path) = &args.report_simple {
        let is_json = simple_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let data = if is_json {
            etsi_report.to_dss_simple_json(&dss_ctx, &report_opts)
        } else {
            etsi_report.to_dss_simple_xml(&dss_ctx, &report_opts)
        }
        .map_err(|_| CliError::ReportSave("failed to generate DSS SimpleReport"))?;
        write_report_file(simple_path, data.as_bytes())?;
    }

    let status = classify_status(
        &result,
        &etsi_report,
        anchors_loaded > 0,
        args.policy.is_some(),
    );
    let rendered = if args.json {
        render_json(
            status,
            &args.input,
            anchors_loaded,
            args.check_revocation,
            &result,
            &etsi_report,
        )
    } else {
        render_text(
            status,
            &args.input,
            anchors_loaded,
            args.check_revocation,
            &result,
            &etsi_report,
        )
    };
    Ok((status, rendered))
}

fn sign_and_save_xml_report(
    args: &VerifyArgs,
    xml_path: &Path,
    xml_bytes: Vec<u8>,
) -> Result<(), CliError> {
    let p12 = args.report_pkcs12.as_ref().ok_or(CliError::ReportSave(
        "--sign-report requires --report-pkcs12 <path>",
    ))?;
    let password = if args.report_empty_password {
        SecretString::from(String::new())
    } else if let Some(var) = &args.report_password_env {
        let val = std::env::var(var).map_err(|_| CliError::PasswordEnvUnreadable)?;
        if val.len() > MAX_PASSWORD_BYTES {
            return Err(CliError::PasswordEnvUnreadable);
        }
        SecretString::from(val)
    } else {
        return Err(CliError::MissingPasswordSource);
    };
    let worker = signing::packaged_worker().map_err(map_signing_error)?;
    let selection = KeyStoreSelection::load(
        &worker,
        p12,
        password.clone(),
        FileType::Pkcs12,
        None,
        &|| false,
    )
    .map_err(map_signing_error)?;
    if !selection.ready() {
        let _ = selection.close();
        return Err(CliError::ReportSave(
            "no eligible signing certificate found in --report-pkcs12",
        ));
    }
    let prepared = selection
        .prepare(
            ("validation-report.xml".to_owned(), xml_bytes),
            password,
            Format::xades(XmlMode::Enveloped),
            None,
            &|| false,
        )
        .map_err(map_signing_error)?;
    let cancelled = AtomicBool::new(false);
    prepared
        .sign_and_save(xml_path, &cancelled)
        .map_err(map_signing_error)
}

fn load_standalone_policy(
    trust_anchors: &[PathBuf],
    tsl: &[PathBuf],
    tsl_signers: &[PathBuf],
    policy_path: Option<&PathBuf>,
    validation_model: Option<CliValidationModel>,
) -> Result<EtsiValidationPolicy, CliError> {
    let mut tsl_signer_anchors = Vec::new();
    for path in tsl_signers {
        let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
            .map_err(|_| CliError::InvalidTrustAnchor)?;
        tsl_signer_anchors
            .extend(ltv::load_trust_anchors(&raw).map_err(|_| CliError::InvalidTrustAnchor)?);
    }
    let mut anchors = Vec::new();
    let mut trusted_lists = Vec::new();
    for path in trust_anchors {
        let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
            .map_err(|_| CliError::InvalidTrustAnchor)?;
        let (a, t) =
            ltv::load_trust_anchors_and_tsls(&raw).map_err(|_| CliError::InvalidTrustAnchor)?;
        anchors.extend(a);
        trusted_lists.extend(t);
    }
    for path in tsl {
        let raw = read_file_bounded(path, MAX_ANCHOR_FILE_BYTES)
            .map_err(|_| CliError::InvalidTrustAnchor)?;
        let summary = if !tsl_signer_anchors.is_empty() {
            parse_verified_trusted_list(&raw, &tsl_signer_anchors, SystemTime::now())
                .map_err(|_| CliError::InvalidTrustAnchor)?
        } else {
            parse_trusted_list(&raw).map_err(|_| CliError::InvalidTrustAnchor)?
        };
        anchors.extend(summary.anchors.clone());
        trusted_lists.push(summary);
    }
    let mut policy = match policy_path {
        Some(p) => {
            let raw = read_file_bounded(p, 2 * 1024 * 1024)
                .map_err(|_| CliError::InvalidValidationPolicy)?;
            parse_validation_policy_xml(&raw)
                .map_err(|_| CliError::InvalidValidationPolicy)?
                .policy
        }
        None => EtsiValidationPolicy::default(),
    };
    if let Some(m) = validation_model {
        policy.validation_model = m.into();
    }
    policy.validation_time = SystemTime::now();
    policy.trust_anchors = anchors;
    policy.trusted_lists = trusted_lists;
    Ok(policy)
}

/// Execute `firmica verify-cert`, printing the text or JSON report to stdout.
pub fn execute_verify_cert(args: VerifyCertArgs) -> Result<(), CliError> {
    let (ind, rendered) = verify_certificate_cli(&args)?;
    println!("{rendered}");
    if ind == ValidationIndication::TotalPassed {
        Ok(())
    } else {
        Err(CliError::VerificationFailed(
            "certificate validation did not pass",
        ))
    }
}

/// Inspect a standalone X.509 certificate according to [`VerifyCertArgs`].
pub fn verify_certificate_cli(
    args: &VerifyCertArgs,
) -> Result<(ValidationIndication, String), CliError> {
    let cert_bytes = read_file_bounded(&args.input, MAX_ANCHOR_FILE_BYTES)?;
    let mut policy = load_standalone_policy(
        &args.trust_anchors,
        &args.tsl,
        &args.tsl_signers,
        args.policy.as_ref(),
        args.validation_model,
    )?;
    if args.crls.is_empty() && args.ocsps.is_empty() && args.policy.is_none() {
        policy.require_revocation_check = false;
    }
    let mut extra_certs = Vec::new();
    for p in &args.extra_certs {
        let raw = read_file_bounded(p, MAX_ANCHOR_FILE_BYTES)?;
        for a in ltv::load_trust_anchors(&raw).map_err(|_| CliError::InvalidTrustAnchor)? {
            extra_certs.push(a.certificate_der);
        }
    }
    let mut crls = Vec::new();
    for p in &args.crls {
        crls.push(read_file_bounded(p, MAX_ANCHOR_FILE_BYTES)?);
    }
    let mut ocsps = Vec::new();
    for p in &args.ocsps {
        ocsps.push(read_file_bounded(p, MAX_ANCHOR_FILE_BYTES)?);
    }
    if args.aia_fetch {
        let proxy = signing_config::load().ok().and_then(|c| c.active_proxy());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| CliError::Runtime)?;
        let seed = ltv::load_trust_anchors(&cert_bytes)
            .map(|v| v.into_iter().map(|a| a.certificate_der).collect())
            .unwrap_or_else(|_| vec![cert_bytes.clone()]);
        let fetched = rt.block_on(ltv::fetch_aia_intermediates(&seed, proxy));
        extra_certs.extend(fetched);
    }
    let report = validate_certificate(&cert_bytes, &extra_certs, &crls, &ocsps, &policy);
    if let Some(out_path) = &args.report_simple_cert {
        let opts = ReportExportOptions::default();
        let is_json = out_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let data = if is_json {
            export_dss_simple_certificate_report_json(&report, &opts)
        } else {
            export_dss_simple_certificate_report_xml(&report, &opts)
        }
        .map_err(|_| CliError::ReportSave("failed to generate SimpleCertificateReport"))?;
        write_report_file(out_path, data.as_bytes())?;
    }
    let rendered = if args.json {
        export_dss_simple_certificate_report_json(&report, &ReportExportOptions::default())
            .unwrap_or_else(|_| "{}".to_owned())
    } else {
        let mut out = format!(
            "Certificate: {}\nIndication: {}",
            args.input.display(),
            report.indication.dss_code()
        );
        if let Some(sub) = report.sub_indication {
            out.push_str(&format!(" / {}", sub.dss_code()));
        }
        out.push('\n');
        if let Some(ref s) = report.subject {
            out.push_str(&format!("Subject: {s}\n"));
        }
        if let Some(ref i) = report.issuer {
            out.push_str(&format!("Issuer: {i}\n"));
        }
        out.push_str(&format!(
            "Qualification (issuance / validation): {} / {}\n",
            report.qualification_at_issuance.label(),
            report.qualification_at_validation.label()
        ));
        out.trim_end().to_owned()
    };
    Ok((report.indication, rendered))
}

/// Execute `firmica verify-timestamp`, printing the text or JSON report to stdout.
pub fn execute_verify_timestamp(args: VerifyTimestampArgs) -> Result<(), CliError> {
    let (ind, rendered) = verify_timestamp_cli(&args)?;
    println!("{rendered}");
    if ind == ValidationIndication::TotalPassed {
        Ok(())
    } else {
        Err(CliError::VerificationFailed(
            "timestamp validation did not pass",
        ))
    }
}

/// Inspect a standalone RFC 3161 timestamp token according to [`VerifyTimestampArgs`].
pub fn verify_timestamp_cli(
    args: &VerifyTimestampArgs,
) -> Result<(ValidationIndication, String), CliError> {
    let token_bytes = read_file_bounded(&args.input, MAX_ANCHOR_FILE_BYTES)?;
    let data_bytes = match &args.data {
        Some(p) => Some(read_file_bounded(p, MAX_ORIGINAL_BYTES)?),
        None => None,
    };
    let policy = load_standalone_policy(
        &args.trust_anchors,
        &args.tsl,
        &args.tsl_signers,
        args.policy.as_ref(),
        args.validation_model,
    )?;
    let report = validate_timestamp_token(&token_bytes, data_bytes.as_deref(), &policy);
    let rendered = if args.json {
        #[derive(Serialize)]
        struct JsonTsOut {
            indication: &'static str,
            sub_indication: Option<&'static str>,
            gen_time: Option<String>,
            tsa_subject: Option<String>,
            policy_oid: Option<String>,
            timestamp_qualification: &'static str,
        }
        serde_json::to_string_pretty(&JsonTsOut {
            indication: report.indication.dss_code(),
            sub_indication: report.sub_indication.map(ValidationSubIndication::dss_code),
            gen_time: report.gen_time.map(format_iso8601_time),
            tsa_subject: report.tsa_subject.clone(),
            policy_oid: report.policy_oid.clone(),
            timestamp_qualification: report.timestamp_qualification.short_code(),
        })
        .unwrap_or_else(|_| "{}".to_owned())
    } else {
        let mut out = format!(
            "Timestamp: {}\nIndication: {}",
            args.input.display(),
            report.indication.dss_code()
        );
        if let Some(sub) = report.sub_indication {
            out.push_str(&format!(" / {}", sub.dss_code()));
        }
        out.push('\n');
        if let Some(gt) = report.gen_time {
            out.push_str(&format!("GenTime: {}\n", format_iso8601_time(gt)));
        }
        out.push_str(&format!(
            "Qualification: {}\n",
            report.timestamp_qualification.short_code()
        ));
        out.trim_end().to_owned()
    };
    Ok((report.indication, rendered))
}

/// Execute `firmica verify-er`, printing the text or JSON report to stdout.
pub fn execute_verify_er(args: VerifyErArgs) -> Result<(), CliError> {
    let (ind, rendered) = verify_er_cli(&args)?;
    println!("{rendered}");
    if ind == ValidationIndication::TotalPassed {
        Ok(())
    } else {
        Err(CliError::VerificationFailed(
            "evidence record validation did not pass",
        ))
    }
}

/// Inspect a standalone RFC 4998 / RFC 6283 Evidence Record according to [`VerifyErArgs`].
pub fn verify_er_cli(args: &VerifyErArgs) -> Result<(ValidationIndication, String), CliError> {
    let er_bytes = read_file_bounded(&args.input, MAX_SIGNED_DOCUMENT_BYTES)?;
    let mut data_blobs = Vec::with_capacity(args.data.len());
    for p in &args.data {
        data_blobs.push(read_file_bounded(p, MAX_ORIGINAL_BYTES)?);
    }
    let data_slices: Vec<&[u8]> = data_blobs.iter().map(Vec::as_slice).collect();
    let policy = load_standalone_policy(
        &args.trust_anchors,
        &args.tsl,
        &args.tsl_signers,
        args.policy.as_ref(),
        args.validation_model,
    )?;
    let report = validate_evidence_record_standalone(&er_bytes, &data_slices, &policy);
    let rendered = if args.json {
        #[derive(Serialize)]
        struct JsonErOut {
            format: String,
            indication: &'static str,
            sub_indication: Option<&'static str>,
            lowest_poe: Option<String>,
            timestamps: usize,
        }
        serde_json::to_string_pretty(&JsonErOut {
            format: report.format_label.clone(),
            indication: report.indication.dss_code(),
            sub_indication: report.sub_indication.map(ValidationSubIndication::dss_code),
            lowest_poe: report.lowest_poe.map(format_iso8601_time),
            timestamps: report.timestamps.len(),
        })
        .unwrap_or_else(|_| "{}".to_owned())
    } else {
        let mut out = format!(
            "Evidence Record: {} ({})\nIndication: {}",
            args.input.display(),
            report.format_label,
            report.indication.dss_code()
        );
        if let Some(sub) = report.sub_indication {
            out.push_str(&format!(" / {}", sub.dss_code()));
        }
        out.push('\n');
        if let Some(poe) = report.lowest_poe {
            out.push_str(&format!("Lowest POE: {}\n", format_iso8601_time(poe)));
        }
        out.push_str(&format!(
            "Archive Timestamps: {}\n",
            report.timestamps.len()
        ));
        out.trim_end().to_owned()
    };
    Ok((report.indication, rendered))
}

fn write_report_file(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let cancelled = AtomicBool::new(false);
    signing::save_private_file(path, bytes, &cancelled).map_err(|err| match err {
        signing::Error::DestinationExists => {
            CliError::ReportSave("report destination file already exists (refusing to overwrite)")
        }
        _ => CliError::ReportSave("failed to write ETSI validation report privately"),
    })
}

fn classify_status(
    result: &Verification,
    etsi_report: &DocumentValidationReport,
    require_trust: bool,
    has_explicit_policy: bool,
) -> CliVerifyStatus {
    match result {
        Verification::Unsigned => CliVerifyStatus::Unsigned,
        Verification::NeedsOriginal => CliVerifyStatus::NeedsOriginal,
        Verification::Invalid => CliVerifyStatus::Invalid,
        Verification::Unsupported => CliVerifyStatus::Unsupported,
        Verification::Signatures(sigs) => {
            if sigs.is_empty() {
                return CliVerifyStatus::Unsigned;
            }
            if sigs.iter().any(|s| s.check.status != Integrity::Valid) {
                return CliVerifyStatus::Invalid;
            }
            if sigs
                .iter()
                .any(|s| matches!(s.trust.revocation, Some(RevocationStatus::Revoked { .. })))
                || etsi_report.signatures.iter().any(|e| {
                    matches!(
                        e.sub_indication,
                        Some(
                            ValidationSubIndication::Revoked
                                | ValidationSubIndication::RevokedNoPoe
                                | ValidationSubIndication::RevokedCaNoPoe
                        )
                    )
                })
            {
                return CliVerifyStatus::Revoked;
            }
            if require_trust
                && sigs
                    .iter()
                    .any(|s| !matches!(s.trust.chain, Some(ChainStatus::Trusted { .. })))
            {
                return CliVerifyStatus::Untrusted;
            }
            if has_explicit_policy {
                if etsi_report
                    .signatures
                    .iter()
                    .any(|e| e.indication == ValidationIndication::TotalFailed)
                {
                    return CliVerifyStatus::Invalid;
                }
                if etsi_report.signatures.iter().any(|e| {
                    e.indication == ValidationIndication::Indeterminate
                        && matches!(
                            e.sub_indication,
                            Some(
                                ValidationSubIndication::PolicyProcessingError
                                    | ValidationSubIndication::CryptoConstraintsFailureNoPoe
                                    | ValidationSubIndication::SigConstraintsFailure
                                    | ValidationSubIndication::ChainConstraintsFailure
                            )
                        )
                }) {
                    return CliVerifyStatus::Invalid;
                }
            }
            CliVerifyStatus::Valid
        }
        _ => CliVerifyStatus::Unsupported,
    }
}

fn render_json(
    status: CliVerifyStatus,
    input: &Path,
    trust_anchors_loaded: usize,
    online_revocation_checked: bool,
    result: &Verification,
    etsi_report: &DocumentValidationReport,
) -> String {
    let signatures = match result {
        Verification::Signatures(sigs) => sigs
            .iter()
            .enumerate()
            .map(|(idx, sig)| {
                to_json_sig(sig, etsi_report.signature_for_verification_index(sigs, idx))
            })
            .collect(),
        _ => Vec::new(),
    };
    let report = JsonReport {
        status,
        input: input.display().to_string(),
        trust_anchors_loaded,
        online_revocation_checked,
        signatures,
    };
    serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
}

fn to_json_sig(sig: &DocumentSignature, etsi: Option<&EtsiSignatureValidation>) -> JsonSignature {
    let integrity = match sig.check.status {
        Integrity::Valid => "valid",
        Integrity::Invalid => "invalid",
        Integrity::Unsupported => "unsupported",
    };
    let pdf_later_revision = sig.pdf_later_revision_kind.map(|k| match k {
        PdfLaterRevisionKind::None => "none",
        PdfLaterRevisionKind::PermittedLtvOrTimestamp => "ltv_or_timestamp_only",
        PdfLaterRevisionKind::Cosignature => "additional_signature",
        PdfLaterRevisionKind::SuspiciousContentChange => "suspicious_modification",
        _ => "unknown",
    });
    let chain_status = sig.trust.chain.as_ref().map(|c| match c {
        ChainStatus::Trusted {
            anchor_subject,
            chain_len,
        } => format!("trusted (depth {chain_len}, anchor: {anchor_subject})"),
        ChainStatus::UntrustedRoot { chain_len } => {
            format!("untrusted_root (depth {chain_len})")
        }
        ChainStatus::IncompleteChain => "incomplete_chain".to_owned(),
        ChainStatus::ExpiredOrNotYetValid => "expired_or_not_yet_valid".to_owned(),
        ChainStatus::InvalidSignature => "invalid_signature".to_owned(),
        ChainStatus::ConstraintViolation => "constraint_violation".to_owned(),
        ChainStatus::UnsupportedAlgorithm => "unsupported_algorithm".to_owned(),
        ChainStatus::InvalidCertificate => "invalid_certificate".to_owned(),
        _ => "unknown".to_owned(),
    });
    let revocation_status = sig.trust.revocation.as_ref().map(|r| match r {
        RevocationStatus::Good { .. } => "good".to_owned(),
        RevocationStatus::Revoked { reason, .. } => match reason {
            Some(code) => format!("revoked ({code})"),
            None => "revoked".to_owned(),
        },
        RevocationStatus::Unknown => "unknown".to_owned(),
        RevocationStatus::Invalid => "invalid".to_owned(),
        _ => "unknown".to_owned(),
    });
    let qualified_trust = match &sig.trust.qualified_trust {
        QualifiedTrustStatus::NotChecked => "not_checked",
        QualifiedTrustStatus::GrantedCaQc { .. } => "granted_ca_qc",
        QualifiedTrustStatus::GrantedQtst { .. } => "granted_qtst",
        QualifiedTrustStatus::NotInTrustedList => "not_in_trusted_list",
        _ => "unknown",
    };
    JsonSignature {
        format: sig.format.label(),
        integrity,
        algorithm: sig.check.algorithm.map(|a| a.as_config_id().to_owned()),
        holder: sig.certificate.as_ref().and_then(|c| c.holder_name.clone()),
        issuer: sig.certificate.as_ref().and_then(|c| c.issuer_name.clone()),
        fingerprint_sha256: sig.certificate.as_ref().map(|c| c.fingerprint_hex.clone()),
        expired_now: sig.certificate.as_ref().map(|c| c.expired_now),
        claims_qualified: sig.certificate.as_ref().map(|c| c.claims_qualified),
        claims_qscd: sig.certificate.as_ref().map(|c| c.claims_qscd),
        timestamp_utc: sig
            .check
            .timestamp
            .as_ref()
            .and_then(|t| t.gen_time.clone()),
        policy_id: sig.check.policy.clone(),
        claimed_roles: sig.check.claimed_roles.clone(),
        pdf_has_dss: sig.pdf_has_dss,
        pdf_later_revision,
        chain_status,
        revocation_status,
        qualified_trust,
        etsi_indication: etsi.map(|e| e.indication.dss_code()),
        etsi_sub_indication: etsi
            .and_then(|e| e.sub_indication)
            .map(ValidationSubIndication::dss_code),
        best_signature_time_utc: etsi.map(|e| format_iso8601_time(e.best_signature_time)),
        etsi_qualification: etsi.map(|e| e.signature_qualification.short_code()),
    }
}

fn render_text(
    status: CliVerifyStatus,
    input: &Path,
    trust_anchors_loaded: usize,
    online_revocation_checked: bool,
    result: &Verification,
    etsi_report: &DocumentValidationReport,
) -> String {
    let mut out = format!("File: {}\nStatus: {:?}\n", input.display(), status);
    if trust_anchors_loaded > 0 {
        out.push_str(&format!(
            "Trust anchors: {trust_anchors_loaded} (online revocation: {online_revocation_checked})\n"
        ));
    } else {
        out.push_str(
            "Scope: offline cryptographic integrity check only (no trust anchors supplied)\n",
        );
    }
    if let Verification::Signatures(sigs) = result {
        for (idx, sig) in sigs.iter().enumerate() {
            let j = to_json_sig(sig, etsi_report.signature_for_verification_index(sigs, idx));
            out.push_str(&format!(
                "  Signature #{}: {} [{}]",
                idx + 1,
                j.format,
                j.integrity
            ));
            if let Some(alg) = j.algorithm {
                out.push_str(&format!(" ({alg})"));
            }
            out.push('\n');
            if let Some(ind) = j.etsi_indication {
                if let Some(sub) = j.etsi_sub_indication {
                    out.push_str(&format!("    ETSI EN 319 102-1: {ind} / {sub}\n"));
                } else {
                    out.push_str(&format!("    ETSI EN 319 102-1: {ind}\n"));
                }
            }
            if let Some(qual) = j.etsi_qualification.filter(|q| *q != "N/A") {
                out.push_str(&format!("    Qualification (TS 119 172-4): {qual}\n"));
            }
            if let Some(bst) = j.best_signature_time_utc {
                out.push_str(&format!("    Best Signature Time: {bst}\n"));
            }
            if let Some(holder) = j.holder {
                out.push_str(&format!("    Signer: {holder}\n"));
            }
            if let Some(issuer) = j.issuer {
                out.push_str(&format!("    Issuer: {issuer}\n"));
            }
            if let Some(ts) = j.timestamp_utc {
                out.push_str(&format!("    Timestamp: {ts}\n"));
            }
            if let Some(chain) = j.chain_status {
                out.push_str(&format!("    Chain: {chain}\n"));
            }
            if let Some(rev) = j.revocation_status {
                out.push_str(&format!("    Revocation: {rev}\n"));
            }
            if j.qualified_trust != "not_checked" {
                out.push_str(&format!("    Trusted List: {}\n", j.qualified_trust));
            }
            if j.pdf_later_revision == Some("suspicious_modification") {
                out.push_str("    WARNING: suspicious PDF modification after signature\n");
            }
        }
    }
    out.trim_end().to_owned()
}

fn read_password(args: &SignArgs) -> Result<SecretString, CliError> {
    if args.empty_password {
        return Ok(SecretString::from(String::new()));
    }
    if let Some(var) = &args.password_env {
        let val = std::env::var(var).map_err(|_| CliError::PasswordEnvUnreadable)?;
        if val.len() > MAX_PASSWORD_BYTES {
            return Err(CliError::PasswordEnvUnreadable);
        }
        return Ok(SecretString::from(val));
    }
    if args.password_stdin {
        let mut line = String::new();
        let stdin = io::stdin();
        let mut handle = stdin.lock();
        let read = handle
            .read_line(&mut line)
            .map_err(|_| CliError::PasswordStdinUnreadable)?;
        if read == 0 || line.len() > MAX_PASSWORD_BYTES {
            return Err(CliError::PasswordStdinUnreadable);
        }
        while line.ends_with('\n') || line.ends_with('\r') {
            line.pop();
        }
        return Ok(SecretString::from(line));
    }
    Err(CliError::MissingPasswordSource)
}

fn read_file_bounded(path: &Path, max_bytes: usize) -> Result<Vec<u8>, CliError> {
    let mut secret = signing::read_bounded(path, max_bytes).map_err(|_| CliError::ReadInput)?;
    Ok(std::mem::take(secret.expose_secret_mut()))
}

fn map_signing_error(error: signing::Error) -> CliError {
    match error {
        signing::Error::ReadInput => CliError::ReadInput,
        signing::Error::InputTooLarge => CliError::Signing("input document exceeds size limit"),
        signing::Error::MissingWorker => {
            CliError::Signing("companion firmica-key-worker executable not found beside binary")
        }
        signing::Error::DestinationExists => {
            CliError::Signing("output file already exists (refusing to overwrite)")
        }
        signing::Error::Save => CliError::Signing("failed to save signed output privately"),
        signing::Error::Timestamp => {
            CliError::Signing("RFC 3161 timestamp request or verification failed")
        }
        signing::Error::Provider(_) => {
            CliError::Signing("failed to open PKCS#12 keystore or sign in key worker")
        }
        signing::Error::Approval(_) => {
            CliError::Signing("signing preflight or certificate check failed")
        }
        _ => CliError::Signing("signing failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_format_resolves_all_explicit_and_auto_formats() {
        assert!(matches!(
            CliFormat::Auto.resolve(b"%PDF-1.7\n"),
            Format::Pades(_)
        ));
        assert!(matches!(
            CliFormat::Auto.resolve(
                br#"<?xml version="1.0"?><fe:Facturae xmlns:fe="http://www.facturae.gob.es/formato/Versiones/Facturaev3_2_2.xml"/>"#
            ),
            Format::Xades(opts) if opts.facturae
        ));
        assert!(matches!(
            CliFormat::Auto.resolve(b"<root/>"),
            Format::Xades(opts) if !opts.facturae && opts.mode == XmlMode::Enveloped
        ));
        assert_eq!(
            CliFormat::Auto.resolve(b"plain bytes"),
            Format::cades(ContentMode::Attached)
        );
        assert_eq!(
            CliFormat::Asics.resolve(b"x"),
            Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades)
        );
        assert_eq!(
            CliFormat::AsiceXades.resolve(b"x"),
            Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades)
        );
        assert_eq!(
            CliFormat::Jades.resolve(b"x"),
            Format::jades(JadesSerialization::FlattenedJson)
        );
        assert_eq!(
            CliFormat::JadesCompact.resolve(b"x"),
            Format::jades(JadesSerialization::Compact)
        );
    }
}
