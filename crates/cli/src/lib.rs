//! Headless pure-Rust electronic-signature CLI library (`firmica-cli`).
//!
//! Designed for servers, containers, and CI environments without GTK, WebKit,
//! Dioxus, or OpenSSL dependencies. Uses pure-Rust `firmica-engine` (with
//! `software-key` + `pkcs12`) and SSRF-hardened `firmica-net`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use clap::{Args, Parser, Subcommand, ValueEnum};
use firmica_engine::{
    audit_pdfa, audit_pdfa_against,
    cbades::{sign_sign1, CbadesOptions},
    detect_format,
    eaa::{verify_mdoc, verify_sd_jwt, verify_status_list, TokenStatusValue},
    export_dss_eaa_report_json, export_dss_lote_analysis_json, export_dss_qwac_report_json,
    export_dss_simple_certificate_report_json,
    ltv::load_trust_anchors,
    parse_lote, parse_trusted_list, parse_validation_policy_xml, parse_verified_lote_with_policy,
    sign_tls_certificate_binding,
    signing::{
        sign_at, sign_detached_cades_reader, sign_detached_cades_reader_with_timestamp,
        sign_with_timestamp, ApprovalError,
    },
    validate_certificate, validate_document_with_options, validate_evidence_record_standalone,
    validate_qwac, validate_timestamp_token,
    verification::{
        verify_detached_cades_reader, verify_with_options, Verification, VerifyOptions,
        MAX_ORIGINAL_BYTES, MAX_SIGNED_DOCUMENT_BYTES,
    },
    verify_vp_request_with_trust, AttestationStatus, CertificateIdentity, DigestAlgorithm,
    DocumentValidationOptions, DssReportContext, EaaFormat, EaaQualificationInput,
    EtsiValidationPolicy, LoTEAnalysisRecord, LoTEVerificationPolicy, PdfAFlavor,
    QwacValidationInput, ReportExportOptions, SignatureAlgorithm, SigningKey, SoftwareKey,
    TrustAnchor, TrustedListSummary, ValidationIndication, VpVerifierTrustInput, MAX_LOTE_BYTES,
};
use firmica_net::{
    ltv::{load_trust_anchors_and_tsls, random_tsa_nonce, LtvUpgradeOptions, TrustCheckOptions},
    validate_tsa_url, NetClient, ProxyConfig,
};
use firmica_signing::{
    format::{
        Appearance, AsicContainerKind, AsicSignatureFormat, CadesOptions, ContentMode, Format,
        JadesSerialization, PdfOptions, SignatureTemplate, XadesOptions, XmlMode,
    },
    pkcs12::parse_pkcs12,
};
use secrecy::{ExposeSecret, SecretString};
use serde_json::json;
use std::{
    fs::OpenOptions,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
};
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_INPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_PASSWORD_BYTES: usize = 1024;

/// Top-level `firmica-cli` parser.
#[derive(Parser, Debug)]
#[command(
    name = "firmica-cli",
    version,
    about = "Headless pure-Rust ETSI AdES, eIDAS 2.0, Evidence Record, and PDF/A CLI"
)]
pub struct Cli {
    /// Subcommand to execute.
    #[command(subcommand)]
    pub command: Command,
}

/// Supported headless CLI subcommands.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Sign a document using a pure-Rust PKCS#12 or PKCS#8 key.
    Sign(Box<SignArgs>),
    /// Verify a signed document (offline by default; opt-in trust/revocation/ETSI reports).
    Verify(VerifyArgs),
    /// Upgrade a valid signed document to B-LT or B-LTA.
    UpgradeLtv(UpgradeLtvArgs),
    /// Validate a standalone X.509 certificate under ETSI EN 319 102-1.
    VerifyCert(VerifyCertArgs),
    /// Validate a standalone RFC 3161 TimeStampToken.
    VerifyTimestamp(VerifyTimestampArgs),
    /// Validate a standalone RFC 4998 ASN.1 or RFC 6283 XML Evidence Record.
    VerifyEr(VerifyErArgs),
    /// Inspect and verify an ETSI TS 119 602 List of Trusted Entities (LoTE / LoLoTE).
    VerifyLote(VerifyLoteArgs),
    /// Probe or validate an ETSI TS 119 411-5 1-QWAC / 2-QWAC website certificate.
    VerifyQwac(VerifyQwacArgs),
    /// Verify an eIDAS 2.0 SD-JWT VC, ISO/IEC 18013-5 mdoc, or Token Status List.
    VerifyEaa(VerifyEaaArgs),
    /// Verify an OpenID4VP 1.0 Request Object with x5c RFC 5280 chain and revocation checks.
    VerifyOid4vp(VerifyOid4vpArgs),
    /// Audit PDF/A-1/2/3/4 structural conformance.
    VerifyPdfa(VerifyPdfaArgs),
    /// Create an ETSI TS 119 411-5 2-QWAC `TLS-Certificate-Binding-v1` Compact JAdES JWS.
    CreateQwac2Binding(CreateQwac2BindingArgs),
    /// Sign a payload as CB-AdES (`COSE_Sign1`) using a pure-Rust PKCS#12 or PKCS#8 key.
    SignCbades(SignCbadesArgs),
}

/// Errors returned by `firmica-cli`.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum CliError {
    /// Could not read an input file or input exceeded size bounds.
    #[error("failed to read input file: {0}")]
    ReadInput(String),
    /// Could not write an output file safely (or destination already exists).
    #[error("failed to write output file privately: {0}")]
    WriteOutput(String),
    /// Missing or invalid passphrase / key source.
    #[error("{0}")]
    InvalidArguments(String),
    /// Cryptographic, signing, validation, or network failure.
    #[error("{0}")]
    Operation(String),
}

/// Output signature format selector for `firmica-cli sign`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, ValueEnum)]
pub enum CliFormat {
    /// Auto-detect: PAdES for PDF, FacturaE for FacturaE XML, XAdES enveloped for XML, CAdES attached otherwise.
    #[default]
    Auto,
    /// PAdES (PDF).
    Pades,
    /// CAdES attached.
    CadesAttached,
    /// CAdES detached.
    CadesDetached,
    /// XAdES enveloped.
    XadesEnveloped,
    /// XAdES enveloping.
    XadesEnveloping,
    /// XAdES detached.
    XadesDetached,
    /// Spanish FacturaE XAdES.
    Facturae,
    /// ASiC-S with CAdES.
    AsicSCades,
    /// ASiC-S with XAdES.
    AsicSXades,
    /// ASiC-E with CAdES.
    AsicECades,
    /// ASiC-E with XAdES.
    AsicEXades,
    /// JAdES compact JWS.
    JadesCompact,
    /// JAdES flattened JSON.
    JadesFlattened,
    /// JAdES general JSON.
    JadesGeneral,
    /// CB-AdES attached COSE_Sign1.
    CbadesAttached,
    /// CB-AdES detached COSE_Sign1.
    CbadesDetached,
}

/// Arguments for `firmica-cli sign`.
#[derive(Args, Debug)]
pub struct SignArgs {
    /// Path to the input document to sign.
    pub input: PathBuf,
    /// Destination path for the signed output (refuses to overwrite existing files unless `--force`).
    #[arg(short, long)]
    pub output: PathBuf,
    /// Overwrite an existing output file instead of failing closed.
    #[arg(long)]
    pub force: bool,
    /// PKCS#12 (`.p12`/`.pfx`) keystore path.
    #[arg(long)]
    pub pkcs12: Option<PathBuf>,
    /// Unencrypted PKCS#8 PEM private key path (must pair with `--cert`).
    #[arg(long)]
    pub pkcs8: Option<PathBuf>,
    /// PEM certificate chain path (required with `--pkcs8`).
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Environment variable holding the PKCS#12 passphrase.
    #[arg(long)]
    pub password_env: Option<String>,
    /// Read the PKCS#12 passphrase from the first line of stdin.
    #[arg(long)]
    pub password_stdin: bool,
    /// Explicitly authorize an empty PKCS#12 passphrase.
    #[arg(long)]
    pub empty_password: bool,
    /// Optional PKCS#12 friendlyName/alias to select when a bundle holds multiple identities.
    #[arg(long)]
    pub alias: Option<String>,
    /// Optional 0-based identity index to select when a PKCS#12 bundle holds multiple identities.
    #[arg(long)]
    pub key_index: Option<usize>,
    /// Signature format.
    #[arg(long, value_enum, default_value_t = CliFormat::Auto)]
    pub format: CliFormat,
    /// Optional explicit signature algorithm config id (defaults to key's strongest non-legacy algorithm).
    #[arg(long)]
    pub algorithm: Option<String>,
    /// Optional authorized HTTPS RFC 3161 TSA URL to attach a `-T` timestamp.
    #[arg(long)]
    pub tsa_url: Option<String>,
    /// Optional explicit HTTP/HTTPS proxy URL for TSA requests.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Optional environment variable holding the PDF open password for encrypted PDFs.
    #[arg(long)]
    pub pdf_password_env: Option<String>,
    /// Optional PAdES `/Reason` dictionary metadata.
    #[arg(long)]
    pub reason: Option<String>,
    /// Optional PAdES `/Location` dictionary metadata.
    #[arg(long)]
    pub location: Option<String>,
    /// Optional PAdES `/ContactInfo` dictionary metadata.
    #[arg(long)]
    pub contact_info: Option<String>,
    /// Optional 1-based page number for a visible PAdES signature (defaults to 1 when `--visible-rect` or `--visible-text` is set).
    #[arg(long)]
    pub visible_page: Option<u32>,
    /// Optional visible PAdES signature rectangle in PDF user-space points (`x0,y0,x1,y1`, e.g. `36,36,240,108`).
    #[arg(long)]
    pub visible_rect: Option<String>,
    /// Optional visible PAdES signature text label (defaults to standard signer/date template when visible placement is requested).
    #[arg(long)]
    pub visible_text: Option<String>,
}

/// Arguments for `firmica-cli verify`.
#[derive(Args, Debug)]
pub struct VerifyArgs {
    /// Signed document path.
    pub input: PathBuf,
    /// Original content path for detached CAdES / CB-AdES signatures.
    #[arg(long)]
    pub original: Option<PathBuf>,
    /// PEM/DER CA trust anchors or ETSI TS 119 612 TSL XML paths.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
    /// Optional EU DSS `constraint.xml` validation policy path.
    #[arg(long)]
    pub policy: Option<PathBuf>,
    /// Optional external RFC 4998 / RFC 6283 Evidence Record files.
    #[arg(long)]
    pub evidence_record: Vec<PathBuf>,
    /// Explicitly authorize online OCSP/CRL revocation fetching.
    #[arg(long)]
    pub check_revocation: bool,
    /// Explicitly authorize online AIA `caIssuers` intermediate fetching.
    #[arg(long)]
    pub aia_fetch: bool,
    /// Optional explicit HTTP/HTTPS proxy URL.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Emit EU DSS SimpleReport JSON instead of compact summary JSON.
    #[arg(long)]
    pub dss_simple_json: bool,
    /// Emit ETSI TS 119 102-2 ValidationReport XML.
    #[arg(long)]
    pub etsi_xml: bool,
    /// Optional environment variable holding the PDF open password for encrypted PDFs.
    #[arg(long)]
    pub pdf_password_env: Option<String>,
}

/// Arguments for `firmica-cli upgrade-ltv`.
#[derive(Args, Debug)]
pub struct UpgradeLtvArgs {
    /// Signed input document path.
    pub input: PathBuf,
    /// Destination path for the upgraded document (refuses to overwrite existing files unless `--force`).
    #[arg(short, long)]
    pub output: PathBuf,
    /// Overwrite an existing output file instead of failing closed.
    #[arg(long)]
    pub force: bool,
    /// Original content path for detached signatures.
    #[arg(long)]
    pub original: Option<PathBuf>,
    /// CA trust anchors or TSL XML paths.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
    /// Explicitly authorize online AIA/OCSP/CRL fetching.
    #[arg(long)]
    pub fetch_revocation: bool,
    /// Optional authorized HTTPS RFC 3161 TSA URL for B-LTA archive timestamping.
    #[arg(long)]
    pub tsa_url: Option<String>,
    /// Optional explicit HTTP/HTTPS proxy URL.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Optional environment variable holding the PDF open password.
    #[arg(long)]
    pub pdf_password_env: Option<String>,
}

/// Arguments for `firmica-cli verify-cert`.
#[derive(Args, Debug)]
pub struct VerifyCertArgs {
    /// Certificate PEM or DER path.
    pub cert: PathBuf,
    /// CA trust anchors or TSL XML paths.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
}

/// Arguments for `firmica-cli verify-timestamp`.
#[derive(Args, Debug)]
pub struct VerifyTimestampArgs {
    /// DER RFC 3161 TimeStampToken path.
    pub token: PathBuf,
    /// Original timestamped data file.
    #[arg(long)]
    pub data: PathBuf,
    /// CA trust anchors or TSL XML paths.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
}

/// Arguments for `firmica-cli verify-er`.
#[derive(Args, Debug)]
pub struct VerifyErArgs {
    /// RFC 4998 ASN.1 or RFC 6283 XML Evidence Record path.
    pub er: PathBuf,
    /// Protected original data file.
    #[arg(long)]
    pub data: PathBuf,
    /// CA trust anchors or TSL XML paths.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
}

/// Arguments for `firmica-cli verify-lote`.
#[derive(Args, Debug)]
pub struct VerifyLoteArgs {
    /// LoTE JSON or XML file path.
    pub input: PathBuf,
    /// Optional signer trust anchors (enables cryptographic signature verification).
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
}

/// Arguments for `firmica-cli verify-qwac`.
#[derive(Args, Debug)]
pub struct VerifyQwacArgs {
    /// Public `https://` website URL to probe.
    pub url: String,
    /// CA trust anchors or TSL XML paths.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
    /// Optional explicit HTTP/HTTPS proxy URL.
    #[arg(long)]
    pub proxy: Option<String>,
}

/// Arguments for `firmica-cli verify-eaa`.
#[derive(Args, Debug)]
pub struct VerifyEaaArgs {
    /// SD-JWT VC, ISO/IEC 18013-5 mdoc CBOR, or Token Status List file path.
    pub input: PathBuf,
    /// CA trust anchors or TSL XML paths.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
    /// Optional Token Status List file to check revocation status.
    #[arg(long)]
    pub status_list: Option<PathBuf>,
}

/// Arguments for `firmica-cli verify-oid4vp`.
#[derive(Args, Debug)]
pub struct VerifyOid4vpArgs {
    /// OpenID4VP Request Object JWT or JSON path.
    pub request_object: PathBuf,
    /// Expected verifier `client_id` (e.g. `x509_san_dns:verifier.example.eu`).
    #[arg(long)]
    pub client_id: String,
    /// CA trust anchors PEM/DER path.
    #[arg(long)]
    pub trust_anchor: Vec<PathBuf>,
    /// Require verified OCSP/CRL revocation check to report TOTAL-PASSED.
    #[arg(long)]
    pub require_revocation: bool,
}

/// Arguments for `firmica-cli verify-pdfa`.
#[derive(Args, Debug)]
pub struct VerifyPdfaArgs {
    /// PDF path to audit for PDF/A conformance.
    pub input: PathBuf,
    /// Optional target PDF/A flavor (e.g. `1b`, `2b`, `2a`, `3b`, `4`).
    #[arg(long)]
    pub flavor: Option<String>,
}

/// Arguments for `firmica-cli create-qwac2-binding`.
#[derive(Args, Debug)]
pub struct CreateQwac2BindingArgs {
    /// Path to one or more PEM/DER TLS server certificates to bind (repeatable).
    #[arg(long = "tls-cert", required = true)]
    pub tls_certs: Vec<PathBuf>,
    /// Output path for the Compact JAdES `TLS-Certificate-Binding-v1` JWS (refuses to overwrite unless `--force`).
    #[arg(short, long)]
    pub output: PathBuf,
    /// Overwrite an existing output file instead of failing closed.
    #[arg(long)]
    pub force: bool,
    /// PKCS#12 (`.p12`/`.pfx`) 2-QWAC signing keystore path.
    #[arg(long)]
    pub pkcs12: Option<PathBuf>,
    /// Unencrypted PKCS#8 PEM/DER private key path (must pair with `--cert`).
    #[arg(long)]
    pub pkcs8: Option<PathBuf>,
    /// PEM/DER certificate chain path (required with `--pkcs8`).
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Environment variable holding the PKCS#12 passphrase.
    #[arg(long)]
    pub password_env: Option<String>,
    /// Read the PKCS#12 passphrase from stdin.
    #[arg(long)]
    pub password_stdin: bool,
    /// Explicitly authorize an empty PKCS#12 passphrase.
    #[arg(long)]
    pub empty_password: bool,
    /// Optional PKCS#12 friendlyName/alias to select when a bundle holds multiple identities.
    #[arg(long)]
    pub alias: Option<String>,
    /// Optional 0-based identity index to select when a PKCS#12 bundle holds multiple identities.
    #[arg(long)]
    pub key_index: Option<usize>,
    /// Binding validity duration in seconds (default: 86400 = 24 hours).
    #[arg(long, default_value_t = 86_400)]
    pub ttl_secs: u64,
}

/// Arguments for `firmica-cli sign-cbades`.
#[derive(Args, Debug)]
pub struct SignCbadesArgs {
    /// Input payload file to sign as CB-AdES (`COSE_Sign1`).
    pub input: PathBuf,
    /// Output path for the CB-AdES `.cbor` / `.cose` file (refuses to overwrite unless `--force`).
    #[arg(short, long)]
    pub output: PathBuf,
    /// Overwrite an existing output file instead of failing closed.
    #[arg(long)]
    pub force: bool,
    /// PKCS#12 (`.p12`/`.pfx`) signing keystore path.
    #[arg(long)]
    pub pkcs12: Option<PathBuf>,
    /// Unencrypted PKCS#8 PEM/DER private key path (must pair with `--cert`).
    #[arg(long)]
    pub pkcs8: Option<PathBuf>,
    /// PEM/DER certificate chain path (required with `--pkcs8`).
    #[arg(long)]
    pub cert: Option<PathBuf>,
    /// Environment variable holding the PKCS#12 passphrase.
    #[arg(long)]
    pub password_env: Option<String>,
    /// Read the PKCS#12 passphrase from stdin.
    #[arg(long)]
    pub password_stdin: bool,
    /// Explicitly authorize an empty PKCS#12 passphrase.
    #[arg(long)]
    pub empty_password: bool,
    /// Optional PKCS#12 friendlyName/alias to select when a bundle holds multiple identities.
    #[arg(long)]
    pub alias: Option<String>,
    /// Optional 0-based identity index to select when a PKCS#12 bundle holds multiple identities.
    #[arg(long)]
    pub key_index: Option<usize>,
    /// Produce a detached CB-AdES signature (payload omitted from `COSE_Sign1`).
    #[arg(long)]
    pub detached: bool,
}

/// Execute a parsed [`Cli`] command and return the JSON/XML stdout payload plus
/// process exit code (`0` for pass, `1` for validation failure).
pub async fn run(cli: Cli) -> Result<(String, i32), CliError> {
    match cli.command {
        Command::Sign(args) => run_sign(*args),
        Command::Verify(args) => run_verify(args).await,
        Command::UpgradeLtv(args) => run_upgrade_ltv(args).await,
        Command::VerifyCert(args) => run_verify_cert(args),
        Command::VerifyTimestamp(args) => run_verify_timestamp(args),
        Command::VerifyEr(args) => run_verify_er(args),
        Command::VerifyLote(args) => run_verify_lote(args),
        Command::VerifyQwac(args) => run_verify_qwac(args).await,
        Command::VerifyEaa(args) => run_verify_eaa(args),
        Command::VerifyOid4vp(args) => run_verify_oid4vp(args),
        Command::VerifyPdfa(args) => run_verify_pdfa(args),
        Command::CreateQwac2Binding(args) => run_create_qwac2_binding(args),
        Command::SignCbades(args) => run_sign_cbades(args),
    }
}

#[allow(clippy::too_many_arguments)]
fn load_software_key(
    pkcs12: Option<&Path>,
    pkcs8: Option<&Path>,
    cert: Option<&Path>,
    password_env: Option<&str>,
    password_stdin: bool,
    empty_password: bool,
    alias: Option<&str>,
    key_index: Option<usize>,
) -> Result<SoftwareKey, CliError> {
    if alias.is_some() && key_index.is_some() {
        return Err(CliError::InvalidArguments(
            "--alias and --key-index cannot be combined".into(),
        ));
    }
    if let Some(p12_path) = pkcs12 {
        let p12_bytes = read_bounded(p12_path, MAX_INPUT_BYTES)?;
        let password = read_password(password_env, password_stdin, empty_password)?;
        let entries = parse_pkcs12(&p12_bytes, password.expose_secret())
            .map_err(|e| CliError::Operation(format!("PKCS#12 unlock failed: {e}")))?;
        let selected = if let Some(target_alias) = alias {
            entries
                .into_iter()
                .find(|e| e.alias.as_deref() == Some(target_alias))
                .ok_or_else(|| {
                    CliError::InvalidArguments(format!(
                        "no PKCS#12 identity with alias '{target_alias}'"
                    ))
                })?
        } else if let Some(idx) = key_index {
            entries.into_iter().nth(idx).ok_or_else(|| {
                CliError::InvalidArguments(format!("PKCS#12 identity index {idx} out of range"))
            })?
        } else {
            entries
                .into_iter()
                .next()
                .ok_or_else(|| CliError::Operation("no signing identity found in PKCS#12".into()))?
        };
        Ok(selected.key)
    } else if let (Some(key_path), Some(cert_path)) = (pkcs8, cert) {
        if alias.is_some() || key_index.is_some() {
            return Err(CliError::InvalidArguments(
                "--alias and --key-index are only valid with --pkcs12".into(),
            ));
        }
        let key_raw = Zeroizing::new(read_bounded(key_path, 64 * 1024)?);
        let key_der = decode_pkcs8_pem_or_der(&key_raw)?;
        let cert_raw = read_bounded(cert_path, 512 * 1024)?;
        let certs = load_trust_anchors(&cert_raw)
            .map_err(|e| CliError::Operation(format!("invalid certificate chain: {e}")))?;
        let mut iter = certs.into_iter().map(|a| a.certificate_der);
        let leaf = iter
            .next()
            .ok_or_else(|| CliError::Operation("no certificate found in --cert".into()))?;
        let identity = CertificateIdentity {
            certificate_der: leaf,
            additional_certificates: iter.collect(),
        };
        SoftwareKey::from_pkcs8_der(&key_der, identity)
            .map_err(|e| CliError::Operation(format!("PKCS#8 load failed: {e}")))
    } else {
        Err(CliError::InvalidArguments(
            "specify either --pkcs12 <FILE> or both --pkcs8 <KEY.PEM> and --cert <CHAIN.PEM>"
                .into(),
        ))
    }
}

fn run_sign(args: SignArgs) -> Result<(String, i32), CliError> {
    let has_pades_opts = args.reason.is_some()
        || args.location.is_some()
        || args.contact_info.is_some()
        || args.visible_page.is_some()
        || args.visible_rect.is_some()
        || args.visible_text.is_some();

    let mut key = load_software_key(
        args.pkcs12.as_deref(),
        args.pkcs8.as_deref(),
        args.cert.as_deref(),
        args.password_env.as_deref(),
        args.password_stdin,
        args.empty_password,
        args.alias.as_deref(),
        args.key_index,
    )?;

    let algorithm = if let Some(ref alg_str) = args.algorithm {
        SignatureAlgorithm::from_config_id(alg_str)
            .ok_or_else(|| CliError::InvalidArguments(format!("unknown algorithm: {alg_str}")))?
    } else {
        key.default_algorithm()
            .ok_or_else(|| CliError::Operation("key advertises no signing algorithms".into()))?
    };

    let proxy = args
        .proxy
        .as_deref()
        .map(|u| ProxyConfig::new(u, Vec::new()))
        .transpose()
        .map_err(|e| CliError::InvalidArguments(format!("invalid proxy URL: {e}")))?;

    // Stream detached CAdES directly from disk in O(1) RAM so files larger than
    // the 16 MiB in-memory limit sign cleanly without buffering the payload.
    if args.format == CliFormat::CadesDetached {
        if has_pades_opts {
            return Err(CliError::InvalidArguments(
                "PAdES metadata/visible signature flags are only supported for PDF/PAdES signing"
                    .into(),
            ));
        }
        let meta = std::fs::metadata(&args.input)
            .map_err(|_| CliError::ReadInput(args.input.display().to_string()))?;
        if !meta.is_file() {
            return Err(CliError::ReadInput(args.input.display().to_string()));
        }
        let file = std::fs::File::open(&args.input)
            .map_err(|_| CliError::ReadInput(args.input.display().to_string()))?;
        let mut reader = io::BufReader::new(file);
        let cades_opts = CadesOptions::new(ContentMode::Detached);
        let signed = if let Some(ref tsa_str) = args.tsa_url {
            let endpoint = validate_tsa_url(tsa_str)
                .map_err(|e| CliError::InvalidArguments(format!("invalid TSA URL: {e}")))?;
            let nonce = random_tsa_nonce().map_err(|e| CliError::Operation(e.to_string()))?;
            let client = NetClient::for_proxy(proxy)
                .map_err(|e| CliError::Operation(format!("network client error: {e}")))?;
            sign_detached_cades_reader_with_timestamp(
                &mut reader,
                &mut key,
                algorithm,
                cades_opts,
                DigestAlgorithm::Sha256,
                nonce,
                None,
                |req_der| {
                    client
                        .request_timestamp_blocking(&endpoint, req_der)
                        .map_err(|_| ApprovalError::TimestampFailed)
                },
            )
            .map_err(|e| CliError::Operation(e.to_string()))?
        } else {
            sign_detached_cades_reader(&mut reader, &mut key, algorithm, cades_opts, None)
                .map_err(|e| CliError::Operation(e.to_string()))?
        };
        // Close the input handle before writing so Windows allows `--input == --output --force`.
        drop(reader);
        write_private(&args.output, &signed, args.force)?;
        let out = json!({
            "status": "signed",
            "output": args.output.display().to_string(),
            "bytes": signed.len(),
            "algorithm": algorithm.as_config_id(),
            "streamed": true,
        });
        return Ok((serde_json::to_string_pretty(&out).unwrap_or_default(), 0));
    }

    let doc_bytes = read_bounded(&args.input, MAX_INPUT_BYTES)?;
    let doc_name = args
        .input
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("document")
        .to_owned();

    let mut format = resolve_cli_format(args.format, &doc_bytes)?;
    if has_pades_opts {
        match &mut format {
            Format::Pades(ref mut opts) => apply_pades_cli_options(opts, &args)?,
            _ => {
                return Err(CliError::InvalidArguments(
                    "PAdES metadata/visible signature flags are only supported for PDF/PAdES signing"
                        .into(),
                ));
            }
        }
    }

    let pdf_password = args
        .pdf_password_env
        .as_deref()
        .map(read_env_secret)
        .transpose()?;

    let signed = if let Some(ref tsa_str) = args.tsa_url {
        let endpoint = validate_tsa_url(tsa_str)
            .map_err(|e| CliError::InvalidArguments(format!("invalid TSA URL: {e}")))?;
        let nonce = random_tsa_nonce().map_err(|e| CliError::Operation(e.to_string()))?;
        let client = NetClient::for_proxy(proxy)
            .map_err(|e| CliError::Operation(format!("network client error: {e}")))?;
        sign_with_timestamp(
            &doc_name,
            &doc_bytes,
            &mut key,
            algorithm,
            format,
            DigestAlgorithm::Sha256,
            nonce,
            pdf_password.as_ref(),
            |req_der| {
                client
                    .request_timestamp_blocking(&endpoint, req_der)
                    .map_err(|_| ApprovalError::TimestampFailed)
            },
        )
        .map_err(|e| CliError::Operation(e.to_string()))?
    } else {
        sign_at(
            &doc_name,
            &doc_bytes,
            &mut key,
            algorithm,
            format,
            firmica_validation::current_time(),
            pdf_password.as_ref(),
        )
        .map_err(|e| CliError::Operation(e.to_string()))?
    };

    write_private(&args.output, &signed, args.force)?;
    let out = json!({
        "status": "signed",
        "output": args.output.display().to_string(),
        "bytes": signed.len(),
        "algorithm": algorithm.as_config_id(),
    });
    Ok((serde_json::to_string_pretty(&out).unwrap_or_default(), 0))
}

fn apply_pades_cli_options(opts: &mut PdfOptions, args: &SignArgs) -> Result<(), CliError> {
    if let Some(ref reason) = args.reason {
        opts.reason = Some(reason.clone());
    }
    if let Some(ref location) = args.location {
        opts.location = Some(location.clone());
    }
    if let Some(ref contact) = args.contact_info {
        opts.contact_info = Some(contact.clone());
    }
    if args.visible_page.is_some() || args.visible_rect.is_some() || args.visible_text.is_some() {
        let page = args.visible_page.unwrap_or(1);
        if page == 0 {
            return Err(CliError::InvalidArguments(
                "--visible-page must be >= 1".into(),
            ));
        }
        let rect = match args.visible_rect.as_deref() {
            Some(raw) => parse_visible_rect(raw)?,
            None => [36.0, 36.0, 240.0, 108.0],
        };
        let mut appearance = match args.visible_text.as_deref() {
            Some(text) => Appearance::single(page, rect, text.replace("\\n", "\n")),
            None => {
                let mut app = Appearance::single(page, rect, String::new());
                app.template = Some(SignatureTemplate {
                    body: SignatureTemplate::default_body(false).to_owned(),
                    spanish: false,
                });
                app
            }
        };
        if appearance.text.is_empty() && appearance.template.is_none() {
            appearance.text = "Signed".to_owned();
        }
        opts.appearance = Some(appearance);
    }
    Ok(())
}

fn parse_visible_rect(raw: &str) -> Result<[f32; 4], CliError> {
    let parts: Vec<&str> = raw.split(',').map(str::trim).collect();
    if parts.len() != 4 {
        return Err(CliError::InvalidArguments(
            "--visible-rect must be four comma-separated numbers: x0,y0,x1,y1".into(),
        ));
    }
    let mut vals = [0.0_f32; 4];
    for (slot, part) in vals.iter_mut().zip(parts) {
        let v: f32 = part.parse().map_err(|_| {
            CliError::InvalidArguments(format!("invalid --visible-rect coordinate: {part}"))
        })?;
        if !v.is_finite() {
            return Err(CliError::InvalidArguments(
                "--visible-rect coordinates must be finite numbers".into(),
            ));
        }
        *slot = v;
    }
    if vals[2] <= vals[0] || vals[3] <= vals[1] {
        return Err(CliError::InvalidArguments(
            "--visible-rect requires x1 > x0 and y1 > y0".into(),
        ));
    }
    Ok(vals)
}

async fn run_verify(args: VerifyArgs) -> Result<(String, i32), CliError> {
    let doc_bytes = read_bounded(&args.input, MAX_SIGNED_DOCUMENT_BYTES)?;
    let pdf_password = args
        .pdf_password_env
        .as_deref()
        .map(read_env_secret)
        .transpose()?;
    let (anchors, tsls) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let mut policy = if let Some(ref policy_path) = args.policy {
        let raw = read_bounded(policy_path, MAX_INPUT_BYTES)?;
        parse_validation_policy_xml(&raw)
            .map_err(|e| CliError::Operation(format!("invalid constraint.xml: {e}")))?
            .policy
    } else {
        EtsiValidationPolicy {
            require_revocation_check: args.check_revocation,
            ..EtsiValidationPolicy::default()
        }
    };
    policy.trusted_lists.extend(tsls);

    let er_owned: Vec<Vec<u8>> = args
        .evidence_record
        .iter()
        .map(|p| read_bounded(p, MAX_INPUT_BYTES))
        .collect::<Result<_, _>>()?;
    let er_refs: Vec<&[u8]> = er_owned.iter().map(Vec::as_slice).collect();
    let proxy = args
        .proxy
        .as_deref()
        .map(|u| ProxyConfig::new(u, Vec::new()))
        .transpose()
        .map_err(|e| CliError::InvalidArguments(format!("invalid proxy URL: {e}")))?;

    let stream_large_original = match args.original.as_deref() {
        Some(orig_path) => {
            let meta = std::fs::metadata(orig_path)
                .map_err(|_| CliError::ReadInput(orig_path.display().to_string()))?;
            if !meta.is_file() {
                return Err(CliError::ReadInput(orig_path.display().to_string()));
            }
            meta.len() > MAX_ORIGINAL_BYTES as u64
        }
        None => false,
    };

    let (verification, report) = if stream_large_original {
        if args.check_revocation || args.aia_fetch {
            return Err(CliError::InvalidArguments(
                "online revocation/AIA checks are not supported with streamed detached originals larger than 16 MiB"
                    .into(),
            ));
        }
        if !er_refs.is_empty() {
            return Err(CliError::InvalidArguments(
                "--evidence-record is not supported with streamed detached originals larger than 16 MiB"
                    .into(),
            ));
        }
        let orig_path = args.original.as_deref().expect("checked Some");
        let file = std::fs::File::open(orig_path)
            .map_err(|_| CliError::ReadInput(orig_path.display().to_string()))?;
        let mut reader = io::BufReader::new(file);
        let verification = verify_detached_cades_reader(&doc_bytes, &mut reader, None);
        policy.trust_anchors.extend(anchors);
        let report = validate_document_with_options(
            &doc_bytes,
            None,
            &policy,
            &DocumentValidationOptions {
                validation_time: Some(firmica_validation::current_time()),
                preverified: Some(verification.clone()),
                ..DocumentValidationOptions::default()
            },
        );
        (verification, report)
    } else {
        let orig_bytes = args
            .original
            .as_deref()
            .map(|p| read_bounded(p, MAX_ORIGINAL_BYTES))
            .transpose()?;

        if anchors.is_empty()
            && policy.trusted_lists.is_empty()
            && !args.check_revocation
            && !args.aia_fetch
            && er_refs.is_empty()
        {
            let now = firmica_validation::current_time();
            let v = verify_with_options(
                &doc_bytes,
                orig_bytes.as_deref(),
                &VerifyOptions {
                    reference_time: now,
                    pdf_password: pdf_password.as_ref(),
                },
            );
            let r = validate_document_with_options(
                &doc_bytes,
                orig_bytes.as_deref(),
                &policy,
                &DocumentValidationOptions {
                    validation_time: Some(now),
                    pdf_password: pdf_password.as_ref(),
                    preverified: Some(v.clone()),
                    ..DocumentValidationOptions::default()
                },
            );
            (v, r)
        } else {
            let client = NetClient::for_proxy(proxy)
                .map_err(|e| CliError::Operation(format!("network client error: {e}")))?;
            client
                .check_document_trust(
                    &doc_bytes,
                    TrustCheckOptions {
                        original_bytes: orig_bytes.as_deref(),
                        external_evidence_records: &er_refs,
                        trust_anchors: anchors.into(),
                        etsi_policy: std::borrow::Cow::Owned(policy),
                        fetch_online_revocation: args.check_revocation,
                        fetch_aia: args.aia_fetch,
                        pdf_password,
                        ..Default::default()
                    },
                )
                .await
        }
    };

    let all_passed = !report.signatures.is_empty()
        && report
            .signatures
            .iter()
            .all(|s| s.indication == ValidationIndication::TotalPassed);
    let crypto_valid = matches!(&verification, Verification::Signatures(s) if !s.is_empty() && s.iter().all(|sig| sig.check.status == firmica_engine::Integrity::Valid));
    let exit_code = if all_passed
        || (args.trust_anchor.is_empty()
            && args.policy.is_none()
            && !args.check_revocation
            && args.evidence_record.is_empty()
            && crypto_valid)
    {
        0
    } else {
        1
    };

    let opts = ReportExportOptions::default();
    let ctx = DssReportContext::default();
    let output = if args.etsi_xml {
        report
            .to_etsi_xml(&opts)
            .map_err(|e| CliError::Operation(e.to_string()))?
    } else if args.dss_simple_json {
        report
            .to_dss_simple_json(&ctx, &opts)
            .map_err(|e| CliError::Operation(e.to_string()))?
    } else {
        let sigs: Vec<_> = report
            .signatures
            .iter()
            .map(|s| {
                json!({
                    "indication": s.indication.dss_code(),
                    "sub_indication": s.sub_indication.map(|sub| sub.dss_code()),
                    "qualification": format!("{:?}", s.signature_qualification),
                    "chain_status": format!("{:?}", s.chain_status),
                })
            })
            .collect();
        serde_json::to_string_pretty(&json!({
            "crypto_valid": crypto_valid,
            "signature_count": report.signatures.len(),
            "signatures": sigs,
        }))
        .unwrap_or_default()
    };
    Ok((output, exit_code))
}

async fn run_upgrade_ltv(args: UpgradeLtvArgs) -> Result<(String, i32), CliError> {
    let doc_bytes = read_bounded(&args.input, MAX_SIGNED_DOCUMENT_BYTES)?;
    let orig_bytes = args
        .original
        .as_deref()
        .map(|p| read_bounded(p, MAX_ORIGINAL_BYTES))
        .transpose()?;
    let (anchors, _) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let proxy = args
        .proxy
        .as_deref()
        .map(|u| ProxyConfig::new(u, Vec::new()))
        .transpose()
        .map_err(|e| CliError::InvalidArguments(format!("invalid proxy URL: {e}")))?;
    let pdf_password = args
        .pdf_password_env
        .as_deref()
        .map(read_env_secret)
        .transpose()?;

    let client = NetClient::for_proxy(proxy)
        .map_err(|e| CliError::Operation(format!("network client error: {e}")))?;
    let upgraded = client
        .upgrade_document_ltv(
            &doc_bytes,
            LtvUpgradeOptions {
                original_bytes: orig_bytes.as_deref(),
                trust_anchors: anchors.into(),
                fetch_online_revocation: args.fetch_revocation,
                tsa_url: args.tsa_url.as_deref(),
                tsa_digest: DigestAlgorithm::Sha256,
                pdf_password,
            },
        )
        .await
        .map_err(|e| CliError::Operation(e.to_string()))?;

    write_private(&args.output, &upgraded, args.force)?;
    let out = json!({
        "status": "upgraded",
        "output": args.output.display().to_string(),
        "bytes": upgraded.len(),
    });
    Ok((serde_json::to_string_pretty(&out).unwrap_or_default(), 0))
}

fn run_verify_cert(args: VerifyCertArgs) -> Result<(String, i32), CliError> {
    let raw = read_bounded(&args.cert, MAX_INPUT_BYTES)?;
    let cert_der = load_trust_anchors(&raw)
        .map_err(|e| CliError::Operation(format!("invalid certificate: {e}")))?
        .into_iter()
        .next()
        .ok_or_else(|| CliError::Operation("no certificate found".into()))?
        .certificate_der;
    let (anchors, tsls) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let policy = EtsiValidationPolicy {
        trust_anchors: anchors.into(),
        trusted_lists: tsls,
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };
    let report = validate_certificate(&cert_der, &[], &[], &[], &policy);
    let json_str =
        export_dss_simple_certificate_report_json(&report, &ReportExportOptions::default())
            .map_err(|e| CliError::Operation(e.to_string()))?;
    let exit = i32::from(report.indication != ValidationIndication::TotalPassed);
    Ok((json_str, exit))
}

fn run_verify_timestamp(args: VerifyTimestampArgs) -> Result<(String, i32), CliError> {
    let token = read_bounded(&args.token, MAX_INPUT_BYTES)?;
    let data = read_bounded(&args.data, MAX_INPUT_BYTES)?;
    let (anchors, tsls) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let policy = EtsiValidationPolicy {
        trust_anchors: anchors.into(),
        trusted_lists: tsls,
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };
    let report = validate_timestamp_token(&token, Some(data.as_slice()), &policy);
    let exit = i32::from(report.indication != ValidationIndication::TotalPassed);
    let out = serde_json::to_string_pretty(&json!({
        "indication": report.indication.dss_code(),
        "sub_indication": report.sub_indication.map(|s| s.dss_code()),
        "qualification": report.timestamp_qualification.short_code(),
    }))
    .unwrap_or_default();
    Ok((out, exit))
}

fn run_verify_er(args: VerifyErArgs) -> Result<(String, i32), CliError> {
    let er = read_bounded(&args.er, MAX_INPUT_BYTES)?;
    let data = read_bounded(&args.data, MAX_INPUT_BYTES)?;
    let (anchors, tsls) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let policy = EtsiValidationPolicy {
        trust_anchors: anchors.into(),
        trusted_lists: tsls,
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };
    let report = validate_evidence_record_standalone(&er, &[data.as_slice()], &policy);
    let exit = i32::from(report.indication != ValidationIndication::TotalPassed);
    let out = serde_json::to_string_pretty(&json!({
        "format": report.format_label,
        "indication": report.indication.dss_code(),
        "sub_indication": report.sub_indication.map(|s| s.dss_code()),
        "archive_timestamps": report.timestamps.len(),
    }))
    .unwrap_or_default();
    Ok((out, exit))
}

fn run_verify_lote(args: VerifyLoteArgs) -> Result<(String, i32), CliError> {
    let raw = read_bounded(&args.input, MAX_LOTE_BYTES)?;
    let (anchors, _) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let now = firmica_validation::current_time();
    let summary = if anchors.is_empty() {
        parse_lote(&raw).map_err(|e| CliError::Operation(e.to_string()))?
    } else {
        parse_verified_lote_with_policy(&raw, &anchors, now, &LoTEVerificationPolicy::default())
            .map_err(|e| CliError::Operation(e.to_string()))?
    };
    let records = vec![LoTEAnalysisRecord {
        id: args.input.display().to_string(),
        url: args.input.display().to_string(),
        summary,
        validation_time: now,
    }];
    let out = serde_json::to_string_pretty(&export_dss_lote_analysis_json(&records))
        .map_err(|e| CliError::Operation(e.to_string()))?;
    Ok((out, 0))
}

async fn run_verify_qwac(args: VerifyQwacArgs) -> Result<(String, i32), CliError> {
    let (anchors, tsls) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let proxy = args
        .proxy
        .as_deref()
        .map(|u| ProxyConfig::new(u, Vec::new()))
        .transpose()
        .map_err(|e| CliError::InvalidArguments(format!("invalid proxy URL: {e}")))?;
    let client = NetClient::for_proxy(proxy)
        .map_err(|e| CliError::Operation(format!("network client error: {e}")))?;
    let probe = client
        .probe_website_qwac(&args.url)
        .await
        .map_err(|e| CliError::Operation(e.to_string()))?;
    let input = QwacValidationInput {
        website_url: Some(probe.website_url),
        tls_cert_chain_der: probe.tls_cert_chain_der,
        tls_binding_jws: probe.tls_binding_jws,
        tls_binding_url: probe.tls_binding_url,
        ..QwacValidationInput::default()
    };
    let policy = EtsiValidationPolicy {
        trust_anchors: anchors.into(),
        trusted_lists: tsls,
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };
    let report = validate_qwac(&input, &policy);
    let out = serde_json::to_string_pretty(&export_dss_qwac_report_json(&report))
        .map_err(|e| CliError::Operation(e.to_string()))?;
    let exit = i32::from(report.indication != ValidationIndication::TotalPassed);
    Ok((out, exit))
}

fn run_verify_eaa(args: VerifyEaaArgs) -> Result<(String, i32), CliError> {
    let raw = read_bounded(&args.input, MAX_INPUT_BYTES)?;
    let (anchors, tsls) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let now = firmica_validation::current_time();
    let policy = EtsiValidationPolicy {
        trust_anchors: anchors.into(),
        trusted_lists: tsls.clone(),
        require_revocation_check: false,
        ..EtsiValidationPolicy::default()
    };
    let status_list = args
        .status_list
        .as_deref()
        .map(|p| {
            let sl_bytes = read_bounded(p, MAX_INPUT_BYTES)?;
            verify_status_list(&sl_bytes, None).map_err(|e| CliError::Operation(e.to_string()))
        })
        .transpose()?;

    if let Ok(text) = std::str::from_utf8(&raw) {
        if text.trim().contains('~') {
            let sd = verify_sd_jwt(text.trim(), None, None, None)
                .map_err(|e| CliError::Operation(e.to_string()))?;
            let att_status = match (&status_list, &sd.status_reference) {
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
            let report = firmica_engine::validate_eaa_qualification(
                &EaaQualificationInput {
                    format: EaaFormat::SdJwtVc,
                    credential_type: sd.vct.unwrap_or_else(|| "unknown-sd-jwt".into()),
                    signature_valid: true,
                    holder_binding_valid: sd.key_binding.map(|k| k.sd_hash_matched),
                    issuer_cert_der: sd.issuer_cert_der,
                    issuer_chain_der: sd.issuer_chain_der,
                    issued_at: sd.issued_at,
                    not_before: sd.not_before,
                    expires_at: sd.expires_at,
                    attestation_status: att_status,
                    crls_der: Vec::new(),
                    ocsps_der: Vec::new(),
                    trusted_lists: &tsls,
                    lotes: &[],
                },
                &policy,
                now,
            );
            let out = serde_json::to_string_pretty(&export_dss_eaa_report_json(&report))
                .map_err(|e| CliError::Operation(e.to_string()))?;
            let exit = i32::from(report.indication != ValidationIndication::TotalPassed);
            return Ok((out, exit));
        }
    }

    let docs = verify_mdoc(&raw, None, None).map_err(|e| CliError::Operation(e.to_string()))?;
    let first = docs
        .into_iter()
        .next()
        .ok_or_else(|| CliError::Operation("empty mdoc document list".into()))?;
    let att_status = match (&status_list, &first.status_reference) {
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
    let report = firmica_engine::validate_eaa_qualification(
        &EaaQualificationInput {
            format: EaaFormat::Mdoc,
            credential_type: first.doc_type,
            signature_valid: true,
            holder_binding_valid: first.device_signed_verified,
            issuer_cert_der: first.issuer_cert_der,
            issuer_chain_der: first.issuer_chain_der,
            issued_at: None,
            not_before: None,
            expires_at: None,
            attestation_status: att_status,
            crls_der: Vec::new(),
            ocsps_der: Vec::new(),
            trusted_lists: &tsls,
            lotes: &[],
        },
        &policy,
        now,
    );
    let out = serde_json::to_string_pretty(&export_dss_eaa_report_json(&report))
        .map_err(|e| CliError::Operation(e.to_string()))?;
    let exit = i32::from(report.indication != ValidationIndication::TotalPassed);
    Ok((out, exit))
}

fn run_verify_oid4vp(args: VerifyOid4vpArgs) -> Result<(String, i32), CliError> {
    let raw = String::from_utf8(read_bounded(&args.request_object, MAX_INPUT_BYTES)?)
        .map_err(|_| CliError::InvalidArguments("Request Object must be UTF-8".into()))?;
    let (anchors, _) = load_anchors_and_tsls_from_paths(&args.trust_anchor)?;
    let trust = VpVerifierTrustInput {
        trust_anchors: &anchors,
        require_revocation_check: args.require_revocation,
        ..VpVerifierTrustInput::default()
    };
    let (_verified, report) =
        verify_vp_request_with_trust(raw.trim(), &args.client_id, None, &trust)
            .map_err(|e| CliError::Operation(e.to_string()))?;
    let exit = i32::from(report.indication != ValidationIndication::TotalPassed);
    let out = serde_json::to_string_pretty(&json!({
        "client_id": report.client_id,
        "scheme": report.scheme_label,
        "indication": report.indication.dss_code(),
        "chain_status": format!("{:?}", report.chain_status),
        "revocation_status": format!("{:?}", report.revocation_status),
        "warnings": report.warnings,
    }))
    .unwrap_or_default();
    Ok((out, exit))
}

fn run_verify_pdfa(args: VerifyPdfaArgs) -> Result<(String, i32), CliError> {
    let raw = read_bounded(&args.input, MAX_SIGNED_DOCUMENT_BYTES)?;
    let report = if let Some(ref fl) = args.flavor {
        let flavor = parse_pdfa_flavor(fl)
            .ok_or_else(|| CliError::InvalidArguments(format!("unknown PDF/A flavor: {fl}")))?;
        audit_pdfa_against(&raw, flavor)
    } else {
        audit_pdfa(&raw)
    }
    .map_err(|e| CliError::Operation(e.to_string()))?;
    let exit = i32::from(!report.compliant);
    let out = serde_json::to_string_pretty(&json!({
        "compliant": report.compliant,
        "profile": report.profile_label(),
        "error_count": report.error_count(),
        "warning_count": report.warning_count(),
        "findings": report.findings.len(),
    }))
    .unwrap_or_default();
    Ok((out, exit))
}

fn run_create_qwac2_binding(args: CreateQwac2BindingArgs) -> Result<(String, i32), CliError> {
    let mut tls_ders = Vec::new();
    for path in &args.tls_certs {
        let raw = read_bounded(path, MAX_INPUT_BYTES)?;
        let anchors = load_trust_anchors(&raw)
            .map_err(|e| CliError::Operation(format!("invalid TLS certificate: {e}")))?;
        tls_ders.extend(anchors.into_iter().map(|a| a.certificate_der));
    }
    if tls_ders.is_empty() {
        return Err(CliError::Operation(
            "no TLS certificates found in --tls-cert".into(),
        ));
    }
    let mut key = load_software_key(
        args.pkcs12.as_deref(),
        args.pkcs8.as_deref(),
        args.cert.as_deref(),
        args.password_env.as_deref(),
        args.password_stdin,
        args.empty_password,
        args.alias.as_deref(),
        args.key_index,
    )?;
    let alg = key
        .default_algorithm()
        .ok_or_else(|| CliError::Operation("key advertises no signing algorithms".into()))?;
    let now = firmica_validation::current_time();
    let tls_slices: Vec<&[u8]> = tls_ders.iter().map(Vec::as_slice).collect();
    let jws = sign_tls_certificate_binding(
        &mut key,
        alg,
        &tls_slices,
        DigestAlgorithm::Sha256,
        now,
        now + std::time::Duration::from_secs(args.ttl_secs),
        None,
    )
    .map_err(|e| CliError::Operation(format!("2-QWAC binding failed: {e:?}")))?;
    write_private(&args.output, jws.as_bytes(), args.force)?;
    let out = serde_json::to_string_pretty(&json!({
        "status": "created",
        "output": args.output.display().to_string(),
        "bytes": jws.len(),
        "algorithm": alg.as_config_id(),
    }))
    .unwrap_or_default();
    Ok((out, 0))
}

fn run_sign_cbades(args: SignCbadesArgs) -> Result<(String, i32), CliError> {
    let payload = read_bounded(&args.input, MAX_INPUT_BYTES)?;
    let mut key = load_software_key(
        args.pkcs12.as_deref(),
        args.pkcs8.as_deref(),
        args.cert.as_deref(),
        args.password_env.as_deref(),
        args.password_stdin,
        args.empty_password,
        args.alias.as_deref(),
        args.key_index,
    )?;
    let alg = key
        .default_algorithm()
        .ok_or_else(|| CliError::Operation("key advertises no signing algorithms".into()))?;
    let opts = CbadesOptions {
        detached: args.detached,
        ..CbadesOptions::default()
    };
    let signed = sign_sign1(
        &mut key,
        &payload,
        alg,
        &opts,
        firmica_validation::current_time(),
    )
    .map_err(|e| CliError::Operation(format!("CB-AdES signing failed: {e}")))?;
    write_private(&args.output, &signed, args.force)?;
    let out = serde_json::to_string_pretty(&json!({
        "status": "signed",
        "format": if args.detached { "cbades-detached" } else { "cbades-attached" },
        "output": args.output.display().to_string(),
        "bytes": signed.len(),
        "algorithm": alg.as_config_id(),
    }))
    .unwrap_or_default();
    Ok((out, 0))
}

fn parse_pdfa_flavor(s: &str) -> Option<PdfAFlavor> {
    helpers::parse_pdfa_flavor(s)
}

/// Reusable pure-Rust CLI helpers shared between standalone `firmica-cli` and
/// the desktop binary's headless subcommands (zero GUI, OpenSSL, or PC/SC deps).
pub mod helpers {
    use super::*;
    use firmica_engine::{LoTESummary, PdfAAuditReport, PdfASeverity};
    use firmica_signing::SigningCapability;

    /// Auto-detect the default signing [`Format`] for `bytes` (PAdES for PDF,
    /// FacturaE/XAdES for XML, attached CAdES otherwise).
    pub fn detect_default_format(bytes: &[u8]) -> Format {
        detect_format(bytes).unwrap_or_else(|| Format::cades(ContentMode::Attached))
    }

    /// Parse a short PDF/A profile label (`"1a"`, `"1b"`, `"2b"`, `"3u"`, `"4"`, etc.).
    pub fn parse_pdfa_flavor(label: &str) -> Option<PdfAFlavor> {
        PdfAFlavor::parse_label(label)
    }

    /// Load one or more DER-encoded X.509 certificates from a PEM bundle or single DER file.
    pub fn load_certs_from_file(path: &Path) -> Result<Vec<Vec<u8>>, CliError> {
        let bytes = read_bounded(path, MAX_INPUT_BYTES)?;
        let anchors = load_trust_anchors(&bytes)
            .map_err(|_| CliError::ReadInput(path.display().to_string()))?;
        if !anchors.is_empty() {
            return Ok(anchors.into_iter().map(|a| a.certificate_der).collect());
        }
        Ok(vec![bytes])
    }

    /// Load CA trust anchors and ETSI TS 119 612 TSL XML files from a list of paths.
    pub fn load_anchors_and_tsls_from_paths(
        paths: &[PathBuf],
    ) -> Result<(Vec<TrustAnchor>, Vec<TrustedListSummary>), CliError> {
        super::load_anchors_and_tsls_from_paths(paths)
    }

    /// Build an offline [`EtsiValidationPolicy`] from explicit CA anchor and TSL paths.
    pub fn build_policy_from_paths(
        anchors: &[PathBuf],
        tsls: &[PathBuf],
    ) -> Result<EtsiValidationPolicy, CliError> {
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

    /// Read a passphrase from `--password-env`, `--password-stdin`, or `--empty-password`.
    pub fn read_password(
        env_var: Option<&str>,
        from_stdin: bool,
        allow_empty: bool,
    ) -> Result<SecretString, CliError> {
        super::read_password(env_var, from_stdin, allow_empty)
    }

    /// Pick a sensible modern default [`SignatureAlgorithm`] from advertised capabilities.
    pub fn pick_default_algorithm(caps: &[SigningCapability]) -> Option<SignatureAlgorithm> {
        const PREFERRED: &[SignatureAlgorithm] = &[
            SignatureAlgorithm::EcdsaP256Sha256,
            SignatureAlgorithm::EcdsaP384Sha384,
            SignatureAlgorithm::RsaPssSha256,
            SignatureAlgorithm::RsaPkcs1v15Sha256,
            SignatureAlgorithm::Ed25519,
            SignatureAlgorithm::MlDsa65,
        ];
        for &alg in PREFERRED {
            if caps.iter().any(|c| c.algorithm == alg) {
                return Some(alg);
            }
        }
        caps.first().map(|c| c.algorithm)
    }

    /// Parse and optionally cryptographically verify an ETSI TS 119 602 LoTE/LoLoTE file.
    pub fn verify_lote_file(
        input: &Path,
        signers: &[PathBuf],
    ) -> Result<(LoTESummary, Vec<LoTEAnalysisRecord>), CliError> {
        let raw = read_bounded(input, MAX_LOTE_BYTES)?;
        let now = firmica_validation::current_time();
        let summary = if signers.is_empty() {
            parse_lote(&raw).map_err(|e| CliError::Operation(e.to_string()))?
        } else {
            let mut anchors = Vec::new();
            for p in signers {
                for der in load_certs_from_file(p)? {
                    if let Some(a) = TrustAnchor::from_der(der) {
                        anchors.push(a);
                    }
                }
            }
            parse_verified_lote_with_policy(&raw, &anchors, now, &LoTEVerificationPolicy::default())
                .map_err(|e| CliError::Operation(e.to_string()))?
        };
        let records = vec![LoTEAnalysisRecord {
            id: input.display().to_string(),
            url: input.display().to_string(),
            summary: summary.clone(),
            validation_time: now,
        }];
        Ok((summary, records))
    }

    /// Audit a PDF file for ISO 19005-1/-2/-3/-4 PDF/A structural conformance.
    pub fn audit_pdfa_file(
        input: &Path,
        profile: Option<&str>,
    ) -> Result<PdfAAuditReport, CliError> {
        let raw = read_bounded(input, MAX_INPUT_BYTES)?;
        if let Some(prof) = profile {
            let flavor = parse_pdfa_flavor(prof).ok_or_else(|| {
                CliError::InvalidArguments(format!(
                    "unknown PDF/A profile '{prof}' (expected 1a, 1b, 2a, 2b, 2u, 3a, 3b, 3u, 4, 4e, or 4f)"
                ))
            })?;
            audit_pdfa_against(&raw, flavor)
                .map_err(|e| CliError::Operation(format!("PDF/A audit failed: {e}")))
        } else {
            audit_pdfa(&raw).map_err(|e| CliError::Operation(format!("PDF/A audit failed: {e}")))
        }
    }

    /// Format a [`PdfAAuditReport`] into the canonical CLI JSON representation.
    pub fn format_pdfa_report_json(report: &PdfAAuditReport) -> serde_json::Value {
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
        json!({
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
        })
    }
}

fn resolve_cli_format(fmt: CliFormat, doc: &[u8]) -> Result<Format, CliError> {
    Ok(match fmt {
        CliFormat::Auto => {
            detect_format(doc).unwrap_or_else(|| Format::cades(ContentMode::Attached))
        }
        CliFormat::Pades => Format::Pades(PdfOptions::default()),
        CliFormat::CadesAttached => Format::cades(ContentMode::Attached),
        CliFormat::CadesDetached => Format::cades(ContentMode::Detached),
        CliFormat::XadesEnveloped => Format::xades(XmlMode::Enveloped),
        CliFormat::XadesEnveloping => Format::xades(XmlMode::Enveloping),
        CliFormat::XadesDetached => Format::xades(XmlMode::Detached),
        CliFormat::Facturae => Format::Xades(XadesOptions::facturae()),
        CliFormat::AsicSCades => {
            Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Cades)
        }
        CliFormat::AsicSXades => {
            Format::asic(AsicContainerKind::Simple, AsicSignatureFormat::Xades)
        }
        CliFormat::AsicECades => {
            Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Cades)
        }
        CliFormat::AsicEXades => {
            Format::asic(AsicContainerKind::Extended, AsicSignatureFormat::Xades)
        }
        CliFormat::JadesCompact => Format::jades(JadesSerialization::Compact),
        CliFormat::JadesFlattened => Format::jades(JadesSerialization::FlattenedJson),
        CliFormat::JadesGeneral => Format::jades(JadesSerialization::GeneralJson),
        CliFormat::CbadesAttached => Format::cbades(false),
        CliFormat::CbadesDetached => Format::cbades(true),
    })
}

fn load_anchors_and_tsls_from_paths(
    paths: &[PathBuf],
) -> Result<(Vec<TrustAnchor>, Vec<TrustedListSummary>), CliError> {
    let mut anchors = Vec::new();
    let mut tsls = Vec::new();
    for path in paths {
        let raw = read_bounded(path, MAX_INPUT_BYTES)?;
        if raw.trim_ascii_start().starts_with(b"<") {
            let summary = parse_trusted_list(&raw)
                .map_err(|e| CliError::Operation(format!("invalid TSL {}: {e}", path.display())))?;
            anchors.extend(summary.anchors.clone());
            tsls.push(summary);
        } else {
            let (a, t) = load_trust_anchors_and_tsls(&raw).map_err(|e| {
                CliError::Operation(format!("invalid trust anchor {}: {e}", path.display()))
            })?;
            anchors.extend(a);
            tsls.extend(t);
        }
    }
    Ok((anchors, tsls))
}

fn decode_pkcs8_pem_or_der(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if raw.starts_with(b"-----BEGIN ") {
        let (_label, der) = pem_rfc7468::decode_vec(raw)
            .map_err(|_| CliError::InvalidArguments("invalid PEM PKCS#8 private key".into()))?;
        Ok(Zeroizing::new(der))
    } else {
        Ok(Zeroizing::new(raw.to_vec()))
    }
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>, CliError> {
    let meta =
        std::fs::metadata(path).map_err(|_| CliError::ReadInput(path.display().to_string()))?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err(CliError::ReadInput(path.display().to_string()));
    }
    let bytes = std::fs::read(path).map_err(|_| CliError::ReadInput(path.display().to_string()))?;
    if bytes.len() > limit {
        return Err(CliError::ReadInput(path.display().to_string()));
    }
    Ok(bytes)
}

fn write_private(path: &Path, bytes: &[u8], force: bool) -> Result<(), CliError> {
    if !force {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(path)
            .map_err(|_| CliError::WriteOutput(path.display().to_string()))?;
        if file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .is_err()
        {
            drop(file);
            let _ = std::fs::remove_file(path);
            return Err(CliError::WriteOutput(path.display().to_string()));
        }
        return Ok(());
    }

    // Refuse to replace symlinks, directories, FIFOs, sockets, or device nodes even with
    // `--force`, and stage to a short private `0600` sibling temp file before atomic rename
    // so long output filenames never hit ENAMETOOLONG and partial writes never corrupt target.
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if !meta.is_file() {
            return Err(CliError::WriteOutput(path.display().to_string()));
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let pid = std::process::id();
    let mut nonce = [0u8; 8];
    let _ = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| nonce.copy_from_slice(&(d.as_nanos() as u64).to_be_bytes()));
    let mut tmp_path = None;
    let mut tmp_file = None;
    for attempt in 0u32..32 {
        let candidate = parent.join(format!(
            ".firmica.{pid}.{:016x}.{attempt}.tmp",
            u64::from_be_bytes(nonce)
        ));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        if let Ok(f) = opts.open(&candidate) {
            tmp_path = Some(candidate);
            tmp_file = Some(f);
            break;
        }
    }
    let (tmp_path, mut file) = match (tmp_path, tmp_file) {
        (Some(p), Some(f)) => (p, f),
        _ => return Err(CliError::WriteOutput(path.display().to_string())),
    };
    if file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .is_err()
    {
        drop(file);
        let _ = std::fs::remove_file(&tmp_path);
        return Err(CliError::WriteOutput(path.display().to_string()));
    }
    drop(file);
    std::fs::rename(&tmp_path, path).map_err(|_| {
        let _ = std::fs::remove_file(&tmp_path);
        CliError::WriteOutput(path.display().to_string())
    })
}

fn read_env_secret(var: &str) -> Result<SecretString, CliError> {
    let val = std::env::var(var).map_err(|_| {
        CliError::InvalidArguments(format!("environment variable {var} is not set"))
    })?;
    if val.len() > MAX_PASSWORD_BYTES {
        return Err(CliError::InvalidArguments(
            "secret exceeds maximum length".into(),
        ));
    }
    Ok(SecretString::from(val))
}

fn read_password(
    env_var: Option<&str>,
    from_stdin: bool,
    allow_empty: bool,
) -> Result<SecretString, CliError> {
    let selected =
        usize::from(env_var.is_some()) + usize::from(from_stdin) + usize::from(allow_empty);
    if selected > 1 {
        return Err(CliError::InvalidArguments(
            "specify at most one of --password-env, --password-stdin, or --empty-password".into(),
        ));
    }
    if let Some(var) = env_var {
        return read_env_secret(var);
    }
    if from_stdin {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|_| CliError::InvalidArguments("failed to read password from stdin".into()))?;
        while line.ends_with(['\n', '\r']) {
            line.pop();
        }
        if line.len() > MAX_PASSWORD_BYTES {
            return Err(CliError::InvalidArguments(
                "password exceeds maximum length".into(),
            ));
        }
        return Ok(SecretString::from(line));
    }
    if allow_empty {
        return Ok(SecretString::from(String::new()));
    }
    Err(CliError::InvalidArguments(
        "specify --password-env <VAR>, --password-stdin, or --empty-password".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_sign_and_verify_subcommands() {
        let cli = Cli::try_parse_from([
            "firmica-cli",
            "sign",
            "doc.pdf",
            "-o",
            "doc-signed.pdf",
            "--pkcs12",
            "signer.p12",
            "--password-env",
            "SIGNER_PW",
        ])
        .expect("parse sign");
        assert!(matches!(cli.command, Command::Sign(_)));

        let cli = Cli::try_parse_from(["firmica-cli", "verify", "doc-signed.pdf", "--etsi-xml"])
            .expect("parse verify");
        assert!(matches!(cli.command, Command::Verify(_)));
    }
}
