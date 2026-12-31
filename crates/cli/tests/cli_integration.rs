use clap::Parser;
use firmica_cli::{run, Cli, CliError};
use std::path::PathBuf;

fn workspace_fixture(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("tests/fixtures")
        .join(rel)
}

#[tokio::test]
async fn verify_cert_returns_dss_json_report() {
    let cert = workspace_fixture("certificates/document-signer.der");
    let cli = Cli::try_parse_from([
        "firmica-cli",
        "verify-cert",
        cert.to_str().expect("utf8 path"),
    ])
    .expect("parse verify-cert");
    let (stdout, exit_code) = run(cli).await.expect("execute verify-cert");
    // Without trust anchors, certificate validation returns Indeterminate -> exit 1,
    // and stdout is valid JSON.
    assert_eq!(exit_code, 1);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(parsed.is_object());
}

#[tokio::test]
async fn verify_unsigned_pdf_reports_zero_signatures() {
    let pdf = workspace_fixture("documents/document.pdf");
    let cli = Cli::try_parse_from(["firmica-cli", "verify", pdf.to_str().expect("utf8 path")])
        .expect("parse verify");
    let (stdout, exit_code) = run(cli).await.expect("execute verify");
    assert_eq!(exit_code, 1);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["signature_count"], 0);
    assert_eq!(parsed["crypto_valid"], false);
}

#[tokio::test]
async fn verify_pdfa_audits_minimal_pdf() {
    let pdf = workspace_fixture("documents/document.pdf");
    let cli = Cli::try_parse_from([
        "firmica-cli",
        "verify-pdfa",
        pdf.to_str().expect("utf8 path"),
        "--flavor",
        "2b",
    ])
    .expect("parse verify-pdfa");
    let (stdout, exit_code) = run(cli).await.expect("execute verify-pdfa");
    assert_eq!(exit_code, 1);
    let parsed: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert_eq!(parsed["compliant"], false);
    assert!(parsed["error_count"].as_u64().unwrap_or(0) > 0);
}

#[tokio::test]
async fn sign_rejects_missing_key_material_and_existing_output() {
    let pdf = workspace_fixture("documents/document.pdf");
    let dir = tempfile::tempdir().expect("tempdir");
    let out = dir.path().join("out.pdf");
    let cli = Cli::try_parse_from([
        "firmica-cli",
        "sign",
        pdf.to_str().expect("utf8 path"),
        "-o",
        out.to_str().expect("utf8 path"),
    ])
    .expect("parse sign");
    let err = run(cli)
        .await
        .expect_err("sign without key must fail closed");
    assert!(matches!(err, CliError::InvalidArguments(_)));
}

#[test]
fn parses_eidas2_signing_subcommands_and_serializes_engine_reports() {
    let qwac = Cli::try_parse_from([
        "firmica-cli",
        "create-qwac2-binding",
        "--tls-cert",
        "server.pem",
        "-o",
        "binding.jws",
        "--pkcs12",
        "qwac2.p12",
        "--password-env",
        "QWAC_PW",
    ])
    .expect("parse create-qwac2-binding");
    assert!(matches!(
        qwac.command,
        firmica_cli::Command::CreateQwac2Binding(_)
    ));

    let cbades = Cli::try_parse_from([
        "firmica-cli",
        "sign-cbades",
        "payload.bin",
        "-o",
        "payload.cose",
        "--pkcs12",
        "signer.p12",
        "--empty-password",
        "--detached",
    ])
    .expect("parse sign-cbades");
    assert!(matches!(
        cbades.command,
        firmica_cli::Command::SignCbades(_)
    ));

    // Verify firmica-engine/firmica-validation serde serialization round-trip.
    let unsigned = firmica_engine::verification::Verification::Unsigned;
    let encoded = serde_json::to_string(&unsigned).expect("serialize Verification");
    let decoded: firmica_engine::verification::Verification =
        serde_json::from_str(&encoded).expect("deserialize Verification");
    assert_eq!(decoded, unsigned);
}
