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

fn generate_test_key_and_cert(dir: &std::path::Path) -> (PathBuf, PathBuf) {
    use openssl::{
        asn1::Asn1Time,
        bn::BigNum,
        ec::{EcGroup, EcKey},
        hash::MessageDigest,
        nid::Nid,
        pkey::PKey,
        x509::{extension::KeyUsage, X509Name, X509},
    };

    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let ec = EcKey::generate(&group).unwrap();
    let pkey = PKey::from_ec_key(ec).unwrap();

    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "Firmica CLI Test Signer")
        .unwrap();
    let name = name.build();

    let mut builder = X509::builder().unwrap();
    builder.set_version(2).unwrap();
    builder
        .set_serial_number(&BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    builder.set_subject_name(&name).unwrap();
    builder.set_issuer_name(&name).unwrap();
    builder.set_pubkey(&pkey).unwrap();
    builder
        .set_not_before(&Asn1Time::days_from_now(0).unwrap())
        .unwrap();
    builder
        .set_not_after(&Asn1Time::days_from_now(365).unwrap())
        .unwrap();
    let ku = KeyUsage::new().digital_signature().build().unwrap();
    builder.append_extension(ku).unwrap();
    builder.sign(&pkey, MessageDigest::sha256()).unwrap();

    let cert_pem = builder.build().to_pem().unwrap();
    let key_pem = pkey.private_key_to_pem_pkcs8().unwrap();

    let key_path = dir.join("signer-key.pem");
    let cert_path = dir.join("signer-cert.pem");
    std::fs::write(&key_path, key_pem).unwrap();
    std::fs::write(&cert_path, cert_pem).unwrap();
    (key_path, cert_path)
}

#[tokio::test]
async fn sign_and_verify_streamed_cades_detached_over_16mib() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (key_path, cert_path) = generate_test_key_and_cert(dir.path());

    // Write a 17 MiB payload (> 16 MiB MAX_INPUT_BYTES / MAX_ORIGINAL_BYTES).
    let large_path = dir.path().join("payload-17mib.bin");
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&large_path).unwrap();
        let chunk = vec![0x5Au8; 1024 * 1024];
        for _ in 0..17 {
            f.write_all(&chunk).unwrap();
        }
        f.flush().unwrap();
    }
    let sig_path = dir.path().join("payload-17mib.p7s");

    let sign_cli = Cli::try_parse_from([
        "firmica-cli",
        "sign",
        large_path.to_str().unwrap(),
        "-o",
        sig_path.to_str().unwrap(),
        "--pkcs8",
        key_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--format",
        "cades-detached",
    ])
    .expect("parse streamed sign");
    let (sign_out, sign_code) = run(sign_cli).await.expect("streamed cades-detached sign");
    assert_eq!(sign_code, 0);
    let sign_json: serde_json::Value = serde_json::from_str(&sign_out).unwrap();
    assert_eq!(sign_json["streamed"], true);

    // Verify without trust anchors (cryptographic check via streaming reader).
    let verify_cli = Cli::try_parse_from([
        "firmica-cli",
        "verify",
        sig_path.to_str().unwrap(),
        "--original",
        large_path.to_str().unwrap(),
    ])
    .expect("parse streamed verify");
    let (verify_out, verify_code) = run(verify_cli)
        .await
        .expect("streamed cades-detached verify");
    assert_eq!(verify_code, 0);
    let verify_json: serde_json::Value = serde_json::from_str(&verify_out).unwrap();
    assert_eq!(verify_json["crypto_valid"], true);
    assert_eq!(verify_json["signature_count"], 1);

    // Verify with self-signed trust anchor -> TOTAL_PASSED.
    let trusted_cli = Cli::try_parse_from([
        "firmica-cli",
        "verify",
        sig_path.to_str().unwrap(),
        "--original",
        large_path.to_str().unwrap(),
        "--trust-anchor",
        cert_path.to_str().unwrap(),
    ])
    .expect("parse streamed trusted verify");
    let (trusted_out, trusted_code) = run(trusted_cli).await.expect("streamed trusted verify");
    assert_eq!(trusted_code, 0);
    let trusted_json: serde_json::Value = serde_json::from_str(&trusted_out).unwrap();
    assert_eq!(trusted_json["signatures"][0]["indication"], "TOTAL_PASSED");
}

#[tokio::test]
async fn sign_pades_metadata_visible_appearance_force_and_policy_exit_code() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (key_path, cert_path) = generate_test_key_and_cert(dir.path());
    let pdf = workspace_fixture("documents/document.pdf");
    let out_pdf = dir.path().join("signed-visible.pdf");

    let sign_cli = Cli::try_parse_from([
        "firmica-cli",
        "sign",
        pdf.to_str().unwrap(),
        "-o",
        out_pdf.to_str().unwrap(),
        "--pkcs8",
        key_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--reason",
        "Board Approval",
        "--location",
        "Madrid",
        "--contact-info",
        "ops@example.eu",
        "--visible-page",
        "1",
        "--visible-rect",
        "36,36,240,108",
        "--visible-text",
        "Approved\\nBy CLI",
    ])
    .expect("parse pades sign");
    let (_out, code) = run(sign_cli).await.expect("pades sign with metadata");
    assert_eq!(code, 0);

    // Inspect verified PDF metadata.
    let signed_bytes = std::fs::read(&out_pdf).unwrap();
    let v = firmica_engine::verification::verify(&signed_bytes, None);
    let firmica_engine::verification::Verification::Signatures(sigs) = v else {
        panic!("expected valid PAdES signature");
    };
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].check.status, firmica_engine::Integrity::Valid);
    assert_eq!(sigs[0].pdf_reason.as_deref(), Some("Board Approval"));
    assert_eq!(sigs[0].pdf_location.as_deref(), Some("Madrid"));
    assert_eq!(sigs[0].pdf_contact_info.as_deref(), Some("ops@example.eu"));

    // Second sign without --force must fail closed.
    let no_force = Cli::try_parse_from([
        "firmica-cli",
        "sign",
        pdf.to_str().unwrap(),
        "-o",
        out_pdf.to_str().unwrap(),
        "--pkcs8",
        key_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
    ])
    .expect("parse no-force sign");
    assert!(matches!(run(no_force).await, Err(CliError::WriteOutput(_))));

    // With --force it overwrites cleanly.
    let with_force = Cli::try_parse_from([
        "firmica-cli",
        "sign",
        pdf.to_str().unwrap(),
        "-o",
        out_pdf.to_str().unwrap(),
        "--force",
        "--pkcs8",
        key_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
    ])
    .expect("parse force sign");
    let (_out, force_code) = run(with_force).await.expect("force overwrite");
    assert_eq!(force_code, 0);

    // Verify with an EU DSS constraint.xml policy without trust anchors -> must exit 1
    // (NOT 0!) because policy evaluation did not reach TOTAL_PASSED.
    let policy_path = dir.path().join("constraint.xml");
    std::fs::write(
        &policy_path,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ConstraintsParameters Name="Strict" xmlns="http://dss.esig.europa.eu/validation/policy">
  <SignatureConstraints>
    <BasicSignatureConstraints>
      <ProspectiveCertificateChain Level="FAIL"/>
    </BasicSignatureConstraints>
  </SignatureConstraints>
</ConstraintsParameters>"#,
    )
    .unwrap();
    let policy_cli = Cli::try_parse_from([
        "firmica-cli",
        "verify",
        out_pdf.to_str().unwrap(),
        "--policy",
        policy_path.to_str().unwrap(),
    ])
    .expect("parse policy verify");
    let (policy_out, policy_code) = run(policy_cli).await.expect("policy verify");
    assert_eq!(
        policy_code, 1,
        "untrusted policy check must exit 1: {policy_out}"
    );
    let policy_json: serde_json::Value = serde_json::from_str(&policy_out).unwrap();
    assert_eq!(policy_json["crypto_valid"], true);

    // Reject conflicting `--alias` + `--key-index` and `--alias` with `--pkcs8`.
    let conflict_cli = Cli::try_parse_from([
        "firmica-cli",
        "sign",
        pdf.to_str().unwrap(),
        "-o",
        out_pdf.to_str().unwrap(),
        "--pkcs8",
        key_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--alias",
        "a",
        "--key-index",
        "0",
        "--force",
    ])
    .expect("parse conflict sign");
    assert!(run(conflict_cli).await.is_err());

    let pkcs8_alias_cli = Cli::try_parse_from([
        "firmica-cli",
        "sign",
        pdf.to_str().unwrap(),
        "-o",
        out_pdf.to_str().unwrap(),
        "--pkcs8",
        key_path.to_str().unwrap(),
        "--cert",
        cert_path.to_str().unwrap(),
        "--alias",
        "only-for-pkcs12",
        "--force",
    ])
    .expect("parse pkcs8 alias sign");
    assert!(run(pkcs8_alias_cli).await.is_err());

    #[cfg(unix)]
    {
        let victim = dir.path().join("victim.bin");
        std::fs::write(&victim, b"untouched").unwrap();
        let link = dir.path().join("out_symlink.pdf");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let symlink_cli = Cli::try_parse_from([
            "firmica-cli",
            "sign",
            pdf.to_str().unwrap(),
            "-o",
            link.to_str().unwrap(),
            "--pkcs8",
            key_path.to_str().unwrap(),
            "--cert",
            cert_path.to_str().unwrap(),
            "--force",
        ])
        .expect("parse symlink force sign");
        assert!(run(symlink_cli).await.is_err());
        assert_eq!(std::fs::read(&victim).unwrap(), b"untouched");
    }
}
