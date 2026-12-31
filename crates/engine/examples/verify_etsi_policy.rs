//! Example: Offline ETSI EN 319 102-1 validation with CA trust anchors / TSL and optional
//! EU DSS `constraint.xml` policy, exporting ETSI XML and DSS Simple Report JSON.
//!
//! Run with:
//! `cargo run -p firmica-engine --example verify_etsi_policy -- <signed-doc> <anchors-or-tsl> [constraint.xml]`

#[cfg(feature = "validation")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use firmica_engine::{
        ltv::load_trust_anchors, parse_trusted_list, parse_validation_policy_xml,
        validate_document, DssReportContext, EtsiValidationPolicy, ReportExportOptions,
    };

    let args: Vec<String> = std::env::args().collect();
    if args.len() < 3 || args.len() > 4 {
        eprintln!(
            "Usage: {} <signed-doc> <anchors.pem|tsl.xml> [constraint.xml]",
            args[0]
        );
        std::process::exit(2);
    }

    let doc_bytes = std::fs::read(&args[1])?;
    let trust_raw = std::fs::read(&args[2])?;

    let mut policy = if let Some(policy_path) = args.get(3) {
        parse_validation_policy_xml(&std::fs::read(policy_path)?)?.policy
    } else {
        EtsiValidationPolicy {
            require_revocation_check: false,
            ..EtsiValidationPolicy::default()
        }
    };

    if trust_raw.trim_ascii_start().starts_with(b"<") {
        let tsl = parse_trusted_list(&trust_raw)?;
        policy.trust_anchors.extend(tsl.anchors.clone());
        policy.trusted_lists.push(tsl);
    } else {
        policy.trust_anchors.extend(load_trust_anchors(&trust_raw)?);
    }

    let report = validate_document(&doc_bytes, None, &policy);
    let opts = ReportExportOptions::default();
    let ctx = DssReportContext::default();
    println!("{}", report.to_dss_simple_json(&ctx, &opts)?);
    Ok(())
}

#[cfg(not(feature = "validation"))]
fn main() {
    eprintln!("Build with `--features validation` to run this example.");
}
