//! Example: Verify an OpenID4VP 1.0 `oauth-authz-req+jwt` Request Object with
//! `x509_san_dns:` / `x509_hash:` `x5c` RFC 5280 chain & offline CRL/OCSP checks.
//!
//! Run with:
//! `cargo run -p firmica-engine --features eaa --example verify_eidas2_oid4vp -- <request.jwt> <expected-client-id> <ca-anchors.pem>`

#[cfg(all(feature = "eaa", feature = "validation"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use firmica_engine::{
        ltv::load_trust_anchors, verify_vp_request_with_trust, VpVerifierTrustInput,
    };

    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        eprintln!(
            "Usage: {} <request.jwt> <expected-client-id> <ca-anchors.pem>",
            args[0]
        );
        std::process::exit(2);
    }

    let request_jwt = std::fs::read_to_string(&args[1])?;
    let anchors = load_trust_anchors(&std::fs::read(&args[3])?)?;
    let trust = VpVerifierTrustInput {
        trust_anchors: anchors.into(),
        ..VpVerifierTrustInput::default()
    };

    let (verified, report) =
        verify_vp_request_with_trust(request_jwt.trim(), &args[2], None, &trust)?;
    println!(
        "client_id={} scheme={} indication={} chain={:?}",
        verified.request.client_id,
        report.scheme_label,
        report.indication.dss_code(),
        report.chain_status
    );
    Ok(())
}

#[cfg(not(all(feature = "eaa", feature = "validation")))]
fn main() {
    eprintln!("Build with `--features eaa,validation` to run this example.");
}
