//! Example: Online consent-gated B-LT / B-LTA upgrade using `firmica_net::ltv`.
//!
//! Run with:
//! `cargo run -p firmica-net --features ltv --example online_ltv_upgrade -- <signed.pdf> <ca-anchors.pem> <https-tsa-url> <output-lta.pdf>`

#[cfg(feature = "ltv")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use firmica_net::{
        ltv::{load_trust_anchors_and_tsls, LtvUpgradeOptions},
        NetClient,
    };
    use firmica_signing::DigestAlgorithm;

    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "Usage: {} <signed.pdf> <ca-anchors.pem> <https-tsa-url> <output-lta.pdf>",
            args[0]
        );
        std::process::exit(2);
    }

    let doc = std::fs::read(&args[1])?;
    let (mut anchors, tsls) = load_trust_anchors_and_tsls(&std::fs::read(&args[2])?)?;
    anchors.extend(tsls.into_iter().flat_map(|t| t.anchors));
    let client = NetClient::shared()?;
    let upgraded = client
        .upgrade_document_ltv(
            &doc,
            LtvUpgradeOptions {
                trust_anchors: anchors.into(),
                fetch_online_revocation: true,
                tsa_url: Some(&args[3]),
                tsa_digest: DigestAlgorithm::Sha256,
                ..Default::default()
            },
        )
        .await?;
    std::fs::write(&args[4], &upgraded)?;
    println!(
        "Upgraded {} -> {} ({} bytes)",
        args[1],
        args[4],
        upgraded.len()
    );
    Ok(())
}

#[cfg(not(feature = "ltv"))]
fn main() {
    eprintln!("Build with `--features ltv` to run this example.");
}
