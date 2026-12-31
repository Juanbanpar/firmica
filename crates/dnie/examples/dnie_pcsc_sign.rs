//! Example: Discover Spanish DNIe / FNMT CERES cards over PC/SC without OpenSC.
//!
//! Run with:
//! `cargo run -p firmica-dnie --features cwa14890,pcsc --example dnie_pcsc_sign`

#[cfg(feature = "pcsc")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use firmica_dnie::{discover_on_transport, DiscoveryResult, PcscTransport};

    let readers = PcscTransport::list_readers()?;
    if readers.is_empty() {
        println!("No PC/SC smart-card readers detected.");
        return Ok(());
    }
    let mut result = DiscoveryResult::default();
    for reader in &readers {
        println!("Reader: {reader}");
        let Some(transport) = PcscTransport::connect(reader)? else {
            println!("  (no card inserted)");
            continue;
        };
        discover_on_transport(reader, transport, None, &mut result)?;
    }
    for card in &result.cards {
        println!(
            "Card on {}: {:?} ({} certificate(s))",
            card.reader_name,
            card.protocol,
            card.certificates.len()
        );
        for cert in &card.certificates {
            println!(
                "  - {} (key_ref=0x{:02X}, der={} bytes)",
                cert.label,
                cert.key_ref,
                cert.der.len()
            );
        }
    }
    for prompt in &result.pace_prompts {
        println!(
            "Contactless PACE card on {} (param_id={}); supply 6-digit CAN to discover.",
            prompt.reader_name, prompt.parameter_id
        );
    }
    Ok(())
}

#[cfg(not(feature = "pcsc"))]
fn main() {
    eprintln!("Build with `--features cwa14890,pcsc` to run this example.");
}
