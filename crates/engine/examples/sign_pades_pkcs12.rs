//! Example: Sign a PDF with a PKCS#12 file and verify the resulting PAdES signature offline.
//!
//! Run with:
//! `cargo run -p firmica-engine --features pades,pkcs12 --example sign_pades_pkcs12 -- <signer.p12> <password> <input.pdf> <output.pdf>`

#[cfg(all(feature = "pades", feature = "pkcs12", feature = "validation"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use firmica_engine::{
        format::{Format, PdfOptions},
        pkcs12::parse_pkcs12,
        signing::sign_bytes,
        verification::{verify, Verification},
        SigningKey,
    };

    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "Usage: {} <signer.p12> <password> <input.pdf> <output.pdf>",
            args[0]
        );
        std::process::exit(2);
    }

    let p12_bytes = std::fs::read(&args[1])?;
    let mut entry = parse_pkcs12(&p12_bytes, &args[2])?
        .into_iter()
        .next()
        .ok_or("no signing identity found in PKCS#12")?;

    let algorithm = entry
        .key
        .default_algorithm()
        .ok_or("no supported signing algorithm for this key")?;
    let pdf_bytes = std::fs::read(&args[3])?;
    let signed = sign_bytes(
        &args[3],
        &pdf_bytes,
        &mut entry.key,
        algorithm,
        Format::Pades(PdfOptions::default()),
    )?;

    std::fs::write(&args[4], &signed)?;
    match verify(&signed, None) {
        Verification::Signatures(sigs) => {
            println!(
                "Signed {} -> {} ({} signature(s), status={:?})",
                args[3],
                args[4],
                sigs.len(),
                sigs[0].check.status
            );
        }
        other => return Err(format!("unexpected verification result: {other:?}").into()),
    }
    Ok(())
}

#[cfg(not(all(feature = "pades", feature = "pkcs12", feature = "validation")))]
fn main() {
    eprintln!("Build with `--features pades,pkcs12,validation` to run this example.");
}
