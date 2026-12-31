//! Example: Two-phase external digest signing (`PreparedExternalSignature`) for
//! async Cloud KMS, HSM, WebAuthn, or remote signing backends.
//!
//! Run with:
//! `cargo run -p firmica-engine --features cades,software-key --example two_phase_external_sign -- <key.pem> <chain.pem> <input.bin> <output.p7s>`

#[cfg(all(feature = "cades", feature = "software-key", feature = "validation"))]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use firmica_engine::{
        format::{ContentMode, Format},
        signing::PreparedExternalSignature,
        SigningInput, SigningKey, SoftwareKey,
    };

    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "Usage: {} <key.pem> <chain.pem> <input.bin> <output.p7s>",
            args[0]
        );
        std::process::exit(2);
    }

    let mut remote_kms_simulator = SoftwareKey::from_pkcs8_pem(
        &std::fs::read_to_string(&args[1])?,
        &std::fs::read_to_string(&args[2])?,
    )?;
    let alg = remote_kms_simulator
        .default_algorithm()
        .ok_or("no supported algorithm")?;
    let document = std::fs::read(&args[3])?;

    // Phase 1: Prepare container offline & capture exact digest (no private key needed here).
    let prepared = PreparedExternalSignature::prepare(
        &args[3],
        document,
        remote_kms_simulator.identity(),
        alg,
        Format::cades(ContentMode::Attached),
    )?;
    let digest = prepared.digest_bytes().to_vec();

    // Phase 2: Send `digest` (or `prepared.tbs_bytes()`) to your async Cloud KMS / HSM.
    let external_sig = if let Some(tbs) = prepared.tbs_bytes() {
        remote_kms_simulator.sign(alg, SigningInput::Message(tbs))?
    } else {
        let digest_input = match digest.len() {
            32 => SigningInput::Sha256Digest(digest.as_slice().try_into()?),
            48 => SigningInput::Sha384Digest(digest.as_slice().try_into()?),
            64 => SigningInput::Sha512Digest(digest.as_slice().try_into()?),
            _ => return Err("unexpected digest length".into()),
        };
        remote_kms_simulator.sign(alg, digest_input)?
    };

    // Phase 3: Splice signature & cryptographically verify before writing output.
    let signed = prepared.finalize(&external_sig.value)?;
    std::fs::write(&args[4], &signed)?;
    println!("Wrote verified two-phase signature to {}", args[4]);
    Ok(())
}

#[cfg(not(all(feature = "cades", feature = "software-key", feature = "validation")))]
fn main() {
    eprintln!("Build with `--features cades,software-key,validation` to run this example.");
}
