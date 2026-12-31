//! Entry point for the standalone headless `firmica-cli` binary.

use clap::Parser;

#[tokio::main]
async fn main() {
    let cli = firmica_cli::Cli::parse();
    match firmica_cli::run(cli).await {
        Ok((output, code)) => {
            if !output.is_empty() {
                println!("{output}");
            }
            std::process::exit(code);
        }
        Err(err) => {
            eprintln!("error: {err}");
            std::process::exit(2);
        }
    }
}
