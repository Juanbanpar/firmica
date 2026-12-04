use crate::run;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

pub(crate) const DIRECTORY: &str = "pdf-preview";
pub(crate) const FILES: &[&str] = &[
    "renderer.js",
    "renderer_bg.wasm",
    "worker.js",
    "LICENSE.txt",
];

#[derive(Deserialize)]
struct Metadata {
    target_directory: PathBuf,
}

pub(crate) fn target_directory(root: &Path) -> Result<PathBuf> {
    let output = Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
        .current_dir(root)
        .args(["metadata", "--locked", "--no-deps", "--format-version", "1"])
        .output()?;
    if !output.status.success() {
        bail!(
            "cargo metadata failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(serde_json::from_slice::<Metadata>(&output.stdout)?.target_directory)
}

pub(crate) fn build(root: &Path, target: &Path) -> Result<()> {
    let bindgen = Command::new("wasm-bindgen")
        .arg("--version")
        .output()
        .context("install wasm-bindgen-cli 0.2.129 for the PDF preview")?;
    if !bindgen.status.success()
        || String::from_utf8_lossy(&bindgen.stdout).trim() != "wasm-bindgen 0.2.129"
    {
        bail!("PDF preview requires wasm-bindgen-cli 0.2.129");
    }
    run(
        Command::new(env::var_os("CARGO").unwrap_or_else(|| "cargo".into()))
            .current_dir(root)
            .args([
                "rustc",
                "--locked",
                "-p",
                "firmica-pdf-preview",
                "--target",
                "wasm32-unknown-unknown",
                "--release",
                "--",
                "-Clink-arg=--max-memory=268435456",
            ]),
    )?;
    let staging = tempfile::tempdir_in(target)?;
    run(Command::new("wasm-bindgen")
        .args([
            "--target",
            "no-modules",
            "--no-typescript",
            "--out-name",
            "renderer",
            "--out-dir",
        ])
        .arg(staging.path())
        .arg(target.join("wasm32-unknown-unknown/release/firmica_pdf_preview.wasm")))?;
    let assets = root.join("packages/ui/assets").join(DIRECTORY);
    for filename in ["renderer.js", "renderer_bg.wasm"] {
        fs::copy(staging.path().join(filename), assets.join(filename))?;
    }
    for filename in FILES {
        let path = assets.join(filename);
        if !path.is_file() {
            bail!("missing PDF preview asset {}", path.display());
        }
    }
    Ok(())
}
