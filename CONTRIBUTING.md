# Contributing to Firmica

Contributions are welcome. Prefer small, focused changes backed by tests using synthetic certificates and documents only.

## Development Setup

1. Install stable Rust, `dioxus-cli 0.7.10`, and `wasm-bindgen-cli 0.2.129`:
   ```sh
   cargo install dioxus-cli --version 0.7.10 --locked
   rustup target add wasm32-unknown-unknown
   cargo install wasm-bindgen-cli --version 0.2.129 --locked
   ```
2. Build and run the desktop client with its companion worker and offline PDF preview:
   ```sh
   cargo xtask build
   ```
   See [README.md](README.md#quick-start) for Windows, macOS, Android, iOS, and Web prerequisites.

## Before Opening a Pull Request

Run the standard checks locally:

```sh
cargo fmt --all --check
cargo fmt --manifest-path fuzz/Cargo.toml --all --check
cargo test --locked --workspace --exclude firmica-pdf-preview --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile
cargo clippy --locked --workspace --exclude firmica-pdf-preview --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile --all-targets -- -D warnings
cargo doc --locked --workspace --exclude desktop --exclude mobile --exclude web --exclude ui --features firmica-core/signing,firmica-transport/desktop,firmica-transport/mobile --no-deps
cargo test --locked --manifest-path fuzz/Cargo.toml --target-dir target --test corpus
```

When changing signing, verification, or worker code, also run the relevant independent checks (`poppler_`, `xmlsec_`, `desktop_signing` with `FIRMICA_TEST_WORKER`, or Playwright protocol tests) listed in [README.md](README.md#testing--verification).

## Guidelines

- Keep `crates/` independent of Dioxus, and keep `firmica-transport`'s `desktop` and `mobile` features independently buildable.
- Never commit real certificates, private keys, PINs, or personal documents; use synthetic fixtures only.
- Preserve fail-closed parsing, size bounds, explicit consent binding, and checked worker cleanup before output publication.
- Maintain Spanish and English parity for UI copy and keep public Rust APIs documented with concise rustdoc.
- Report clearly in your PR what was verified locally and what could not be verified (e.g., other operating systems or physical hardware).
