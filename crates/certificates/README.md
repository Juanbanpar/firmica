# firmica-certificates

Internal native X.509 certificate discovery and OS keystore adapters (Windows CryptoAPI/CNG,
macOS Keychain, Linux NSS, and OpenSSL-backed software keys) used by Firmica's desktop
application and `firmica-key-worker`.

For pure-Rust, zero-OpenSSL, WASM-compatible PKCS#8 and PKCS#12 software keys, see
`firmica-signing` (`software-key` / `pkcs12` features).

## License

EUPL-1.2
