# `firmica-cli`

Standalone, headless, pure-Rust electronic signature CLI for servers, CI pipelines, and scripted workflows — **zero GTK, WebKit, Dioxus, or OpenSSL dependencies**.

## Commands

- `firmica-cli sign`: Sign documents using pure-Rust PKCS#12 (`.p12`/`.pfx`) or PKCS#8 PEM keys across PAdES, CAdES, XAdES/FacturaE, ASiC-S/E, JAdES, and CB-AdES, with optional RFC 3161 `-T` timestamping and `-LT`/`-LTA` LTV upgrades. Passwords are read exclusively from `--password-env`, `--password-stdin`, or `--empty-password` (never as CLI arguments).
- `firmica-cli verify`: Offline cryptographic & ETSI EN 319 102-1 validation with optional `--trust-anchor`, `--tsl`, EU DSS `--policy` (`constraint.xml`), consent-gated `--check-revocation` / `--aia-fetch`, and ETSI TS 119 102-2 / EU DSS JSON & XML report export.
- `firmica-cli upgrade-ltv`: Upgrade an existing signed document to B-LT or B-LTA.
- `firmica-cli verify-cert` / `verify-timestamp` / `verify-er`: Standalone ETSI certificate, RFC 3161 timestamp, and RFC 4998/6283 Evidence Record validators.
- `firmica-cli verify-lote` / `verify-qwac` / `verify-eaa` / `verify-oid4vp` / `verify-pdfa`: Standalone eIDAS 2.0 and PDF/A validators.

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
