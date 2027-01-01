# `firmica-cli`

Standalone, headless, pure-Rust electronic signature CLI for servers, CI pipelines, and scripted workflows — **zero GTK, WebKit, Dioxus, or OpenSSL dependencies**.

## Commands

- `firmica-cli sign`: Sign documents using pure-Rust PKCS#12 (`.p12`/`.pfx`, with optional `--alias` or `--key-index` selection) or PKCS#8 PEM keys across PAdES, CAdES (attached or streaming O(1)-RAM `--format cades-detached` for >16 MiB files), XAdES/FacturaE, ASiC-S/E, JAdES, and CB-AdES. Supports optional RFC 3161 `--tsa-url`, `--pdf-password-env` for encrypted PDFs, PAdES metadata/visible placement flags (`--reason`, `--location`, `--contact-info`, `--visible-page`, `--visible-rect`, `--visible-text`), and `--force` to overwrite an existing output file (refused by default). Passwords are read exclusively from `--password-env`, `--password-stdin`, or `--empty-password` (mutually exclusive; never accepted as CLI arguments).
- `firmica-cli verify`: Offline cryptographic & ETSI EN 319 102-1 validation with optional repeatable `--trust-anchor` (accepting PEM/DER CA certificates or ETSI TS 119 612 TSL XML files), EU DSS `--policy` (`constraint.xml`), `--evidence-record`, `--original` (streaming O(1)-RAM verification for detached CAdES originals >16 MiB), `--pdf-password-env`, consent-gated `--check-revocation` / `--aia-fetch`, and ETSI TS 119 102-2 XML (`--etsi-xml`) or EU DSS SimpleReport JSON (`--dss-simple-json`) export.
- `firmica-cli upgrade-ltv`: Upgrade an existing signed document to B-LT or B-LTA (`--fetch-revocation`, `--tsa-url`, `--pdf-password-env`, `--force`).
- `firmica-cli verify-cert` / `verify-timestamp` / `verify-er`: Standalone ETSI certificate, RFC 3161 timestamp, and RFC 4998/6283 Evidence Record validators.
- `firmica-cli verify-lote` / `verify-qwac` / `verify-eaa` / `verify-oid4vp` / `verify-pdfa`: Standalone eIDAS 2.0 and PDF/A validators.
- `firmica-cli create-qwac2-binding` / `sign-cbades`: Create ETSI TS 119 411-5 2-QWAC `TLS-Certificate-Binding-v1` JWS bindings and CB-AdES (`COSE_Sign1`) signatures.

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
