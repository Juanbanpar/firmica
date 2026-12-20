# `firmica-engine`

Pure-Rust, sans-IO multi-format ETSI electronic signature and verification engine.

Supports **CAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA`), **PAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA`, visible marks, `/DSS` LTV, incremental-update Shadow-Attack classification), **XAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA`, Spanish FacturaE 3.0–3.2.2), **ASiC-S / ASiC-E** (ETSI EN 319 162-1), and **JAdES** (`-B`/`-T`/`-LT`/`-LTA`, ETSI TS 119 182-1), together with RFC 5280 certificate path validation, RFC 6960 OCSP / RFC 5280 CRL verification, ETSI TS 119 612 EU eIDAS Trusted List (TSL) parsing, and offline B-LT / B-LTA upgrades.

- **Pure Rust & offline by default**: zero OpenSSL, zero HTTP/async runtime, zero GUI dependencies. For opt-in SSRF-hardened RFC 3161 TSA and OCSP/CRL networking, pair with [`firmica-net`](https://crates.io/crates/firmica-net).
- **Pluggable key backends**: implement `SigningKey` for HSMs, PKCS#11, Cloud KMS, OS keychains, or enable the opt-in pure-Rust `software-key` feature for PKCS#8 PEM/DER keys.

## Cargo features

| Feature | Default | Description |
| --- | --- | --- |
| `cades` | yes | CAdES CMS signing/verification and RFC 3161 timestamps |
| `pades` | yes | PAdES PDF signing/verification, visible marks, `/DSS` LTV (implies `cades`) |
| `xades` | yes | XAdES XML signing/verification and Spanish FacturaE 3.0–3.2.2 |
| `asic` | yes | ETSI ASiC-S and ASiC-E ZIP containers across B-B/T/LT/LTA (implies `cades`, `xades`) |
| `jades` | yes | ETSI JAdES-B/T/LT/LTA JSON signatures (implies `cades`) |
| `software-key` | no | Pure-Rust PKCS#8 PEM/DER `SoftwareKey` (RSA, ECDSA P-256/384/521, Ed25519) |

Select only the formats you need:

```toml
[dependencies]
firmica-engine = { version = "0.1", default-features = false, features = ["pades", "software-key"] }
```

## Quick Start

```rust,no_run
use firmica_engine::{
    detect_format,
    signing::sign,
    verification::{verify, Verification},
    SignatureAlgorithm, SoftwareKey,
};

let mut key = SoftwareKey::from_pkcs8_pem(
    &std::fs::read_to_string("signer.key.pem")?,
    &std::fs::read_to_string("signer.chain.pem")?,
)?;

let pdf_bytes = std::fs::read("document.pdf")?;
let format = detect_format(&pdf_bytes).expect("PDF format enabled");
let signed = sign(
    "document.pdf",
    pdf_bytes,
    &mut key,
    SignatureAlgorithm::EcdsaP256Sha256,
    format,
)?;

match verify(&signed, None) {
    Verification::Signatures(sigs) => println!("Verified {} signature(s)", sigs.len()),
    other => eprintln!("Unexpected verification result: {other:?}"),
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

### ETSI EN 319 102-1, TSL & TS 119 102-2 report validation

`verify(&bytes, original)` performs offline cryptographic integrity and leaf-constraint checks only. For full ETSI EN 319 102-1 validation (`TOTAL_PASSED` / `TOTAL_FAILED` / `INDETERMINATE` with ETSI sub-indications, POE / Best Signature Time, ETSI TS 119 312 cryptographic policy, ETSI TS 119 172-4 qualification, automatic extraction of embedded validation material across all five formats, and ETSI TS 119 102-2 XML/JSON report export), call `validate_document`:

```rust,no_run
use firmica_engine::{
    parse_trusted_list, validate_document, EtsiValidationPolicy, ReportExportOptions,
};

let tsl = parse_trusted_list(&std::fs::read("es-tsl.xml")?)?;
let policy = EtsiValidationPolicy {
    trusted_lists: vec![tsl],
    ..EtsiValidationPolicy::default()
};
let report = validate_document(&std::fs::read("signed-lta.pdf")?, None, &policy);
let xml = report.to_etsi_xml(&ReportExportOptions::default())?;
let json = report.to_etsi_json(&ReportExportOptions::default())?;
# let _ = (xml, json);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
