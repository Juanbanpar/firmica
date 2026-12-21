# `firmica-engine`

Pure-Rust, sans-IO multi-format ETSI electronic signature, Evidence Record, validation, and reporting engine.

Supports **CAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A`), **PAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in `adbe.pkcs7.detached`, Unicode TrueType visible marks, `/DSS`+`/VRI` LTV, structural/visual Shadow-Attack analysis), **XAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A`, Spanish FacturaE 3.0–3.2.2, `<ds:Manifest>`, bounded XPath Filter 2.0/1.0), **ASiC-S / ASiC-E** (ETSI EN 319 162-1 signature, standalone timestamp, and Evidence Record containers), **JAdES** (`-B`/`-T`/`-LT`/`-LTA` + opt-in `-C`/`-X`, Compact/Flattened/General JSON, `sigD`, `b64: false`, JCS `etsiU`, `cSig`, embedded ERS), and **Evidence Records** (RFC 4998 ASN.1 ERS and RFC 6283 XMLERS, standalone and embedded), together with full ETSI EN 319 102-1 validation, EU DSS `constraint.xml` policy enforcement, ETSI TS 119 612 EU eIDAS Trusted Lists, standalone certificate/timestamp/ER validators, and ETSI TS 119 102-2 + EU DSS XML/JSON reports.

- **Pure Rust & offline by default**: zero OpenSSL, zero HTTP/async runtime, zero GUI dependencies. For opt-in SSRF-hardened RFC 3161 TSA, OCSP/CRL, AIA `caIssuers`, and EU LOTL/TSL networking, pair with [`firmica-net`](https://crates.io/crates/firmica-net).
- **Pluggable key backends**: implement `SigningKey` for HSMs, PKCS#11, Cloud KMS, OS keychains, or enable the opt-in pure-Rust `software-key` feature for PKCS#8 PEM/DER keys.
- **Cross-validated offline against EU eSignature DSS 6.5.2**: 206 bidirectional fixtures (155 Firmica → DSS + 51 DSS → Firmica under official EU DSS `policy/constraint.xml`). See [COMPATIBILITY.md](https://github.com/Juanbanpar/firmica/blob/main/COMPATIBILITY.md).

## Cargo features

| Feature | Default | Description |
| --- | --- | --- |
| `cades` | yes | CAdES CMS signing/verification, RFC 3161 timestamps, and RFC 4998 ASN.1 ERS |
| `pades` | yes | PAdES PDF signing/verification, Unicode TTF visible marks, `/DSS`+`/VRI` LTV (implies `cades`) |
| `xades` | yes | XAdES XML signing/verification, Spanish FacturaE 3.0–3.2.2, and RFC 6283 XMLERS |
| `asic` | yes | ETSI ASiC-S and ASiC-E ZIP containers across B-B/T/LT/LTA + standalone TS/ER (implies `cades`, `xades`) |
| `jades` | yes | ETSI JAdES-B/T/LT/LTA JSON signatures, `sigD`, `cSig`, and embedded ERS (implies `cades`) |
| `software-key` | no | Pure-Rust PKCS#8 PEM/DER `SoftwareKey` (RSA PKCS#1/PSS SHA-2 & SHA-3, ECDSA P-256/384/521 & Brainpool P-256r1/384r1, Ed25519, Ed448, opt-in legacy SHA-1/DSA) |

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

### ETSI EN 319 102-1, EU DSS `constraint.xml`, & XML/JSON Reports

`verify(&bytes, original)` performs offline cryptographic integrity and leaf-constraint checks only. For full ETSI EN 319 102-1 validation (`Shell`/`Chain`/`Hybrid` models, POE / Best Signature Time, ETSI TS 119 312 cryptographic policy, EU DSS `constraint.xml` parsing, ETSI TS 119 172-4 qualification, standalone certificate/timestamp/ER validators, and ETSI TS 119 102-2 + EU DSS XML/JSON reports), call `validate_document`, `validate_certificate`, `validate_timestamp_token`, or `validate_evidence_record_standalone`:

```rust,no_run
use firmica_engine::{
    parse_trusted_list, parse_validation_policy_xml, validate_document, DssReportContext,
    ReportExportOptions,
};

let tsl = parse_trusted_list(&std::fs::read("es-tsl.xml")?)?;
let mut policy = parse_validation_policy_xml(&std::fs::read("constraint.xml")?)?.policy;
policy.trusted_lists.push(tsl);

let report = validate_document(&std::fs::read("signed-lta.pdf")?, None, &policy);
let opts = ReportExportOptions::default();
let ctx = DssReportContext::default();
let etsi_xml = report.to_etsi_xml(&opts)?;
let dss_simple_json = report.to_dss_simple_json(&ctx, &opts)?;
# let _ = (etsi_xml, dss_simple_json);
# Ok::<(), Box<dyn std::error::Error>>(())
```

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
