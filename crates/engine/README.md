# `firmica-engine`

Pure-Rust, sans-IO multi-format ETSI electronic signature, eIDAS 2.0, Evidence Record, validation, and reporting engine.

Supports **CAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A`), **PAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in `adbe.pkcs7.detached`, Unicode TrueType visible marks, `/DSS`+`/VRI` LTV, structural/visual Shadow-Attack analysis, PDF/A audit), **XAdES** (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + opt-in legacy `-C`/`-X`/`-XL`/`-A`, Spanish FacturaE 3.0–3.2.2, `<ds:Manifest>`, bounded XPath Filter 2.0/1.0), **ASiC-S / ASiC-E** (ETSI EN 319 162-1 signature, standalone timestamp, and Evidence Record containers), **JAdES** (`-B`/`-T`/`-LT`/`-LTA` + opt-in `-C`/`-X`, Compact/Flattened/General JSON, `sigD`, `b64: false`, JCS `etsiU`, `cSig`, embedded ERS, 2-QWAC `TLS-Certificate-Binding-v1`), **CB-AdES** (`-B`/`-T`/`-LT`/`-LTA` COSE/CBOR signatures, ETSI TS 119 152-1), **eIDAS 2.0 EAA** (SD-JWT VC, ISO/IEC 18013-5 mdoc, Token Status Lists, OpenID4VCI/OpenID4VP + DCQL + `x5c` RFC 5280 chain/revocation trust), and **Evidence Records** (RFC 4998 ASN.1 ERS and RFC 6283 XMLERS, standalone and embedded), together with full ETSI EN 319 102-1 validation, EU DSS `constraint.xml` policy enforcement, ETSI TS 119 612 EU eIDAS Trusted Lists, ETSI TS 119 602 LoTE/LoLoTE, standalone certificate/timestamp/ER validators, and ETSI TS 119 102-2 + EU DSS XML/JSON reports.

- **100% Pure Rust & offline by default**: zero OpenSSL, zero `ring`/C build scripts, zero HTTP/async runtime, zero GUI dependencies, and WASM-safe clocks (`js-sys` on `wasm32`). For opt-in SSRF-hardened RFC 3161 TSA, OCSP/CRL, AIA `caIssuers`, EU LOTL/TSL, CSC API v2, and online LTV orchestration, pair with [`firmica-net`](https://crates.io/crates/firmica-net).
- **Pluggable key backends & async external signers**: implement `SigningKey` for HSMs, PKCS#11, OS keychains, enable `software-key` / `pkcs12` for pure-Rust PKCS#8 / `.p12`/`.pfx` keys, or use `signing::PreparedExternalSignature` for two-phase async Cloud KMS / HSM / WebAuthn / Web eID digest signing.
- **Cross-validated offline against EU eSignature DSS 6.5.2**: 206 bidirectional classic AdES fixtures + eIDAS 2.0 & PDF/A cross-validation under official EU DSS `policy/constraint.xml`. See [COMPATIBILITY.md](https://github.com/Juanbanpar/firmica/blob/main/COMPATIBILITY.md).

## Cargo features

| Feature | Default | Description |
| --- | --- | --- |
| `cades` | yes | CAdES CMS signing/verification, RFC 3161 timestamps, and RFC 4998 ASN.1 ERS |
| `pades` | yes | PAdES PDF signing/verification, Unicode TTF visible marks, `/DSS`+`/VRI` LTV, PDF/A inspection (implies `cades`) |
| `xades` | yes | XAdES XML signing/verification, Spanish FacturaE 3.0–3.2.2, and RFC 6283 XMLERS |
| `asic` | yes | ETSI ASiC-S and ASiC-E ZIP containers across B-B/T/LT/LTA + standalone TS/ER (implies `cades`, `xades`) |
| `jades` | yes | ETSI JAdES-B/T/LT/LTA JSON signatures, `sigD`, `cSig`, 2-QWAC binding, and embedded ERS (implies `cades`) |
| `cbades` | yes | ETSI TS 119 152-1 CB-AdES COSE/CBOR B-B/T/LT/LTA signatures and LTV upgrades (implies `cades`) |
| `eaa` | yes | eIDAS 2.0 SD-JWT VC, ISO/IEC 18013-5 mdoc, Token Status Lists, OpenID4VCI/OpenID4VP + `verify_vp_request_with_trust` (implies `cbades`) |
| `validation` | yes | Unified verification (`verification::verify*`), ETSI EN 319 102-1 validation, LTV upgrades, and Evidence Records |
| `software-key` | no | Pure-Rust PKCS#8 PEM/DER `SoftwareKey` (RSA, ECDSA NIST/Brainpool, Ed25519/Ed448, ML-DSA/SLH-DSA, opt-in legacy SHA-1/DSA) |
| `pkcs12` | no | Pure-Rust RFC 7292 `.p12`/`.pfx` reader (`firmica_engine::pkcs12::parse_pkcs12`, PBES2 + legacy FNMT PBES1) |
| `serde` | no | Optional `serde::Serialize` / `Deserialize` derives on core format, `PreparedExternalSignature`, and verification summary types |

Select only the formats you need:

```toml
[dependencies]
firmica-engine = { version = "0.1", default-features = false, features = ["pades", "validation", "pkcs12"] }
```

## Quick Start

```rust,no_run
use firmica_engine::{
    detect_format,
    pkcs12::parse_pkcs12,
    signing::sign_bytes,
    verification::{verify, Verification},
    SigningKey,
};

let mut entry = parse_pkcs12(&std::fs::read("signer.p12")?, "secret-password")?
    .into_iter()
    .next()
    .expect("at least one identity in PKCS#12");
let algorithm = entry.key.default_algorithm().expect("supported signing algorithm");

let pdf_bytes = std::fs::read("document.pdf")?;
let format = detect_format(&pdf_bytes).expect("PDF format enabled");
let signed = sign_bytes("document.pdf", &pdf_bytes, &mut entry.key, algorithm, format)?;

match verify(&signed, None) {
    Verification::Signatures(sigs) => println!("Verified {} signature(s)", sigs.len()),
    other => eprintln!("Unexpected verification result: {other:?}"),
}
# Ok::<(), Box<dyn std::error::Error>>(())
```

See the runnable examples under `crates/engine/examples/` (`sign_pades_pkcs12`, `verify_etsi_policy`, `two_phase_external_sign`, `verify_eidas2_oid4vp`).

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
