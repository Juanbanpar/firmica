# `firmica-net`

SSRF-hardened, explicit-consent HTTP/HTTPS transport and online orchestration companion for electronic signature timestamping, revocation evidence, AIA intermediates, EU Trusted Lists, LoTE, QWAC, Token Status Lists, CSC API v2 remote QES, OpenID4VC, and online B-LT/B-LTA upgrades.

## Cargo features

All protocol modules are enabled by default and can be trimmed individually via `default-features = false`:

| Feature | Default | Description |
| --- | --- | --- |
| `tsa` | yes | RFC 3161 HTTPS TSA exchange (`NetClient::request_timestamp*`, `validate_tsa_url`) — minimal dependency footprint |
| `revocation` | yes | RFC 6960 OCSP POST/GET, RFC 5280 CRL, and AIA `caIssuers` fetching |
| `tsl` | yes | ETSI TS 119 612 EU LOTL / Member State TSL downloading, OJ pivot discovery, `TLValidationJob`, and private disk cache |
| `lote` | yes | ETSI TS 119 602 / 605 List of Trusted Entities (LoTE / LoLoTE) loader, job runner, and disk cache |
| `qwac` | yes | ETSI TS 119 411-5 1-QWAC / 2-QWAC TLS + `Link: rel="tls-certificate-binding"` website prober |
| `status-list` | yes | IETF JWT & CWT Token Status List fetcher |
| `csc` | yes | CSC API v2.0.0.2 / ETSI TS 119 432 OAuth2 PKCE+PAR+RAR client + cross-platform `RemoteCscSigningKey` (`SigningKey`) |
| `oid4vc` | yes | OpenID4VCI / OpenID4VP 1.0 SSRF-hardened `Oid4vcClient` |
| `triphase` | yes | AutoFirma HTTPS remote JSON/XML triphase batch client (`TriphaseBatchClient`) |
| `ltv` | yes | Shared async online trust (`TrustCheckOptions`) and B-LT/B-LTA upgrade (`LtvUpgradeOptions`) orchestrator (`firmica_net::ltv`) |

All network operations run through a pooled [`NetClient`] — obtain the process-wide shared client via `NetClient::shared()`, a proxy-aware client via `NetClient::for_proxy(proxy)`, or customize timeouts, explicit `ProxyConfig`, extra root CAs, and bounded in-memory TTL `RevocationCache` via `NetClient::builder()`.

Select only what you need (for example, RFC 3161 TSA only):

```toml
[dependencies]
firmica-net = { version = "0.1", default-features = false, features = ["tsa"] }
```

## Quick Start

```rust
use firmica_net::{is_public_ip, validate_revocation_url, validate_tsa_url, ProxyConfig};

let tsa_url = validate_tsa_url("https://tsa.example.org/tsr")?;
let ocsp_url = validate_revocation_url("http://ocsp.example.org/ocsp")?;
let proxy = ProxyConfig::new("http://proxy.corp.example:8080", vec![".internal.example".into()])?;

assert!(is_public_ip("1.1.1.1".parse().unwrap()));
assert!(!is_public_ip("169.254.169.254".parse().unwrap()));
assert!(proxy.bypasses_host("localhost"));
assert!(proxy.bypasses_host("ca.internal.example"));
assert_eq!(tsa_url.scheme(), "https");
assert_eq!(ocsp_url.scheme(), "http");
# Ok::<(), Box<dyn std::error::Error>>(())
```

### Pairing with `firmica-engine` for RFC 3161 `-T` timestamping

```rust,no_run
use firmica_engine::{
    format::Format,
    signing::{sign_with_timestamp, ApprovalError},
    DigestAlgorithm, SignatureAlgorithm, SigningKey,
};
use firmica_net::{ltv::random_tsa_nonce, validate_tsa_url, NetClient};

fn sign_pdf_with_tsa(
    pdf_bytes: &[u8],
    key: &mut dyn SigningKey,
    algorithm: SignatureAlgorithm,
    format: Format,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let client = NetClient::shared()?;
    let endpoint = validate_tsa_url("https://tsa.example.org/tsr")?;
    let nonce = random_tsa_nonce()?;
    let signed = sign_with_timestamp(
        "document.pdf",
        pdf_bytes,
        key,
        algorithm,
        format,
        DigestAlgorithm::Sha256,
        nonce,
        None,
        |request_der| {
            client
                .request_timestamp_blocking(&endpoint, request_der)
                .map_err(|_| ApprovalError::TimestampFailed)
        },
    )?;
    Ok(signed)
}
```

## Security Model

- Callers are responsible for obtaining explicit user consent for remote endpoints before transmitting signature hashes or certificate identifiers, and for cryptographically verifying returned RFC 3161 tokens, OCSP responses, CRLs, AIA certificates, and TSLs.
- Public-IP SSRF protection (`is_public_ip` + `PublicIpResolver`) rejects loopback, RFC 1918 private, link-local, CGNAT, documentation, ULA, and multicast addresses on every DNS resolution, disables redirects and ambient environment proxies, and enforces strict timeouts and byte limits.
- Error variants never include document bytes, credentials, or server-controlled error text.

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
