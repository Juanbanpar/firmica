# `firmica-net`

SSRF-hardened, explicit-consent HTTP/HTTPS transport companion for electronic signature timestamping, revocation evidence, AIA intermediates, and EU Trusted Lists:

- **RFC 3161 TSA** (`tsa`): `POST application/timestamp-query` over public `https://` endpoints, with both async and blocking helpers.
- **RFC 6960 OCSP & RFC 5280 CRL** (`revocation`): `POST application/ocsp-request`, RFC 6960 Appendix A.1 `GET` OCSP requests, and `GET` CRL downloads over validated public `http://` or `https://` endpoints, with async and blocking helpers.
- **AIA `caIssuers` Loader** (`aia`): SSRF-hardened fetching and decoding of DER, PEM, and PKCS#7 certs-only intermediate CA certificates from Authority Information Access URLs.
- **ETSI TS 119 612 EU LOTL / TSL Loader, Pivot Rotation & Cache** (`tsl`): SSRF-hardened downloading, mandatory enveloped XMLDSig verification against pinned Official Journal pivot / LOTL-endorsed signing certificates (`fetch_verified_trusted_list`, `resolve_lotl_pivot_chain`, `fetch_member_state_tsl_via_lotl`), multi-territory `TLValidationJob` synchronization, and `NextUpdate`-aware private disk caching (`TslDiskCache`).
- **Explicit HTTP/HTTPS proxy** (`proxy`): validated `ProxyConfig` with `no_proxy` domain/CIDR/wildcard matching and credential redaction in `Debug`/display output. Ambient `HTTP_PROXY` / `HTTPS_PROXY` environment variables are always ignored.
- **Public-IP SSRF guard** (`is_public_ip`): resolves DNS before connecting, rejects loopback, RFC 1918 private, link-local, CGNAT, documentation, ULA, and multicast addresses, pins connections to the validated IP addresses (preventing DNS rebinding), disables HTTP redirects and retries, and enforces strict request/response byte limits and timeouts.

Designed as an optional networking companion to the sans-IO [`firmica-engine`](https://crates.io/crates/firmica-engine) crate, using pure-Rust TLS (`rustls` + `webpki-roots`) with zero OpenSSL or AutoFirma protocol dependencies.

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

```rust,ignore
use firmica_engine::{signing::sign_with_timestamp, TimestampConfig};
use firmica_net::{request_timestamp_blocking_with_proxy, validate_tsa_url};

let endpoint = validate_tsa_url("https://tsa.example.org/tsr")?;
let ts_cfg = TimestampConfig::default();

let signed = sign_with_timestamp(
    "document.pdf",
    pdf_bytes,
    &mut key,
    algorithm,
    format,
    &ts_cfg,
    |request_der| {
        request_timestamp_blocking_with_proxy(&endpoint, request_der, None)
            .map_err(|_| firmica_engine::TimestampError::Transport)
    },
)?;
```

## Security Model

- Callers are responsible for obtaining explicit user consent for remote endpoints before transmitting signature hashes or certificate identifiers, and for cryptographically verifying returned RFC 3161 tokens, OCSP responses, CRLs, AIA certificates, and TSLs (for example via `firmica-engine` / `firmica-validation`).
- Error variants are static and never include document bytes, credentials, or server-controlled error text.

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
