# Security Policy

## Scope & Security Model

Firmica is designed around explicit user consent, fail-closed parsing, offline-by-default verification, and private-key isolation:

- **Consent binding:** Reviews freeze the exact document bytes, SHA-256 digest, certificate identity, algorithm, and signature format/appearance before authorization. New invocations never replace or authorize a pending review.
- **Key isolation:** Software key containers (PKCS#12, JKS/CaseExactJKS/JCEKS, PKCS#8), NSS databases, and PKCS#11 modules run inside a resource-bounded companion worker (`firmica-key-worker`) with per-operation deadlines. OS-native stores (Windows CAPI/CNG, macOS Keychain, Android KeyChain/Keystore, iOS Keychain) keep private keys inside the platform provider.
- **Cleanup before publication:** Signed outputs are written only after confirmed worker/provider cleanup succeeds. Existing files and symlinks are never overwritten (`0600` permissions on Unix).
- **Offline-by-default verification & explicit trust boundaries:** Bare offline verification checks cryptographic signature integrity, embedded RFC 3161 timestamps / Evidence Records, and leaf-certificate constraints only, and reports unchecked items explicitly. Full RFC 5280 chain validation, OCSP/CRL revocation, EU TS 119 612 Trusted List (TSL/LOTL) & ETSI TS 119 602 LoTE/LoLoTE anchor matching, QWAC / EAA / PID qualification, and ETSI TS 119 172-4 qualification evaluation run only against user-supplied trust anchors/TSLs/LoTEs or explicit opt-in online checks (`--check-revocation`, `--aia-fetch`, `--sync-lotl`, `--online`, or explicit UI confirmation).
- **SSRF, remote QES & network isolation:** Outbound HTTPS/HTTP calls (RFC 3161 TSA, OCSP/CRL, AIA `caIssuers`, EU LOTL/TSL, LoTE/LoLoTE, 1-QWAC/2-QWAC probing, IETF Token Status Lists, and CSC API v2.0.0.2 remote QES) are disabled by default, require explicit user consent, ignore ambient `HTTP_PROXY`/`HTTPS_PROXY` variables (honoring only user-configured proxies), resolve DNS before connecting, reject non-public/loopback/RFC 1918/link-local addresses, disable redirects, and enforce strict size, decompression (16 MiB Token Status List zip-bomb cap), and timeout bounds. CSC API v2 remote signing enforces OAuth 2.0 PKCE (`S256`), PAR/RAR digest binding, **SCAL2** SAD-to-digest verification, leaf-certificate verification on returned signatures, and zero on-disk persistence or logging of tokens, PINs, OTPs, or SADs.
- **Host boundary:** OS middleware, authorized PKCS#11 modules, NSS installations, privileged host inspection, and physical smart cards remain within the local machine's trust boundary.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, use [GitHub Private Vulnerability Reporting](https://github.com/Juanbanpar/firmica/security/advisories/new) on this repository and include:

1. Affected component, platform, and commit SHA or release version.
2. Steps to reproduce using synthetic keys/documents only (never include real private keys, PINs, or personal certificates).
3. Impact assessment and any suggested mitigation.

We aim to acknowledge reports promptly and coordinate a fix before public disclosure.
