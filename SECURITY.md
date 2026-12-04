# Security Policy

## Scope & Security Model

Firmica is designed around explicit user consent, fail-closed parsing, and private-key isolation:

- **Consent binding:** Reviews freeze the exact document bytes, SHA-256 digest, certificate identity, algorithm, and signature format/appearance before authorization. New invocations never replace or authorize a pending review.
- **Key isolation:** Software key containers (PKCS#12, JKS/JCEKS, PKCS#8), NSS databases, and PKCS#11 modules run inside a resource-bounded companion worker (`firmica-key-worker`) with per-operation deadlines. OS-native stores (Windows CAPI/CNG, macOS Keychain, Android KeyChain/Keystore, iOS Keychain) keep private keys inside the platform provider.
- **Cleanup before publication:** Signed outputs are written only after confirmed worker/provider cleanup succeeds. Existing files and symlinks are never overwritten (`0600` permissions on Unix).
- **Explicit non-goals (not checked locally):** Certificate chain trust, issuer signatures, CRL/OCSP revocation, trusted timestamps, and legal qualification are not verified by Firmica and are reported as unchecked.
- **Host boundary:** OS middleware, authorized PKCS#11 modules, NSS installations, privileged host inspection, and physical smart cards remain within the local machine's trust boundary.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, use [GitHub Private Vulnerability Reporting](https://github.com/Juanbanpar/firmica/security/advisories/new) on this repository and include:

1. Affected component, platform, and commit SHA or release version.
2. Steps to reproduce using synthetic keys/documents only (never include real private keys, PINs, or personal certificates).
3. Impact assessment and any suggested mitigation.

We aim to acknowledge reports promptly and coordinate a fix before public disclosure.
