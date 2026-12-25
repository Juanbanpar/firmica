# `firmica-cbades`

Pure-Rust, sans-IO **ETSI TS 119 152-1 CB-AdES** (COSE / CBOR Advanced Electronic Signatures) signing, LTV upgrading, counter-signing, and offline verification built on RFC 9052 (`COSE_Sign1` / `COSE_Sign`), RFC 9360 (`x5chain` / `x5t`), and RFC 9964 (post-quantum ML-DSA in COSE).

## Features

- **Baseline levels**: CB-AdES-B-B, B-T (`sigTst`), B-LT (`valData`), and B-LTA (`arcTst` + multi-LTA renewal).
- **Packaging & multi-signature**: Attached and detached `COSE_Sign1`, parallel `COSE_Sign` co-signatures, and recursive `cSig` counter-signatures.
- **Algorithms**: RSA PKCS#1 v1.5, RSASSA-PSS, ECDSA (NIST P-256/384/521 & Brainpool), EdDSA (Ed25519/Ed448), and NIST FIPS 204 ML-DSA (`ML-DSA-44`/`65`/`87`, COSE `-48`/`-49`/`-50`).
- **Bounded & offline**: Enforces CBOR nesting depth and payload bounds; performs no network or filesystem I/O.
