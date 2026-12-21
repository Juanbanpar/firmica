# `firmica-signing`

Shared signing-key trait (`SigningKey`), full algorithm suite (RSA PKCS#1 v1.5 / RSASSA-PSS with SHA-2 & SHA-3, ECDSA NIST P-256/384/521, Brainpool P-256r1/384r1/512r1, PLAIN-ECDSA, Ed25519, Ed448, 512-bit SHAKE256 for RFC 8419 CMS, and strictly opt-in legacy SHA-1/SHA-224/SHA3-224/RIPEMD-160/DSA), format options (`Format`), crypto-agility policy (`CryptoAgilityPolicy`), PDF appearance templates, offline verification primitives (`verification` feature), and an opt-in pure-Rust PKCS#8 `SoftwareKey` (`software-key` feature) for the [Firmica](https://github.com/Juanbanpar/firmica) electronic-signature crate family.

Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine) instead of using this crate directly.

## License

Licensed under **EUPL-1.2**.
