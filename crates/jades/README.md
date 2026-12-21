# `firmica-jades`

Pure-Rust ETSI TS 119 182-1 / TS 119 182-3 JAdES (`-B`/`-T`/`-LT`/`-LTA` + strictly opt-in `-C`/`-X`) JSON signature encoding and offline verification:

- Compact JWS, Flattened JSON, and General JSON (multi-signature with per-signature LTV) serializations.
- Detached modes (`sigD` `ObjectIdByURI`, `ObjectIdByURIHash`, `HttpHeaders`, plus RFC 7515 Appendix F) and RFC 7797 `b64: false` unencoded payloads.
- Base64URL and RFC 8785 JCS clear-JSON `etsiU` components, `cSig` counter-signatures, `sigPSt` policy store, `tstVD`/`anyValData` multi-LTA renewals, and embedded ASN.1/XML Evidence Records (`ers`).

Part of the [Firmica](https://github.com/Juanbanpar/firmica) crate family. Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine).

## License

Licensed under **EUPL-1.2**.
