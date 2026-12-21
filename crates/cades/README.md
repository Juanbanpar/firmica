# `firmica-cades`

Pure-Rust CAdES (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + strictly opt-in legacy `-C`/`-X`/`-XL`/`-A v2`) CMS signature encoding and offline verification:

- Attached, detached, and digest-only (`DigestDocument`) signing, attached/detached co-signing, and targeted or recursive (`leafs`/`tree`) countersigning.
- Extended ETSI EN 319 122-1 signed/unsigned attributes (commitments, production place, content hints/identifier/MIME type, `SignerAttributesV2`, `SubjectKeyIdentifier`, `SPUserNotice`/`SPDocSpecification`/zero-hash policies, `signature-policy-store`, content timestamps).
- Exact RFC 5652 §10.2.1 bare-OID `OtherRevocationInfoFormat` OCSP embedding, `ATSHashIndexV3` (`v1`/`v2`/`v3` verification), bounded BER-to-DER normalization, RFC 8419 §3.1 Ed448 `SHAKE256` support, RFC 3161 `TimeStampReq`/`TimeStampToken` building & standalone verification, and RFC 4998 ASN.1 Evidence Records (standalone, embedded, simple timestamp renewal, and hash-tree renewal).

Part of the [Firmica](https://github.com/Juanbanpar/firmica) crate family. Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine).

## License

Licensed under **EUPL-1.2**.
