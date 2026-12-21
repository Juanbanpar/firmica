# `firmica-xades`

Pure-Rust XAdES (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + strictly opt-in legacy `-C`/`-X`/`-XL`/`-A v1.3.2`) XML signature and RFC 6283 XML Evidence Record (XMLERS) encoding and offline verification:

- Enveloped, enveloping (binary & XML), externally detached, internally detached, `<ds:Manifest>`, co-signing, and targeted or recursive `<xades:CounterSignature>`.
- Exclusive and Inclusive C14N (with/without comments, `InclusiveNamespaces`), bounded XPath Filter 2.0 & XPath 1.0 transforms, `AllDataObjectsTimeStamp` & `IndividualDataObjectsTimeStamp`, `SignaturePolicyStore`, `TimeStampValidationData` & `AnyValidationData`, multi-LTA renewals, RFC 9231 parameterized `#rsa-pss`, and Spanish FacturaE 3.0–3.2.2.
- RFC 6283 XMLERS creation, verification, embedded `SealingEvidenceRecords`, and in-place renewal.

Part of the [Firmica](https://github.com/Juanbanpar/firmica) crate family. Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine).

## License

Licensed under **EUPL-1.2**.
