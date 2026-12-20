# `firmica-validation`

Pure-Rust, offline X.509 certificate validation for electronic document signing:

- Leaf-certificate constraints (validity window, `KeyUsage`, `BasicConstraints`, `ExtendedKeyUsage`, DNIe authentication certificate blocking, unverified `QCStatement` / `QcType` and AIA/CDP URL extraction).
- RFC 5280 certificate path building and signature verification (`verify_certificate_chain`).
- RFC 6960 OCSP request/response and RFC 5280 CRL verification (`build_ocsp_request`, `verify_ocsp_response`, `verify_crl`).
- ETSI TS 119 612 EU eIDAS Trusted List (TSL & LOTL) XML parsing (`parse_trusted_list`) and enveloped XMLDSig verification (`parse_verified_trusted_list`), including `PointersToOtherTSL`, `ServiceHistory` temporal intervals, and `ServiceInformationExtensions` (`AdditionalServiceInformation` and `Qualifications` / `CriteriaList`).

Part of the [Firmica](https://github.com/Juanbanpar/firmica) crate family. Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine).

## License

Licensed under **EUPL-1.2**.
