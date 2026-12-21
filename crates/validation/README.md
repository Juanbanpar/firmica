# `firmica-validation`

Pure-Rust, offline X.509 certificate, timestamp, Evidence Record, and ETSI EN 319 102-1 signature validation engine:

- **Leaf & path validation**: validity window, `KeyUsage`, `BasicConstraints`, `ExtendedKeyUsage`, DNIe authentication certificate blocking, `QCStatement` / `QcType` and AIA/CDP extraction, backtracking DFS path building (bridge/cross-certified CAs), `Shell` / `Chain` / `Hybrid` temporal models, and RFC 5280 `NameConstraints`, `PolicyConstraints`/`PolicyMappings`/`inhibitAnyPolicy`, and critical CA extensions.
- **Revocation**: RFC 6960 OCSP (`OnHold`, `ocsp-nocheck`, `Nonce`, German `CertHash`, `ArchiveCutoff`) and RFC 5280 CRL (indirect, delta, partitioned, `ExpiredCertsOnCRL`), freshness & `nextUpdate`, and CA/TSA certificate revocation.
- **Trusted Lists & Qualification**: ETSI TS 119 612 EU eIDAS TSL & LOTL XML parsing and enveloped XMLDSig verification (`PointersToOtherTSL`, `ServiceHistory`, `ServiceInformationExtensions`, `TLFreshness`, TSL-signer revocation), eIDAS Art. 14 MRA equivalence, and ETSI TS 119 172-4 `CertificateQualification`, `SignatureQualification`, and `TimestampQualification` (`QTSA`/`TSA`).
- **Validation Policy & Engine**: ETSI EN 319 102-1 building blocks (`TOTAL_PASSED` / `TOTAL_FAILED` / `INDETERMINATE` + sub-indications), POE / `BestSignatureTime` with timestamp & ERS POE chaining, ETSI TS 119 312 `CryptoValidationPolicy`, and full EU DSS `constraint.xml` parsing and enforcement (`parse_validation_policy_xml`).
- **Standalone Validators & Reports**: standalone `validate_certificate_etsi`, `validate_timestamp_etsi`, and `validate_evidence_record_etsi`; XSD-validated ETSI TS 119 102-2 V1.4.1 XML & JSON reports; and EU DSS `DiagnosticData`, `DetailedReport`, `SimpleReport`, and `SimpleCertificateReport` exports in both XML and JSON.

Part of the [Firmica](https://github.com/Juanbanpar/firmica) crate family. Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine).

## License

Licensed under **EUPL-1.2**.
