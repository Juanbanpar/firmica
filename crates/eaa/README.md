# `firmica-eaa`

Pure-Rust, sans-IO **eIDAS 2.0 Electronic Attestation of Attributes (EAA / QEAA / PuB-EAA)** and **Person Identification Data (PID)** cryptographic formats.

## Modules

- **`sd_jwt`**: RFC 9901 SD-JWT & `dc+sd-jwt` / `vc+sd-jwt` verification, recursive selective-disclosure reconstruction (`_sd` / `...`), Holder Key Binding JWT (`kb+jwt`), and opt-in issuance/presentation.
- **`mdoc`**: ISO/IEC 18013-5 CBOR mdoc / mDL `IssuerSigned` (`MobileSecurityObject` `COSE_Sign1` + Tag-24 `IssuerSignedItem` digest checks), `DeviceSigned` verification, and opt-in issuance.
- **`status_list`**: IETF Token Status List (`statuslist+jwt` and `application/statuslist+cwt`) zlib bitstring verification with a strict 16 MiB zip-bomb decompression cap and opt-in creation.

Pair with `firmica-validation::eaa` for EUTL/LoTE qualification (`QEAA`, `PUBEAA`, `PID`, `EAA`) and `firmica-net::status_list` for SSRF-hardened HTTPS retrieval.
