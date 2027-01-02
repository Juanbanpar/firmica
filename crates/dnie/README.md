# `firmica-dnie`

100% pure-Rust, transport-agnostic Spanish **DNIe 2.0 / 3.0 / 4.0**, **FNMT-RCM CERES 4.30+**, and **ISO/IEC 7816-4 / PKCS#15** smart-card protocol engine — with zero OpenSSL or OpenSC dependency.

- **Contactless NFC (BSI TR-03110 PACE)**: General Mapping over NIST P-256/P-384 and Brainpool P-256r1/P-384r1, AES-128/192/256 Secure Messaging, 6-digit CAN or ICAO 9303 MRZ password support, usable over Android `IsoDep`, iOS `CoreNFC`, or PC/SC contactless readers.
- **Contact Smart Cards (`cwa14890`, enabled by default)**: CEN CWA-14890 mutual authentication and 2-key 3DES-CBC / ISO 9797-1 Retail MAC Secure Messaging for contact DNIe 2.0/3.0/4.0 and FNMT CERES 4.30+ cards.
- **Optional PC/SC Transport (`features = ["pcsc"]`)**: Built-in `PcscTransport` and RAII `PcscTransaction` talking directly to `pcscd` (Linux/macOS) or WinSCard (Windows) without PKCS#11 / OpenSC middleware.
- **Optional USB CCID Transport (`features = ["ccid"]`)**: Built-in `CcidApduTransport` adapter bridging `firmica-ccid` directly into `firmica-dnie` (WASM/WebUSB/`nusb`/`rusb` ready).
- **`firmica-signing::SigningKey` Integration**: `DnieSigningKey<T: ApduTransport>` verifies every returned signature against the card's leaf X.509 certificate before returning output, and plugs directly into `firmica-engine` for PAdES, CAdES, XAdES, ASiC, JAdES, and CB-AdES.

## Cargo features

| Feature | Default | Description |
| --- | --- | --- |
| `cwa14890` | yes | CEN CWA-14890 contact DNIe & FNMT CERES 4.30+ Secure Messaging |
| `pcsc` | no | Built-in `PcscTransport` & `PcscTransaction` over system PC/SC (`pcscd` / WinSCard) |
| `ccid` | no | Built-in `CcidApduTransport` adapter over USB CCID Rev 1.1 (`firmica-ccid`) |

## Quick Start (PC/SC)

```toml
[dependencies]
firmica-dnie = { version = "0.1", features = ["pcsc"] }
```

See `crates/dnie/examples/dnie_pcsc_sign.rs` for a complete reader-discovery and signing walkthrough.

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
