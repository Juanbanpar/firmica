# firmica-ccid

Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]`, WASM-ready USB CCID Rev 1.1
smart card bulk-message framer and response parser.

## Features

- Encodes `PC_to_RDR_IccPowerOn` (`0x62`), `PC_to_RDR_IccPowerOff` (`0x63`),
  `PC_to_RDR_GetSlotStatus` (`0x65`), and `PC_to_RDR_XfrBlock` (`0x6F`).
- Supports reader exchange-level decoding (`dwFeatures` Character, TPDU, Short APDU,
  Short + Extended APDU) and CCID Rev 1.1 §6.1.4 extended APDU chaining (`wLevelParameter`
  `0x0001` / `0x0003` / `0x0002`).
- Decodes `RDR_to_PC_DataBlock` (`0x80`) and `RDR_to_PC_SlotStatus` (`0x81`) with strict
  sequence-number matching, length bounds, ICC/command status validation, and bounded
  Waiting Time Extension (WTX) loop handling.
- Transport-agnostic: pair with `rusb`, `nusb`, WebUSB, or virtual test transports.

## License

EUPL-1.2
