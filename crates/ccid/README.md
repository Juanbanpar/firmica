# firmica-ccid

Pure-Rust, zero-dependency, `#![forbid(unsafe_code)]`, WASM-ready USB CCID Rev 1.1
smart card bulk-message framer and response parser.

## Features

- Parses USB CCID class descriptors (`CcidClassDescriptor::parse`) and encodes
  `PC_to_RDR_IccPowerOn` (`0x62`), `PC_to_RDR_IccPowerOff` (`0x63`),
  `PC_to_RDR_GetSlotStatus` (`0x65`), `PC_to_RDR_GetParameters` (`0x6C`),
  `PC_to_RDR_SetParameters` (`0x61`), `PC_to_RDR_Abort` (`0x72`), and
  `PC_to_RDR_XfrBlock` (`0x6F`).
- Supports reader exchange-level decoding (`dwFeatures` Character, TPDU, Short APDU,
  Short + Extended APDU) and full bidirectional CCID Rev 1.1 §6.1.4 APDU chaining
  (`exchange_apdu_chained`, outbound `wLevelParameter` `0x0001`/`0x0003`/`0x0002` and
  inbound `bChainParameter` reassembly).
- Decodes `RDR_to_PC_DataBlock` (`0x80`), `RDR_to_PC_SlotStatus` (`0x81`), and
  `RDR_to_PC_Parameters` (`0x82`) with strict slot/sequence/type matching, payload
  bounds, ICC/command status validation, and bounded Waiting Time Extension (WTX) handling.
- Transport-agnostic: pair with `rusb`, `nusb`, WebUSB, or virtual test transports.

## License

EUPL-1.2
