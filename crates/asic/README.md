# `firmica-asic`

Pure-Rust ETSI EN 319 162-1 ASiC-S (`.asics`) and ASiC-E (`.asice`) container encoding and offline verification:

- CAdES and XAdES signature containers across B-B, B-T, B-LT, and B-LTA, including multi-file ASiC-E and `ASiCArchiveManifest` `Rootfile="true"` chaining.
- Standalone timestamp containers, standalone and embedded Evidence Record containers (with in-place renewal), co-signing & counter-signing (including mixed containers), per-entry LTV, and ZIP comment / `META-INF/` container fallback heuristics.

Part of the [Firmica](https://github.com/Juanbanpar/firmica) crate family. Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine).

## License

Licensed under **EUPL-1.2**.
