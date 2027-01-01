# `firmica-pades`

Pure-Rust incremental PAdES (`-B`/`-EPES`/`-T`/`-LT`/`-LTA` + strictly opt-in legacy `adbe.pkcs7.detached`) PDF signing and offline verification:

- Multi-page visible marks with embedded Unicode TrueType/CIDFont0 subsetting, arbitrary `0–359°` rotation (compensating for PDF `/Rotate`), opacity, borders, alignment, rubric images, and AutoFirma-style text templates.
- Pre-existing AcroForm signature field creation and signing, `/DocMDP` certification and `/FieldMDP` locks, two-step external signing, password-aware encrypted PDFs (owner-password and user-password), `/Type /DocTimeStamp` (`ETSI.RFC3161`), `/DSS` + `/VRI` LTV embedding, and multi-DocTimeStamp LTA renewals.
- Offline revision verification with structural incremental-update Shadow-Attack classification and optional pixel-level `visual-diff` analysis (`hayro`).

Part of the [Firmica](https://github.com/Juanbanpar/firmica) crate family. Most applications should depend on [`firmica-engine`](https://crates.io/crates/firmica-engine).

## License

Licensed under **EUPL-1.2**.
