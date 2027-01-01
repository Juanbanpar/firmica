# `firmica-pdf-preview`

100% pure-Rust offline PDF page renderer, normalized signature-placement geometry helper, and accessible text extractor backed by `hayro`.

- **Zero JavaScript / zero native PDFium**: compiles cleanly across Linux, Windows, macOS, Android, iOS, and `wasm32-unknown-unknown`.
- **Bounded LRU page & text caches**: `Preview::open` / `Preview::open_owned` / `Preview::open_with_password` render single or batched pages to PNG (`render_page`, `render_pages`) or zero-PNG raw RGBA8 (`render_page_rgba`, `render_pages_rgba`), and extract reading-order accessible text without rasterization (`extract_text`), alongside PDF-to-normalized `[0, 1]` affine transforms (`RenderedPage::transform`).
- **Placement geometry (`placement`)**: bidirectional normalized `[0, 1]` ↔ PDF user-space rectangle projection (`normalized_to_pdf_rectangle`, `pdf_rectangle_to_normalized`) and page-range parsing (`parse_page_spec`).

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
