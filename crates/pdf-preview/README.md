# `firmica-pdf-preview`

100% pure-Rust offline PDF page renderer, normalized signature-placement geometry helper, and accessible text extractor backed by `hayro`.

- **Zero JavaScript / zero native PDFium**: compiles cleanly across Linux, Windows, macOS, Android, iOS, and `wasm32-unknown-unknown`.
- **Bounded LRU page cache**: `Preview::open` / `Preview::open_owned` / `Preview::open_with_password` render pages to PNG with PDF-to-normalized `[0, 1]` affine transforms (`RenderedPage::transform`) and reading-order accessible text spans (`ExtractedText`).
- **Placement geometry (`placement`)**: bidirectional normalized `[0, 1]` ↔ PDF user-space rectangle projection (`normalized_to_pdf_rectangle`, `pdf_rectangle_to_normalized`) and page-range parsing (`parse_page_spec`).

## License

Licensed under **EUPL-1.2**. See the repository [LICENSE](https://github.com/Juanbanpar/firmica/blob/main/LICENSE).
