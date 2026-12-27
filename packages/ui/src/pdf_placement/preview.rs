//! Pure-Rust offline PDF preview session, accessible text overlay, review viewer,
//! and general multi-page document viewer with interactive signature overlays.
//!
//! Renders pages with [`firmica_pdf_preview::Preview`] directly in Rust — on a
//! dedicated background thread with adjacent-page prefetching on native targets
//! (desktop/mobile) and directly inside the browser WASM module on web — with zero
//! JavaScript compilation or `wasm-bindgen` worker glue.

use super::external_viewer::{open_pdf_externally, supports_external_viewer};
use super::geometry::{transform_to_position, Page};
use crate::{tr, Alert, AlertVariant, AppIcon, Button, ButtonSize, ButtonVariant, Icon};
use base64::{engine::general_purpose::STANDARD, Engine};
use dioxus::prelude::*;
use firmica_pdf_preview::{
    ExtractedText, Preview, RenderedPage, DEFAULT_MAX_DIMENSION, MAX_ALLOWED_DIMENSION,
};
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);

/// Supported zoom levels (percentage) and their corresponding render pixel cap.
pub(super) const ZOOM_STEPS: &[(u16, u32)] = &[
    (100, DEFAULT_MAX_DIMENSION),
    (150, 1900),
    (200, MAX_ALLOWED_DIMENSION),
];

/// Visual tone for an interactive PDF page overlay (e.g. verified signature or field).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdfOverlayTone {
    /// Cryptographically valid signature.
    Valid,
    /// Signature with warnings or unverified trust.
    Warning,
    /// Invalid or tampered signature.
    Invalid,
    /// Unsigned empty AcroForm signature field.
    EmptyField,
    /// Existing signed field shown for reference while co-signing.
    ExistingSigned,
}

impl PdfOverlayTone {
    fn css_class(self) -> &'static str {
        match self {
            Self::Valid => "pdf-overlay-valid",
            Self::Warning => "pdf-overlay-warning",
            Self::Invalid => "pdf-overlay-invalid",
            Self::EmptyField => "pdf-overlay-empty-field",
            Self::ExistingSigned => "pdf-overlay-existing",
        }
    }
}

/// A PDF widget rectangle highlighted on top of a previewed PDF page.
#[derive(Clone, Debug, PartialEq)]
pub struct PdfOverlayBox {
    /// One-based page number hosting this overlay.
    pub page: u32,
    /// PDF user-space `/Rect` `[x0, y0, x1, y1]`.
    pub rectangle: [f32; 4],
    /// Concise accessible label shown on the badge and announced to screen readers.
    pub label: String,
    /// Visual tone indicating verification status or field state.
    pub tone: PdfOverlayTone,
    /// Caller-defined identifier (e.g. signature index) emitted on click.
    pub index: usize,
    /// Whether this overlay is currently selected.
    pub selected: bool,
}

/// Rendered PDF page ready for Dioxus `<img>` display plus accessible text overlay.
#[derive(Clone, PartialEq)]
pub(super) struct PreviewFrame {
    pub(super) meta: Page,
    pub(super) width: u32,
    pub(super) height: u32,
    pub(super) data_uri: Arc<String>,
    pub(super) text: Arc<ExtractedText>,
}

impl PreviewFrame {
    fn from_rendered(rendered: RenderedPage) -> Self {
        let mut uri = String::with_capacity(22 + rendered.png.len() * 4 / 3 + 4);
        uri.push_str("data:image/png;base64,");
        STANDARD.encode_string(&rendered.png, &mut uri);
        Self {
            meta: Page {
                page: rendered.page,
                pages: rendered.pages,
                transform: rendered.transform,
            },
            width: rendered.width,
            height: rendered.height,
            data_uri: Arc::new(uri),
            text: rendered.text,
        }
    }

    pub(super) fn aspect_ratio(&self) -> f64 {
        if self.height == 0 {
            0.707
        } else {
            f64::from(self.width) / f64::from(self.height)
        }
    }
}

/// Return the render pixel cap for a zoom index into [`ZOOM_STEPS`].
pub(super) fn zoom_dimension(zoom_index: usize) -> (u16, u32) {
    ZOOM_STEPS.get(zoom_index).copied().unwrap_or(ZOOM_STEPS[0])
}

/// Pure-Rust per-document preview session.
///
/// On native targets (desktop/mobile), rendering runs on a dedicated worker thread
/// that owns the parsed PDF and LRU cache, prefetching adjacent pages in the
/// background. Dropping the session cleanly stops the worker thread.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub(super) struct PreviewSession {
    id: u64,
    requests: async_channel::Sender<RenderRequest>,
}

#[cfg(not(target_arch = "wasm32"))]
impl PartialEq for PreviewSession {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

#[cfg(not(target_arch = "wasm32"))]
struct RenderRequest {
    page: u32,
    max_dimension: u32,
    reply: async_channel::Sender<Result<PreviewFrame, ()>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl PreviewSession {
    pub(super) fn start(bytes: Arc<[u8]>, password: Option<String>) -> Self {
        let (tx, rx) = async_channel::bounded::<RenderRequest>(8);
        std::thread::spawn(move || {
            let mut preview = match Preview::open_with_password(&bytes, password.as_deref()) {
                Ok(preview) => preview,
                Err(_) => {
                    while let Ok(req) = rx.recv_blocking() {
                        let _ = req.reply.send_blocking(Err(()));
                    }
                    return;
                }
            };
            while let Ok(req) = rx.recv_blocking() {
                let result = preview
                    .render_page(req.page, req.max_dimension)
                    .map(PreviewFrame::from_rendered)
                    .map_err(|_| ());
                let _ = req.reply.send_blocking(result);

                // Opportunistically prefetch adjacent pages while idle so page flips are instant.
                if rx.is_empty() {
                    let total = preview.pages();
                    for neighbor in [req.page.checked_add(1), req.page.checked_sub(1)]
                        .into_iter()
                        .flatten()
                    {
                        if !rx.is_empty() {
                            break;
                        }
                        if (1..=total).contains(&neighbor) {
                            let _ = preview.render_page(neighbor, req.max_dimension);
                        }
                    }
                }
            }
        });
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            requests: tx,
        }
    }

    pub(super) async fn render_page(
        &self,
        page: u32,
        max_dimension: u32,
    ) -> Result<PreviewFrame, ()> {
        let (reply_tx, reply_rx) = async_channel::bounded(1);
        self.requests
            .send(RenderRequest {
                page,
                max_dimension,
                reply: reply_tx,
            })
            .await
            .map_err(|_| ())?;
        reply_rx.recv().await.map_err(|_| ())?
    }
}

/// Pure-Rust per-document preview session on `wasm32` (runs directly inside the
/// app's WebAssembly module with the same LRU page cache and zero JS glue).
#[cfg(target_arch = "wasm32")]
#[derive(Clone)]
pub(super) struct PreviewSession {
    id: u64,
    preview: std::rc::Rc<std::cell::RefCell<Option<Preview>>>,
}

#[cfg(target_arch = "wasm32")]
impl PartialEq for PreviewSession {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id
    }
}

#[cfg(target_arch = "wasm32")]
impl PreviewSession {
    pub(super) fn start(bytes: Arc<[u8]>, password: Option<String>) -> Self {
        let opened = Preview::open_with_password(&bytes, password.as_deref()).ok();
        Self {
            id: NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed),
            preview: std::rc::Rc::new(std::cell::RefCell::new(opened)),
        }
    }

    pub(super) async fn render_page(
        &self,
        page: u32,
        max_dimension: u32,
    ) -> Result<PreviewFrame, ()> {
        let mut guard = self.preview.borrow_mut();
        let preview = guard.as_mut().ok_or(())?;
        preview
            .render_page(page, max_dimension)
            .map(PreviewFrame::from_rendered)
            .map_err(|_| ())
    }
}

/// Transparent positioned HTML text layer overlaid on top of a rendered PDF page
/// for screen readers, text selection, and `Ctrl+F` search.
#[component]
pub(super) fn PdfTextLayer(
    text: Arc<ExtractedText>,
    #[props(default)] interactive: bool,
) -> Element {
    if text.lines.is_empty() {
        return rsx! {};
    }
    rsx! {
        div {
            class: if interactive { "pdf-text-layer pdf-text-layer-selectable" } else { "pdf-text-layer" },
            for (idx, line) in text.lines.iter().enumerate() {
                span {
                    key: "tl-{idx}",
                    class: "pdf-text-line",
                    style: "left:{line.x * 100.0}%; top:{line.y * 100.0}%; width:{line.width * 100.0}%; height:{line.height * 100.0}%;",
                    "{line.text}"
                }
            }
        }
    }
}

/// Collapsible high-contrast accessible Reader View displaying the page's reading-order text.
#[component]
pub(super) fn PdfAccessibleTextPanel(
    text: Arc<ExtractedText>,
    page: u32,
    pages: u32,
    es: bool,
) -> Element {
    let content = text.plain_text.trim();
    rsx! {
        section {
            class: "pdf-accessible-text",
            role: "region",
            aria_label: format!(
                "{} {page} / {pages}",
                tr(es, "Texto accesible de la página", "Accessible text for page")
            ),
            if content.is_empty() {
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Esta página no contiene texto incrustado (puede ser una imagen escaneada).",
                        "This page contains no embedded text (it may be a scanned image).",
                    )}
                }
            } else {
                pre { class: "pdf-accessible-text-body", "{content}" }
            }
        }
    }
}

/// Reusable read-only PDF document viewer with multi-page navigation, zoom,
/// selectable accessible text overlay, Reader View, optional "Open in system viewer",
/// and optional clickable signature/field overlays.
#[component]
pub fn PdfDocumentViewer(
    bytes: Arc<[u8]>,
    document_name: String,
    es: bool,
    #[props(default)] password: Option<String>,
    #[props(default)] initial_page: Option<u32>,
    #[props(default)] overlays: Vec<PdfOverlayBox>,
    #[props(default)] on_select_overlay: Option<EventHandler<usize>>,
) -> Element {
    let start_page = initial_page.unwrap_or(1).max(1);
    let mut attempt = use_signal(|| 0_u32);
    let mut requested_page = use_signal(move || start_page);
    let mut page_jump_input = use_signal(move || start_page.to_string());
    let mut zoom_index = use_signal(|| 0_usize);
    let mut show_text = use_signal(|| false);
    let mut frame = use_signal(|| None::<PreviewFrame>);
    let mut failed = use_signal(|| false);
    let mut loading = use_signal(|| true);
    let mut request_seq = use_signal(|| 0_u64);
    let mut external_error = use_signal(|| false);

    let session = use_memo(use_reactive((&bytes, &password, &attempt), |(b, pw, _)| {
        PreviewSession::start(b, pw)
    }));

    use_effect(move || {
        let active_session = session();
        let target_page = requested_page();
        let (_, max_dim) = zoom_dimension(zoom_index());
        let seq = request_seq.peek().wrapping_add(1);
        request_seq.set(seq);
        loading.set(true);
        spawn(async move {
            match active_session.render_page(target_page, max_dim).await {
                Ok(rendered) => {
                    if *request_seq.peek() != seq {
                        return;
                    }
                    page_jump_input.set(rendered.meta.page.to_string());
                    frame.set(Some(rendered));
                    failed.set(false);
                    loading.set(false);
                }
                Err(()) => {
                    if *request_seq.peek() != seq {
                        return;
                    }
                    failed.set(true);
                    loading.set(false);
                }
            }
        });
    });

    let (zoom_pct, _) = zoom_dimension(zoom_index());
    let rendered = frame();
    let bytes_for_external = bytes.clone();
    let name_for_external = document_name.clone();

    let mut go_to_page = move |target: u32, total: u32| {
        let clamped = target.clamp(1, total.max(1));
        page_jump_input.set(clamped.to_string());
        requested_page.set(clamped);
    };

    rsx! {
        div { class: "pdf-viewer",
            if let Some(current) = rendered {
                if !failed() {
                    {
                        let page_num = current.meta.page;
                        let total_pages = current.meta.pages;
                        let transform = current.meta.transform;
                        let page_overlays: Vec<PdfOverlayBox> = overlays
                            .iter()
                            .filter(|o| o.page == page_num)
                            .cloned()
                            .collect();
                        let unique_overlay_pages: Vec<(u32, usize)> = {
                            let mut seen = Vec::new();
                            for o in &overlays {
                                if !seen.iter().any(|(p, _)| *p == o.page) {
                                    seen.push((o.page, o.index));
                                }
                            }
                            seen
                        };
                        rsx! {
                            div { class: "pdf-stage-toolbar",
                                div { class: "pdf-pagination",
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Icon,
                                        disabled: loading() || page_num <= 1,
                                        onclick: move |_| go_to_page(page_num.saturating_sub(1), total_pages),
                                        aria_label: tr(es, "Página anterior", "Previous page"),
                                        AppIcon { icon: Icon::Back }
                                    }
                                    span { class: "pdf-page-counter",
                                        {tr(es, "Página", "Page")}
                                        if total_pages > 1 {
                                            input {
                                                r#type: "number",
                                                class: "pdf-page-jump-input",
                                                min: "1",
                                                max: "{total_pages}",
                                                value: "{page_jump_input}",
                                                aria_label: tr(es, "Ir a la página", "Go to page"),
                                                oninput: move |ev| page_jump_input.set(ev.value()),
                                                onchange: move |_| {
                                                    if let Ok(target) = page_jump_input().trim().parse::<u32>() {
                                                        go_to_page(target, total_pages);
                                                    } else {
                                                        page_jump_input.set(page_num.to_string());
                                                    }
                                                },
                                            }
                                            " / {total_pages}"
                                        } else {
                                            " {page_num} / {total_pages}"
                                        }
                                    }
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Icon,
                                        disabled: loading() || page_num >= total_pages,
                                        onclick: move |_| go_to_page(page_num + 1, total_pages),
                                        aria_label: tr(es, "Página siguiente", "Next page"),
                                        AppIcon { icon: Icon::Next }
                                    }
                                    if total_pages > 2 && page_num < total_pages {
                                        Button {
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::Small,
                                            disabled: loading(),
                                            onclick: move |_| go_to_page(total_pages, total_pages),
                                            aria_label: tr(es, "Ir a la última página", "Go to last page"),
                                            {tr(es, "Última", "Last")}
                                        }
                                    }
                                }
                                div { class: "pdf-zoom-controls",
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Small,
                                        disabled: zoom_index() == 0,
                                        onclick: move |_| zoom_index.set(zoom_index().saturating_sub(1)),
                                        aria_label: tr(es, "Alejar vista previa", "Zoom out preview"),
                                        "−"
                                    }
                                    span { class: "pdf-zoom-label", "{zoom_pct}%" }
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Small,
                                        disabled: zoom_index() + 1 >= ZOOM_STEPS.len(),
                                        onclick: move |_| zoom_index.set((zoom_index() + 1).min(ZOOM_STEPS.len() - 1)),
                                        aria_label: tr(es, "Acercar vista previa", "Zoom in preview"),
                                        "+"
                                    }
                                    Button {
                                        variant: if show_text() { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                        size: ButtonSize::Small,
                                        onclick: move |_| show_text.set(!show_text()),
                                        aria_label: tr(es, "Alternar texto accesible de la página", "Toggle accessible page text"),
                                        AppIcon { icon: Icon::Type }
                                        {tr(es, "Texto", "Text")}
                                    }
                                    if supports_external_viewer() {
                                        Button {
                                            variant: ButtonVariant::Outline,
                                            size: ButtonSize::Small,
                                            onclick: move |_| {
                                                match open_pdf_externally(&bytes_for_external, &name_for_external) {
                                                    Ok(()) => external_error.set(false),
                                                    Err(_) => external_error.set(true),
                                                }
                                            },
                                            aria_label: tr(es, "Abrir PDF en el visor del sistema", "Open PDF in system viewer"),
                                            AppIcon { icon: Icon::Document }
                                            {tr(es, "Visor externo", "External viewer")}
                                        }
                                    }
                                }
                            }
                            if unique_overlay_pages.len() > 1 || (!unique_overlay_pages.is_empty() && unique_overlay_pages[0].0 != page_num) {
                                div { class: "chip-row",
                                    span { class: "field-sublabel",
                                        {tr(es, "Firmas visibles en:", "Visible signatures on:")}
                                    }
                                    for (ov_page, _) in unique_overlay_pages {
                                        Button {
                                            key: "ov-jump-{ov_page}",
                                            variant: if ov_page == page_num { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                            size: ButtonSize::Small,
                                            onclick: move |_| go_to_page(ov_page, total_pages),
                                            {tr(es, "Pág.", "P.")} " {ov_page}"
                                        }
                                    }
                                }
                            }
                            if external_error() {
                                Alert { variant: AlertVariant::Warning,
                                    {tr(es, "No se pudo abrir el visor externo de PDF del sistema.", "Could not open the system external PDF viewer.")}
                                }
                            }
                            div { class: "pdf-scroll-viewport",
                                div {
                                    class: "pdf-page",
                                    style: format!(
                                        "--pdf-aspect: {}; --pdf-zoom: {};",
                                        current.aspect_ratio(),
                                        f64::from(zoom_pct) / 100.0
                                    ),
                                    img {
                                        class: "pdf-page-image",
                                        src: "{current.data_uri}",
                                        alt: format!(
                                            "{} {} / {}",
                                            tr(es, "Página del documento PDF", "PDF document page"),
                                            page_num,
                                            total_pages
                                        ),
                                        draggable: "false",
                                    }
                                    PdfTextLayer { text: current.text.clone(), interactive: true }
                                    for overlay in page_overlays {
                                        {
                                            let pos = transform_to_position(transform, overlay.rectangle);
                                            let ov_idx = overlay.index;
                                            let class_name = format!(
                                                "pdf-field-overlay {}{}",
                                                overlay.tone.css_class(),
                                                if overlay.selected { " pdf-overlay-selected" } else { "" }
                                            );
                                            rsx! {
                                                button {
                                                    key: "pdf-ov-{page_num}-{ov_idx}",
                                                    r#type: "button",
                                                    class: "{class_name}",
                                                    style: "left:{pos.x * 100.0}%; top:{pos.y * 100.0}%; width:{pos.width * 100.0}%; height:{pos.height * 100.0}%;",
                                                    title: "{overlay.label}",
                                                    aria_label: "{overlay.label}",
                                                    onclick: move |_| {
                                                        if let Some(handler) = on_select_overlay {
                                                            handler.call(ov_idx);
                                                        }
                                                    },
                                                    span { class: "pdf-field-overlay-tag", "{overlay.label}" }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            if show_text() {
                                PdfAccessibleTextPanel {
                                    text: current.text.clone(),
                                    page: page_num,
                                    pages: total_pages,
                                    es,
                                }
                            }
                        }
                    }
                }
            }
            if failed() {
                Alert { variant: AlertVariant::Warning,
                    {tr(es, "No se pudo mostrar la vista previa del PDF (puede estar cifrado o dañado).", "Could not preview this PDF (it may be encrypted or damaged).")}
                }
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    onclick: move |_| {
                        failed.set(false);
                        frame.set(None);
                        attempt += 1;
                    },
                    {tr(es, "Reintentar", "Retry")}
                }
            } else if loading() && frame().is_none() {
                Alert { variant: AlertVariant::Info, {tr(es, "Cargando vista previa PDF…", "Loading PDF preview…")} }
            }
        }
    }
}

/// Display the frozen PDF appearance stream before consent, with multi-page navigation,
/// zoom controls, accessible text overlay, Reader View, and optional external viewer.
#[cfg(feature = "local-signing")]
#[component]
pub fn ReviewAppearance(
    bytes: Arc<[u8]>,
    pages: Vec<u32>,
    es: bool,
    on_ready: EventHandler<bool>,
    #[props(default)] password: Option<String>,
    #[props(default)] document_name: Option<String>,
) -> Element {
    let mut attempt = use_signal(|| 0_u32);
    let mut state = use_signal(|| None::<bool>);
    let mut frame = use_signal(|| None::<PreviewFrame>);
    let mut page_index = use_signal(|| 0_usize);
    let mut zoom_index = use_signal(|| 0_usize);
    let mut show_text = use_signal(|| false);
    let mut request_seq = use_signal(|| 0_u64);
    let mut external_error = use_signal(|| false);

    let pages_list = if pages.is_empty() { vec![1] } else { pages };
    let total_pages = pages_list.len();
    let current_index = page_index().min(total_pages.saturating_sub(1));
    let current_page = pages_list[current_index];
    let multi = total_pages > 1;
    let prev_target = current_index
        .checked_sub(1)
        .and_then(|i| pages_list.get(i).copied().map(|p| (i, p)));
    let next_target = pages_list
        .get(current_index + 1)
        .copied()
        .map(|p| (current_index + 1, p));

    let session = use_memo(use_reactive((&bytes, &password, &attempt), |(b, pw, _)| {
        PreviewSession::start(b, pw)
    }));

    use_effect(move || {
        let active_session = session();
        let target_page = pages_list
            .get(page_index().min(total_pages.saturating_sub(1)))
            .copied()
            .unwrap_or(1);
        let (_, max_dim) = zoom_dimension(zoom_index());
        let seq = request_seq.peek().wrapping_add(1);
        request_seq.set(seq);

        spawn(async move {
            match active_session.render_page(target_page, max_dim).await {
                Ok(rendered) => {
                    if *request_seq.peek() != seq {
                        return;
                    }
                    let was_ready = *state.peek() == Some(true);
                    frame.set(Some(rendered));
                    state.set(Some(true));
                    if !was_ready {
                        on_ready.call(true);
                    }
                }
                Err(()) => {
                    if *request_seq.peek() != seq {
                        return;
                    }
                    state.set(Some(false));
                    on_ready.call(false);
                }
            }
        });
    });

    let (zoom_pct, _) = zoom_dimension(zoom_index());
    let rendered = frame();
    let bytes_for_external = bytes.clone();
    let name_for_external = document_name.unwrap_or_else(|| "preview.pdf".to_owned());

    rsx! {
        figure { class: "review-pdf",
            div { class: "review-pdf-header",
                figcaption {
                    if multi {
                        {tr(es, "Vista previa de la firma · Página", "Signature preview · Page")} " {current_page} ({current_index + 1}/{total_pages})"
                    } else {
                        {tr(es, "Vista previa de la firma · Página", "Signature preview · Page")} " {current_page}"
                    }
                }
                if state() == Some(true) {
                    div { class: "pdf-pagination",
                        if multi {
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Icon,
                                disabled: prev_target.is_none(),
                                onclick: move |_| {
                                    if let Some((idx, _)) = prev_target {
                                        page_index.set(idx);
                                    }
                                },
                                aria_label: tr(es, "Página firmada anterior", "Previous signed page"),
                                AppIcon { icon: Icon::Back }
                            }
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Icon,
                                disabled: next_target.is_none(),
                                onclick: move |_| {
                                    if let Some((idx, _)) = next_target {
                                        page_index.set(idx);
                                    }
                                },
                                aria_label: tr(es, "Siguiente página firmada", "Next signed page"),
                                AppIcon { icon: Icon::Next }
                            }
                        }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            disabled: zoom_index() == 0,
                            onclick: move |_| zoom_index.set(zoom_index().saturating_sub(1)),
                            aria_label: tr(es, "Alejar vista previa", "Zoom out preview"),
                            "−"
                        }
                        span { class: "pdf-zoom-label", "{zoom_pct}%" }
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            disabled: zoom_index() + 1 >= ZOOM_STEPS.len(),
                            onclick: move |_| zoom_index.set((zoom_index() + 1).min(ZOOM_STEPS.len() - 1)),
                            aria_label: tr(es, "Acercar vista previa", "Zoom in preview"),
                            "+"
                        }
                        Button {
                            variant: if show_text() { ButtonVariant::Primary } else { ButtonVariant::Outline },
                            size: ButtonSize::Small,
                            onclick: move |_| show_text.set(!show_text()),
                            aria_label: tr(es, "Alternar texto accesible de la página", "Toggle accessible page text"),
                            AppIcon { icon: Icon::Type }
                            {tr(es, "Texto", "Text")}
                        }
                        if supports_external_viewer() {
                            Button {
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                onclick: move |_| {
                                    match open_pdf_externally(&bytes_for_external, &name_for_external) {
                                        Ok(()) => external_error.set(false),
                                        Err(_) => external_error.set(true),
                                    }
                                },
                                aria_label: tr(es, "Abrir PDF en el visor del sistema", "Open PDF in system viewer"),
                                AppIcon { icon: Icon::Document }
                                {tr(es, "Visor externo", "External viewer")}
                            }
                        }
                    }
                }
            }
            if external_error() {
                Alert { variant: AlertVariant::Warning,
                    {tr(es, "No se pudo abrir el visor externo de PDF del sistema.", "Could not open the system external PDF viewer.")}
                }
            }
            if let Some(current) = rendered {
                div { class: "pdf-scroll-viewport",
                    div {
                        class: "pdf-page",
                        style: format!(
                            "--pdf-aspect: {}; --pdf-zoom: {};",
                            current.aspect_ratio(),
                            f64::from(zoom_pct) / 100.0
                        ),
                        img {
                            id: "review-pdf-page",
                            class: "pdf-page-image",
                            src: "{current.data_uri}",
                            alt: format!(
                                "{} {} / {}",
                                tr(es, "Página PDF con la firma visible", "PDF page with visible signature"),
                                current.meta.page,
                                current.meta.pages
                            ),
                            draggable: "false",
                        }
                        PdfTextLayer { text: current.text.clone(), interactive: true }
                    }
                }
                if show_text() {
                    PdfAccessibleTextPanel {
                        text: current.text.clone(),
                        page: current.meta.page,
                        pages: current.meta.pages,
                        es,
                    }
                }
            } else if state().is_none() {
                Alert { variant: AlertVariant::Info, {tr(es, "Preparando vista previa…", "Preparing preview…")} }
            } else if state() == Some(false) {
                Alert { variant: AlertVariant::Destructive,
                    {tr(es, "No se pudo mostrar la vista previa. Reintenta o vuelve atrás.", "Could not display the preview. Retry or go back.")}
                }
                Button {
                    onclick: move |_| {
                        state.set(None);
                        frame.set(None);
                        page_index.set(0);
                        attempt += 1;
                    },
                    {tr(es, "Reintentar", "Retry")}
                }
            }
        }
    }
}
