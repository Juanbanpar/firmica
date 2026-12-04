use super::geometry::Page;
use crate::{tr, Alert, AlertVariant, AppIcon, Button, ButtonSize, ButtonVariant, Icon};
use base64::{engine::general_purpose::STANDARD, Engine};
use dioxus::{document::Eval, prelude::*};
use serde::Serialize;

const ASSETS: Asset = asset!(
    "/assets/pdf-preview",
    AssetOptions::folder().with_hash_suffix(false)
);
const SCRIPT: &str = include_str!("../pdf_preview.js");
const CHUNK_BYTES: usize = 96 * 1024;

#[derive(Serialize)]
struct PreviewSetup {
    assets: String,
    length: usize,
    page: u32,
    canvas: &'static str,
    single_page: bool,
}

/// Start the offline WASM PDF preview bridge for `canvas` and return the live evaluator.
pub(super) fn start_preview_bridge(
    length: usize,
    page: u32,
    canvas: &'static str,
    single_page: bool,
) -> Option<Eval> {
    let eval = document::eval(SCRIPT);
    eval.send(PreviewSetup {
        assets: ASSETS.to_string(),
        length,
        page,
        canvas,
        single_page,
    })
    .ok()
    .map(|()| eval)
}

/// Stream `bytes` into an active preview bridge in base64 chunks.
pub(super) fn stream_pdf_chunks(eval: &Eval, bytes: &[u8]) -> bool {
    for chunk in bytes.chunks(CHUNK_BYTES) {
        if eval.send(STANDARD.encode(chunk)).is_err() {
            return false;
        }
    }
    true
}

/// Display the frozen PDF appearance stream before consent, with multi-page navigation and retry.
#[component]
pub fn ReviewAppearance(
    bytes: std::sync::Arc<[u8]>,
    pages: Vec<u32>,
    es: bool,
    on_ready: EventHandler<bool>,
) -> Element {
    let mut attempt = use_signal(|| 0_u32);
    let mut state = use_signal(|| None::<bool>);
    let mut page_index = use_signal(|| 0_usize);
    let mut bridge = use_signal(|| None::<Eval>);
    let pages_list = if pages.is_empty() { vec![1] } else { pages };
    let total_pages = pages_list.len();
    let current_index = page_index().min(total_pages.saturating_sub(1));
    let current_page = pages_list[current_index];
    let multi = total_pages > 1;
    let first_page = pages_list[0];
    let prev_target = current_index
        .checked_sub(1)
        .and_then(|i| pages_list.get(i).copied().map(|p| (i, p)));
    let next_target = pages_list
        .get(current_index + 1)
        .copied()
        .map(|p| (current_index + 1, p));

    let switch_page = EventHandler::new(move |(next_index, target_page): (usize, u32)| {
        page_index.set(next_index);
        if let Some(eval) = bridge.peek().as_ref() {
            if eval.send(target_page).is_err() {
                state.set(Some(false));
                on_ready.call(false);
            }
        }
    });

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
                if multi && state() == Some(true) {
                    div { class: "pdf-pagination",
                        Button {
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Icon,
                            disabled: prev_target.is_none(),
                            onclick: move |_| {
                                if let Some(target) = prev_target {
                                    switch_page.call(target);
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
                                if let Some(target) = next_target {
                                    switch_page.call(target);
                                }
                            },
                            aria_label: tr(es, "Siguiente página firmada", "Next signed page"),
                            AppIcon { icon: Icon::Next }
                        }
                    }
                }
            }
            div { class: "pdf-page", hidden: state() != Some(true),
                canvas {
                    id: "review-pdf-page",
                    key: "{attempt}",
                    aria_label: tr(es, "Página PDF con la firma visible", "PDF page with the visible signature"),
                    onmounted: move |_| {
                        let bytes = bytes.clone();
                        let Some(mut eval) = start_preview_bridge(
                            bytes.len(),
                            first_page,
                            "review-pdf-page",
                            !multi,
                        ) else {
                            state.set(Some(false));
                            on_ready.call(false);
                            return;
                        };
                        bridge.set(Some(eval));
                        spawn(async move {
                            if !stream_pdf_chunks(&eval, &bytes) {
                                state.set(Some(false));
                                on_ready.call(false);
                                return;
                            }
                            let mut notified = false;
                            while eval.recv::<Page>().await.is_ok() {
                                if !notified {
                                    notified = true;
                                    state.set(Some(true));
                                    on_ready.call(true);
                                    if !multi {
                                        let _ = eval.send(true);
                                        return;
                                    }
                                }
                            }
                            if !notified {
                                state.set(Some(false));
                                on_ready.call(false);
                            }
                        });
                    }
                }
            }
            if state().is_none() {
                Alert { variant: AlertVariant::Info, {tr(es, "Preparando vista previa…", "Preparing preview…")} }
            } else if state() == Some(false) {
                Alert { variant: AlertVariant::Destructive,
                    {tr(es, "No se pudo mostrar la vista previa. Reintenta o vuelve atrás.", "Could not display the preview. Retry or go back.")}
                }
                Button { onclick: move |_| { state.set(None); page_index.set(0); attempt += 1; },
                    {tr(es, "Reintentar", "Retry")}
                }
            }
        }
    }
}
