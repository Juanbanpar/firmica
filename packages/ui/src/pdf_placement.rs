use crate::signature_drawing::{DrawingImage, DrawingPad};
use crate::{tr, AppIcon, Button, CheckField, Icon, SelectedDocument};
use base64::{engine::general_purpose::STANDARD, Engine};
use dioxus::{document::Eval, prelude::*};
use firmica_signing::format::{Appearance, CertificateCaption};
use serde::{Deserialize, Serialize};

const ASSETS: Asset = asset!(
    "/assets/pdf-preview",
    AssetOptions::folder().with_hash_suffix(false)
);
const SCRIPT: &str = include_str!("pdf_preview.js");
const CHUNK_BYTES: usize = 96 * 1024;

#[derive(Clone, Copy, PartialEq)]
struct BoxPosition {
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

impl Default for BoxPosition {
    fn default() -> Self {
        Self {
            x: 0.58,
            y: 0.83,
            width: 0.36,
            height: 0.11,
        }
    }
}

impl BoxPosition {
    fn fitted(mut self) -> Self {
        self.width = self.width.clamp(0.04, 1.0);
        self.height = self.height.clamp(0.04, 1.0);
        self.x = self.x.clamp(0.0, 1.0 - self.width);
        self.y = self.y.clamp(0.0, 1.0 - self.height);
        self
    }
}

#[derive(Clone, Copy, Deserialize)]
struct Page {
    page: u32,
    pages: u32,
    transform: [f64; 6],
}

impl Page {
    fn rectangle(self, position: BoxPosition) -> Option<[f32; 4]> {
        let [a, b, c, d, x, y] = self.transform;
        let determinant = a * d - b * c;
        if !determinant.is_finite() || determinant == 0.0 {
            return None;
        }
        let mut rectangle = [
            f32::INFINITY,
            f32::INFINITY,
            f32::NEG_INFINITY,
            f32::NEG_INFINITY,
        ];
        for u in [position.x, position.x + position.width] {
            for v in [position.y, position.y + position.height] {
                let px = ((d * (u - x) - c * (v - y)) / determinant) as f32;
                let py = ((a * (v - y) - b * (u - x)) / determinant) as f32;
                if !px.is_finite() || !py.is_finite() {
                    return None;
                }
                rectangle[0] = rectangle[0].min(px);
                rectangle[1] = rectangle[1].min(py);
                rectangle[2] = rectangle[2].max(px);
                rectangle[3] = rectangle[3].max(py);
            }
        }
        (rectangle[0] < rectangle[2] && rectangle[1] < rectangle[3]).then_some(rectangle)
    }

    fn position(self, [left, bottom, right, top]: [f32; 4]) -> BoxPosition {
        let [a, b, c, d, x, y] = self.transform;
        let (left, bottom, right, top) = (
            f64::from(left),
            f64::from(bottom),
            f64::from(right),
            f64::from(top),
        );
        let points = [(left, bottom), (left, top), (right, bottom), (right, top)];
        let horizontal = points.map(|(u, v)| a * u + c * v + x);
        let vertical = points.map(|(u, v)| b * u + d * v + y);
        let x = horizontal.into_iter().fold(f64::INFINITY, f64::min);
        let y = vertical.into_iter().fold(f64::INFINITY, f64::min);
        BoxPosition {
            x,
            y,
            width: horizontal.into_iter().fold(f64::NEG_INFINITY, f64::max) - x,
            height: vertical.into_iter().fold(f64::NEG_INFINITY, f64::max) - y,
        }
        .fitted()
    }
}

#[derive(Serialize)]
struct PreviewSetup {
    assets: String,
    length: usize,
    page: u32,
    canvas: &'static str,
    single_page: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Drag {
    Move,
    Resize,
}

#[component]
pub(super) fn PdfPlacement(
    document: SelectedDocument,
    initial: Option<Appearance>,
    es: bool,
    on_change: EventHandler<Option<Appearance>>,
) -> Element {
    let mut revision = use_signal(|| 0_u64);
    rsx! {
        PlacementEditor { key: "{revision}", document, initial, es, on_change,
            on_retry: move |_| revision += 1,
        }
    }
}

#[component]
fn PlacementEditor(
    document: SelectedDocument,
    initial: Option<Appearance>,
    es: bool,
    on_change: EventHandler<Option<Appearance>>,
    on_retry: EventHandler<MouseEvent>,
) -> Element {
    let mut bridge = use_signal(|| None::<Eval>);
    let mut failed = use_signal(|| false);
    let mut loading = use_signal(|| true);
    let mut page = use_signal(|| None::<Page>);
    let mut text = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.text.clone())
            .unwrap_or_default()
    });
    let mut caption_mode = use_signal(|| {
        initial.as_ref().map_or("certificate", |entry| {
            if entry.caption.is_some() {
                "certificate"
            } else if entry.text.is_empty() {
                "none"
            } else {
                "custom"
            }
        })
    });
    let mut date = use_signal(|| {
        initial
            .as_ref()
            .and_then(|entry| entry.caption)
            .is_some_and(|entry| entry.device_date)
    });
    let drawing = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.drawing.clone())
            .unwrap_or_default()
    });
    let mut draw = use_signal(|| !drawing.peek().is_empty());
    let mut position = use_signal(BoxPosition::default);
    let mut dragging = use_signal(|| None::<Drag>);
    let mut last_touch = use_signal(|| None::<(f64, f64)>);
    let mut canvas_size = use_signal(|| (0.0, 0.0));
    let initial_page = initial.as_ref().map_or(1, |appearance| appearance.page);
    let render_doc = document.clone();
    let mounted = move |_| {
        on_change.call(None);
        let mut evaluator = document::eval(SCRIPT);
        let started = evaluator.send(PreviewSetup {
            assets: ASSETS.to_string(),
            length: render_doc.bytes().len(),
            page: initial_page,
            canvas: "sign-pdf-page",
            single_page: false,
        });
        if started.is_err() {
            failed.set(true);
            loading.set(false);
            return;
        }
        bridge.set(Some(evaluator));
        let render_doc = render_doc.clone();
        let initial = initial.clone();
        spawn(async move {
            for chunk in render_doc.bytes().chunks(CHUNK_BYTES) {
                if evaluator.send(STANDARD.encode(chunk)).is_err() {
                    break;
                }
            }
            let mut initial = initial;
            while let Ok(rendered) = evaluator.recv::<Page>().await {
                let placement = initial
                    .take()
                    .filter(|value| value.page == rendered.page)
                    .map_or_else(BoxPosition::default, |value| {
                        rendered.position(value.rectangle)
                    });
                position.set(placement);
                loading.set(false);
                page.set(Some(rendered));
            }
            failed.set(true);
            loading.set(false);
            on_change.call(None);
        });
    };
    // Update the draft appearance whenever the page, box, or label changes.
    use_effect(move || {
        let mode = caption_mode();
        let label = if mode == "custom" {
            text()
        } else {
            String::new()
        };
        let caption = (mode == "certificate").then(|| CertificateCaption {
            spanish: es,
            device_date: date(),
        });
        let drawing = if draw() { drawing() } else { Vec::new() };
        let placement = position();
        let value = page()
            .filter(|_| {
                !loading()
                    && !failed()
                    && (caption.is_some() || !label.trim().is_empty() || !drawing.is_empty())
                    && firmica_pades::supports_appearance_text(&label)
            })
            .and_then(|current| {
                current.rectangle(placement).map(|rectangle| Appearance {
                    page: current.page,
                    rectangle,
                    text: label,
                    caption,
                    drawing,
                })
            });
        on_change.call(value);
    });
    let mut change_page = move |delta: i32| {
        let Some(current) = page.peek().as_ref().copied() else {
            return;
        };
        let next = current.page.saturating_add_signed(delta);
        if (1..=current.pages).contains(&next) {
            on_change.call(None);
            loading.set(true);
            if bridge
                .peek()
                .as_ref()
                .is_none_or(|bridge| bridge.send(next).is_err())
            {
                failed.set(true);
                loading.set(false);
            }
        }
    };
    let p = position();
    let mut adjust = move |index: usize, event: FormEvent| {
        if let Ok(value) = event.value().parse::<f64>() {
            if !value.is_finite() {
                return;
            }
            let mut next = position();
            let field = match index {
                0 => &mut next.x,
                1 => &mut next.y,
                2 => &mut next.width,
                _ => &mut next.height,
            };
            *field = value / 100.0;
            position.set(next.fitted());
        }
    };
    rsx! {
        div { class: "pdf-placement",
            div { class: "pdf-page", hidden: page().is_none() || failed(),
                onpointermove: move |event| {
                    let Some(mode) = dragging() else { return; };
                    let at = event.client_coordinates();
                    let Some((x, y)) = last_touch.replace(Some((at.x, at.y))) else { return; };
                    let (width, height) = canvas_size();
                    if width <= 0.0 || height <= 0.0 { return; }
                    let (dx, dy) = ((at.x - x) / width, (at.y - y) / height);
                    let mut next = position();
                    match mode {
                        Drag::Move => { next.x += dx; next.y += dy; }
                        Drag::Resize => { next.width += dx; next.height += dy; }
                    }
                    position.set(next.fitted());
                },
                onpointerup: move |_| dragging.set(None),
                onpointercancel: move |_| dragging.set(None),
                onpointerleave: move |_| dragging.set(None),
                canvas { id: "sign-pdf-page", onmounted: mounted,
                    onresize: move |event| {
                        if let Ok(size) = event.get_content_box_size() {
                            canvas_size.set((size.width, size.height));
                        }
                    },
                    aria_label: tr(es, "Vista previa de la página PDF", "PDF page preview"),
                }
                if !loading() && page().is_some() && !failed() {
                    div { class: "pdf-signature-box",
                        style: "left:{p.x * 100.0}%; top:{p.y * 100.0}%; width:{p.width * 100.0}%; height:{p.height * 100.0}%;",
                        onpointerdown: move |event| {
                            let at = event.client_coordinates();
                            last_touch.set(Some((at.x, at.y)));
                            dragging.set(Some(Drag::Move));
                        },
                        if draw() && !drawing.read().is_empty() { DrawingImage { drawing: drawing() } }
                        if caption_mode() == "certificate" { span { {tr(es, "Datos del certificado", "Certificate details")} } }
                        if caption_mode() == "custom" { span { "{text}" } }
                        span { class: "pdf-resize-handle", aria_hidden: "true",
                            onpointerdown: move |event| {
                                event.stop_propagation();
                                let at = event.client_coordinates();
                                last_touch.set(Some((at.x, at.y)));
                                dragging.set(Some(Drag::Resize));
                            },
                        }
                    }
                }
            }
            if failed() {
                p { role: "alert", {tr(es, "No se pudo mostrar el PDF. Reintenta o desactiva la firma visible.", "Could not preview the PDF. Retry or turn off the visible signature.")} }
                Button { onclick: on_retry, {tr(es, "Reintentar", "Retry")} }
            } else if loading() {
                p { role: "status", {tr(es, "Cargando vista previa…", "Loading preview…")} }
            } else if let Some(current) = page() {
                div { class: "pdf-controls",
                div { class: "pdf-pagination",
                    Button { disabled: current.page == 1, onclick: move |_| change_page(-1),
                        aria_label: tr(es, "Página anterior", "Previous page"),
                        AppIcon { icon: Icon::Back }
                    }
                    p { role: "status", "{current.page} / {current.pages}" }
                    Button { disabled: current.page == current.pages, onclick: move |_| change_page(1),
                        aria_label: tr(es, "Página siguiente", "Next page"),
                        AppIcon { icon: Icon::Next }
                    }
                }
                label { class: "field-label", {tr(es, "Texto de la marca", "Mark text")}
                    select { class: "dx-input", value: caption_mode(), onchange: move |event| {
                            caption_mode.set(match event.value().as_str() { "none" => "none", "custom" => "custom", _ => "certificate" });
                        },
                        option { value: "certificate", {tr(es, "Datos del certificado", "Certificate details")} }
                        option { value: "custom", {tr(es, "Texto personalizado", "Custom text")} }
                        option { value: "none", {tr(es, "Sin texto", "No text")} }
                    }
                }
                if caption_mode() == "certificate" {
                    CheckField { checked: date(), on_change: move |checked| date.set(checked),
                        {tr(es, "Incluir fecha del dispositivo", "Include device date")}
                    }
                } else if caption_mode() == "custom" {
                    label { class: "field-label", {tr(es, "Texto personalizado", "Custom text")}
                        textarea { class: "dx-input", rows: "3", maxlength: "800",
                            value: "{text}", oninput: move |event| text.set(event.value())
                        }
                    }
                    if !firmica_pades::supports_appearance_text(&text()) {
                        p { role: "alert", {tr(es, "Usa hasta ocho líneas y caracteres latinos occidentales.", "Use up to eight lines and Western European characters.")} }
                    }
                }
                CheckField { checked: draw(), on_change: move |checked| draw.set(checked),
                    {tr(es, "Añadir un dibujo", "Add a drawing")}
                }
                details { class: "signing-options",
                    summary { {tr(es, "Ajustar posición y tamaño", "Adjust position and size")} }
                    div { class: "field-grid",
                        for (index, (label, value)) in [
                            (tr(es, "Desde la izquierda (%)", "From left (%)"), p.x),
                            (tr(es, "Desde arriba (%)", "From top (%)"), p.y),
                            (tr(es, "Ancho (%)", "Width (%)"), p.width),
                            (tr(es, "Alto (%)", "Height (%)"), p.height),
                        ].into_iter().enumerate() {
                            label { class: "field-label", "{label}"
                                input { class: "dx-input", r#type: "number", min: "0", max: "100", step: "any",
                                    value: format!("{:.2}", value * 100.0),
                                    onchange: move |event: FormEvent| adjust(index, event),
                                }
                            }
                        }
                    }
                }
                }
                if draw() { DrawingPad { es, drawing } }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_coordinates_respect_crop_offset_and_top_left_origin() {
        let page = Page {
            page: 1,
            pages: 1,
            transform: [0.01, 0.0, 0.0, -0.005, -0.2, 1.15],
        };
        let rectangle = page
            .rectangle(BoxPosition {
                x: 0.5,
                y: 0.25,
                width: 0.25,
                height: 0.25,
            })
            .unwrap();
        assert_eq!(rectangle, [70.0, 130.0, 95.0, 180.0]);
    }

    #[test]
    fn rotated_and_cropped_page_round_trips() {
        let page = Page {
            page: 1,
            pages: 1,
            transform: [0.0, 0.01, 0.005, 0.0, -0.15, -0.2],
        };
        let rectangle = [40.0, 60.0, 80.0, 120.0];
        let result = page.rectangle(page.position(rectangle)).unwrap();
        for (actual, expected) in result.into_iter().zip(rectangle) {
            assert!((actual - expected).abs() < 0.001);
        }
    }
}

/// Display the actual PDF appearance stream before consent, with retry on renderer failure.
#[component]
pub fn ReviewAppearance(
    bytes: std::sync::Arc<[u8]>,
    page: u32,
    es: bool,
    on_ready: EventHandler<bool>,
) -> Element {
    let mut attempt = use_signal(|| 0_u32);
    let mut state = use_signal(|| None::<bool>);
    rsx! {
        figure { class: "review-pdf",
            figcaption { {tr(es, "Firma visible en la página", "Visible signature on page")} " {page}" }
            div { class: "pdf-page", hidden: state() != Some(true),
                canvas { id: "review-pdf-page", key: "{attempt}", aria_label: tr(es, "Página PDF con la firma visible", "PDF page with the visible signature"),
                    onmounted: move |_| {
                        let bytes = bytes.clone();
                        let mut eval = document::eval(SCRIPT);
                        spawn(async move {
                            let outcome = async {
                                eval.send(PreviewSetup {
                                    assets: ASSETS.to_string(), length: bytes.len(), page,
                                    canvas: "review-pdf-page", single_page: true,
                                })?;
                                for chunk in bytes.chunks(CHUNK_BYTES) {
                                    eval.send(STANDARD.encode(chunk))?;
                                }
                                eval.recv::<Page>().await?;
                                eval.send(true)
                            }.await;
                            let ready = outcome.is_ok();
                            state.set(Some(ready));
                            on_ready.call(ready);
                        });
                    }
                }
            }
            if state().is_none() {
                p { role: "status", {tr(es, "Preparando la vista previa…", "Preparing preview…")} }
            } else if state() == Some(false) {
                p { role: "alert", {tr(es, "No se pudo mostrar la marca. Reintenta o vuelve a las opciones de firma.", "Could not display the mark. Retry or return to signature options.")} }
                Button { onclick: move |_| { state.set(None); attempt += 1; }, {tr(es, "Reintentar", "Retry")} }
            }
        }
    }
}
