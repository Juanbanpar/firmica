use crate::{tr, Button, ButtonVariant};
use dioxus::prelude::*;
use firmica_pades::MAX_DRAWING_POINTS;

type Strokes = Vec<Vec<[u16; 2]>>;
const STORAGE_KEY: &str = "org.firmica.signature-drawing";

#[component]
pub(super) fn DrawingPad(es: bool, mut drawing: Signal<Strokes>) -> Element {
    let mut size = use_signal(|| (0.0, 0.0));
    let mut active = use_signal(|| None::<i32>);
    let mut feedback = use_signal(|| None::<bool>);
    let count = drawing.read().iter().map(Vec::len).sum::<usize>();
    let mut append = move |event: PointerEvent, fresh: bool| {
        let (width, height) = size();
        if width <= 0.0 || height <= 0.0 {
            return;
        }
        let point = event.element_coordinates();
        let normalize = |value: f64| (value.clamp(0.0, 1.0) * 1000.0).round() as u16;
        let point = [normalize(point.x / width), normalize(point.y / height)];
        let mut strokes = drawing.write();
        if strokes.iter().map(Vec::len).sum::<usize>() >= MAX_DRAWING_POINTS {
            return;
        }
        if fresh {
            strokes.push(vec![point]);
        } else if let Some(stroke) = strokes.last_mut() {
            if stroke.last() != Some(&point) {
                stroke.push(point);
            }
        }
    };
    rsx! {
        section { class: "drawing-editor",
            div { class: "drawing-pad", role: "img", aria_label: tr(es, "Área de dibujo de la firma", "Signature drawing area"),
                onresize: move |event| {
                    if let Ok(bounds) = event.get_content_box_size() { size.set((bounds.width, bounds.height)); }
                },
                onpointerdown: move |event| {
                    if active().is_none() && event.is_primary() && event.trigger_button() == Some(dioxus::html::input_data::MouseButton::Primary) {
                        active.set(Some(event.pointer_id()));
                        append(event, true);
                    }
                },
                onpointermove: move |event| {
                    if active() == Some(event.pointer_id()) { append(event, false); }
                },
                onpointerup: move |_| active.set(None),
                onpointercancel: move |_| active.set(None),
                onpointerleave: move |_| active.set(None),
                DrawingImage { drawing: drawing() }
            }
            div { class: "actions",
                Button { disabled: count == 0, onclick: move |_| { drawing.write().pop(); }, {tr(es, "Deshacer", "Undo")} }
                Button { disabled: count == 0, onclick: move |_| drawing.write().clear(), {tr(es, "Borrar dibujo", "Clear drawing")} }
                Button { onclick: move |_| async move {
                        let mut eval = document::eval(&format!(
                            "dioxus.send({{ strokes: JSON.parse(localStorage.getItem('{STORAGE_KEY}') || 'null') }}); await dioxus.recv();"
                        ));
                        #[derive(serde::Deserialize)]
                        struct SavedDrawing { strokes: Option<Strokes> }
                        let stored = eval.recv::<SavedDrawing>().await;
                        let _ = eval.send(true);
                        match stored.ok().and_then(|saved| saved.strokes).filter(valid) {
                            Some(strokes) => { drawing.set(strokes); feedback.set(None); }
                            None => feedback.set(Some(false)),
                        }
                    },
                    {tr(es, "Usar dibujo guardado", "Use saved drawing")}
                }
                Button { variant: ButtonVariant::Ghost, disabled: count == 0, onclick: move |_| {
                        let snapshot = drawing();
                        async move {
                            let eval = document::eval(&format!("localStorage.setItem('{STORAGE_KEY}', JSON.stringify(await dioxus.recv())); return true;"));
                            let sent = eval.send(snapshot);
                            feedback.set(Some(sent.is_ok() && eval.join::<bool>().await.unwrap_or_default()));
                        }
                    },
                    {tr(es, "Guardar dibujo en este dispositivo", "Save drawing on this device")}
                }
            }
            if let Some(saved) = feedback() {
                p { role: "status",
                    if saved { {tr(es, "Dibujo guardado.", "Drawing saved.")} }
                    else { {tr(es, "No se pudo acceder al dibujo guardado.", "Could not access a saved drawing.")} }
                }
            }
            if count >= MAX_DRAWING_POINTS {
                p { role: "status", {tr(es, "Límite de dibujo alcanzado. Deshaz un trazo para continuar.", "Drawing limit reached. Undo a stroke to continue.")} }
            }
        }
    }
}

fn valid(drawing: &Strokes) -> bool {
    !drawing.is_empty()
        && drawing.iter().map(Vec::len).sum::<usize>() <= MAX_DRAWING_POINTS
        && drawing
            .iter()
            .all(|stroke| !stroke.is_empty() && stroke.iter().flatten().all(|point| *point <= 1000))
}

#[component]
pub(super) fn DrawingImage(drawing: Strokes) -> Element {
    rsx! {
        svg { view_box: "0 0 1000 400", fill: "none", stroke: "currentColor", stroke_width: "5", stroke_linecap: "round", stroke_linejoin: "round", "aria-hidden": "true",
            for stroke in &drawing {
                if let [[x,y]] = stroke.as_slice() {
                    circle { cx: "{x}", cy: "{f64::from(*y) * 0.4}", r: "2.5", fill: "currentColor", stroke: "none" }
                } else {
                    polyline { points: stroke.iter().map(|[x, y]| format!("{x},{}", f64::from(*y) * 0.4)).collect::<Vec<_>>().join(" ") }
                }
            }
        }
    }
}

/// Remove an optionally saved drawing from this installation's settings.
#[component]
pub fn SavedDrawingSettings() -> Element {
    let es = crate::use_spanish();
    let mut removed = use_signal(|| None::<bool>);
    rsx! {
        crate::Card { class: "settings-group",
            div { class: "settings-row",
                h2 { {tr(es, "Dibujo de firma", "Signature drawing")} }
                Button { variant: ButtonVariant::Ghost,
                    onclick: move |_| async move {
                        let eval = document::eval(&format!("localStorage.removeItem('{STORAGE_KEY}'); return true;"));
                        removed.set(Some(eval.join::<bool>().await.unwrap_or_default()));
                    },
                    {tr(es, "Eliminar dibujo guardado", "Delete saved drawing")}
                }
                if let Some(success) = removed() {
                    p { role: "status",
                        if success { {tr(es, "Dibujo eliminado.", "Saved drawing removed.")} }
                        else { {tr(es, "No se pudo eliminar el dibujo.", "Could not remove the saved drawing.")} }
                    }
                }
            }
        }
    }
}
