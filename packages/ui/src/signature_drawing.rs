//! Multiple saved hand-drawn signatures and interactive drawing pad.

use crate::{
    tr, use_spanish, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize,
    ButtonVariant, Card, Icon, Input,
};
use dioxus::prelude::*;
use firmica_pades::MAX_DRAWING_POINTS;
use serde::{Deserialize, Serialize};

pub(crate) type Strokes = Vec<Vec<[u16; 2]>>;

const STORAGE_KEY: &str = "org.firmica.signature-drawings";
const DEFAULT_STORAGE_KEY: &str = "org.firmica.default-signature-drawing";
const LEGACY_STORAGE_KEY: &str = "org.firmica.signature-drawing";
const MAX_SAVED_DRAWINGS: usize = 12;
const MAX_NAME_LEN: usize = 48;

/// One named freehand signature stored locally on this device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedDrawing {
    pub id: String,
    pub name: String,
    pub strokes: Strokes,
}

impl SavedDrawing {
    fn valid(&self) -> bool {
        !self.id.is_empty()
            && !self.name.trim().is_empty()
            && self.name.chars().count() <= MAX_NAME_LEN
            && valid_strokes(&self.strokes)
    }
}

async fn load_drawings(es: bool) -> Vec<SavedDrawing> {
    #[derive(Deserialize)]
    struct Stored {
        items: Option<Vec<SavedDrawing>>,
        legacy: Option<Strokes>,
    }
    let mut eval = document::eval(&format!(
        "try {{ dioxus.send({{ items: JSON.parse(localStorage.getItem('{STORAGE_KEY}') || 'null'), legacy: JSON.parse(localStorage.getItem('{LEGACY_STORAGE_KEY}') || 'null') }}); }} catch {{ dioxus.send({{ items: null, legacy: null }}); }} await dioxus.recv();"
    ));
    let stored = eval.recv::<Stored>().await;
    let _ = eval.send(true);
    let Ok(stored) = stored else {
        return Vec::new();
    };
    if let Some(items) = stored.items {
        return items
            .into_iter()
            .filter(SavedDrawing::valid)
            .take(MAX_SAVED_DRAWINGS)
            .collect();
    }
    // Migrate legacy single-drawing entry if present.
    if let Some(legacy) = stored.legacy.filter(valid_strokes) {
        let migrated = vec![SavedDrawing {
            id: "drawing-legacy".to_owned(),
            name: tr(es, "Firma 1", "Signature 1").to_owned(),
            strokes: legacy,
        }];
        let _ = save_drawings(&migrated).await;
        return migrated;
    }
    Vec::new()
}

async fn load_default_id() -> Option<String> {
    document::eval(&format!(
        "try {{ return localStorage.getItem('{DEFAULT_STORAGE_KEY}'); }} catch {{ return null; }}"
    ))
    .join::<Option<String>>()
    .await
    .ok()
    .flatten()
    .filter(|id| !id.is_empty())
}

async fn save_default_id(id: Option<&str>) -> bool {
    let eval = match id {
        Some(value) => {
            let e = document::eval(&format!(
                "try {{ localStorage.setItem('{DEFAULT_STORAGE_KEY}', await dioxus.recv()); return true; }} catch {{ return false; }}"
            ));
            if e.send(value).is_err() {
                return false;
            }
            e
        }
        None => document::eval(&format!(
            "try {{ localStorage.removeItem('{DEFAULT_STORAGE_KEY}'); return true; }} catch {{ return false; }}"
        )),
    };
    eval.join::<bool>().await.unwrap_or(false)
}

/// Load the strokes of the user's default saved hand-drawn signature, when configured.
pub(crate) async fn load_default_drawing(es: bool) -> Option<Strokes> {
    let default_id = load_default_id().await?;
    load_drawings(es)
        .await
        .into_iter()
        .find(|item| item.id == default_id)
        .map(|item| item.strokes)
}

async fn save_drawings(items: &[SavedDrawing]) -> bool {
    let eval = document::eval(&format!(
        "try {{ localStorage.setItem('{STORAGE_KEY}', JSON.stringify(await dioxus.recv())); localStorage.removeItem('{LEGACY_STORAGE_KEY}'); return true; }} catch {{ return false; }}"
    ));
    eval.send(items).is_ok() && eval.join::<bool>().await.unwrap_or(false)
}

#[component]
pub(crate) fn DrawingPad(es: bool, mut drawing: Signal<Strokes>) -> Element {
    let mut saved = use_signal(Vec::<SavedDrawing>::new);
    let mut default_id = use_signal(|| None::<String>);
    let mut new_name = use_signal(String::new);
    let mut feedback = use_signal(|| None::<(bool, &'static str)>);

    use_future(move || async move {
        saved.set(load_drawings(es).await);
        default_id.set(load_default_id().await);
    });

    let current = drawing();
    let count = current.iter().map(Vec::len).sum::<usize>();

    rsx! {
        section { class: "drawing-editor",
            if !saved.read().is_empty() {
                div { class: "drawing-gallery-section",
                    span { class: "field-sublabel", {tr(es, "Firmas guardadas", "Saved signatures")} }
                    div { class: "drawing-gallery",
                        for item in saved.read().iter() {
                            {
                                let item_strokes = item.strokes.clone();
                                let item_id = item.id.clone();
                                let default_toggle_id = item.id.clone();
                                let active = current == item.strokes;
                                let is_default = default_id.read().as_deref() == Some(item.id.as_str());
                                rsx! {
                                    div {
                                        key: "{item.id}",
                                        class: "drawing-card",
                                        "data-selected": if active { "true" } else { "false" },
                                        button {
                                            r#type: "button",
                                            class: "drawing-card-select",
                                            onclick: move |_| {
                                                drawing.set(item_strokes.clone());
                                                feedback.set(None);
                                            },
                                            div { class: "drawing-thumb",
                                                DrawingImage { drawing: item.strokes.clone() }
                                            }
                                            span { class: "drawing-card-name",
                                                "{item.name}"
                                                if is_default { " ★" }
                                            }
                                        }
                                        div { class: "drawing-card-actions",
                                            Button {
                                                variant: ButtonVariant::Ghost,
                                                size: ButtonSize::Small,
                                                onclick: move |_| {
                                                    let target = if is_default { None } else { Some(default_toggle_id.clone()) };
                                                    async move {
                                                        if save_default_id(target.as_deref()).await {
                                                            default_id.set(target);
                                                        }
                                                    }
                                                },
                                                if is_default { {tr(es, "Predeterminada", "Default")} }
                                                else { {tr(es, "Usar por defecto", "Set default")} }
                                            }
                                        }
                                        Button {
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::Icon,
                                            class: "drawing-card-delete",
                                            aria_label: tr(es, "Eliminar firma guardada", "Delete saved signature"),
                                            onclick: move |_| {
                                                let id = item_id.clone();
                                                async move {
                                                    let mut next = saved();
                                                    next.retain(|entry| entry.id != id);
                                                    if save_drawings(&next).await {
                                                        if default_id.peek().as_deref() == Some(id.as_str()) {
                                                            let _ = save_default_id(None).await;
                                                            default_id.set(None);
                                                        }
                                                        saved.set(next);
                                                    }
                                                }
                                            },
                                            AppIcon { icon: Icon::Close }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            DrawingCanvas { es, drawing }

            div { class: "actions",
                Button { variant: ButtonVariant::Outline, size: ButtonSize::Small, disabled: count == 0,
                    onclick: move |_| { drawing.write().pop(); },
                    {tr(es, "Deshacer", "Undo")}
                }
                Button { variant: ButtonVariant::Outline, size: ButtonSize::Small, disabled: count == 0,
                    onclick: move |_| { drawing.write().clear(); },
                    {tr(es, "Borrar", "Clear")}
                }
            }

            div { class: "save-inline-row",
                Input {
                    value: "{new_name}",
                    maxlength: "{MAX_NAME_LEN}",
                    placeholder: tr(es, "Nombre (ej.: Rúbrica)…", "Name (e.g. Initials)…"),
                    oninput: move |event: FormEvent| new_name.set(event.value()),
                }
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    disabled: count == 0 || saved.read().len() >= MAX_SAVED_DRAWINGS,
                    onclick: move |_| {
                        let strokes = drawing();
                        let label = new_name.read().trim().to_owned();
                        async move {
                            if !valid_strokes(&strokes) {
                                return;
                            }
                            let mut next = saved();
                            let name = if label.is_empty() {
                                format!("{} {}", tr(es, "Firma", "Signature"), next.len() + 1)
                            } else {
                                label
                            };
                            let id = format!("sig-{}", std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map(|d| d.as_millis())
                                .unwrap_or(0));
                            next.push(SavedDrawing { id, name, strokes });
                            if save_drawings(&next).await {
                                saved.set(next);
                                new_name.set(String::new());
                                feedback.set(Some((true, tr(es, "Firma guardada en este dispositivo.", "Signature saved on this device."))));
                            } else {
                                feedback.set(Some((false, tr(es, "No se pudo guardar la firma.", "Could not save the signature."))));
                            }
                        }
                    },
                    {tr(es, "Guardar firma", "Save signature")}
                }
            }

            if let Some((ok, msg)) = feedback() {
                Alert { variant: if ok { AlertVariant::Success } else { AlertVariant::Destructive }, "{msg}" }
            }
            if count >= MAX_DRAWING_POINTS {
                Alert { variant: AlertVariant::Warning,
                    {tr(es, "Límite de trazos alcanzado. Deshaz un trazo para continuar.", "Stroke limit reached. Undo a stroke to continue.")}
                }
            }
        }
    }
}

#[component]
fn DrawingCanvas(es: bool, mut drawing: Signal<Strokes>) -> Element {
    let mut size = use_signal(|| (0.0, 0.0));
    let mut active = use_signal(|| None::<i32>);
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
    let empty = drawing.read().is_empty();
    rsx! {
        div {
            class: "drawing-pad",
            role: "img",
            aria_label: tr(es, "Área de dibujo de la firma", "Signature drawing area"),
            onresize: move |event| {
                if let Ok(bounds) = event.get_content_box_size() {
                    size.set((bounds.width, bounds.height));
                }
            },
            onpointerdown: move |event| {
                if active().is_none()
                    && event.is_primary()
                    && event.trigger_button() == Some(dioxus::html::input_data::MouseButton::Primary)
                {
                    active.set(Some(event.pointer_id()));
                    append(event, true);
                }
            },
            onpointermove: move |event| {
                if active() == Some(event.pointer_id()) {
                    append(event, false);
                }
            },
            onpointerup: move |_| active.set(None),
            onpointercancel: move |_| active.set(None),
            onpointerleave: move |_| active.set(None),
            if empty {
                span { class: "drawing-placeholder", {tr(es, "Dibuja aquí tu firma", "Draw your signature here")} }
            }
            DrawingImage { drawing: drawing() }
        }
    }
}

fn valid_strokes(drawing: &Strokes) -> bool {
    !drawing.is_empty()
        && drawing.iter().map(Vec::len).sum::<usize>() <= MAX_DRAWING_POINTS
        && drawing
            .iter()
            .all(|stroke| !stroke.is_empty() && stroke.iter().flatten().all(|point| *point <= 1000))
}

#[component]
pub(crate) fn DrawingImage(drawing: Strokes) -> Element {
    rsx! {
        svg { view_box: "0 0 1000 400", fill: "none", stroke: "currentColor", stroke_width: "5", stroke_linecap: "round", stroke_linejoin: "round", "aria-hidden": "true",
            for stroke in &drawing {
                if let [[x, y]] = stroke.as_slice() {
                    circle { cx: "{x}", cy: "{f64::from(*y) * 0.4}", r: "2.5", fill: "currentColor", stroke: "none" }
                } else {
                    polyline { points: stroke.iter().map(|[x, y]| format!("{x},{}", f64::from(*y) * 0.4)).collect::<Vec<_>>().join(" ") }
                }
            }
        }
    }
}

/// Manage multiple saved hand-drawn signatures from Settings.
#[component]
pub fn SavedDrawingSettings() -> Element {
    let es = use_spanish();
    let mut items = use_signal(Vec::<SavedDrawing>::new);
    let mut default_id = use_signal(|| None::<String>);
    let mut adding = use_signal(|| false);
    let mut draft = use_signal(Strokes::new);
    let mut name = use_signal(String::new);
    let mut feedback = use_signal(|| None::<(bool, &'static str)>);

    use_future(move || async move {
        items.set(load_drawings(es).await);
        default_id.set(load_default_id().await);
    });

    rsx! {
        Card { class: "settings-asset-card",
            div { class: "card-header-row",
                div {
                    h2 { {tr(es, "Firmas manuscritas", "Hand-drawn signatures")} }
                    p { class: "supporting-text",
                        {tr(es, "Guarda varias firmas dibujadas en este dispositivo.", "Store multiple hand-drawn signatures on this device.")}
                    }
                }
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    onclick: move |_| {
                        adding.toggle();
                        draft.write().clear();
                        name.set(String::new());
                        feedback.set(None);
                    },
                    AppIcon { icon: if adding() { Icon::Close } else { Icon::Plus } }
                    if adding() { {tr(es, "Cerrar", "Close")} } else { {tr(es, "Nueva firma", "New signature")} }
                }
            }

            if adding() {
                div { class: "settings-asset-form",
                    DrawingCanvas { es, drawing: draft }
                    div { class: "save-inline-row",
                        Input {
                            value: "{name}",
                            maxlength: "{MAX_NAME_LEN}",
                            placeholder: tr(es, "Nombre de la firma…", "Signature name…"),
                            oninput: move |event: FormEvent| name.set(event.value()),
                        }
                        Button { variant: ButtonVariant::Outline, size: ButtonSize::Small,
                            disabled: draft.read().is_empty(),
                            onclick: move |_| { draft.write().clear(); },
                            {tr(es, "Borrar", "Clear")}
                        }
                        Button { variant: ButtonVariant::Primary, size: ButtonSize::Small,
                            disabled: draft.read().is_empty() || items.read().len() >= MAX_SAVED_DRAWINGS,
                            onclick: move |_| {
                                let strokes = draft();
                                let label = name.read().trim().to_owned();
                                async move {
                                    if !valid_strokes(&strokes) {
                                        return;
                                    }
                                    let mut next = items();
                                    let entry_name = if label.is_empty() {
                                        format!("{} {}", tr(es, "Firma", "Signature"), next.len() + 1)
                                    } else {
                                        label
                                    };
                                    let id = format!("sig-{}", std::time::SystemTime::now()
                                        .duration_since(std::time::UNIX_EPOCH)
                                        .map(|d| d.as_millis())
                                        .unwrap_or(0));
                                    next.push(SavedDrawing { id, name: entry_name, strokes });
                                    if save_drawings(&next).await {
                                        items.set(next);
                                        draft.write().clear();
                                        name.set(String::new());
                                        adding.set(false);
                                        feedback.set(Some((true, tr(es, "Firma guardada.", "Signature saved."))));
                                    } else {
                                        feedback.set(Some((false, tr(es, "No se pudo guardar.", "Could not save."))));
                                    }
                                }
                            },
                            {tr(es, "Guardar", "Save")}
                        }
                    }
                }
            }

            if items.read().is_empty() {
                p { class: "supporting-text",
                    {tr(es, "No hay firmas manuscritas guardadas.", "No saved hand-drawn signatures.")}
                }
            } else {
                div { class: "drawing-gallery",
                    for item in items.read().iter() {
                        {
                            let id = item.id.clone();
                            let default_toggle_id = item.id.clone();
                            let is_default = default_id.read().as_deref() == Some(item.id.as_str());
                            rsx! {
                                div { key: "{item.id}", class: "drawing-card",
                                    div { class: "drawing-card-static",
                                        div { class: "drawing-thumb",
                                            DrawingImage { drawing: item.strokes.clone() }
                                        }
                                        span { class: "drawing-card-name", "{item.name}" }
                                        if is_default {
                                            Badge { variant: BadgeVariant::Success, {tr(es, "Predeterminada", "Default")} }
                                        }
                                    }
                                    div { class: "drawing-card-actions",
                                        Button {
                                            variant: ButtonVariant::Outline,
                                            size: ButtonSize::Small,
                                            onclick: move |_| {
                                                let target = if is_default { None } else { Some(default_toggle_id.clone()) };
                                                async move {
                                                    if save_default_id(target.as_deref()).await {
                                                        default_id.set(target);
                                                    }
                                                }
                                            },
                                            if is_default { {tr(es, "Quitar", "Unset")} }
                                            else { {tr(es, "Predeterminada", "Set default")} }
                                        }
                                    }
                                    Button {
                                        variant: ButtonVariant::Ghost,
                                        size: ButtonSize::Icon,
                                        class: "drawing-card-delete",
                                        aria_label: tr(es, "Eliminar firma", "Delete signature"),
                                        onclick: move |_| {
                                            let id = id.clone();
                                            async move {
                                                let mut next = items();
                                                next.retain(|entry| entry.id != id);
                                                if save_drawings(&next).await {
                                                    if default_id.peek().as_deref() == Some(id.as_str()) {
                                                        let _ = save_default_id(None).await;
                                                        default_id.set(None);
                                                    }
                                                    items.set(next);
                                                    feedback.set(Some((true, tr(es, "Firma eliminada.", "Signature deleted."))));
                                                }
                                            }
                                        },
                                        AppIcon { icon: Icon::Trash }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some((ok, msg)) = feedback() {
                Alert { variant: if ok { AlertVariant::Success } else { AlertVariant::Destructive }, "{msg}" }
            }
        }
    }
}
