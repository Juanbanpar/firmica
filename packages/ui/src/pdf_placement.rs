use crate::signature_drawing::{load_default_drawing, DrawingImage, DrawingPad, Strokes};
use crate::signature_templates::{load_default_template, preview_template_text, TemplateEditor};
use crate::{
    tr, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant,
    Collapsible, Icon, Input, SelectedDocument, Switch, TabContent, TabList, TabTrigger, Tabs,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use dioxus::{document::Eval, prelude::*};
use firmica_pades::MAX_PLACEMENTS;
use firmica_signing::format::{
    Appearance, AppearanceStyle, DrawingPosition, SignaturePlacement, SignatureTemplate,
    TemplateFields,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const ASSETS: Asset = asset!(
    "/assets/pdf-preview",
    AssetOptions::folder().with_hash_suffix(false)
);
const SCRIPT: &str = include_str!("pdf_preview.js");
const CHUNK_BYTES: usize = 96 * 1024;
const MAX_BOXES_PER_PAGE: usize = 12;

#[derive(Clone, Copy, Debug, PartialEq)]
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
        self.width = self.width.clamp(0.06, 1.0);
        self.height = self.height.clamp(0.04, 1.0);
        self.x = self.x.clamp(0.0, 1.0 - self.width);
        self.y = self.y.clamp(0.0, 1.0 - self.height);
        self
    }

    fn cascaded(index: usize) -> Self {
        let step = ((index % 5) as f64) * 0.04;
        Self {
            x: (0.58 - step).max(0.06),
            y: (0.83 - step * 1.4).max(0.06),
            ..Self::default()
        }
        .fitted()
    }
}

#[derive(Clone, Copy, Deserialize)]
struct Page {
    page: u32,
    pages: u32,
    transform: [f64; 6],
}

fn transform_to_rectangle(transform: [f64; 6], position: BoxPosition) -> Option<[f32; 4]> {
    let [a, b, c, d, x, y] = transform;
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

fn transform_to_position(transform: [f64; 6], [left, bottom, right, top]: [f32; 4]) -> BoxPosition {
    let [a, b, c, d, x, y] = transform;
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

/// Parse a user-entered page list such as `"1, 3-5, 8"` into sorted deduplicated one-based pages.
fn parse_page_selection(input: &str, total_pages: u32) -> Result<Vec<u32>, ()> {
    let trimmed = input.trim();
    if trimmed.is_empty() || total_pages == 0 {
        return Err(());
    }
    let mut pages = Vec::new();
    for segment in trimmed.split(',') {
        let part = segment.trim();
        if part.is_empty() {
            return Err(());
        }
        if let Some((start, end)) = part.split_once('-') {
            let from: u32 = start.trim().parse().map_err(|_| ())?;
            let to: u32 = end.trim().parse().map_err(|_| ())?;
            if from == 0 || to == 0 || from > to || to > total_pages {
                return Err(());
            }
            for page in from..=to {
                pages.push(page);
                if pages.len() > MAX_PLACEMENTS {
                    return Err(());
                }
            }
        } else {
            let page: u32 = part.parse().map_err(|_| ())?;
            if page == 0 || page > total_pages {
                return Err(());
            }
            pages.push(page);
        }
    }
    pages.sort_unstable();
    pages.dedup();
    Ok(pages)
}

#[derive(Serialize)]
struct PreviewSetup {
    assets: String,
    length: usize,
    page: u32,
    canvas: &'static str,
    single_page: bool,
}

/// Reusable normalized PDF visible-signature configuration that can be mapped
/// onto other PDF documents with different page sizes, rotations or page counts.
#[derive(Clone, PartialEq)]
pub struct PdfPlacementBlueprint {
    all_pages: bool,
    all_boxes: Vec<BoxPosition>,
    boxes_by_page: BTreeMap<u32, Vec<BoxPosition>>,
    template: Option<SignatureTemplate>,
    drawing: Strokes,
    style: AppearanceStyle,
}

impl PdfPlacementBlueprint {
    /// Map this normalized placement onto `target_pdf`, using each page's own
    /// CropBox and rotation. Returns `None` if `target_pdf` cannot be parsed,
    /// exceeds placement limits, or has no pages matching a selected-page blueprint.
    pub fn apply_to_pdf(&self, target_pdf: &[u8]) -> Option<Appearance> {
        let transforms = firmica_pades::page_transforms(target_pdf).ok()?;
        if transforms.is_empty() {
            return None;
        }
        let mut placements = Vec::new();
        if self.all_pages {
            if transforms.len().saturating_mul(self.all_boxes.len()) > MAX_PLACEMENTS {
                return None;
            }
            for (index, &tr_mat) in transforms.iter().enumerate() {
                let page = u32::try_from(index + 1).ok()?;
                for pos in &self.all_boxes {
                    let rectangle = transform_to_rectangle(tr_mat, *pos)?;
                    placements.push(SignaturePlacement { page, rectangle });
                }
            }
        } else {
            for (&page, boxes) in &self.boxes_by_page {
                let Some(&tr_mat) = transforms.get(page.saturating_sub(1) as usize) else {
                    continue;
                };
                if placements.len().saturating_add(boxes.len()) > MAX_PLACEMENTS {
                    return None;
                }
                for pos in boxes {
                    let rectangle = transform_to_rectangle(tr_mat, *pos)?;
                    placements.push(SignaturePlacement { page, rectangle });
                }
            }
        }
        if placements.is_empty() {
            return None;
        }
        Some(Appearance {
            placements,
            text: String::new(),
            template: self.template.clone(),
            drawing: self.drawing.clone(),
            style: self.style,
        })
    }
}

fn same_box(a: BoxPosition, b: BoxPosition) -> bool {
    (a.x - b.x).abs() < 1e-3
        && (a.y - b.y).abs() < 1e-3
        && (a.width - b.width).abs() < 1e-3
        && (a.height - b.height).abs() < 1e-3
}

fn detect_all_pages(
    map: &BTreeMap<u32, Vec<BoxPosition>>,
    total_pages: usize,
) -> Option<Vec<BoxPosition>> {
    if total_pages <= 1 || map.len() != total_pages {
        return None;
    }
    let first = map.get(&1)?;
    if first.is_empty() {
        return None;
    }
    for page in 2..=(total_pages as u32) {
        let boxes = map.get(&page)?;
        if boxes.len() != first.len()
            || !boxes
                .iter()
                .zip(first.iter())
                .all(|(a, b)| same_box(*a, *b))
        {
            return None;
        }
    }
    Some(first.clone())
}

#[derive(Clone, Copy, PartialEq)]
enum DragMode {
    Move,
    Resize,
}

#[derive(Clone, Copy, PartialEq)]
struct DragState {
    box_index: usize,
    mode: DragMode,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PageScope {
    Selected,
    All,
}

#[component]
pub(super) fn PdfPlacement(
    document: SelectedDocument,
    initial: Option<Appearance>,
    certificate: Option<TemplateFields>,
    es: bool,
    on_change: EventHandler<Option<Appearance>>,
    on_blueprint: Option<EventHandler<Option<PdfPlacementBlueprint>>>,
) -> Element {
    let mut revision = use_signal(|| 0_u64);
    rsx! {
        PlacementEditor {
            key: "{revision}",
            document,
            initial,
            certificate,
            es,
            on_change,
            on_blueprint,
            on_retry: move |_| revision += 1,
        }
    }
}

#[component]
fn PlacementEditor(
    document: SelectedDocument,
    initial: Option<Appearance>,
    certificate: Option<TemplateFields>,
    es: bool,
    on_change: EventHandler<Option<Appearance>>,
    on_blueprint: Option<EventHandler<Option<PdfPlacementBlueprint>>>,
    on_retry: EventHandler<MouseEvent>,
) -> Element {
    let transforms = use_memo(use_reactive((&document,), |(doc,)| {
        firmica_pades::page_transforms(doc.bytes()).unwrap_or_default()
    }));

    let mut bridge = use_signal(|| None::<Eval>);
    let mut failed = use_signal(|| false);
    let mut loading = use_signal(|| true);
    let mut page = use_signal(|| None::<Page>);

    let mut include_text = use_signal(|| {
        initial
            .as_ref()
            .is_none_or(|entry| entry.template.is_some() || !entry.text.trim().is_empty())
    });
    let mut template_body = use_signal(|| {
        initial
            .as_ref()
            .and_then(|entry| {
                entry
                    .template
                    .as_ref()
                    .map(|tpl| tpl.body.clone())
                    .or_else(|| (!entry.text.trim().is_empty()).then(|| entry.text.clone()))
            })
            .unwrap_or_else(|| SignatureTemplate::default_body(es).to_owned())
    });
    let mut drawing = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.drawing.clone())
            .unwrap_or_default()
    });
    let mut include_drawing = use_signal(|| !drawing.peek().is_empty());
    let mut drawing_position = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.style.drawing_position)
            .unwrap_or_default()
    });
    let mut show_border = use_signal(|| initial.as_ref().is_some_and(|entry| entry.style.border));
    let has_initial = initial.is_some();
    use_future(move || async move {
        if has_initial {
            return;
        }
        if let Some(default_tpl) = load_default_template().await {
            template_body.set(default_tpl);
        }
        if let Some(default_strokes) = load_default_drawing(es).await {
            drawing.set(default_strokes);
            include_drawing.set(true);
        }
    });

    // Placements state: per-page boxes for Selected mode, shared template boxes for All mode.
    let (initial_scope, initial_map, initial_all) = use_hook(|| {
        let mut map = BTreeMap::<u32, Vec<BoxPosition>>::new();
        let initial_transforms = transforms.peek();
        if let Some(existing) = initial.as_ref().filter(|a| !a.placements.is_empty()) {
            for placement in &existing.placements {
                let pos = initial_transforms
                    .get((placement.page.saturating_sub(1)) as usize)
                    .copied()
                    .map(|tr| transform_to_position(tr, placement.rectangle))
                    .unwrap_or_default();
                map.entry(placement.page).or_default().push(pos);
            }
        }
        let all = detect_all_pages(&map, initial_transforms.len());
        if map.is_empty() {
            map.insert(1, vec![BoxPosition::default()]);
        }
        let scope = if all.is_some() {
            PageScope::All
        } else {
            PageScope::Selected
        };
        let all_boxes = all.unwrap_or_else(|| vec![BoxPosition::default()]);
        (scope, map, all_boxes)
    });
    let mut scope = use_signal(|| initial_scope);
    let mut boxes_by_page = use_signal(move || initial_map);
    let mut all_boxes = use_signal(move || initial_all);
    let mut selected_box = use_signal(|| 0_usize);
    let mut dragging = use_signal(|| None::<DragState>);
    let mut last_touch = use_signal(|| None::<(f64, f64)>);
    let mut canvas_size = use_signal(|| (0.0, 0.0));
    let mut page_range_input = use_signal(String::new);
    let mut page_range_error = use_signal(|| false);

    let initial_page = initial
        .as_ref()
        .and_then(Appearance::primary_page)
        .unwrap_or(1);
    let render_doc = document.clone();
    let mounted = move |_| {
        if !has_initial {
            on_change.call(None);
        }
        if let Some(handler) = on_blueprint {
            handler.call(None);
        }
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
        spawn(async move {
            for chunk in render_doc.bytes().chunks(CHUNK_BYTES) {
                if evaluator.send(STANDARD.encode(chunk)).is_err() {
                    break;
                }
            }
            while let Ok(rendered) = evaluator.recv::<Page>().await {
                loading.set(false);
                page.set(Some(rendered));
            }
            failed.set(true);
            loading.set(false);
            on_change.call(None);
        });
    };

    // Emit the updated Appearance whenever placements, template, or drawing change.
    let mut too_many_placements = use_signal(|| false);
    use_effect(move || {
        let emit_none = |clear_appearance: bool| {
            if clear_appearance {
                on_change.call(None);
            }
            if let Some(handler) = on_blueprint {
                handler.call(None);
            }
        };
        let Some(current) = page() else {
            emit_none(!has_initial);
            return;
        };
        if loading() || failed() {
            emit_none(failed() || !has_initial);
            return;
        }
        let body = if include_text() {
            template_body()
        } else {
            String::new()
        };
        let strokes: Strokes = if include_drawing() {
            drawing()
        } else {
            Vec::new()
        };
        let has_text = !body.trim().is_empty();
        let text_ok = firmica_pades::supports_appearance_text(&body);
        if (!has_text && strokes.is_empty()) || !text_ok {
            emit_none(true);
            return;
        }
        let all_transforms = transforms();
        let transform_for = |page_num: u32| -> Option<[f64; 6]> {
            if page_num == current.page {
                Some(current.transform)
            } else {
                all_transforms
                    .get((page_num.saturating_sub(1)) as usize)
                    .copied()
            }
        };

        let mut placements = Vec::new();
        let current_scope = scope();
        let current_all_boxes = all_boxes();
        let current_boxes_map = boxes_by_page();
        match current_scope {
            PageScope::All => {
                let expected = (current.pages as usize).saturating_mul(current_all_boxes.len());
                if expected > MAX_PLACEMENTS {
                    if !*too_many_placements.peek() {
                        too_many_placements.set(true);
                    }
                    emit_none(true);
                    return;
                }
                if *too_many_placements.peek() {
                    too_many_placements.set(false);
                }
                for page_num in 1..=current.pages {
                    let Some(tr_mat) = transform_for(page_num) else {
                        emit_none(true);
                        return;
                    };
                    for pos in &current_all_boxes {
                        let Some(rectangle) = transform_to_rectangle(tr_mat, *pos) else {
                            emit_none(true);
                            return;
                        };
                        placements.push(SignaturePlacement {
                            page: page_num,
                            rectangle,
                        });
                    }
                }
            }
            PageScope::Selected => {
                let expected: usize = current_boxes_map.values().map(Vec::len).sum();
                if expected > MAX_PLACEMENTS {
                    if !*too_many_placements.peek() {
                        too_many_placements.set(true);
                    }
                    emit_none(true);
                    return;
                }
                if *too_many_placements.peek() {
                    too_many_placements.set(false);
                }
                for (&page_num, list) in &current_boxes_map {
                    if page_num == 0 || page_num > current.pages {
                        continue;
                    }
                    let Some(tr_mat) = transform_for(page_num) else {
                        emit_none(true);
                        return;
                    };
                    for pos in list {
                        let Some(rectangle) = transform_to_rectangle(tr_mat, *pos) else {
                            emit_none(true);
                            return;
                        };
                        placements.push(SignaturePlacement {
                            page: page_num,
                            rectangle,
                        });
                    }
                }
            }
        }
        if placements.is_empty() {
            emit_none(true);
            return;
        }
        let style = AppearanceStyle {
            drawing_position: drawing_position(),
            border: show_border(),
        };
        let template = has_text.then(|| SignatureTemplate {
            body: body.clone(),
            spanish: es,
        });
        if let Some(handler) = on_blueprint {
            handler.call(Some(PdfPlacementBlueprint {
                all_pages: current_scope == PageScope::All,
                all_boxes: current_all_boxes,
                boxes_by_page: current_boxes_map,
                template: template.clone(),
                drawing: strokes.clone(),
                style,
            }));
        }
        on_change.call(Some(Appearance {
            placements,
            text: String::new(),
            template,
            drawing: strokes,
            style,
        }));
    });

    let mut go_to_page = move |target: u32| {
        let Some(current) = page.peek().as_ref().copied() else {
            return;
        };
        if target == current.page || !(1..=current.pages).contains(&target) {
            return;
        }
        selected_box.set(0);
        loading.set(true);
        if bridge
            .peek()
            .as_ref()
            .is_none_or(|bridge| bridge.send(target).is_err())
        {
            failed.set(true);
            loading.set(false);
            on_change.call(None);
        }
    };

    let current_page_num = page().map_or(initial_page, |p| p.page);
    let current_boxes: Vec<BoxPosition> = match scope() {
        PageScope::All => all_boxes(),
        PageScope::Selected => boxes_by_page()
            .get(&current_page_num)
            .cloned()
            .unwrap_or_default(),
    };
    let active_box_index = if current_boxes.is_empty() {
        0
    } else {
        selected_box().min(current_boxes.len() - 1)
    };
    let active_box = current_boxes.get(active_box_index).copied();

    let mut update_box = move |index: usize, next: BoxPosition| {
        let next = next.fitted();
        match scope() {
            PageScope::All => {
                if let Some(slot) = all_boxes.write().get_mut(index) {
                    *slot = next;
                }
            }
            PageScope::Selected => {
                if let Some(list) = boxes_by_page.write().get_mut(&current_page_num) {
                    if let Some(slot) = list.get_mut(index) {
                        *slot = next;
                    }
                }
            }
        }
    };

    let mut add_box_on_current = move || match scope() {
        PageScope::All => {
            let mut list = all_boxes.write();
            if list.len() < MAX_BOXES_PER_PAGE {
                let pos = BoxPosition::cascaded(list.len());
                list.push(pos);
                selected_box.set(list.len() - 1);
            }
        }
        PageScope::Selected => {
            let mut map = boxes_by_page.write();
            let list = map.entry(current_page_num).or_default();
            if list.len() < MAX_BOXES_PER_PAGE {
                let pos = BoxPosition::cascaded(list.len());
                list.push(pos);
                selected_box.set(list.len() - 1);
            }
        }
    };

    let mut remove_box_on_current = move |index: usize| match scope() {
        PageScope::All => {
            let mut list = all_boxes.write();
            if list.len() > 1 && index < list.len() {
                list.remove(index);
                let next_sel = selected_box().min(list.len().saturating_sub(1));
                selected_box.set(next_sel);
            }
        }
        PageScope::Selected => {
            let mut map = boxes_by_page.write();
            if let Some(list) = map.get_mut(&current_page_num) {
                if index < list.len() {
                    list.remove(index);
                }
                if list.is_empty() {
                    map.remove(&current_page_num);
                    selected_box.set(0);
                } else {
                    selected_box.set(selected_box().min(list.len() - 1));
                }
            }
        }
    };

    let preview_cert = certificate.clone();
    let preview_text = use_memo(move || {
        if include_text() {
            preview_template_text(&template_body(), es, preview_cert.as_ref())
        } else {
            String::new()
        }
    })();
    let active_drawing = if include_drawing() {
        drawing()
    } else {
        Vec::new()
    };
    let total_marks: usize = match (scope(), page()) {
        (PageScope::All, Some(p)) => (p.pages as usize).saturating_mul(all_boxes.read().len()),
        (PageScope::Selected, _) => boxes_by_page.read().values().map(Vec::len).sum(),
        _ => 0,
    };

    let mut adjust = move |field_index: usize, event: FormEvent| {
        let Some(mut next) = active_box else {
            return;
        };
        if let Ok(value) = event.value().parse::<f64>() {
            if !value.is_finite() {
                return;
            }
            let slot = match field_index {
                0 => &mut next.x,
                1 => &mut next.y,
                2 => &mut next.width,
                _ => &mut next.height,
            };
            *slot = value / 100.0;
            update_box(active_box_index, next);
        }
    };

    rsx! {
        div { class: "pdf-placement",
            div { class: "pdf-stage",
                if let Some(current) = page() {
                    if !failed() {
                        div { class: "pdf-stage-toolbar",
                            div { class: "pdf-pagination",
                                Button {
                                    variant: ButtonVariant::Outline,
                                    size: ButtonSize::Icon,
                                    disabled: loading() || current.page == 1,
                                    onclick: move |_| go_to_page(current.page.saturating_sub(1)),
                                    aria_label: tr(es, "Página anterior", "Previous page"),
                                    AppIcon { icon: Icon::Back }
                                }
                                span { class: "pdf-page-counter",
                                    {tr(es, "Página", "Page")} " {current.page} / {current.pages}"
                                }
                                Button {
                                    variant: ButtonVariant::Outline,
                                    size: ButtonSize::Icon,
                                    disabled: loading() || current.page == current.pages,
                                    onclick: move |_| go_to_page(current.page + 1),
                                    aria_label: tr(es, "Página siguiente", "Next page"),
                                    AppIcon { icon: Icon::Next }
                                }
                            }
                            div { class: "pdf-stage-meta",
                                Badge {
                                    variant: if total_marks > 0 { BadgeVariant::Primary } else { BadgeVariant::Warning },
                                    if total_marks == 1 {
                                        {tr(es, "1 marca", "1 mark")}
                                    } else {
                                        "{total_marks} " {tr(es, "marcas", "marks")}
                                    }
                                }
                                Button {
                                    variant: ButtonVariant::Outline,
                                    size: ButtonSize::Small,
                                    disabled: loading() || current_boxes.len() >= MAX_BOXES_PER_PAGE,
                                    onclick: move |_| add_box_on_current(),
                                    AppIcon { icon: Icon::Plus }
                                    {tr(es, "Añadir firma aquí", "Add mark here")}
                                }
                            }
                        }
                    }
                }

                div { class: "pdf-page", hidden: page().is_none() || failed(),
                    onpointermove: move |event| {
                        let Some(drag) = dragging() else { return; };
                        let at = event.client_coordinates();
                        let Some((x, y)) = last_touch.replace(Some((at.x, at.y))) else { return; };
                        let (width, height) = canvas_size();
                        if width <= 0.0 || height <= 0.0 { return; }
                        let (dx, dy) = ((at.x - x) / width, (at.y - y) / height);
                        let existing = match scope() {
                            PageScope::All => all_boxes.peek().get(drag.box_index).copied(),
                            PageScope::Selected => boxes_by_page
                                .peek()
                                .get(&current_page_num)
                                .and_then(|list| list.get(drag.box_index).copied()),
                        };
                        let Some(mut next) = existing else {
                            return;
                        };
                        match drag.mode {
                            DragMode::Move => {
                                next.x += dx;
                                next.y += dy;
                            }
                            DragMode::Resize => {
                                next.width += dx;
                                next.height += dy;
                            }
                        }
                        update_box(drag.box_index, next);
                    },
                    onpointerup: move |_| dragging.set(None),
                    onpointercancel: move |_| dragging.set(None),
                    onpointerleave: move |_| dragging.set(None),
                    canvas {
                        id: "sign-pdf-page",
                        onmounted: mounted,
                        onresize: move |event| {
                            if let Ok(size) = event.get_content_box_size() {
                                canvas_size.set((size.width, size.height));
                            }
                        },
                        aria_label: tr(es, "Vista previa de la página PDF", "PDF page preview"),
                    }
                    if !loading() && page().is_some() && !failed() {
                        for (index, p) in current_boxes.iter().copied().enumerate() {
                            {
                                let is_selected = index == active_box_index;
                                let can_delete = scope() == PageScope::Selected || current_boxes.len() > 1;
                                rsx! {
                                    div {
                                        key: "box-{current_page_num}-{index}",
                                        class: "pdf-signature-box",
                                        "data-selected": if is_selected { "true" } else { "false" },
                                        "data-layout": if drawing_position() == DrawingPosition::BesideText { "beside" } else { "above" },
                                        "data-border": if show_border() { "true" } else { "false" },
                                        style: "left:{p.x * 100.0}%; top:{p.y * 100.0}%; width:{p.width * 100.0}%; height:{p.height * 100.0}%;",
                                        onpointerdown: move |event| {
                                            selected_box.set(index);
                                            let at = event.client_coordinates();
                                            last_touch.set(Some((at.x, at.y)));
                                            dragging.set(Some(DragState { box_index: index, mode: DragMode::Move }));
                                        },
                                        div { class: "pdf-signature-box-inner",
                                            if !active_drawing.is_empty() {
                                                div { class: "pdf-box-drawing",
                                                    DrawingImage { drawing: active_drawing.clone() }
                                                }
                                            }
                                            if !preview_text.is_empty() {
                                                span { class: "pdf-box-text", "{preview_text}" }
                                            }
                                        }
                                        if is_selected && can_delete {
                                            button {
                                                r#type: "button",
                                                class: "pdf-box-remove",
                                                aria_label: tr(es, "Quitar esta firma", "Remove this mark"),
                                                onpointerdown: move |event| event.stop_propagation(),
                                                onclick: move |event| {
                                                    event.stop_propagation();
                                                    remove_box_on_current(index);
                                                },
                                                AppIcon { icon: Icon::Close }
                                            }
                                        }
                                        if is_selected {
                                            span {
                                                class: "pdf-resize-handle",
                                                aria_hidden: "true",
                                                onpointerdown: move |event| {
                                                    event.stop_propagation();
                                                    selected_box.set(index);
                                                    let at = event.client_coordinates();
                                                    last_touch.set(Some((at.x, at.y)));
                                                    dragging.set(Some(DragState { box_index: index, mode: DragMode::Resize }));
                                                },
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }

                if failed() {
                    Alert { variant: AlertVariant::Destructive,
                        {tr(es, "No se pudo mostrar el PDF. Reintenta o desactiva la firma visible.", "Could not preview the PDF. Retry or turn off the visible signature.")}
                    }
                    Button { onclick: on_retry, {tr(es, "Reintentar", "Retry")} }
                } else if loading() {
                    Alert { variant: AlertVariant::Info, {tr(es, "Cargando página…", "Loading page…")} }
                }
            }

            if !failed() && !loading() {
                if let Some(current) = page() {
                    div { class: "pdf-controls",
                        if too_many_placements() {
                            Alert { variant: AlertVariant::Warning,
                                {tr(es, "Se supera el límite de marcas por documento. Reduce el número de páginas o firmas.", "Too many signature marks for one document. Reduce the pages or marks.")}
                            }
                        } else if total_marks == 0 {
                            Alert { variant: AlertVariant::Warning,
                                {tr(es, "Añade al menos una firma en alguna página para continuar.", "Add at least one mark on a page to continue.")}
                            }
                        } else if !include_text() && active_drawing.is_empty() {
                            Alert { variant: AlertVariant::Warning,
                                {tr(es, "Activa el texto o dibuja una firma manuscrita.", "Enable text or add a hand-drawn signature.")}
                            }
                        }

                        Tabs { default_value: "pages".to_owned(),
                            TabList {
                                TabTrigger { value: "pages".to_owned(),
                                    AppIcon { icon: Icon::Layers }
                                    {tr(es, "Páginas", "Pages")}
                                }
                                TabTrigger { value: "text".to_owned(),
                                    AppIcon { icon: Icon::Type }
                                    {tr(es, "Texto", "Text")}
                                }
                                TabTrigger { value: "drawing".to_owned(),
                                    AppIcon { icon: Icon::PenTool }
                                    {tr(es, "Manuscrita", "Hand-drawn")}
                                }
                            }

                            TabContent { value: "pages".to_owned(),
                                Switch {
                                    id: "pdf-all-pages".to_owned(),
                                    checked: scope() == PageScope::All,
                                    label: tr(es, "Repetir en todas las páginas", "Show on all pages").to_owned(),
                                    description: tr(
                                        es,
                                        "Coloca las mismas coordenadas en las páginas del documento.",
                                        "Apply the same placement to every page of the document.",
                                    ).to_owned(),
                                    on_change: move |all| {
                                        if all {
                                            let seed = boxes_by_page
                                                .peek()
                                                .get(&current.page)
                                                .filter(|list| !list.is_empty())
                                                .cloned()
                                                .unwrap_or_else(|| vec![BoxPosition::default()]);
                                            all_boxes.set(seed);
                                            scope.set(PageScope::All);
                                        } else {
                                            let seed = all_boxes.peek().clone();
                                            let mut map = BTreeMap::new();
                                            map.insert(current.page, if seed.is_empty() { vec![BoxPosition::default()] } else { seed });
                                            boxes_by_page.set(map);
                                            scope.set(PageScope::Selected);
                                        }
                                        selected_box.set(0);
                                    },
                                }

                                if scope() == PageScope::Selected {
                                    div { class: "page-summary-block",
                                        span { class: "field-sublabel", {tr(es, "Páginas con firma", "Pages with signature")} }
                                        div { class: "chip-row",
                                            for (&page_num, list) in boxes_by_page.read().iter() {
                                                Button {
                                                    key: "jump-page-{page_num}",
                                                    variant: if page_num == current.page { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                    size: ButtonSize::Small,
                                                    onclick: move |_| go_to_page(page_num),
                                                    {tr(es, "Pág.", "P.")} " {page_num}"
                                                    if list.len() > 1 { " ({list.len()})" }
                                                }
                                            }
                                            if !boxes_by_page.read().contains_key(&current.page) {
                                                Button {
                                                    variant: ButtonVariant::Secondary,
                                                    size: ButtonSize::Small,
                                                    onclick: move |_| add_box_on_current(),
                                                    AppIcon { icon: Icon::Plus }
                                                    {tr(es, "Incluir página", "Include page")} " {current.page}"
                                                }
                                            } else {
                                                Button {
                                                    variant: ButtonVariant::Ghost,
                                                    size: ButtonSize::Small,
                                                    onclick: move |_| {
                                                        boxes_by_page.write().remove(&current.page);
                                                        selected_box.set(0);
                                                    },
                                                    {tr(es, "Quitar esta página", "Remove this page")}
                                                }
                                            }
                                        }
                                    }

                                    if current.pages > 1 {
                                        div { class: "page-copy-block",
                                            span { class: "field-sublabel", {tr(es, "Copiar posición a otras páginas", "Copy placement to other pages")} }
                                            div { class: "chip-row",
                                                Button {
                                                    variant: ButtonVariant::Outline,
                                                    size: ButtonSize::Small,
                                                    disabled: current_boxes.is_empty(),
                                                    onclick: move |_| {
                                                        let seed = boxes_by_page
                                                            .peek()
                                                            .get(&current.page)
                                                            .cloned()
                                                            .unwrap_or_default();
                                                        if !seed.is_empty() {
                                                            boxes_by_page.write().insert(current.pages, seed);
                                                        }
                                                    },
                                                    {tr(es, "Última página", "Last page")}
                                                }
                                                Button {
                                                    variant: ButtonVariant::Outline,
                                                    size: ButtonSize::Small,
                                                    disabled: current_boxes.is_empty(),
                                                    onclick: move |_| {
                                                        let seed = boxes_by_page
                                                            .peek()
                                                            .get(&current.page)
                                                            .cloned()
                                                            .unwrap_or_default();
                                                        if !seed.is_empty() {
                                                            let mut map = boxes_by_page.write();
                                                            map.insert(1, seed.clone());
                                                            map.insert(current.pages, seed);
                                                        }
                                                    },
                                                    {tr(es, "Primera y última", "First & last")}
                                                }
                                            }
                                            div { class: "save-inline-row",
                                                Input {
                                                    value: "{page_range_input}",
                                                    placeholder: tr(es, "Ej.: 1, 3-5", "e.g. 1, 3-5"),
                                                    oninput: move |event: FormEvent| {
                                                        page_range_input.set(event.value());
                                                        page_range_error.set(false);
                                                    },
                                                }
                                                Button {
                                                    variant: ButtonVariant::Outline,
                                                    size: ButtonSize::Small,
                                                    disabled: current_boxes.is_empty() || page_range_input.read().trim().is_empty(),
                                                    onclick: move |_| {
                                                        match parse_page_selection(&page_range_input(), current.pages) {
                                                            Ok(targets) => {
                                                                let seed = boxes_by_page
                                                                    .peek()
                                                                    .get(&current.page)
                                                                    .cloned()
                                                                    .unwrap_or_default();
                                                                if !seed.is_empty() {
                                                                    let mut map = boxes_by_page.write();
                                                                    for target in targets {
                                                                        map.insert(target, seed.clone());
                                                                    }
                                                                }
                                                                page_range_input.set(String::new());
                                                                page_range_error.set(false);
                                                            }
                                                            Err(()) => page_range_error.set(true),
                                                        }
                                                    },
                                                    AppIcon { icon: Icon::Copy }
                                                    {tr(es, "Aplicar", "Apply")}
                                                }
                                            }
                                            if page_range_error() {
                                                Alert { variant: AlertVariant::Destructive,
                                                    {tr(es, "Indica páginas válidas entre 1 y", "Enter valid pages between 1 and")} " {current.pages}."
                                                }
                                            }
                                        }
                                    }
                                }

                                if current_boxes.len() > 1 {
                                    div { class: "page-summary-block",
                                        span { class: "field-sublabel", {tr(es, "Firmas en esta página", "Marks on this page")} }
                                        div { class: "chip-row",
                                            for index in 0..current_boxes.len() {
                                                Button {
                                                    key: "select-box-{index}",
                                                    variant: if index == active_box_index { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                    size: ButtonSize::Small,
                                                    onclick: move |_| selected_box.set(index),
                                                    "#{index + 1}"
                                                }
                                            }
                                        }
                                    }
                                }

                                if let Some(p) = active_box {
                                    Switch {
                                        id: "pdf-box-border".to_owned(),
                                        checked: show_border(),
                                        label: tr(es, "Mostrar borde alrededor de la firma", "Show border around signature").to_owned(),
                                        on_change: move |checked| show_border.set(checked),
                                    }
                                    Collapsible { title: tr(es, "Posición exacta (%)", "Exact position (%)").to_owned(),
                                        div { class: "field-grid",
                                            for (index, (label, value)) in [
                                                (tr(es, "Izquierda (%)", "Left (%)"), p.x),
                                                (tr(es, "Arriba (%)", "Top (%)"), p.y),
                                                (tr(es, "Ancho (%)", "Width (%)"), p.width),
                                                (tr(es, "Alto (%)", "Height (%)"), p.height),
                                            ]
                                            .into_iter()
                                            .enumerate()
                                            {
                                                label { class: "field-label", "{label}"
                                                    input {
                                                        class: "dx-input",
                                                        r#type: "number",
                                                        min: "0",
                                                        max: "100",
                                                        step: "0.5",
                                                        value: format!("{:.1}", value * 100.0),
                                                        onchange: move |event: FormEvent| adjust(index, event),
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            TabContent { value: "text".to_owned(),
                                Switch {
                                    id: "pdf-include-text".to_owned(),
                                    checked: include_text(),
                                    label: tr(es, "Mostrar texto en la firma", "Show text in signature").to_owned(),
                                    on_change: move |checked| include_text.set(checked),
                                }
                                if include_text() {
                                    TemplateEditor { es, body: template_body, certificate: certificate.clone() }
                                }
                            }

                            TabContent { value: "drawing".to_owned(),
                                Switch {
                                    id: "pdf-include-drawing".to_owned(),
                                    checked: include_drawing(),
                                    label: tr(es, "Incluir firma manuscrita", "Include hand-drawn signature").to_owned(),
                                    on_change: move |checked| include_drawing.set(checked),
                                }
                                if include_drawing() && include_text() {
                                    div { class: "page-summary-block",
                                        span { class: "field-sublabel", {tr(es, "Distribución con el texto", "Layout with text")} }
                                        div { class: "chip-row",
                                            Button {
                                                variant: if drawing_position() == DrawingPosition::AboveText { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                size: ButtonSize::Small,
                                                onclick: move |_| drawing_position.set(DrawingPosition::AboveText),
                                                {tr(es, "Dibujo arriba", "Drawing above")}
                                            }
                                            Button {
                                                variant: if drawing_position() == DrawingPosition::BesideText { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                size: ButtonSize::Small,
                                                onclick: move |_| drawing_position.set(DrawingPosition::BesideText),
                                                {tr(es, "Dibujo a la izquierda", "Drawing on left")}
                                            }
                                        }
                                    }
                                }
                                if include_drawing() {
                                    DrawingPad { es, drawing }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Display the actual PDF appearance stream before consent, with multi-page navigation and retry.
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
                        let mut eval = document::eval(SCRIPT);
                        if eval.send(PreviewSetup {
                            assets: ASSETS.to_string(),
                            length: bytes.len(),
                            page: first_page,
                            canvas: "review-pdf-page",
                            single_page: !multi,
                        }).is_err() {
                            state.set(Some(false));
                            on_ready.call(false);
                            return;
                        }
                        bridge.set(Some(eval));
                        spawn(async move {
                            for chunk in bytes.chunks(CHUNK_BYTES) {
                                if eval.send(STANDARD.encode(chunk)).is_err() {
                                    state.set(Some(false));
                                    on_ready.call(false);
                                    return;
                                }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_coordinates_respect_crop_offset_and_top_left_origin() {
        let transform = [0.01, 0.0, 0.0, -0.005, -0.2, 1.15];
        let rectangle = transform_to_rectangle(
            transform,
            BoxPosition {
                x: 0.5,
                y: 0.25,
                width: 0.25,
                height: 0.25,
            },
        )
        .unwrap();
        assert_eq!(rectangle, [70.0, 130.0, 95.0, 180.0]);
    }

    #[test]
    fn rotated_and_cropped_page_round_trips() {
        let transform = [0.0, 0.01, 0.005, 0.0, -0.15, -0.2];
        let rectangle = [40.0, 60.0, 80.0, 120.0];
        let result =
            transform_to_rectangle(transform, transform_to_position(transform, rectangle)).unwrap();
        for (actual, expected) in result.into_iter().zip(rectangle) {
            assert!((actual - expected).abs() < 0.001);
        }
    }

    #[test]
    fn parses_page_selections_and_rejects_invalid_ranges() {
        assert_eq!(parse_page_selection("1, 3-5, 3", 6), Ok(vec![1, 3, 4, 5]));
        assert_eq!(parse_page_selection("2", 2), Ok(vec![2]));
        assert!(parse_page_selection("", 5).is_err());
        assert!(parse_page_selection("0", 5).is_err());
        assert!(parse_page_selection("4-2", 5).is_err());
        assert!(parse_page_selection("1-6", 5).is_err());
    }

    #[test]
    fn blueprint_maps_all_pages_and_selected_pages_onto_target_pdfs() {
        let pdf = include_bytes!("../../../tests/fixtures/documents/document.pdf");
        let style = AppearanceStyle {
            drawing_position: DrawingPosition::BesideText,
            border: true,
        };
        let template = Some(SignatureTemplate {
            body: "Firmado por $$SUBJECTCN$$".into(),
            spanish: true,
        });
        let all_blueprint = PdfPlacementBlueprint {
            all_pages: true,
            all_boxes: vec![BoxPosition::default()],
            boxes_by_page: BTreeMap::new(),
            template: template.clone(),
            drawing: vec![vec![[100, 200], [500, 600]]],
            style,
        };
        let applied = all_blueprint.apply_to_pdf(pdf).unwrap();
        assert_eq!(applied.placements.len(), 1);
        assert_eq!(applied.placements[0].page, 1);
        assert_eq!(applied.style, style);
        assert_eq!(applied.template, template);
        assert_eq!(applied.drawing.len(), 1);

        // Selected page 3 on a 1-page PDF must fail closed rather than silently moving the mark.
        let mut missing_pages = BTreeMap::new();
        missing_pages.insert(3, vec![BoxPosition::default()]);
        let selected_blueprint = PdfPlacementBlueprint {
            all_pages: false,
            all_boxes: Vec::new(),
            boxes_by_page: missing_pages,
            template,
            drawing: Vec::new(),
            style,
        };
        assert!(selected_blueprint.apply_to_pdf(pdf).is_none());

        // Matching page 1 + out-of-range page 4 maps page 1 cleanly.
        let mut mixed_pages = BTreeMap::new();
        mixed_pages.insert(1, vec![BoxPosition::default(), BoxPosition::cascaded(1)]);
        mixed_pages.insert(4, vec![BoxPosition::default()]);
        let mixed_blueprint = PdfPlacementBlueprint {
            all_pages: false,
            all_boxes: Vec::new(),
            boxes_by_page: mixed_pages,
            template: None,
            drawing: Vec::new(),
            style,
        };
        let mapped = mixed_blueprint.apply_to_pdf(pdf).unwrap();
        assert_eq!(mapped.placements.len(), 2);
        assert!(mapped.placements.iter().all(|p| p.page == 1));
    }

    #[test]
    fn detects_uniform_all_page_placements() {
        let mut uniform = BTreeMap::new();
        uniform.insert(1, vec![BoxPosition::default()]);
        uniform.insert(2, vec![BoxPosition::default()]);
        assert_eq!(
            detect_all_pages(&uniform, 2),
            Some(vec![BoxPosition::default()])
        );
        assert_eq!(detect_all_pages(&uniform, 3), None);
        assert_eq!(detect_all_pages(&uniform, 1), None);
        uniform.insert(2, vec![BoxPosition::cascaded(2)]);
        assert_eq!(detect_all_pages(&uniform, 2), None);
    }
}
