use super::external_viewer::{open_pdf_externally, supports_external_viewer};
use super::geometry::{
    detect_all_pages, parse_page_selection, transform_to_position, BoxPosition, Page, PageScope,
    PdfPlacementBlueprint, PlacementBuild,
};
use super::preview::{
    zoom_dimension, PdfAccessibleTextPanel, PdfTextLayer, PreviewFrame, PreviewSession, ZOOM_STEPS,
};
use crate::signature_drawing::{load_default_drawing, DrawingImage, DrawingPad, Strokes};
use crate::signature_templates::{load_default_template, preview_template_text, TemplateEditor};
use crate::{
    tr, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant,
    Collapsible, Icon, Input, SelectedDocument, Switch, TabContent, TabList, TabTrigger, Tabs,
};
use dioxus::prelude::*;
use firmica_pades::PdfSignatureFieldInfo;
use firmica_signing::format::{
    Appearance, AppearanceFont, AppearanceFontStyle, AppearanceStyle, DrawingPosition,
    EmbeddedFontData, PdfOptions, SignatureTemplate, TemplateFields, TextHorizontalAlign,
    MAX_EMBEDDED_FONT_BYTES,
};
use secrecy::SecretString;
use std::collections::BTreeMap;

const MAX_BOXES_PER_PAGE: usize = 12;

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

#[component]
pub(crate) fn PdfPlacement(
    document: SelectedDocument,
    initial: Option<Appearance>,
    certificate: Option<TemplateFields>,
    #[props(default)] default_template: Option<String>,
    #[props(default)] pdf_password: Option<String>,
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
            default_template,
            pdf_password,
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
    #[props(default)] default_template: Option<String>,
    #[props(default)] pdf_password: Option<String>,
    es: bool,
    on_change: EventHandler<Option<Appearance>>,
    on_blueprint: Option<EventHandler<Option<PdfPlacementBlueprint>>>,
    on_retry: EventHandler<MouseEvent>,
) -> Element {
    let transforms = use_memo(use_reactive((&document, &pdf_password), |(doc, pw)| {
        let secret = pw.filter(|s| !s.is_empty()).map(SecretString::from);
        firmica_pades::page_transforms_with_password(doc.bytes(), secret.as_ref())
            .unwrap_or_default()
    }));
    let signature_fields = use_memo(use_reactive((&document, &pdf_password), |(doc, pw)| {
        let secret = pw.filter(|s| !s.is_empty()).map(SecretString::from);
        firmica_pades::list_signature_fields_with_password(doc.bytes(), secret.as_ref())
            .unwrap_or_default()
    }));

    let initial_page = initial
        .as_ref()
        .and_then(Appearance::primary_page)
        .unwrap_or(1);
    let mut frame = use_signal(|| None::<PreviewFrame>);
    let mut requested_page = use_signal(|| initial_page);
    let mut zoom_index = use_signal(|| 0_usize);
    let mut show_text = use_signal(|| false);
    let mut external_error = use_signal(|| false);
    let mut request_seq = use_signal(|| 0_u64);
    let mut page_jump_input = use_signal(|| initial_page.to_string());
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
            .or_else(|| {
                default_template
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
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
    let mut font_family = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.style.font_family)
            .unwrap_or_default()
    });
    let mut font_style = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.style.font_style)
            .unwrap_or_default()
    });
    let mut overlap_count = use_signal(|| 0usize);
    let mut rotation = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.style.rotation)
            .filter(|angle| *angle < 360)
            .unwrap_or(0)
    });
    let mut opacity_percent = use_signal(|| {
        initial
            .as_ref()
            .and_then(|entry| entry.style.opacity_percent)
            .unwrap_or(100)
    });
    let mut horizontal_align = use_signal(|| {
        initial
            .as_ref()
            .map(|entry| entry.style.horizontal_align)
            .unwrap_or_default()
    });
    let mut embedded_font = use_signal(|| {
        initial
            .as_ref()
            .and_then(|entry| entry.embedded_font.clone())
    });
    let mut font_error = use_signal(|| false);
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

    let session = use_memo(use_reactive((&document, &pdf_password), |(doc, pw)| {
        PreviewSession::start(doc.bytes_arc(), pw.filter(|s| !s.is_empty()))
    }));
    use_effect(move || {
        let active_session = session();
        let target_page = requested_page();
        let (_, max_dim) = zoom_dimension(zoom_index());
        let seq = request_seq.peek().wrapping_add(1);
        request_seq.set(seq);
        loading.set(true);
        if !has_initial && page.peek().is_none() {
            on_change.call(None);
        }
        if !has_initial && page.peek().is_none() {
            if let Some(handler) = on_blueprint {
                handler.call(None);
            }
        }
        spawn(async move {
            match active_session.render_page(target_page, max_dim).await {
                Ok(rendered) => {
                    if *request_seq.peek() != seq {
                        return;
                    }
                    let meta = rendered.meta;
                    frame.set(Some(rendered));
                    page.set(Some(meta));
                    page_jump_input.set(meta.page.to_string());
                    failed.set(false);
                    loading.set(false);
                }
                Err(()) => {
                    if *request_seq.peek() != seq {
                        return;
                    }
                    failed.set(true);
                    loading.set(false);
                    on_change.call(None);
                }
            }
        });
    });

    let mut too_many_placements = use_signal(|| false);
    let doc_for_overlap = document.clone();
    let pw_for_overlap = pdf_password.clone();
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
        let active_font = embedded_font();
        if (!has_text && strokes.is_empty())
            || (active_font.is_none() && !firmica_pades::supports_appearance_text(&body))
        {
            emit_none(true);
            return;
        }
        let blueprint = PdfPlacementBlueprint {
            all_pages: scope() == PageScope::All,
            all_boxes: all_boxes(),
            boxes_by_page: boxes_by_page(),
            template: has_text.then_some(SignatureTemplate { body, spanish: es }),
            drawing: strokes,
            embedded_font: active_font,
            style: AppearanceStyle {
                drawing_position: drawing_position(),
                border: show_border(),
                font_family: font_family(),
                font_style: font_style(),
                rotation: rotation(),
                opacity_percent: (opacity_percent() < 100).then_some(opacity_percent()),
                horizontal_align: horizontal_align(),
                ..AppearanceStyle::default()
            },
        };
        let all_transforms = transforms();
        let built = blueprint.build_appearance(current.pages, |page_num| {
            if page_num == current.page {
                Some(current.transform)
            } else {
                all_transforms
                    .get((page_num.saturating_sub(1)) as usize)
                    .copied()
            }
        });
        match built {
            PlacementBuild::Ready(appearance) => {
                if *too_many_placements.peek() {
                    too_many_placements.set(false);
                }
                let opts = PdfOptions {
                    appearance: Some(appearance.clone()),
                    ..PdfOptions::default()
                };
                let secret = pw_for_overlap
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(|s| SecretString::from(s.to_owned()));
                let overlaps = firmica_pades::detect_placement_overlaps_with_password(
                    doc_for_overlap.bytes(),
                    &opts,
                    secret.as_ref(),
                )
                .map(|items| items.len())
                .unwrap_or(0);
                if *overlap_count.peek() != overlaps {
                    overlap_count.set(overlaps);
                }
                if let Some(handler) = on_blueprint {
                    handler.call(Some(blueprint));
                }
                on_change.call(Some(appearance));
            }
            PlacementBuild::TooManyPlacements => {
                if !*too_many_placements.peek() {
                    too_many_placements.set(true);
                }
                emit_none(true);
            }
            PlacementBuild::Empty => {
                if *too_many_placements.peek() {
                    too_many_placements.set(false);
                }
                emit_none(true);
            }
        }
    });

    let mut go_to_page = move |target: u32| {
        let Some(current) = page.peek().as_ref().copied() else {
            return;
        };
        if target == current.page || !(1..=current.pages).contains(&target) {
            return;
        }
        selected_box.set(0);
        page_jump_input.set(target.to_string());
        requested_page.set(target);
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
                selected_box.set(selected_box().min(list.len().saturating_sub(1)));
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

    let mut copy_current_boxes_to = move |targets: &[u32]| {
        let seed = boxes_by_page
            .peek()
            .get(&current_page_num)
            .cloned()
            .unwrap_or_default();
        if !seed.is_empty() {
            let mut map = boxes_by_page.write();
            for &target in targets {
                map.insert(target, seed.clone());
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
                                    {tr(es, "Página", "Page")}
                                    if current.pages > 1 {
                                        input {
                                            r#type: "number",
                                            class: "pdf-page-jump-input",
                                            min: "1",
                                            max: "{current.pages}",
                                            value: "{page_jump_input}",
                                            aria_label: tr(es, "Ir a la página", "Go to page"),
                                            oninput: move |ev| page_jump_input.set(ev.value()),
                                            onchange: move |_| {
                                                if let Ok(target) = page_jump_input().trim().parse::<u32>() {
                                                    go_to_page(target.clamp(1, current.pages));
                                                } else {
                                                    page_jump_input.set(current.page.to_string());
                                                }
                                            },
                                        }
                                        " / {current.pages}"
                                    } else {
                                        " {current.page} / {current.pages}"
                                    }
                                }
                                Button {
                                    variant: ButtonVariant::Outline,
                                    size: ButtonSize::Icon,
                                    disabled: loading() || current.page == current.pages,
                                    onclick: move |_| go_to_page(current.page + 1),
                                    aria_label: tr(es, "Página siguiente", "Next page"),
                                    AppIcon { icon: Icon::Next }
                                }
                                if current.pages > 2 && current.page < current.pages {
                                    Button {
                                        variant: ButtonVariant::Ghost,
                                        size: ButtonSize::Small,
                                        disabled: loading(),
                                        onclick: move |_| go_to_page(current.pages),
                                        aria_label: tr(es, "Ir a la última página", "Go to last page"),
                                        {tr(es, "Última", "Last")}
                                    }
                                }
                            }
                            div { class: "pdf-stage-meta",
                                div { class: "pdf-zoom-controls",
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Small,
                                        disabled: zoom_index() == 0,
                                        onclick: move |_| zoom_index.set(zoom_index().saturating_sub(1)),
                                        aria_label: tr(es, "Alejar vista previa", "Zoom out preview"),
                                        "−"
                                    }
                                    span { class: "pdf-zoom-label", "{zoom_dimension(zoom_index()).0}%" }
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
                                        {
                                            let ext_bytes = document.bytes_arc();
                                            let ext_name = document.name().to_owned();
                                            rsx! {
                                                Button {
                                                    variant: ButtonVariant::Outline,
                                                    size: ButtonSize::Small,
                                                    onclick: move |_| {
                                                        match open_pdf_externally(&ext_bytes, &ext_name) {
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

                if external_error() {
                    Alert { variant: AlertVariant::Warning,
                        {tr(es, "No se pudo abrir el visor externo de PDF del sistema.", "Could not open the system external PDF viewer.")}
                    }
                }
                {
                    let empty_fields: Vec<(String, u32, [f32; 4])> = signature_fields
                        .read()
                        .iter()
                        .filter(|f| !f.is_signed)
                        .filter_map(|f| {
                            let p = f.page?;
                            let rect = f.rectangle?;
                            ((rect[2] - rect[0]).abs() > 1.0 && (rect[3] - rect[1]).abs() > 1.0)
                                .then(|| {
                                    let label = if f.qualified_name.is_empty() {
                                        f.name.clone()
                                    } else {
                                        f.qualified_name.clone()
                                    };
                                    (label, p, rect)
                                })
                        })
                        .collect();
                    rsx! {
                        if !empty_fields.is_empty() && !failed() {
                            div { class: "chip-row pdf-field-chips",
                                span { class: "field-sublabel",
                                    {tr(es, "Campos de firma vacíos:", "Empty signature fields:")}
                                }
                                for (idx, (field_label, field_page, field_rect)) in empty_fields.into_iter().enumerate() {
                                    Button {
                                        key: "snap-field-{idx}-{field_page}",
                                        variant: ButtonVariant::Outline,
                                        size: ButtonSize::Small,
                                        onclick: move |_| {
                                            let tr_opt = if (*page.peek()).is_some_and(|p| p.page == field_page) {
                                                (*page.peek()).map(|p| p.transform)
                                            } else {
                                                transforms
                                                    .peek()
                                                    .get(field_page.saturating_sub(1) as usize)
                                                    .copied()
                                            };
                                            if let Some(matrix) = tr_opt {
                                                let pos = transform_to_position(matrix, field_rect);
                                                scope.set(PageScope::Selected);
                                                let mut map = boxes_by_page.write();
                                                let list = map.entry(field_page).or_default();
                                                if list.is_empty() {
                                                    list.push(pos);
                                                    selected_box.set(0);
                                                } else {
                                                    let slot = selected_box().min(list.len() - 1);
                                                    list[slot] = pos;
                                                }
                                                drop(map);
                                                go_to_page(field_page);
                                            }
                                        },
                                        "{field_label} ({tr(es, \"Pág.\", \"P.\")} {field_page})"
                                    }
                                }
                            }
                        }
                    }
                }

                if let Some(rendered) = frame() {
                    if !failed() {
                        div { class: "pdf-scroll-viewport",
                            div {
                                class: "pdf-page",
                                style: format!(
                                    "--pdf-aspect: {}; --pdf-zoom: {};",
                                    rendered.aspect_ratio(),
                                    f64::from(zoom_dimension(zoom_index()).0) / 100.0
                                ),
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
                                img {
                                    id: "sign-pdf-page",
                                    class: "pdf-page-image",
                                    src: "{rendered.data_uri}",
                                    draggable: "false",
                                    onresize: move |event| {
                                        if let Ok(size) = event.get_content_box_size() {
                                            canvas_size.set((size.width, size.height));
                                        }
                                    },
                                    alt: format!(
                                        "{} {} / {}",
                                        tr(es, "Vista previa de la página PDF", "PDF page preview"),
                                        rendered.meta.page,
                                        rendered.meta.pages
                                    ),
                                }
                                PdfTextLayer { text: rendered.text.clone(), interactive: false }
                                {
                                    let page_fields: Vec<PdfSignatureFieldInfo> = signature_fields
                                        .read()
                                        .iter()
                                        .filter(|f| f.page == Some(rendered.meta.page))
                                        .filter(|f| {
                                            f.rectangle.is_some_and(|r| {
                                                (r[2] - r[0]).abs() > 1.0 && (r[3] - r[1]).abs() > 1.0
                                            })
                                        })
                                        .cloned()
                                        .collect();
                                    let page_transform = rendered.meta.transform;
                                    rsx! {
                                        for (fidx, field) in page_fields.into_iter().enumerate() {
                                            if let Some(rect) = field.rectangle {
                                                {
                                                    let fpos = transform_to_position(page_transform, rect);
                                                    let fname = if field.qualified_name.is_empty() {
                                                        field.name.clone()
                                                    } else {
                                                        field.qualified_name.clone()
                                                    };
                                                    if field.is_signed {
                                                        let label = format!(
                                                            "{}: {fname}",
                                                            tr(es, "Firma existente", "Existing signature")
                                                        );
                                                        rsx! {
                                                            div {
                                                                key: "existing-sig-{current_page_num}-{fidx}",
                                                                class: "pdf-field-overlay pdf-overlay-existing",
                                                                style: "left:{fpos.x * 100.0}%; top:{fpos.y * 100.0}%; width:{fpos.width * 100.0}%; height:{fpos.height * 100.0}%;",
                                                                title: "{label}",
                                                                aria_label: "{label}",
                                                                span { class: "pdf-field-overlay-tag", "{label}" }
                                                            }
                                                        }
                                                    } else {
                                                        let label = format!(
                                                            "{}: {fname}",
                                                            tr(es, "Colocar en campo", "Snap to field")
                                                        );
                                                        rsx! {
                                                            button {
                                                                key: "empty-field-{current_page_num}-{fidx}",
                                                                r#type: "button",
                                                                class: "pdf-field-overlay pdf-overlay-empty-field",
                                                                style: "left:{fpos.x * 100.0}%; top:{fpos.y * 100.0}%; width:{fpos.width * 100.0}%; height:{fpos.height * 100.0}%;",
                                                                title: "{label}",
                                                                aria_label: "{label}",
                                                                onpointerdown: move |ev| ev.stop_propagation(),
                                                                onclick: move |ev| {
                                                                    ev.stop_propagation();
                                                                    scope.set(PageScope::Selected);
                                                                    let mut map = boxes_by_page.write();
                                                                    let list = map.entry(current_page_num).or_default();
                                                                    if list.is_empty() {
                                                                        list.push(fpos);
                                                                        selected_box.set(0);
                                                                    } else {
                                                                        let slot = selected_box().min(list.len() - 1);
                                                                        list[slot] = fpos;
                                                                    }
                                                                },
                                                                span { class: "pdf-field-overlay-tag", "{label}" }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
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
                                                    tabindex: "0",
                                                    role: "group",
                                                    aria_label: format!(
                                                        "{} {}",
                                                        tr(es, "Recuadro de firma (usa las flechas para mover)", "Signature box (use arrow keys to move)"),
                                                        index + 1
                                                    ),
                                                    "data-selected": if is_selected { "true" } else { "false" },
                                                    "data-layout": if drawing_position() == DrawingPosition::BesideText { "beside" } else { "above" },
                                                    "data-border": if show_border() { "true" } else { "false" },
                                                    style: "left:{p.x * 100.0}%; top:{p.y * 100.0}%; width:{p.width * 100.0}%; height:{p.height * 100.0}%;",
                                                    onfocus: move |_| selected_box.set(index),
                                                    onkeydown: move |event: KeyboardEvent| {
                                                        let step = if event.modifiers().shift() { 0.01 } else { 0.03 };
                                                        let mut next = p;
                                                        match event.key() {
                                                            Key::ArrowLeft => next.x -= step,
                                                            Key::ArrowRight => next.x += step,
                                                            Key::ArrowUp => next.y -= step,
                                                            Key::ArrowDown => next.y += step,
                                                            _ => return,
                                                        }
                                                        event.prevent_default();
                                                        selected_box.set(index);
                                                        update_box(index, next);
                                                    },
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
                        }
                        if show_text() {
                            PdfAccessibleTextPanel {
                                text: rendered.text.clone(),
                                page: rendered.meta.page,
                                pages: rendered.meta.pages,
                                es,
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
                                                    onclick: move |_| copy_current_boxes_to(&[current.pages]),
                                                    {tr(es, "Última página", "Last page")}
                                                }
                                                Button {
                                                    variant: ButtonVariant::Outline,
                                                    size: ButtonSize::Small,
                                                    disabled: current_boxes.is_empty(),
                                                    onclick: move |_| copy_current_boxes_to(&[1, current.pages]),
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
                                                                copy_current_boxes_to(&targets);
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
                                    div { class: "page-summary-block",
                                        span { class: "field-sublabel", {tr(es, "Rotación de la firma", "Signature rotation")} }
                                        div { class: "chip-row", role: "group", aria_label: tr(es, "Rotación de la firma", "Signature rotation"),
                                            for angle in [0_u16, 90, 180, 270] {
                                                Button {
                                                    key: "rot-{angle}",
                                                    variant: if rotation() == angle { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                    size: ButtonSize::Small,
                                                    onclick: move |_| rotation.set(angle),
                                                    "{angle}°"
                                                }
                                            }
                                            input {
                                                class: "dx-input",
                                                r#type: "number",
                                                min: "0",
                                                max: "359",
                                                step: "1",
                                                style: "width: 4.5rem;",
                                                aria_label: tr(es, "Ángulo personalizado (0–359°)", "Custom angle (0–359°)"),
                                                value: "{rotation}",
                                                onchange: move |event: FormEvent| {
                                                    if let Ok(val) = event.value().trim().parse::<u16>() {
                                                        rotation.set(val % 360);
                                                    }
                                                },
                                            }
                                        }
                                    }
                                    Collapsible { title: tr(es, "Apariencia avanzada y fuente Unicode (.ttf/.otf)", "Advanced appearance & Unicode font (.ttf/.otf)").to_owned(),
                                        div { class: "field-grid",
                                            label { class: "field-label",
                                                {tr(es, "Opacidad (%)", "Opacity (%)")}
                                                input {
                                                    class: "dx-input",
                                                    r#type: "number",
                                                    min: "10",
                                                    max: "100",
                                                    step: "5",
                                                    value: "{opacity_percent}",
                                                    onchange: move |event: FormEvent| {
                                                        if let Ok(v) = event.value().trim().parse::<u8>() {
                                                            opacity_percent.set(v.clamp(10, 100));
                                                        }
                                                    },
                                                }
                                            }
                                            div { class: "page-summary-block",
                                                span { class: "field-sublabel", {tr(es, "Alineación del texto", "Text alignment")} }
                                                div { class: "chip-row",
                                                    for (align, label) in [
                                                        (TextHorizontalAlign::Left, tr(es, "Izq.", "Left")),
                                                        (TextHorizontalAlign::Center, tr(es, "Centro", "Center")),
                                                        (TextHorizontalAlign::Right, tr(es, "Der.", "Right")),
                                                    ] {
                                                        Button {
                                                            key: "align-{label}",
                                                            variant: if horizontal_align() == align { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                            size: ButtonSize::Small,
                                                            onclick: move |_| horizontal_align.set(align),
                                                            "{label}"
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "page-summary-block",
                                            span { class: "field-sublabel", {tr(es, "Tipografía estándar PDF", "Standard PDF font")} }
                                            div { class: "chip-row",
                                                for (fam, label) in [
                                                    (AppearanceFont::Helvetica, "Helvetica"),
                                                    (AppearanceFont::Times, "Times"),
                                                    (AppearanceFont::Courier, "Courier"),
                                                ] {
                                                    Button {
                                                        key: "font-{label}",
                                                        variant: if font_family() == fam { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                        size: ButtonSize::Small,
                                                        onclick: move |_| font_family.set(fam),
                                                        "{label}"
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "page-summary-block",
                                            span { class: "field-sublabel", {tr(es, "Estilo de texto", "Font style")} }
                                            div { class: "chip-row",
                                                for (st, label) in [
                                                    (AppearanceFontStyle::Normal, tr(es, "Normal", "Normal")),
                                                    (AppearanceFontStyle::Bold, tr(es, "Negrita", "Bold")),
                                                    (AppearanceFontStyle::Italic, tr(es, "Cursiva", "Italic")),
                                                    (AppearanceFontStyle::BoldItalic, tr(es, "Negrita cursiva", "Bold italic")),
                                                ] {
                                                    Button {
                                                        key: "fstyle-{label}",
                                                        variant: if font_style() == st { ButtonVariant::Primary } else { ButtonVariant::Outline },
                                                        size: ButtonSize::Small,
                                                        onclick: move |_| font_style.set(st),
                                                        "{label}"
                                                    }
                                                }
                                            }
                                        }
                                        div { class: "page-summary-block",
                                            span { class: "field-sublabel", {tr(es, "Fuente TrueType/OpenType incrustada (Unicode / PDF/A)", "Embedded TrueType/OpenType font (Unicode / PDF/A)")} }
                                            input {
                                                r#type: "file",
                                                accept: ".ttf,.otf",
                                                onchange: move |event: FormEvent| {
                                                    let files = event.files();
                                                    if let Some(file) = files.into_iter().next() {
                                                        font_error.set(false);
                                                        spawn(async move {
                                                            match file.read_bytes().await {
                                                                Ok(bytes) if !bytes.is_empty() && bytes.len() <= MAX_EMBEDDED_FONT_BYTES => {
                                                                    let raw_name = file.name();
                                                                    let clean_name: String = raw_name
                                                                        .rsplit_once('.')
                                                                        .map_or(raw_name.as_str(), |(s, _)| s)
                                                                        .chars()
                                                                        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                                                                        .take(48)
                                                                        .collect();
                                                                    let font = EmbeddedFontData {
                                                                        name: if clean_name.is_empty() { "CustomFont".to_owned() } else { clean_name },
                                                                        bytes: bytes.to_vec(),
                                                                    };
                                                                    if font.is_valid() {
                                                                        embedded_font.set(Some(font));
                                                                    } else {
                                                                        font_error.set(true);
                                                                    }
                                                                }
                                                                _ => font_error.set(true),
                                                            }
                                                        });
                                                    }
                                                },
                                            }
                                            if let Some(ref f) = *embedded_font.read() {
                                                div { class: "actions",
                                                    Badge { variant: BadgeVariant::Secondary, "{f.name}" }
                                                    Button {
                                                        variant: ButtonVariant::Ghost,
                                                        size: ButtonSize::Small,
                                                        onclick: move |_| embedded_font.set(None),
                                                        {tr(es, "Quitar fuente", "Clear font")}
                                                    }
                                                }
                                            }
                                            if font_error() {
                                                Alert { variant: AlertVariant::Destructive,
                                                    {tr(es, "Fuente no válida o demasiado grande.", "Invalid or oversized font file.")}
                                                }
                                            }
                                        }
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
                                if overlap_count() > 0 {
                                    Alert { variant: AlertVariant::Warning,
                                        {tr(
                                            es,
                                            "Atención: la caja de firma se solapa con otra firma o anotación existente en esta página.",
                                            "Heads up: this signature box overlaps an existing signature or annotation on this page.",
                                        )}
                                    }
                                }
                                if include_text() {
                                    TemplateEditor {
                                        es,
                                        body: template_body,
                                        certificate: certificate.clone(),
                                        allow_unicode: embedded_font().is_some(),
                                    }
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
