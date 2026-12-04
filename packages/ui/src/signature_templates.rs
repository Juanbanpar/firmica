//! Saved visible-signature text templates and editor, inspired by AutoFirma's `layer2Text`.

use crate::{
    tr, use_spanish, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize,
    ButtonVariant, Card, Icon, Input,
};
use dioxus::prelude::*;
use firmica_signing::format::{
    render_signature_template, SignatureTemplate, TemplateDate, TemplateFields,
};
use serde::{Deserialize, Serialize};

const STORAGE_KEY: &str = "org.firmica.signature-templates";
const DEFAULT_STORAGE_KEY: &str = "org.firmica.default-signature-template";
const MAX_TEMPLATES: usize = 20;
const MAX_NAME_LEN: usize = 60;
const MAX_BODY_LEN: usize = 1024;

/// A user-saved visible signature text template stored locally in WebView storage.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedTemplate {
    pub id: String,
    pub name: String,
    pub body: String,
}

impl SavedTemplate {
    fn valid(&self) -> bool {
        !self.id.is_empty()
            && !self.name.trim().is_empty()
            && self.name.chars().count() <= MAX_NAME_LEN
            && !self.body.trim().is_empty()
            && self.body.len() <= MAX_BODY_LEN
            && firmica_pades::supports_appearance_text(&self.body)
    }
}

/// Built-in templates offered alongside user-saved templates.
pub fn builtin_templates(es: bool) -> [(&'static str, &'static str); 3] {
    if es {
        [
            ("Estándar", SignatureTemplate::default_body(true)),
            ("Compacta", "Firmado por $$SUBJECTCN$$\n$$SIGNDATE=dd/MM/yyyy$$"),
            (
                "Detallada",
                "Firmado por $$SUBJECTCN$$\n$$SUBJECTSERIAL$$\nEmisor: $$ISSUERCN$$\nFecha: $$SIGNDATETIME$$",
            ),
        ]
    } else {
        [
            ("Standard", SignatureTemplate::default_body(false)),
            ("Compact", "Signed by $$SUBJECTCN$$\n$$SIGNDATE=yyyy-MM-dd$$"),
            (
                "Detailed",
                "Signed by $$SUBJECTCN$$\n$$SUBJECTSERIAL$$\nIssuer: $$ISSUERCN$$\nDate: $$SIGNDATETIME$$",
            ),
        ]
    }
}

fn placeholders(es: bool) -> [(&'static str, &'static str); 7] {
    [
        (tr(es, "Titular", "Holder"), "$$SUBJECTCN$$"),
        (tr(es, "Emisor", "Issuer"), "$$ISSUERCN$$"),
        (
            tr(es, "Fecha", "Date"),
            if es {
                "$$SIGNDATE=dd/MM/yyyy$$"
            } else {
                "$$SIGNDATE=yyyy-MM-dd$$"
            },
        ),
        (tr(es, "Fecha y hora", "Date & time"), "$$SIGNDATETIME$$"),
        (tr(es, "Organización", "Organization"), "$$SUBJECTO$$"),
        (tr(es, "ID / NIF", "Subject ID"), "$$SUBJECTSERIAL$$"),
        (tr(es, "Nº serie", "Cert serial"), "$$CERTSERIAL$$"),
    ]
}

async fn load_templates() -> Vec<SavedTemplate> {
    #[derive(Deserialize)]
    struct Stored {
        items: Option<Vec<SavedTemplate>>,
    }
    let mut eval = document::eval(&format!(
        "try {{ dioxus.send({{ items: JSON.parse(localStorage.getItem('{STORAGE_KEY}') || '[]') }}); }} catch {{ dioxus.send({{ items: [] }}); }} await dioxus.recv();"
    ));
    let stored = eval.recv::<Stored>().await;
    let _ = eval.send(true);
    stored
        .ok()
        .and_then(|s| s.items)
        .unwrap_or_default()
        .into_iter()
        .filter(SavedTemplate::valid)
        .take(MAX_TEMPLATES)
        .collect()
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

/// Load the body of the user's default saved signature template, when one is configured.
pub(crate) async fn load_default_template() -> Option<String> {
    let default_id = load_default_id().await?;
    load_templates()
        .await
        .into_iter()
        .find(|item| item.id == default_id)
        .map(|item| item.body)
}

async fn save_templates(items: &[SavedTemplate]) -> bool {
    let eval = document::eval(&format!(
        "try {{ localStorage.setItem('{STORAGE_KEY}', JSON.stringify(await dioxus.recv())); return true; }} catch {{ return false; }}"
    ));
    eval.send(items).is_ok() && eval.join::<bool>().await.unwrap_or(false)
}

fn preview_date() -> TemplateDate {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    // Civil date from Unix seconds (Howard Hinnant's algorithm, UTC).
    let days = (now / 86_400) as i64;
    let secs_of_day = now % 86_400;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + i64::from(m <= 2)) as u16;
    TemplateDate {
        year,
        month: m as u8,
        day: d as u8,
        hour: (secs_of_day / 3600) as u8,
        minute: ((secs_of_day % 3600) / 60) as u8,
        second: (secs_of_day % 60) as u8,
    }
}

/// Preview text rendered from a template body and optional certificate fields.
pub(crate) fn preview_template_text(
    body: &str,
    es: bool,
    certificate: Option<&TemplateFields>,
) -> String {
    let fallback = TemplateFields {
        subject_cn: Some(tr(es, "Nombre del titular", "Certificate holder").to_owned()),
        issuer_cn: Some(tr(es, "Entidad emisora", "Certificate issuer").to_owned()),
        subject_o: Some(tr(es, "Organización", "Organization").to_owned()),
        given_name: Some(tr(es, "Nombre", "Given name").to_owned()),
        surname: Some(tr(es, "Apellidos", "Surname").to_owned()),
        subject_serial: Some("IDCES-00000000A".to_owned()),
        cert_serial: Some("01A2B3".to_owned()),
    };
    let fields = certificate.unwrap_or(&fallback);
    render_signature_template(
        &SignatureTemplate {
            body: body.to_owned(),
            spanish: es,
        },
        fields,
        Some(preview_date()),
    )
}

/// Interactive template editor with built-in presets, saved templates and variable chips.
#[component]
pub(crate) fn TemplateEditor(
    es: bool,
    mut body: Signal<String>,
    certificate: Option<TemplateFields>,
) -> Element {
    let mut saved = use_signal(Vec::<SavedTemplate>::new);
    let mut default_id = use_signal(|| None::<String>);
    let mut new_name = use_signal(String::new);
    let mut feedback = use_signal(|| None::<(bool, &'static str)>);
    use_future(move || async move {
        saved.set(load_templates().await);
        default_id.set(load_default_id().await);
    });

    let current_body = body();
    let valid_text = firmica_pades::supports_appearance_text(&current_body);
    let rendered = preview_template_text(&current_body, es, certificate.as_ref());
    let builtins = builtin_templates(es);

    rsx! {
        div { class: "template-editor",
            div { class: "template-presets",
                span { class: "field-sublabel", {tr(es, "Plantillas", "Templates")} }
                div { class: "chip-row",
                    for (label, template_body) in builtins {
                        Button {
                            key: "builtin-{label}",
                            variant: if current_body == template_body { ButtonVariant::Primary } else { ButtonVariant::Outline },
                            size: ButtonSize::Small,
                            onclick: move |_| {
                                body.set(template_body.to_owned());
                                feedback.set(None);
                            },
                            "{label}"
                        }
                    }
                    for item in saved.read().iter() {
                        {
                            let item_body = item.body.clone();
                            let item_id = item.id.clone();
                            let default_toggle_id = item.id.clone();
                            let active = current_body == item.body;
                            let is_default = default_id.read().as_deref() == Some(item.id.as_str());
                            rsx! {
                                div { key: "saved-{item.id}", class: "saved-chip",
                                    Button {
                                        variant: if active { ButtonVariant::Primary } else { ButtonVariant::Secondary },
                                        size: ButtonSize::Small,
                                        onclick: move |_| {
                                            body.set(item_body.clone());
                                            feedback.set(None);
                                        },
                                        AppIcon { icon: Icon::Bookmark }
                                        "{item.name}"
                                        if is_default {
                                            " ★"
                                        }
                                    }
                                    Button {
                                        variant: ButtonVariant::Ghost,
                                        size: ButtonSize::Icon,
                                        class: "saved-chip-delete",
                                        title: if is_default {
                                            tr(es, "Quitar como predeterminada", "Unset as default")
                                        } else {
                                            tr(es, "Usar como predeterminada", "Set as default")
                                        },
                                        aria_label: if is_default {
                                            tr(es, "Quitar como predeterminada", "Unset as default")
                                        } else {
                                            tr(es, "Usar como predeterminada", "Set as default")
                                        },
                                        onclick: move |_| {
                                            let target = if is_default { None } else { Some(default_toggle_id.clone()) };
                                            async move {
                                                if save_default_id(target.as_deref()).await {
                                                    default_id.set(target);
                                                }
                                            }
                                        },
                                        AppIcon { icon: Icon::Done }
                                    }
                                    Button {
                                        variant: ButtonVariant::Ghost,
                                        size: ButtonSize::Icon,
                                        class: "saved-chip-delete",
                                        aria_label: tr(es, "Eliminar plantilla", "Delete template"),
                                        onclick: move |_| {
                                            let id = item_id.clone();
                                            async move {
                                                let mut next = saved();
                                                next.retain(|entry| entry.id != id);
                                                if save_templates(&next).await {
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

            label { class: "field-label", {tr(es, "Contenido de la plantilla", "Template text")}
                textarea {
                    class: "dx-input template-textarea",
                    rows: "4",
                    maxlength: "{MAX_BODY_LEN}",
                    value: "{current_body}",
                    oninput: move |event| {
                        body.set(event.value());
                        feedback.set(None);
                    },
                }
            }

            div { class: "template-variables",
                span { class: "field-sublabel", {tr(es, "Insertar campo", "Insert field")} }
                div { class: "chip-row",
                    for (label, token) in placeholders(es) {
                        Button {
                            key: "var-{token}",
                            variant: ButtonVariant::Outline,
                            size: ButtonSize::Small,
                            onclick: move |_| {
                                let mut next = body();
                                if !next.is_empty() && !next.ends_with([' ', '\n']) {
                                    next.push(' ');
                                }
                                next.push_str(token);
                                body.set(next);
                            },
                            AppIcon { icon: Icon::Plus }
                            "{label}"
                        }
                    }
                }
            }

            if !valid_text {
                Alert { variant: AlertVariant::Destructive,
                    {tr(es, "Usa hasta 8 líneas y caracteres latinos occidentales.", "Use up to 8 lines and Western European characters.")}
                }
            } else if !rendered.is_empty() {
                div { class: "template-preview",
                    span { class: "field-sublabel", {tr(es, "Vista previa del texto", "Text preview")} }
                    pre { class: "template-preview-box", "{rendered}" }
                }
            }

            div { class: "save-inline-row",
                Input {
                    value: "{new_name}",
                    maxlength: "{MAX_NAME_LEN}",
                    placeholder: tr(es, "Nombre para guardar plantilla…", "Name to save template…"),
                    oninput: move |event: FormEvent| new_name.set(event.value()),
                }
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    disabled: !valid_text
                        || current_body.trim().is_empty()
                        || new_name.read().trim().is_empty()
                        || saved.read().len() >= MAX_TEMPLATES,
                    onclick: move |_| {
                        let name = new_name.read().trim().to_owned();
                        let text = body();
                        async move {
                            let mut next = saved();
                            if let Some(existing) = next.iter_mut().find(|item| item.name.eq_ignore_ascii_case(&name)) {
                                existing.body = text;
                            } else if next.len() < MAX_TEMPLATES {
                                let id = format!("tpl-{}", std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .map(|d| d.as_millis())
                                    .unwrap_or(0));
                                next.push(SavedTemplate { id, name, body: text });
                            }
                            if save_templates(&next).await {
                                saved.set(next);
                                new_name.set(String::new());
                                feedback.set(Some((true, tr(es, "Plantilla guardada.", "Template saved."))));
                            } else {
                                feedback.set(Some((false, tr(es, "No se pudo guardar la plantilla.", "Could not save template."))));
                            }
                        }
                    },
                    {tr(es, "Guardar plantilla", "Save template")}
                }
            }
            if let Some((ok, msg)) = feedback() {
                Alert { variant: if ok { AlertVariant::Success } else { AlertVariant::Destructive }, "{msg}" }
            }
        }
    }
}

/// Manage saved signature text templates from Settings.
#[component]
pub fn SavedTemplatesSettings() -> Element {
    let es = use_spanish();
    let mut items = use_signal(Vec::<SavedTemplate>::new);
    let mut default_id = use_signal(|| None::<String>);
    let mut name = use_signal(String::new);
    let mut body = use_signal(|| SignatureTemplate::default_body(es).to_owned());
    let mut adding = use_signal(|| false);
    let mut feedback = use_signal(|| None::<(bool, &'static str)>);

    use_future(move || async move {
        items.set(load_templates().await);
        default_id.set(load_default_id().await);
    });

    let valid_body = firmica_pades::supports_appearance_text(&body());

    rsx! {
        Card { class: "settings-asset-card",
            div { class: "card-header-row",
                div {
                    h2 { {tr(es, "Plantillas de texto de firma", "Signature text templates")} }
                    p { class: "supporting-text",
                        {tr(es, "Guarda tus formatos de texto favoritos para reutilizarlos al firmar PDF.", "Save favorite text formats to reuse when signing PDFs.")}
                    }
                }
                Button {
                    variant: ButtonVariant::Outline,
                    size: ButtonSize::Small,
                    onclick: move |_| {
                        adding.toggle();
                        feedback.set(None);
                    },
                    AppIcon { icon: if adding() { Icon::Close } else { Icon::Plus } }
                    if adding() { {tr(es, "Cerrar", "Close")} } else { {tr(es, "Nueva plantilla", "New template")} }
                }
            }

            if adding() {
                div { class: "settings-asset-form",
                    label { class: "field-label", {tr(es, "Nombre", "Name")}
                        Input {
                            value: "{name}",
                            maxlength: "{MAX_NAME_LEN}",
                            placeholder: tr(es, "Ej.: Firma oficial", "e.g. Official signature"),
                            oninput: move |event: FormEvent| name.set(event.value()),
                        }
                    }
                    label { class: "field-label", {tr(es, "Plantilla", "Template")}
                        textarea {
                            class: "dx-input template-textarea",
                            rows: "3",
                            maxlength: "{MAX_BODY_LEN}",
                            value: "{body}",
                            oninput: move |event| body.set(event.value()),
                        }
                    }
                    div { class: "chip-row",
                        for (label, token) in placeholders(es) {
                            Button {
                                key: "settings-var-{token}",
                                variant: ButtonVariant::Outline,
                                size: ButtonSize::Small,
                                onclick: move |_| {
                                    let mut next = body();
                                    if !next.is_empty() && !next.ends_with([' ', '\n']) {
                                        next.push(' ');
                                    }
                                    next.push_str(token);
                                    body.set(next);
                                },
                                AppIcon { icon: Icon::Plus }
                                "{label}"
                            }
                        }
                    }
                    if !valid_body {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "Usa hasta 8 líneas y caracteres latinos occidentales.", "Use up to 8 lines and Western European characters.")}
                        }
                    }
                    div { class: "actions",
                        Button {
                            variant: ButtonVariant::Primary,
                            size: ButtonSize::Small,
                            disabled: !valid_body || name.read().trim().is_empty() || body.read().trim().is_empty() || items.read().len() >= MAX_TEMPLATES,
                            onclick: move |_| {
                                let label = name.read().trim().to_owned();
                                let text = body();
                                async move {
                                    let mut next = items();
                                    if let Some(existing) = next
                                        .iter_mut()
                                        .find(|t| t.name.eq_ignore_ascii_case(&label))
                                    {
                                        existing.body = text;
                                    } else {
                                        let id = format!("tpl-{}", std::time::SystemTime::now()
                                            .duration_since(std::time::UNIX_EPOCH)
                                            .map(|d| d.as_millis())
                                            .unwrap_or(0));
                                        next.push(SavedTemplate { id, name: label, body: text });
                                    }
                                    if save_templates(&next).await {
                                        items.set(next);
                                        name.set(String::new());
                                        adding.set(false);
                                        feedback.set(Some((true, tr(es, "Plantilla guardada.", "Template saved."))));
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
                    {tr(es, "Aún no tienes plantillas guardadas.", "No saved templates yet.")}
                }
            } else {
                ul { class: "saved-asset-list",
                    for item in items.read().iter() {
                        {
                            let id = item.id.clone();
                            let default_toggle_id = item.id.clone();
                            let is_default = default_id.read().as_deref() == Some(item.id.as_str());
                            rsx! {
                                li { key: "{item.id}", class: "saved-template-item",
                                    div { class: "saved-template-meta",
                                        div { class: "saved-template-title",
                                            span { class: "dx-item-title", "{item.name}" }
                                            if is_default {
                                                Badge { variant: BadgeVariant::Success, {tr(es, "Predeterminada", "Default")} }
                                            }
                                            Badge { variant: BadgeVariant::Outline, "{item.body.lines().count()} " {tr(es, "lín.", "lines")} }
                                        }
                                        pre { class: "saved-template-snippet", "{item.body}" }
                                    }
                                    div { class: "actions",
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
                                            if is_default { {tr(es, "Quitar predeterminada", "Unset default")} }
                                            else { {tr(es, "Predeterminada", "Set default")} }
                                        }
                                        Button {
                                            variant: ButtonVariant::Ghost,
                                            size: ButtonSize::Icon,
                                            aria_label: tr(es, "Eliminar plantilla", "Delete template"),
                                            onclick: move |_| {
                                                let id = id.clone();
                                                async move {
                                                    let mut next = items();
                                                    next.retain(|entry| entry.id != id);
                                                    if save_templates(&next).await {
                                                        if default_id.peek().as_deref() == Some(id.as_str()) {
                                                            let _ = save_default_id(None).await;
                                                            default_id.set(None);
                                                        }
                                                        items.set(next);
                                                        feedback.set(Some((true, tr(es, "Plantilla eliminada.", "Template deleted."))));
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
            }
            if let Some((ok, msg)) = feedback() {
                Alert { variant: if ok { AlertVariant::Success } else { AlertVariant::Destructive }, "{msg}" }
            }
        }
    }
}
