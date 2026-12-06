use crate::{
    module_config::{self, DetectedModule, Error, Module},
    signing::packaged_worker,
    Route,
};
use dioxus::prelude::*;
use firmica_providers::{pkcs11::Pkcs11Provider, Provider};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use ui::{hex_lower as hex, tr, AppIcon, Button, ButtonVariant, Card, Icon, Input};

#[derive(Clone, PartialEq)]
enum Availability {
    Enabled,
    Disabled,
    Ready,
    Failed,
    InvalidPath,
    Changed,
}

impl Availability {
    fn label(&self, es: bool) -> &'static str {
        match self {
            Self::Enabled => tr(es, "Activado", "Enabled"),
            Self::Disabled => tr(es, "Desactivado", "Disabled"),
            Self::Ready => tr(es, "Disponible", "Available"),
            Self::Failed => tr(es, "No se pudo abrir el módulo", "Could not open module"),
            Self::InvalidPath => tr(es, "Archivo inaccesible", "Library unavailable"),
            Self::Changed => tr(es, "El archivo ha cambiado", "Library has changed"),
        }
    }
}

#[component]
pub fn Pkcs11Setup() -> Element {
    let es = ui::use_spanish();
    let rows = use_signal(Vec::<(Module, Availability)>::new);
    let detected = use_signal(Vec::<DetectedModule>::new);
    let error = use_signal(|| None::<Error>);
    let mut busy = use_signal(|| false);
    let mut name = use_signal(String::new);
    let mut path = use_signal(|| None::<PathBuf>);
    let mut authorized = use_signal(|| false);
    let refreshing = use_signal(|| false);
    let cancellation = use_hook(|| Arc::new(AtomicBool::new(false)));
    let on_unmount = cancellation.clone();
    use_drop(move || on_unmount.store(true, Ordering::Release));
    let stop = cancellation.clone();
    use_future(move || async move {
        update(rows, detected, error, busy, None, || Ok(()));
    });
    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            Link { class: "back-link", to: Route::Settings {},
                AppIcon { icon: Icon::Back }
                {tr(es, "Ajustes", "Settings")}
            }
            header { class: "page-heading",
                h1 { {tr(es, "Módulos PKCS#11", "PKCS#11 modules")} }
            }
            if let Some(error) = &*error.read() {
                p { role: "alert", {error_text(error, es)} }
            }
            Button { disabled: busy(),
                onclick: move |_| update(rows, detected, error, busy, Some((refreshing, cancellation.clone())), || Ok(())),
                {tr(es, "Actualizar disponibilidad", "Refresh availability")}
            }
            if busy() {
                p { role: "status", {tr(es, "Comprobando módulos…", "Checking modules…")} }
            }
            if refreshing() {
                Button { onclick: move |_| stop.store(true, Ordering::Release),
                    {tr(es, "Detener actualización", "Stop refresh")}
                }
            }
            if !detected.read().is_empty() {
                Card { aria_label: tr(es, "Controladores detectados", "Detected smart-card drivers"),
                    h2 { {tr(es, "Controladores de tarjeta / DNIe detectados", "Detected smart-card / DNIe drivers")} }
                    p { class: "supporting-text",
                        {tr(
                            es,
                            "Firmica ha encontrado bibliotecas oficiales del sistema. Autoriza solo las que necesites; se fijarán por ruta y huella SHA-256 antes de cargarlas.",
                            "Firmica found official system PKCS#11 libraries. Authorize only the ones you need; each is pinned by canonical path and SHA-256 before loading.",
                        )}
                    }
                    ul { class: "stack",
                        for candidate in detected.read().iter() {
                            {
                                let driver = candidate.clone();
                                let hash = hex(&candidate.fingerprint);
                                rsx! {
                                    li { key: "{driver.path.display()}", class: "list-card",
                                        h3 { "{driver.name}" }
                                        p { class: "technical-value", "{driver.path.display()}" }
                                        p { class: "technical-value", "SHA-256: {hash}" }
                                        div { class: "actions",
                                            Button {
                                                variant: ButtonVariant::Primary,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let item = driver.clone();
                                                    update(rows, detected, error, busy, None, move || {
                                                        module_config::add_pinned(item.name, item.path, item.fingerprint)
                                                    });
                                                },
                                                {tr(es, "Autorizar y activar", "Authorize and enable")}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ul { class: "stack",
                for (module, availability) in rows.read().iter() {
                    ModuleRow { key: "{module.name}", module: module.clone(), availability: availability.clone(), es, busy: busy(),
                        on_toggle: move |module: Module| update(rows, detected, error, busy, None, move || {
                            module_config::set_enabled(&module, !module.enabled)
                        }),
                        on_remove: move |module: Module| update(rows, detected, error, busy, None, move || {
                            module_config::remove(&module)
                        }),
                    }
                }
            }
            fieldset { class: "field-group", disabled: busy(),
                legend { {tr(es, "Añadir módulo manualmente", "Add module manually")} }
                label { class: "field-label", {tr(es, "Nombre", "Name")}
                    Input { value: name(), maxlength: "128",
                        oninput: move |event: FormEvent| name.set(event.value()),
                    }
                }
                Button {
                    onclick: move |_| {
                        busy.set(true);
                        spawn(async move {
                            let dialog = super::signing::form::file_dialog();
                            if let Some(file) = dialog.pick_file().await {
                                path.set(Some(file.path().to_owned()));
                                authorized.set(false);
                            }
                            busy.set(false);
                        });
                    },
                    {tr(es, "Elegir biblioteca", "Choose library")}
                }
                if let Some(library) = path.read().as_ref() {
                    p { class: "technical-value", "{library.display()}" }
                    label { class: "check-label",
                        input { r#type: "checkbox", checked: authorized(), onchange: move |event| authorized.set(event.checked()) }
                        {tr(es, "Confío en esta biblioteca para ejecutar código en mi equipo.", "I trust this library to run code on my computer.")}
                    }
                }
                Button { variant: ButtonVariant::Primary, disabled: !authorized() || path.read().is_none() || name.read().trim().is_empty(),
                    onclick: move |_| {
                        if busy() || !authorized() { return; }
                        let Some(library) = path.peek().clone() else { return; };
                        let label = name.peek().clone();
                        authorized.set(false);
                        update(rows, detected, error, busy, None, move || module_config::add(label, library));
                    },
                    {tr(es, "Autorizar módulo", "Authorize module")}
                }
            }
        }
    }
}

#[component]
fn ModuleRow(
    module: Module,
    availability: Availability,
    es: bool,
    busy: bool,
    on_toggle: EventHandler<Module>,
    on_remove: EventHandler<Module>,
) -> Element {
    let toggle = module.clone();
    let remove = module.clone();
    rsx! {
        li { class: "list-card",
            h2 { "{module.name}" }
            p { class: "technical-value", "{module.path.display()}" }
            p { {availability.label(es)} }
            div { class: "actions",
                Button { disabled: busy, onclick: move |_| on_toggle.call(toggle.clone()),
                    if module.enabled { {tr(es, "Desactivar", "Disable")} } else { {tr(es, "Activar", "Enable")} }
                }
                Button { variant: ButtonVariant::Destructive, disabled: busy, onclick: move |_| on_remove.call(remove.clone()),
                    {tr(es, "Eliminar", "Remove")}
                }
            }
        }
    }
}

fn update(
    mut rows: Signal<Vec<(Module, Availability)>>,
    mut detected: Signal<Vec<DetectedModule>>,
    mut error: Signal<Option<Error>>,
    mut busy: Signal<bool>,
    probe: Option<(Signal<bool>, Arc<AtomicBool>)>,
    edit: impl FnOnce() -> Result<(), Error> + Send + 'static,
) {
    if busy() {
        return;
    }
    busy.set(true);
    error.set(None);
    let cancellation = probe.map(|(mut active, cancellation)| {
        cancellation.store(false, Ordering::Release);
        active.set(true);
        (active, cancellation)
    });
    spawn(async move {
        let guard = cancellation.as_ref().map(|(_, current)| current.clone());
        let result = tokio::task::spawn_blocking(move || {
            edit()?;
            let configured: Vec<(Module, Availability)> = module_config::list()?
                .into_iter()
                .map(|module| {
                    let state = availability(&module, guard.as_deref());
                    (module, state)
                })
                .collect();
            let discovered = module_config::detect_system_modules();
            Ok::<_, Error>((configured, discovered))
        })
        .await
        .unwrap_or(Err(Error::Invalid));
        let stopped = cancellation.is_some_and(|(mut active, cancellation)| {
            active.set(false);
            cancellation.load(Ordering::Acquire)
        });
        if !stopped {
            match result {
                Ok((entries, discovered)) => {
                    rows.set(entries);
                    detected.set(discovered);
                }
                Err(reason) => error.set(Some(reason)),
            }
        }
        busy.set(false);
    });
}

fn availability(module: &Module, probe: Option<&AtomicBool>) -> Availability {
    if !module.enabled {
        return Availability::Disabled;
    }
    let path = match module.authorized_path() {
        Ok(path) => path,
        Err(Error::Changed) => return Availability::Changed,
        Err(_) => return Availability::InvalidPath,
    };
    let Some(cancelled) = probe else {
        return Availability::Enabled;
    };
    if cancelled.load(Ordering::Acquire) {
        return Availability::Enabled;
    }
    if packaged_worker()
        .ok()
        .and_then(|worker| {
            Pkcs11Provider::with_fingerprint(worker, path.to_owned(), module.fingerprint()).ok()
        })
        .and_then(|provider| {
            provider
                .discover_if_active(&|| cancelled.load(Ordering::Acquire))
                .ok()
        })
        .is_some()
    {
        Availability::Ready
    } else {
        Availability::Failed
    }
}

pub(super) fn error_text(error: &Error, es: bool) -> &'static str {
    match error {
        Error::Storage(_) => tr(
            es,
            "No se pudo acceder a la configuración privada.",
            "Could not access private configuration.",
        ),
        Error::Duplicate => tr(
            es,
            "Ya existe un módulo con ese nombre o ruta.",
            "A module with that name or path already exists.",
        ),
        Error::Missing => tr(
            es,
            "Elige una biblioteca local accesible.",
            "Choose an accessible local library.",
        ),
        Error::Changed => tr(
            es,
            "El archivo ha cambiado. Elimina el módulo y autoriza la nueva biblioteca.",
            "The library changed. Remove the module and authorize the new library.",
        ),
        Error::Removed => tr(
            es,
            "El módulo ya no está configurado.",
            "The module is no longer configured.",
        ),
        Error::Limit => tr(
            es,
            "Se alcanzó el límite de módulos.",
            "The configured module limit was reached.",
        ),
        Error::Invalid => tr(
            es,
            "La configuración de módulos no es válida.",
            "The module configuration is invalid.",
        ),
    }
}
