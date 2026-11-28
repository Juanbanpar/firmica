use crate::{
    module_config::{self, Error, Module},
    signing::packaged_worker,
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

const BUTTON: &str = "rounded border px-4 py-2 disabled:opacity-50";
const FIELD: &str = "mt-2 block w-full rounded border bg-transparent px-3 py-2";

fn tr(es: bool, spanish: &'static str, english: &'static str) -> &'static str {
    if es {
        spanish
    } else {
        english
    }
}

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
    let mut spanish = use_signal(|| true);
    let es = spanish();
    let rows = use_signal(Vec::<(Module, Availability)>::new);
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
        update(rows, error, busy, None, || Ok(()));
    });
    rsx! {
        main { class: "mx-auto max-w-3xl space-y-6 p-6 sm:p-12", lang: if es { "es" } else { "en" },
            header { class: "flex items-center justify-between gap-4",
                h1 { class: "text-3xl font-semibold", {tr(es, "Módulos PKCS#11", "PKCS#11 modules")} }
                button { class: BUTTON, onclick: move |_| spanish.toggle(), if es { "English" } else { "Español" } }
            }
            if let Some(error) = &*error.read() {
                p { role: "alert", {error_text(error, es)} }
            }
            button { class: BUTTON, disabled: busy(),
                onclick: move |_| update(rows, error, busy, Some((refreshing, cancellation.clone())), || Ok(())),
                {tr(es, "Actualizar disponibilidad", "Refresh availability")}
            }
            if busy() {
                p { role: "status", {tr(es, "Comprobando módulos…", "Checking modules…")} }
            }
            if refreshing() {
                button { class: BUTTON, onclick: move |_| stop.store(true, Ordering::Release),
                    {tr(es, "Detener actualización", "Stop refresh")}
                }
            }
            ul { class: "space-y-3",
                for (module, availability) in rows.read().iter() {
                    ModuleRow { key: "{module.name}", module: module.clone(), availability: availability.clone(), es, busy: busy(),
                        on_toggle: move |module: Module| update(rows, error, busy, None, move || {
                            module_config::set_enabled(&module, !module.enabled)
                        }),
                        on_remove: move |module: Module| update(rows, error, busy, None, move || {
                            module_config::remove(&module)
                        }),
                    }
                }
            }
            fieldset { class: "space-y-4 rounded border p-4", disabled: busy(),
                legend { class: "px-2", {tr(es, "Añadir módulo", "Add module")} }
                label { class: "block", {tr(es, "Nombre", "Name")}
                    input { class: FIELD, value: name(), maxlength: "128",
                        oninput: move |event| name.set(event.value()),
                    }
                }
                button { class: BUTTON,
                    onclick: move |_| {
                        busy.set(true);
                        spawn(async move {
                            let dialog = rfd::AsyncFileDialog::new();
                            #[cfg(any(windows, target_os = "macos"))]
                            let dialog = dialog.set_parent(dioxus::desktop::window().window.as_ref());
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
                    p { class: "break-all font-mono text-sm", "{library.display()}" }
                    label { class: "flex items-start gap-2",
                        input { r#type: "checkbox", checked: authorized(), onchange: move |event| authorized.set(event.checked()) }
                        {tr(es, "Confío en esta biblioteca para ejecutar código en mi equipo.", "I trust this library to run code on my computer.")}
                    }
                }
                button { class: BUTTON, disabled: !authorized() || path.read().is_none() || name.read().trim().is_empty(),
                    onclick: move |_| {
                        if busy() || !authorized() { return; }
                        let Some(library) = path.peek().clone() else { return; };
                        let label = name.peek().clone();
                        authorized.set(false);
                        update(rows, error, busy, None, move || module_config::add(label, library));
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
        li { class: "space-y-2 rounded border p-4",
            h2 { class: "font-semibold", "{module.name}" }
            p { class: "break-all font-mono text-sm", "{module.path.display()}" }
            p { {availability.label(es)} }
            div { class: "flex flex-wrap gap-2",
                button { class: BUTTON, disabled: busy, onclick: move |_| on_toggle.call(toggle.clone()),
                    if module.enabled { {tr(es, "Desactivar", "Disable")} } else { {tr(es, "Activar", "Enable")} }
                }
                button { class: BUTTON, disabled: busy, onclick: move |_| on_remove.call(remove.clone()),
                    {tr(es, "Eliminar", "Remove")}
                }
            }
        }
    }
}

fn update(
    mut rows: Signal<Vec<(Module, Availability)>>,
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
            Ok::<_, Error>(
                module_config::list()?
                    .into_iter()
                    .map(|module| {
                        let state = availability(&module, guard.as_deref());
                        (module, state)
                    })
                    .collect(),
            )
        })
        .await
        .unwrap_or(Err(Error::Invalid));
        let stopped = cancellation.is_some_and(|(mut active, cancellation)| {
            active.set(false);
            cancellation.load(Ordering::Acquire)
        });
        if !stopped {
            match result {
                Ok(entries) => rows.set(entries),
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
