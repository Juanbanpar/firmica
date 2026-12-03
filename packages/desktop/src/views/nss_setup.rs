use crate::{nss_config, Route};
use dioxus::prelude::*;
use std::path::PathBuf;
use ui::{tr, Button, ButtonVariant};

#[component]
pub fn NssSetup() -> Element {
    let mut language = use_signal(|| true);
    let spanish = language();
    let mut profiles = use_signal(nss_config::profiles);
    let mut active = use_signal(nss_config::selected_profile);
    let mut candidate = use_signal(|| None::<PathBuf>);
    let mut busy = use_signal(|| false);
    let mut failed = use_signal(|| false);
    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            header { class: "page-heading",
                h1 { {tr(spanish, "Perfil de Firefox", "Firefox profile")} }
                Button { variant: ButtonVariant::Ghost, onclick: move |_| language.set(!spanish), if spanish { "English" } else { "Español" } }
            }
            if let Ok(Some(path)) = active.read().as_ref().map(|path| path.as_ref()) {
                p { class: "wrap-value", {tr(spanish, "Perfil activo", "Active profile")} " · " "{path.display()}" }
            } else if active.read().is_err() {
                p { role: "alert", {tr(spanish, "El perfil guardado no está disponible.", "The saved profile is unavailable.")} }
            }
            label { class: "field-label", {tr(spanish, "Perfiles detectados", "Detected profiles")}
                select { class: "dx-input", disabled: busy(),
                    onchange: move |event| {
                        if !busy() {
                            candidate.set(event.value().parse::<usize>().ok()
                                .and_then(|index| profiles.peek().get(index).cloned())
                                .filter(|profile| profile.available)
                                .map(|profile| profile.path));
                        }
                    },
                    option { value: "", {tr(spanish, "Elige un perfil", "Choose a profile")} }
                    for (index, profile) in profiles.read().iter().enumerate() {
                        option { value: "{index}", disabled: !profile.available,
                            "{profile.name} · {profile.path.display()}"
                            if !profile.available { " · " {tr(spanish, "no disponible", "unavailable")} }
                        }
                    }
                }
            }
            Button { disabled: busy(), onclick: move |_| profiles.set(nss_config::profiles()),
                {tr(spanish, "Actualizar perfiles", "Refresh profiles")}
            }
            Button { disabled: busy(),
                onclick: move |_| {
                    busy.set(true);
                    spawn(async move {
                        if let Some(folder) = rfd::AsyncFileDialog::new().pick_folder().await {
                            candidate.set(Some(folder.path().to_owned()));
                        }
                        busy.set(false);
                    });
                },
                {tr(spanish, "Elegir otra carpeta", "Choose another folder")}
            }
            if let Some(path) = candidate.read().as_ref() {
                p { class: "technical-value", "{path.display()}" }
                Button { disabled: busy(),
                    onclick: move |_| {
                        if !busy() {
                            let path = candidate.peek().clone();
                            let saved = nss_config::select_profile(path.as_deref());
                            failed.set(saved.is_err());
                            if saved.is_ok() {
                                active.set(nss_config::selected_profile());
                                candidate.set(None);
                            }
                        }
                    },
                    {tr(spanish, "Usar este perfil", "Use this profile")}
                }
            }
            if !matches!(&*active.read(), Ok(None)) {
                Button { disabled: busy(),
                    onclick: move |_| {
                        let result = nss_config::select_profile(None);
                        failed.set(result.is_err());
                        if result.is_ok() { active.set(Ok(None)); }
                    },
                    {tr(spanish, "Quitar el perfil activo", "Clear active profile")}
                }
            }
            if failed() {
                p { role: "alert", {tr(spanish, "No se pudo guardar el perfil. Comprueba que tiene cert9.db y key4.db.", "Could not save the profile. Check that it contains cert9.db and key4.db.")} }
            }
            Link { to: Route::LocalSigning {}, {tr(spanish, "Volver a firmar", "Back to signing")} }
        }
    }
}
