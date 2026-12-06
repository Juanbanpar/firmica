use crate::{nss_config, Route};
use dioxus::prelude::*;
use std::path::PathBuf;
use ui::{tr, Alert, AlertVariant, AppIcon, Button, ButtonVariant, Card, Icon, PageHeading};

#[component]
pub fn NssSetup() -> Element {
    let spanish = ui::use_spanish();
    let mut profiles = use_signal(nss_config::profiles);
    let mut active = use_signal(nss_config::selected_profile);
    let mut candidate = use_signal(|| None::<PathBuf>);
    let mut busy = use_signal(|| false);
    let mut failed = use_signal(|| false);
    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            Link { class: "back-link", to: Route::Settings {},
                AppIcon { icon: Icon::Back }
                {tr(spanish, "Ajustes", "Settings")}
            }
            PageHeading {
                title: tr(spanish, "Perfil de Firefox", "Firefox profile").to_owned(),
                subtitle: tr(spanish, "Elige qué perfil de Firefox usar para leer certificados.", "Choose which Firefox profile to use for certificates.").to_owned(),
            }
            Card {
                if let Ok(Some(path)) = active.read().as_ref().map(|path| path.as_ref()) {
                    Alert { variant: AlertVariant::Success,
                        {tr(spanish, "Perfil activo:", "Active profile:")} " {path.display()}"
                    }
                } else if active.read().is_err() {
                    Alert { variant: AlertVariant::Destructive,
                        {tr(spanish, "El perfil guardado ya no está disponible.", "The saved profile is no longer available.")}
                    }
                } else if let Ok(Some(auto)) = nss_config::active_profile() {
                    Alert { variant: AlertVariant::Info,
                        {tr(spanish, "Perfil predeterminado detectado automáticamente:", "Auto-detected default profile:")} " {auto.display()}"
                    }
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
                                if profile.is_default { " · " {tr(spanish, "predeterminado", "default")} }
                                if !profile.available { " · " {tr(spanish, "no disponible", "unavailable")} }
                            }
                        }
                    }
                }
                div { class: "actions",
                    Button { disabled: busy(), onclick: move |_| profiles.set(nss_config::profiles()),
                        AppIcon { icon: Icon::Refresh }
                        {tr(spanish, "Actualizar", "Refresh")}
                    }
                    Button { disabled: busy(),
                        onclick: move |_| {
                            busy.set(true);
                            spawn(async move {
                                if let Some(folder) =
                                    super::signing::form::file_dialog().pick_folder().await
                                {
                                    candidate.set(Some(folder.path().to_owned()));
                                }
                                busy.set(false);
                            });
                        },
                        {tr(spanish, "Elegir otra carpeta…", "Choose another folder…")}
                    }
                    if !matches!(&*active.read(), Ok(None)) {
                        Button { variant: ButtonVariant::Ghost, disabled: busy(),
                            onclick: move |_| {
                                let result = nss_config::select_profile(None);
                                failed.set(result.is_err());
                                if result.is_ok() { active.set(Ok(None)); }
                            },
                            {tr(spanish, "Quitar perfil", "Clear profile")}
                        }
                    }
                }
                if let Some(path) = candidate.read().as_ref() {
                    p { class: "technical-value", "{path.display()}" }
                    Button { variant: ButtonVariant::Primary, disabled: busy(),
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
                if failed() {
                    Alert { variant: AlertVariant::Destructive,
                        {tr(spanish, "No se pudo guardar el perfil. Comprueba que contiene cert9.db y key4.db.", "Could not save the profile. Check that it contains cert9.db and key4.db.")}
                    }
                }
            }
        }
    }
}
