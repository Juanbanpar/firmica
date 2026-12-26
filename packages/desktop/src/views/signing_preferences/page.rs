use super::{
    formats::{CadesTab, FacturaeTab, PadesTab, XadesTab},
    general::GeneralTab,
    keystore_policies::KeystoreAndPoliciesTab,
    trust_eidas2::TrustEidas2Tab,
};
use crate::{
    signing_config::{self, SigningConfig, SigningConfigError},
    tsa_config,
    views::file_dialog,
    Route,
};
use dioxus::prelude::*;
use ui::{
    tr, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant, Card,
    Icon, PageHeading, TabContent, TabList, TabTrigger, Tabs,
};

#[derive(Clone, PartialEq, Eq)]
enum Banner {
    Success(String),
    Error(String),
}

fn sync_legacy_tsa(cfg: &SigningConfig) {
    let trimmed = cfg.tsa.url.trim();
    let url = (!trimmed.is_empty()).then_some(trimmed);
    let _ = tsa_config::save(cfg.tsa.enabled, url);
}

#[component]
pub fn SigningPreferences() -> Element {
    let es = ui::use_spanish();
    let initial = use_hook(|| match signing_config::load() {
        Ok(cfg) => (cfg, None),
        Err(err) => (SigningConfig::default(), Some(err.to_string())),
    });
    let config_path_display = use_hook(|| {
        signing_config::config_path()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| "config.toml".to_owned())
    });

    let mut saved = use_signal(|| initial.0.clone());
    let mut draft = use_signal(|| initial.0.clone());
    let mut banner = use_signal(|| initial.1.clone().map(Banner::Error));
    let mut busy = use_signal(|| false);
    let mut confirm_reset = use_signal(|| false);

    let dirty = *draft.read() != *saved.read();
    let path_for_copy = config_path_display.clone();

    let clear_banner = EventHandler::new(move |()| {
        banner.set(None);
        confirm_reset.set(false);
    });

    rsx! {
        main { class: "page settings-page", lang: if es { "es" } else { "en" },
            Link { class: "back-link", to: Route::Settings {},
                AppIcon { icon: Icon::Back }
                {tr(es, "Ajustes", "Settings")}
            }
            PageHeading {
                title: tr(
                    es,
                    "Preferencias de firma y cripto-agilidad",
                    "Signing & crypto-agility preferences",
                ).to_owned(),
                subtitle: tr(
                    es,
                    "Configura algoritmos, políticas, formatos por fichero, FacturaE, almacenes de claves y proxy. Todos los ajustes se guardan en un archivo TOML editable manualmente.",
                    "Configure algorithms, signature policies, per-file formats, FacturaE, keystores, and proxy settings. Every option is stored in a manually editable TOML file.",
                ).to_owned(),
            }

            Card {
                div { class: "card-header-row",
                    h2 { {tr(es, "Archivo de configuración (config.toml)", "Configuration file (config.toml)")} }
                    if dirty {
                        Badge { variant: BadgeVariant::Warning,
                            {tr(es, "Cambios sin guardar", "Unsaved changes")}
                        }
                    }
                }
                div { class: "prefs-config-path",
                    span { class: "technical-value wrap-value", "{config_path_display}" }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        onclick: move |_| {
                            let path_value = path_for_copy.clone();
                            let copied_msg = tr(
                                es,
                                "Ruta copiada al portapapeles.",
                                "Config path copied to clipboard.",
                            ).to_owned();
                            spawn(async move {
                                let eval = document::eval(
                                    "const text = await dioxus.recv(); try { await navigator.clipboard.writeText(text); return true; } catch { return false; }",
                                );
                                if eval.send(path_value).is_ok()
                                    && eval.join::<bool>().await.unwrap_or(false)
                                {
                                    banner.set(Some(Banner::Success(copied_msg)));
                                }
                            });
                        },
                        AppIcon { icon: Icon::Copy }
                        {tr(es, "Copiar ruta", "Copy path")}
                    }
                }
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Puedes editar este archivo directamente en cualquier editor de texto y pulsar «Recargar desde disco» para validar y aplicar tus cambios.",
                        "You can edit this file directly in any text editor and click “Reload from disk” to validate and apply your changes.",
                    )}
                }
                if let Some(msg) = banner() {
                    match msg {
                        Banner::Success(text) => rsx! {
                            Alert { variant: AlertVariant::Success, "{text}" }
                        },
                        Banner::Error(text) => rsx! {
                            Alert { variant: AlertVariant::Destructive, "{text}" }
                        },
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        disabled: busy() || !dirty,
                        onclick: move |_| {
                            let to_save = draft.read().clone();
                            busy.set(true);
                            banner.set(None);
                            let ok_msg = tr(
                                es,
                                "Configuración validada y guardada en config.toml.",
                                "Configuration validated and saved to config.toml.",
                            ).to_owned();
                            spawn(async move {
                                let res = tokio::task::spawn_blocking(move || {
                                    signing_config::save(&to_save)?;
                                    sync_legacy_tsa(&to_save);
                                    Ok::<SigningConfig, SigningConfigError>(to_save)
                                })
                                .await
                                .unwrap_or_else(|_| Err(SigningConfigError::Storage("save task failed".into())));
                                match res {
                                    Ok(persisted) => {
                                        saved.set(persisted);
                                        banner.set(Some(Banner::Success(ok_msg)));
                                    }
                                    Err(err) => {
                                        banner.set(Some(Banner::Error(err.to_string())));
                                    }
                                }
                                busy.set(false);
                            });
                        },
                        AppIcon { icon: Icon::Done }
                        {tr(es, "Guardar cambios", "Save changes")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        disabled: busy(),
                        onclick: move |_| {
                            busy.set(true);
                            banner.set(None);
                            let ok_msg = tr(
                                es,
                                "Configuración recargada y validada desde disco.",
                                "Configuration reloaded and validated from disk.",
                            ).to_owned();
                            spawn(async move {
                                let res = tokio::task::spawn_blocking(|| {
                                    let loaded = signing_config::load()?;
                                    sync_legacy_tsa(&loaded);
                                    Ok::<SigningConfig, SigningConfigError>(loaded)
                                })
                                .await
                                .unwrap_or_else(|_| Err(SigningConfigError::Storage("reload task failed".into())));
                                match res {
                                    Ok(loaded) => {
                                        draft.set(loaded.clone());
                                        saved.set(loaded);
                                        confirm_reset.set(false);
                                        banner.set(Some(Banner::Success(ok_msg)));
                                    }
                                    Err(err) => {
                                        banner.set(Some(Banner::Error(err.to_string())));
                                    }
                                }
                                busy.set(false);
                            });
                        },
                        AppIcon { icon: Icon::Refresh }
                        {tr(es, "Recargar desde disco", "Reload from disk")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        disabled: busy(),
                        onclick: move |_| {
                            busy.set(true);
                            banner.set(None);
                            let ok_msg = tr(
                                es,
                                "Configuración importada, validada y guardada.",
                                "Configuration imported, validated, and saved.",
                            ).to_owned();
                            spawn(async move {
                                if let Some(file) = file_dialog()
                                    .add_filter("TOML", &["toml"])
                                    .pick_file()
                                    .await
                                {
                                    let path = file.path().to_owned();
                                    let res = tokio::task::spawn_blocking(move || {
                                        let imported = signing_config::import_from(&path)?;
                                        sync_legacy_tsa(&imported);
                                        Ok::<SigningConfig, SigningConfigError>(imported)
                                    })
                                    .await
                                    .unwrap_or(Err(SigningConfigError::InvalidFile));
                                    match res {
                                        Ok(imported) => {
                                            draft.set(imported.clone());
                                            saved.set(imported);
                                            banner.set(Some(Banner::Success(ok_msg)));
                                        }
                                        Err(err) => {
                                            banner.set(Some(Banner::Error(err.to_string())));
                                        }
                                    }
                                }
                                busy.set(false);
                            });
                        },
                        {tr(es, "Importar…", "Import…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        disabled: busy(),
                        onclick: move |_| {
                            let to_export = draft.read().clone();
                            busy.set(true);
                            banner.set(None);
                            let ok_msg = tr(
                                es,
                                "Configuración exportada correctamente.",
                                "Configuration exported successfully.",
                            ).to_owned();
                            spawn(async move {
                                if let Some(file) = file_dialog()
                                    .set_file_name("firmica-config.toml")
                                    .add_filter("TOML", &["toml"])
                                    .save_file()
                                    .await
                                {
                                    let path = file.path().to_owned();
                                    let res = tokio::task::spawn_blocking(move || {
                                        signing_config::export_to(&path, &to_export)
                                    })
                                    .await
                                    .unwrap_or(Err(SigningConfigError::InvalidFile));
                                    match res {
                                        Ok(()) => banner.set(Some(Banner::Success(ok_msg))),
                                        Err(err) => banner.set(Some(Banner::Error(err.to_string()))),
                                    }
                                }
                                busy.set(false);
                            });
                        },
                        {tr(es, "Exportar…", "Export…")}
                    }
                    if confirm_reset() {
                        Button {
                            variant: ButtonVariant::Destructive,
                            disabled: busy(),
                            onclick: move |_| {
                                busy.set(true);
                                confirm_reset.set(false);
                                banner.set(None);
                                let ok_msg = tr(
                                    es,
                                    "Valores predeterminados restaurados.",
                                    "Default preferences restored.",
                                ).to_owned();
                                spawn(async move {
                                    let res = tokio::task::spawn_blocking(|| {
                                        let defaults = signing_config::reset()?;
                                        sync_legacy_tsa(&defaults);
                                        Ok::<SigningConfig, SigningConfigError>(defaults)
                                    })
                                    .await
                                    .unwrap_or_else(|_| Err(SigningConfigError::Storage("reset task failed".into())));
                                    match res {
                                        Ok(defaults) => {
                                            draft.set(defaults.clone());
                                            saved.set(defaults);
                                            banner.set(Some(Banner::Success(ok_msg)));
                                        }
                                        Err(err) => banner.set(Some(Banner::Error(err.to_string()))),
                                    }
                                    busy.set(false);
                                });
                            },
                            {tr(es, "Confirmar restauración", "Confirm reset")}
                        }
                        Button {
                            variant: ButtonVariant::Ghost,
                            disabled: busy(),
                            onclick: move |_| confirm_reset.set(false),
                            {tr(es, "Cancelar", "Cancel")}
                        }
                    } else {
                        Button {
                            variant: ButtonVariant::Ghost,
                            disabled: busy(),
                            onclick: move |_| {
                                banner.set(None);
                                confirm_reset.set(true);
                            },
                            {tr(es, "Restaurar", "Restore defaults")}
                        }
                    }
                }
            }

            Tabs { default_value: "general".to_owned(),
                TabList { class: "prefs-tabs-list".to_owned(),
                    TabTrigger { value: "general".to_owned(), {tr(es, "General", "General")} }
                    TabTrigger { value: "pades".to_owned(), "PAdES (PDF)" }
                    TabTrigger { value: "cades".to_owned(), "CAdES" }
                    TabTrigger { value: "xades".to_owned(), "XAdES" }
                    TabTrigger { value: "facturae".to_owned(), "FacturaE" }
                    TabTrigger { value: "keystore".to_owned(),
                        {tr(es, "Almacenes y políticas", "Keystores & policies")}
                    }
                    TabTrigger { value: "trust".to_owned(),
                        {tr(es, "Confianza y eIDAS 2.0", "Trust & eIDAS 2.0")}
                    }
                }
                TabContent { value: "general".to_owned(),
                    GeneralTab { es, draft, on_edit: clear_banner }
                }
                TabContent { value: "pades".to_owned(),
                    PadesTab { es, draft, on_edit: clear_banner }
                }
                TabContent { value: "cades".to_owned(),
                    CadesTab { es, draft, on_edit: clear_banner }
                }
                TabContent { value: "xades".to_owned(),
                    XadesTab { es, draft, on_edit: clear_banner }
                }
                TabContent { value: "facturae".to_owned(),
                    FacturaeTab { es, draft, on_edit: clear_banner }
                }
                TabContent { value: "keystore".to_owned(),
                    KeystoreAndPoliciesTab { es, draft, on_edit: clear_banner }
                }
                TabContent { value: "trust".to_owned(),
                    TrustEidas2Tab { es, draft, on_edit: clear_banner }
                }
            }
        }
    }
}
