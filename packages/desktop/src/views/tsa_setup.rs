use crate::{
    tsa_config::{self, TsaConfig, TsaConfigError},
    Route,
};
use dioxus::prelude::*;
use ui::{
    tr, Alert, AlertVariant, AppIcon, Button, ButtonVariant, Card, CheckField, Icon, Input,
    PageHeading,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Notice {
    Saved,
    Cleared,
    InvalidUrl,
    StorageFailed,
}

#[component]
pub fn TsaSetup() -> Element {
    let es = ui::use_spanish();
    let initial = use_hook(|| tsa_config::load().unwrap_or_default());
    let mut enabled = use_signal(|| initial.enabled);
    let mut url = use_signal(|| initial.url.clone().unwrap_or_default());
    let mut saved_config = use_signal(move || initial);
    let mut notice = use_signal(|| None::<Notice>);

    let url_trimmed = url.read().trim().to_owned();
    let url_valid =
        url_trimmed.is_empty() || firmica_transport::tsa::validate_tsa_url(&url_trimmed).is_ok();
    let can_save = if enabled() {
        !url_trimmed.is_empty() && url_valid
    } else {
        url_valid
    };

    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            Link { class: "back-link", to: Route::Settings {},
                AppIcon { icon: Icon::Back }
                {tr(es, "Ajustes", "Settings")}
            }
            PageHeading {
                title: tr(es, "Sellado de tiempo (TSA)", "Timestamping (TSA)").to_owned(),
                subtitle: tr(
                    es,
                    "Configura un servidor RFC 3161 opcional para generar firmas CAdES-T, PAdES-T o XAdES-T al firmar localmente.",
                    "Configure an optional RFC 3161 server to produce CAdES-T, PAdES-T, or XAdES-T signatures when signing locally.",
                ).to_owned(),
            }
            Card {
                if let Some(active_url) = saved_config.read().active_url() {
                    Alert { variant: AlertVariant::Success,
                        {tr(es, "Sellado de tiempo activado por defecto:", "Timestamping enabled by default:")}
                        " "
                        span { class: "technical-value", "{active_url}" }
                    }
                } else {
                    Alert { variant: AlertVariant::Info,
                        {tr(
                            es,
                            "Desactivado por defecto. Firmica nunca contacta con servidores externos sin tu confirmación en la pantalla de revisión.",
                            "Disabled by default. Firmica never contacts external servers without your confirmation on the review screen.",
                        )}
                    }
                }
                CheckField {
                    id: "tsa-setup-enabled".to_owned(),
                    checked: enabled(),
                    on_change: move |checked: bool| {
                        notice.set(None);
                        enabled.set(checked);
                    },
                    {tr(
                        es,
                        "Solicitar sello de tiempo RFC 3161 al firmar localmente",
                        "Request an RFC 3161 timestamp when signing locally",
                    )}
                }
                label { class: "field-label",
                    {tr(es, "URL del servidor TSA (HTTPS)", "TSA server URL (HTTPS)")}
                    Input {
                        id: "tsa-setup-url".to_owned(),
                        r#type: "url".to_owned(),
                        value: url(),
                        placeholder: "https://tsa.example.org/tsr".to_owned(),
                        oninput: move |event: FormEvent| {
                            notice.set(None);
                            url.set(event.value());
                        },
                    }
                }
                p { class: "supporting-text",
                    {tr(
                        es,
                        "Solo se admiten direcciones públicas https:// sin credenciales incrustadas. Al firmar únicamente se envía el resumen SHA-256 de la firma, nunca el documento, y la respuesta se verifica criptográficamente (firma, resumen y nonce) antes de incrustarla.",
                        "Only public https:// endpoints without embedded credentials are accepted. Only the SHA-256 digest of the signature value is sent (never the document), and the response is cryptographically verified (signature, digest, and nonce) before embedding.",
                    )}
                }
                if !url_valid {
                    Alert { variant: AlertVariant::Warning,
                        {tr(
                            es,
                            "Introduce una URL pública con esquema https:// válida (sin direcciones locales ni privadas).",
                            "Enter a valid public https:// URL (local and private addresses are rejected).",
                        )}
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        id: "tsa-setup-save",
                        disabled: !can_save,
                        onclick: move |_| {
                            let current_url = url.peek().trim().to_owned();
                            let raw = (!current_url.is_empty()).then_some(current_url.as_str());
                            match tsa_config::save(enabled(), raw) {
                                Ok(saved) => {
                                    saved_config.set(saved);
                                    notice.set(Some(Notice::Saved));
                                }
                                Err(TsaConfigError::InvalidUrl) => {
                                    notice.set(Some(Notice::InvalidUrl));
                                }
                                Err(TsaConfigError::Storage(_)) => {
                                    notice.set(Some(Notice::StorageFailed));
                                }
                            }
                        },
                        {tr(es, "Guardar", "Save")}
                    }
                    if saved_config.read().url.is_some() || saved_config.read().enabled {
                        Button {
                            variant: ButtonVariant::Ghost,
                            id: "tsa-setup-clear",
                            onclick: move |_| match tsa_config::clear() {
                                Ok(()) => {
                                    enabled.set(false);
                                    url.set(String::new());
                                    saved_config.set(TsaConfig::default());
                                    notice.set(Some(Notice::Cleared));
                                }
                                Err(_) => notice.set(Some(Notice::StorageFailed)),
                            },
                            {tr(es, "Borrar configuración", "Clear settings")}
                        }
                    }
                }
                match notice() {
                    Some(Notice::Saved) => rsx! {
                        Alert { variant: AlertVariant::Success,
                            {tr(es, "Configuración de sellado de tiempo guardada.", "Timestamping settings saved.")}
                        }
                    },
                    Some(Notice::Cleared) => rsx! {
                        Alert { variant: AlertVariant::Info,
                            {tr(es, "Configuración de sellado de tiempo eliminada.", "Timestamping settings cleared.")}
                        }
                    },
                    Some(Notice::InvalidUrl) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "La URL TSA no es válida o no utiliza https:// público.", "The TSA URL is invalid or not a public https:// endpoint.")}
                        }
                    },
                    Some(Notice::StorageFailed) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "No se pudo guardar la configuración en el directorio privado.", "Could not save settings to the private configuration directory.")}
                        }
                    },
                    None => rsx! {},
                }
            }
        }
    }
}
