use crate::{
    local_tls::{self, ProfileStatus, Profiles},
    views::file_dialog,
    Route,
};
use dioxus::prelude::*;
use std::path::PathBuf;
use ui::{
    Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant, Card,
    Icon, Input, PageHeading, TabContent, TabList, TabTrigger, Tabs,
};

enum Change {
    Ensure,
    Refresh,
    Initialize(Option<String>),
    Renew,
    Add(String),
    Remove(String),
    SelfTest,
    ExportCa(PathBuf),
}

enum Notice {
    SelfTestPassed,
    Renewed,
    Exported(PathBuf),
    Copied,
}

impl Change {
    fn apply(self) -> Result<(Option<ProfileStatus>, Option<Notice>), local_tls::Error> {
        let profiles = Profiles::system()?;
        match self {
            Self::Ensure => Ok((Some(profiles.ensure_initialized()?.status()?), None)),
            Self::Refresh => Ok((profiles.status()?, None)),
            Self::Initialize(origin) => Ok((
                Some(profiles.initialize_profile(origin.as_deref())?.status()?),
                None,
            )),
            Self::Renew => Ok((Some(profiles.renew()?.status()?), Some(Notice::Renewed))),
            Self::Add(origin) => Ok((Some(profiles.update_origin(origin, true)?), None)),
            Self::Remove(origin) => Ok((Some(profiles.update_origin(origin, false)?), None)),
            Self::SelfTest => Ok((Some(profiles.self_test()?), Some(Notice::SelfTestPassed))),
            Self::ExportCa(path) => {
                profiles.export_trust_certificate(&path)?;
                Ok((profiles.status()?, Some(Notice::Exported(path))))
            }
        }
    }
}

#[component]
pub fn BrowserSetup() -> Element {
    let mut profile = use_signal(|| None::<ProfileStatus>);
    let mut loaded = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut origin = use_signal(String::new);
    let mut error = use_signal(|| None::<local_tls::Error>);
    let mut notice = use_signal(|| None::<Notice>);
    let mut apply = move |change: Change| {
        if busy() {
            return;
        }
        busy.set(true);
        let refresh = matches!(change, Change::Refresh | Change::Ensure);
        let clear_origin = matches!(change, Change::Initialize(_) | Change::Add(_));
        spawn(async move {
            let result = tokio::task::spawn_blocking(move || change.apply())
                .await
                .unwrap_or_else(|_| Err(std::io::Error::other("profile task interrupted").into()));
            match result {
                Ok((snapshot, feedback)) => {
                    if let Some(status) = snapshot.as_ref() {
                        crate::invocation::refresh_browser_origins(&status.origins);
                    }
                    error.set(None);
                    notice.set(feedback);
                    profile.set(snapshot);
                    loaded.set(true);
                    if clear_origin {
                        origin.set(String::new());
                    }
                }
                Err(failure) => {
                    if refresh {
                        loaded.set(false);
                        profile.set(None);
                    }
                    notice.set(None);
                    error.set(Some(failure));
                }
            }
            busy.set(false);
        });
    };
    use_future(move || async move { apply(Change::Ensure) });

    let es = ui::use_spanish();
    let t = |es_text, en_text| if es { es_text } else { en_text };
    let profile = profile.read();
    let has_profile = profile.is_some();
    let origin_count = profile.as_ref().map_or(0, |status| status.origins.len());
    let (badge_variant, status_label) = if busy() {
        (BadgeVariant::Secondary, t("Comprobando…", "Checking…"))
    } else if has_profile && origin_count > 0 {
        (BadgeVariant::Success, t("Listo", "Ready"))
    } else if has_profile {
        (
            BadgeVariant::Warning,
            t(
                "Perfil creado · sin sitios",
                "Profile ready · no websites yet",
            ),
        )
    } else if loaded() {
        (
            BadgeVariant::Secondary,
            t("Sin configurar", "Not configured"),
        )
    } else {
        (BadgeVariant::Destructive, t("No disponible", "Unavailable"))
    };

    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            Link { class: "back-link", to: Route::Settings {},
                AppIcon { icon: Icon::Back }
                {t("Ajustes", "Settings")}
            }
            PageHeading {
                title: t("Firma desde el navegador", "Browser signing").to_owned(),
                subtitle: t(
                    "Configura el certificado local en 127.0.0.1 y gestiona los sitios web autorizados.",
                    "Set up the local certificate on 127.0.0.1 and manage authorized websites.",
                ).to_owned(),
            }
            div { class: "status-row",
                div { id: "browser-tls-status", role: "status",
                    Badge { variant: badge_variant, "{status_label}" }
                }
                div { class: "actions",
                    if has_profile {
                        Button {
                            id: "browser-tls-self-test",
                            size: ButtonSize::Small,
                            disabled: busy(),
                            onclick: move |_| apply(Change::SelfTest),
                            {t("Comprobar TLS local", "Test local TLS")}
                        }
                    }
                    Button {
                        id: "browser-tls-refresh",
                        size: ButtonSize::Small,
                        disabled: busy(),
                        onclick: move |_| apply(Change::Refresh),
                        AppIcon { icon: Icon::Refresh }
                        {t("Actualizar", "Refresh")}
                    }
                }
            }
            if let Some(error) = error.read().as_ref() {
                Alert { id: "browser-tls-error".to_owned(), variant: AlertVariant::Destructive,
                    div { class: "stack",
                        p { {error_text(error, es)} }
                        if matches!(error, local_tls::Error::Invalid) {
                            div { class: "actions",
                                Button {
                                    id: "browser-tls-renew-expired",
                                    variant: ButtonVariant::Primary,
                                    size: ButtonSize::Small,
                                    disabled: busy(),
                                    onclick: move |_| apply(Change::Renew),
                                    {t("Renovar certificado local", "Renew local certificate")}
                                }
                            }
                        }
                    }
                }
            }
            if let Some(feedback) = notice.read().as_ref() {
                Alert { id: "browser-tls-notice".to_owned(), variant: AlertVariant::Success,
                    match feedback {
                        Notice::SelfTestPassed => rsx! {
                            {t(
                                "Comprobación correcta: el certificado local, la clave privada y 127.0.0.1 están listos.",
                                "Self-test passed: the local certificate, private key, and 127.0.0.1 listener are ready.",
                            )}
                        },
                        Notice::Renewed => rsx! {
                            {t(
                                "Certificado local renovado conservando los sitios autorizados. Actualiza la confianza del navegador con el nuevo certificado.",
                                "Local certificate renewed while keeping authorized websites. Update browser trust with the new certificate.",
                            )}
                        },
                        Notice::Exported(path) => rsx! {
                            {t("Copia de ca.pem guardada en ", "Saved a copy of ca.pem to ")}
                            span { class: "technical-value", "{path.display()}" }
                        },
                        Notice::Copied => rsx! {
                            {t("Huella SHA-256 copiada al portapapeles.", "SHA-256 fingerprint copied to clipboard.")}
                        },
                    }
                }
            }

            if let Some(status) = profile.as_ref() {
                if status.expires_soon {
                    Alert { id: "browser-tls-expiring".to_owned(), variant: AlertVariant::Warning,
                        div { class: "stack",
                            p {
                                {t(
                                    "Tu certificado local de navegador caduca pronto. Renuévalo para evitar interrupciones al firmar.",
                                    "Your local browser certificate expires soon. Renew it to avoid interruptions when signing.",
                                )}
                            }
                            div { class: "actions",
                                Button {
                                    id: "browser-tls-renew-soon",
                                    variant: ButtonVariant::Primary,
                                    size: ButtonSize::Small,
                                    disabled: busy(),
                                    onclick: move |_| apply(Change::Renew),
                                    {t("Renovar ahora", "Renew now")}
                                }
                            }
                        }
                    }
                }
                Card {
                    h2 { {t("1. Certificado de confianza local", "1. Local trust certificate")} }
                    p { class: "supporting-text",
                        {t(
                            "Comprueba la huella e importa este certificado únicamente en el navegador que vayas a usar. Firmica nunca modifica los almacenes de confianza automáticamente.",
                            "Verify the fingerprint and import this certificate into the browser you plan to use. Firmica never modifies browser or system trust stores automatically.",
                        )}
                    }
                    dl { class: "details",
                        dt { {t("Certificado de confianza", "Trust certificate")} }
                        dd { id: "browser-tls-ca", class: "technical-value", "{status.trust_certificate.display()}" }
                        dt { {t("Huella SHA-256", "SHA-256 fingerprint")} }
                        dd { id: "browser-tls-fingerprint", class: "technical-value", "{status.fingerprint}" }
                        dt { {t("Caduca", "Expires")} }
                        dd { id: "browser-tls-expires", "{status.expires}" }
                    }
                    div { class: "actions",
                        Button {
                            id: "browser-tls-export-ca",
                            variant: ButtonVariant::Primary,
                            size: ButtonSize::Small,
                            disabled: busy(),
                            onclick: move |_| {
                                if busy() {
                                    return;
                                }
                                spawn(async move {
                                    let destination = file_dialog()
                                        .set_file_name("firmica-local-ca.pem")
                                        .add_filter("PEM certificate", &["pem", "crt"])
                                        .save_file()
                                        .await
                                        .map(|file| file.path().to_owned());
                                    if let Some(path) = destination {
                                        apply(Change::ExportCa(path));
                                    }
                                });
                            },
                            {t("Guardar copia de ca.pem…", "Save copy of ca.pem…")}
                        }
                        {
                            let fingerprint = status.fingerprint.clone();
                            rsx! {
                                Button {
                                    id: "browser-tls-copy-fp",
                                    size: ButtonSize::Small,
                                    disabled: busy(),
                                    onclick: move |_| {
                                        if let Ok(encoded) = serde_json::to_string(&fingerprint) {
                                            let script = format!("navigator.clipboard?.writeText({encoded})");
                                            let _ = document::eval(&script);
                                            notice.set(Some(Notice::Copied));
                                        }
                                    },
                                    AppIcon { icon: Icon::Copy }
                                    {t("Copiar SHA-256", "Copy SHA-256")}
                                }
                            }
                        }
                        Button {
                            id: "browser-tls-renew",
                            variant: ButtonVariant::Ghost,
                            size: ButtonSize::Small,
                            disabled: busy(),
                            onclick: move |_| apply(Change::Renew),
                            AppIcon { icon: Icon::Refresh }
                            {t("Renovar certificado", "Renew certificate")}
                        }
                    }
                }

                Card {
                    h2 { {t("2. Importar en el navegador", "2. Import into your browser")} }
                    Tabs { default_value: "firefox".to_owned(),
                        TabList {
                            TabTrigger { value: "firefox".to_owned(), "Firefox" }
                            TabTrigger { value: "chromium".to_owned(), "Chrome / Chromium / Edge" }
                            TabTrigger { value: "system".to_owned(), {t("Notas del sistema", "System notes")} }
                        }
                        TabContent { value: "firefox".to_owned(),
                            ol { class: "setup-steps",
                                li { {t("Guarda una copia de ca.pem con el botón superior.", "Save a copy of ca.pem using the button above.")} }
                                li { {t("En Firefox abre Ajustes → Privacidad y seguridad → Certificados → Ver certificados → Entidades → Importar…", "In Firefox open Settings → Privacy & Security → Certificates → View Certificates → Authorities → Import…")} }
                                li { {t("Selecciona el archivo, marca «Confiar en esta CA para identificar sitios web» y comprueba que la huella SHA-256 coincide.", "Select the file, check \"Trust this CA to identify websites\", and verify the SHA-256 fingerprint matches.")} }
                            }
                        }
                        TabContent { value: "chromium".to_owned(),
                            ol { class: "setup-steps",
                                li { {t("Guarda una copia de ca.pem con el botón superior.", "Save a copy of ca.pem using the button above.")} }
                                li { {t("Abre Ajustes → Privacidad y seguridad → Seguridad → Gestionar certificados → Entidades → Importar.", "Open Settings → Privacy and security → Security → Manage certificates → Authorities → Import.")} }
                                li { {t("Marca la confianza para identificar sitios web y verifica la huella SHA-256 antes de confirmar.", "Enable trust for identifying websites and verify the SHA-256 fingerprint before confirming.")} }
                            }
                        }
                        TabContent { value: "system".to_owned(),
                            p { class: "supporting-text",
                                if cfg!(target_os = "macos") {
                                    {t(
                                        "En macOS, Chrome y Safari usan el Llavero. Importa ca.pem en el llavero de inicio de sesión y activa la confianza SSL solo para esta CA.",
                                        "On macOS, Chrome and Safari use Keychain. Import ca.pem into the login keychain and enable SSL trust for this CA.",
                                    )}
                                } else if cfg!(windows) {
                                    {t(
                                        "En Windows, Chrome y Edge usan el almacén de usuario actual (Entidades de certificación raíz de confianza).",
                                        "On Windows, Chrome and Edge use the Current User Trusted Root Certification Authorities store.",
                                    )}
                                } else {
                                    {t(
                                        "En Linux, Chromium usa su almacén NSS de usuario (~/.pki/nssdb) o el almacén del sistema según la distribución. Firefox usa siempre su propio perfil.",
                                        "On Linux, Chromium uses its user NSS store (~/.pki/nssdb) or the system store depending on your distro. Firefox always uses its own profile.",
                                    )}
                                }
                            }
                            p { class: "supporting-text",
                                {t(
                                    "La clave privada de la CA se descarta al crearse y el certificado está restringido exclusivamente a localhost y 127.0.0.1.",
                                    "The CA signing key is discarded after creation and the certificate is constrained strictly to localhost and 127.0.0.1.",
                                )}
                            }
                        }
                    }
                }

                Card {
                    h2 { {t("3. Sitios web autorizados", "3. Authorized websites")} }
                    p { class: "supporting-text",
                        {t(
                            "Puedes añadir un portal aquí o simplemente pulsar Firmar en el navegador: Firmica bloqueará la primera conexión y te permitirá autorizarlo en un clic.",
                            "Add a portal here or simply click Sign in your browser: Firmica blocks the first connection and lets you authorize it in one click.",
                        )}
                    }
                    if status.origins.is_empty() {
                        Alert { variant: AlertVariant::Info,
                            {t(
                                "Todavía no hay sitios autorizados. Añade uno abajo o inicia una firma desde el navegador para aprobarlo.",
                                "No authorized websites yet. Add one below or start signing from a browser to approve it.",
                            )}
                        }
                    } else {
                        ul { id: "browser-tls-origins", class: "divided-list",
                            for website in status.origins.iter().cloned() {
                                li { key: "{website}", class: "list-row",
                                    span { class: "technical-value", "{website}" }
                                    Button {
                                        variant: ButtonVariant::Destructive,
                                        size: ButtonSize::Small,
                                        disabled: busy(),
                                        aria_label: format!("{} {website}", t("Revocar", "Revoke")),
                                        onclick: move |_| apply(Change::Remove(website.clone())),
                                        {t("Revocar", "Revoke")}
                                    }
                                }
                            }
                        }
                    }
                    form { class: "stack",
                        onsubmit: move |event| {
                            event.prevent_default();
                            let value = origin.read().trim().to_owned();
                            if value.is_empty() {
                                return;
                            }
                            apply(Change::Add(value));
                        },
                        label { class: "field-label", r#for: "browser-tls-origin", {t("Añadir sitio web manualmente", "Add website manually")} }
                        Input {
                            id: "browser-tls-origin",
                            value: "{origin}",
                            placeholder: "https://sede.example.gob.es",
                            maxlength: "2048",
                            disabled: busy(),
                            required: true,
                            aria_describedby: "browser-tls-origin-help",
                            autocomplete: "off",
                            spellcheck: "false",
                            oninput: move |event: FormEvent| origin.set(event.value()),
                        }
                        p { id: "browser-tls-origin-help", class: "supporting-text",
                            {t("Esquema, dominio y puerto exactos, sin ruta ni barra final.", "Exact scheme, domain, and port, without path or trailing slash.")}
                        }
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Primary,
                                size: ButtonSize::Small,
                                id: "browser-tls-apply",
                                r#type: "submit",
                                disabled: busy() || origin.read().trim().is_empty(),
                                {t("Autorizar origen", "Authorize origin")}
                            }
                        }
                    }
                    p { class: "supporting-text",
                        {t("Los cambios se aplican al iniciar la siguiente sesión del navegador.", "Changes apply to the next browser session.")}
                    }
                }
            } else if loaded() {
                Card {
                    h2 { {t("Crear perfil TLS local", "Create local TLS profile")} }
                    p { class: "supporting-text",
                        {t(
                            "Para firmar desde páginas web compatibles con AutoFirma, Firmica crea un certificado local privado en 127.0.0.1 válido durante un año. No modifica el navegador automáticamente.",
                            "To sign from AutoFirma-compatible websites, Firmica creates a private local certificate on 127.0.0.1 valid for one year. It never modifies your browser automatically.",
                        )}
                    }
                    div { class: "actions",
                        Button {
                            id: "browser-tls-create",
                            variant: ButtonVariant::Primary,
                            disabled: busy(),
                            onclick: move |_| apply(Change::Initialize(None)),
                            {t("Crear perfil TLS local", "Create local TLS profile")}
                        }
                    }
                }
            }
        }
    }
}

fn error_text(error: &local_tls::Error, es: bool) -> &'static str {
    use local_tls::Error;

    let (spanish, english) = match error {
        Error::Origin => (
            "Comprueba el origen. Usa el esquema, dominio y puerto exactos, sin ruta ni comodines.",
            "Check the origin. Use the exact scheme, domain and port, without paths or wildcards.",
        ),
        Error::OriginLimit => ("La lista de orígenes está llena.", "The origin list is full."),
        Error::Permissions => (
            "Comprueba los permisos y la ubicación privada del perfil TLS.",
            "Check the permissions and private location of the TLS profile.",
        ),
        Error::Invalid => (
            "La identidad TLS es inválida o ha caducado. Renueva el perfil y actualiza la confianza del navegador.",
            "The TLS identity is invalid or expired. Renew the profile and update browser trust.",
        ),
        Error::DestinationExists => (
            "El archivo de destino ya existe. Elige otro nombre o ubicación.",
            "The destination file already exists. Choose a different name or location.",
        ),
        Error::Exists | Error::Missing => (
            "El perfil TLS ha cambiado. Actualiza su estado.",
            "The TLS profile changed. Refresh its status.",
        ),
        _ => (
            "No se pudo acceder al perfil TLS. Comprueba el directorio de configuración y vuelve a intentarlo.",
            "Could not access the TLS profile. Check the configuration directory and try again.",
        ),
    };
    if es {
        spanish
    } else {
        english
    }
}
