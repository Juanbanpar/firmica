use crate::{
    browser_trust::{self, TrustReport, TrustState},
    handler_status::{self, HandlerError, HandlerState},
    local_tls::{self, ProfileStatus, Profiles},
    views::file_dialog,
    Route,
};
use dioxus::prelude::*;
use std::path::PathBuf;
use ui::{
    Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant, Card,
    Collapsible, Icon, Input, PageHeading, TabContent, TabList, TabTrigger, Tabs,
};

enum Change {
    Ensure,
    Refresh,
    Initialize(Option<String>),
    Renew,
    InstallTrust,
    RemoveTrust,
    SetDefaultHandler,
    Add(String),
    Remove(String),
    SelfTest,
    ExportCa(PathBuf),
}

enum Notice {
    SelfTestPassed,
    Renewed,
    TrustInstalled,
    TrustRemoved,
    HandlerRegistered,
    Exported(PathBuf),
    Copied,
}

enum SetupError {
    Tls(local_tls::Error),
    Trust(browser_trust::Error),
    Handler(HandlerError),
}

struct Snapshot {
    profile: Option<ProfileStatus>,
    trust: Option<TrustReport>,
    handler: HandlerState,
    notice: Option<Notice>,
}

fn inspect_trust(profile: Option<&ProfileStatus>) -> Option<TrustReport> {
    let status = profile?;
    browser_trust::inspect(&status.trust_certificate, &status.fingerprint).ok()
}

impl Change {
    fn apply(self) -> Result<Snapshot, SetupError> {
        let profiles = Profiles::system().map_err(SetupError::Tls)?;
        let (profile, trust_override, notice) = match self {
            Self::Ensure => {
                let status = profiles
                    .ensure_initialized()
                    .and_then(local_tls::Profile::status)
                    .map_err(SetupError::Tls)?;
                (Some(status), None, None)
            }
            Self::Refresh => (profiles.status().map_err(SetupError::Tls)?, None, None),
            Self::Initialize(origin) => {
                let status = profiles
                    .initialize_profile(origin.as_deref())
                    .and_then(local_tls::Profile::status)
                    .map_err(SetupError::Tls)?;
                (Some(status), None, None)
            }
            Self::Renew => {
                let previously_trusted = profiles
                    .status()
                    .ok()
                    .flatten()
                    .and_then(|old| inspect_trust(Some(&old)))
                    .is_some_and(|report| report.any_trusted());
                let status = profiles
                    .renew()
                    .and_then(local_tls::Profile::status)
                    .map_err(SetupError::Tls)?;
                let trust_after = if previously_trusted {
                    browser_trust::install_all(&status.trust_certificate, &status.fingerprint).ok()
                } else {
                    None
                };
                (Some(status), trust_after, Some(Notice::Renewed))
            }
            Self::InstallTrust => {
                let status = profiles
                    .ensure_initialized()
                    .and_then(local_tls::Profile::status)
                    .map_err(SetupError::Tls)?;
                let report =
                    browser_trust::install_all(&status.trust_certificate, &status.fingerprint)
                        .map_err(SetupError::Trust)?;
                (Some(status), Some(report), Some(Notice::TrustInstalled))
            }
            Self::RemoveTrust => {
                let status = profiles
                    .status()
                    .map_err(SetupError::Tls)?
                    .ok_or(SetupError::Tls(local_tls::Error::Missing))?;
                let report =
                    browser_trust::remove_all(&status.trust_certificate, &status.fingerprint)
                        .map_err(SetupError::Trust)?;
                (Some(status), Some(report), Some(Notice::TrustRemoved))
            }
            Self::SetDefaultHandler => {
                handler_status::set_default().map_err(SetupError::Handler)?;
                let status = profiles.status().map_err(SetupError::Tls)?;
                (status, None, Some(Notice::HandlerRegistered))
            }
            Self::Add(origin) => (
                Some(
                    profiles
                        .update_origin(origin, true)
                        .map_err(SetupError::Tls)?,
                ),
                None,
                None,
            ),
            Self::Remove(origin) => (
                Some(
                    profiles
                        .update_origin(origin, false)
                        .map_err(SetupError::Tls)?,
                ),
                None,
                None,
            ),
            Self::SelfTest => (
                Some(profiles.self_test().map_err(SetupError::Tls)?),
                None,
                Some(Notice::SelfTestPassed),
            ),
            Self::ExportCa(path) => {
                profiles
                    .export_trust_certificate(&path)
                    .map_err(SetupError::Tls)?;
                (
                    profiles.status().map_err(SetupError::Tls)?,
                    None,
                    Some(Notice::Exported(path)),
                )
            }
        };
        let trust = trust_override.or_else(|| inspect_trust(profile.as_ref()));
        let handler = handler_status::inspect();
        Ok(Snapshot {
            profile,
            trust,
            handler,
            notice,
        })
    }
}

#[component]
pub fn BrowserSetup() -> Element {
    let mut profile = use_signal(|| None::<ProfileStatus>);
    let mut trust = use_signal(|| None::<TrustReport>);
    let mut handler = use_signal(|| HandlerState::Unavailable);
    let mut loaded = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut origin = use_signal(String::new);
    let mut error = use_signal(|| None::<SetupError>);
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
                .unwrap_or_else(|_| {
                    Err(SetupError::Tls(
                        std::io::Error::other("profile task interrupted").into(),
                    ))
                });
            match result {
                Ok(snapshot) => {
                    if let Some(status) = snapshot.profile.as_ref() {
                        crate::invocation::refresh_browser_origins(&status.origins);
                    }
                    error.set(None);
                    notice.set(snapshot.notice);
                    profile.set(snapshot.profile);
                    trust.set(snapshot.trust);
                    handler.set(snapshot.handler);
                    loaded.set(true);
                    if clear_origin {
                        origin.set(String::new());
                    }
                }
                Err(failure) => {
                    if refresh {
                        loaded.set(false);
                        profile.set(None);
                        trust.set(None);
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
    let trust_report = trust.read();
    let handler_state = handler.read().clone();
    let has_profile = profile.is_some();
    let all_trusted = trust_report.as_ref().is_some_and(TrustReport::all_trusted);
    let any_trusted = trust_report.as_ref().is_some_and(TrustReport::any_trusted);
    let can_install_trust = trust_report
        .as_ref()
        .is_some_and(TrustReport::can_install_any);

    let (badge_variant, status_label) = if busy() {
        (BadgeVariant::Secondary, t("Comprobando…", "Checking…"))
    } else if has_profile && all_trusted && handler_state == HandlerState::FirmicaActive {
        (BadgeVariant::Success, t("Listo", "Ready"))
    } else if has_profile && any_trusted {
        (
            BadgeVariant::Success,
            t("Confianza activa", "Browser trust active"),
        )
    } else if has_profile {
        (
            BadgeVariant::Warning,
            t("Falta activar confianza", "Browser trust needed"),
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
                    "Activa la conexión segura local con tus navegadores y gestiona los sitios web autorizados.",
                    "Enable the secure local connection with your browsers and manage authorized websites.",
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
                            {t("Comprobar conexión", "Test connection")}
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
                        p { {setup_error_text(error, es)} }
                        if matches!(error, SetupError::Tls(local_tls::Error::Invalid)) {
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
                                "Certificado local renovado conservando los sitios autorizados. Pulsa «Activar confianza en navegadores» para actualizar tus navegadores.",
                                "Local certificate renewed while keeping authorized websites. Click \"Enable browser trust\" to update your browsers.",
                            )}
                        },
                        Notice::TrustInstalled => rsx! {
                            {t(
                                "Confianza activada. Si el navegador ya estaba abierto, recarga la página o reinícialo.",
                                "Browser trust enabled. If your browser was already open, reload the page or restart it.",
                            )}
                        },
                        Notice::TrustRemoved => rsx! {
                            {t(
                                "Certificado local eliminado de los almacenes de confianza de usuario.",
                                "Local certificate removed from user trust stores.",
                            )}
                        },
                        Notice::HandlerRegistered => rsx! {
                            {t(
                                "Firmica registrado para enlaces afirma://.",
                                "Firmica registered for afirma:// links.",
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
                    h2 { {t("1. Confianza en navegadores", "1. Browser trust")} }
                    p { class: "supporting-text",
                        {t(
                            "Firmica genera un certificado exclusivo para tu usuario, restringido técnicamente solo a 127.0.0.1 y localhost (la clave de la CA se destruye al crearse).",
                            "Firmica generates a per-user certificate technically restricted solely to 127.0.0.1 and localhost (the CA signing key is discarded immediately after creation).",
                        )}
                    }
                    if let Some(report) = trust_report.as_ref() {
                        if !report.targets.is_empty() {
                            ul { id: "browser-trust-targets", class: "divided-list",
                                for target in &report.targets {
                                    li { key: "{target.label}", class: "list-row",
                                        span { "{target.label}" }
                                        Badge {
                                            variant: match target.state {
                                                TrustState::Trusted => BadgeVariant::Success,
                                                TrustState::NotTrusted => BadgeVariant::Warning,
                                                TrustState::ToolUnavailable => BadgeVariant::Outline,
                                            },
                                            match target.state {
                                                TrustState::Trusted => t("Confiado", "Trusted"),
                                                TrustState::NotTrusted => t("Sin activar", "Not enabled"),
                                                TrustState::ToolUnavailable => t("Requiere herramienta del sistema", "System tool missing"),
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "actions",
                        if can_install_trust {
                            Button {
                                id: "browser-trust-install",
                                variant: ButtonVariant::Primary,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| apply(Change::InstallTrust),
                                if any_trusted {
                                    {t("Actualizar confianza en navegadores", "Update browser trust")}
                                } else {
                                    {t("Activar confianza en navegadores", "Enable browser trust")}
                                }
                            }
                        }
                        if any_trusted {
                            Button {
                                id: "browser-trust-remove",
                                variant: ButtonVariant::Ghost,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| apply(Change::RemoveTrust),
                                {t("Quitar confianza", "Remove trust")}
                            }
                        }
                    }

                    Collapsible {
                        title: t("Configuración manual y detalles técnicos", "Manual setup and technical details").to_owned(),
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
                                variant: ButtonVariant::Outline,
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
                                        variant: ButtonVariant::Outline,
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
                                            "En macOS, Chrome y Safari usan el Llavero. El botón superior añade ca.pem solo a tu llavero de inicio de sesión con confianza SSL.",
                                            "On macOS, Chrome and Safari use Keychain. The button above adds ca.pem only to your login keychain with SSL trust.",
                                        )}
                                    } else if cfg!(windows) {
                                        {t(
                                            "En Windows, Chrome, Edge y Firefox usan el almacén de usuario actual (Entidades de certificación raíz de confianza) sin requerir permisos de administrador.",
                                            "On Windows, Chrome, Edge, and Firefox use the Current User Trusted Root Certification Authorities store without requiring administrator rights.",
                                        )}
                                    } else {
                                        {t(
                                            "En Linux, el botón superior usa certutil en ~/.pki/nssdb (Chrome/Chromium/Edge) y en tus perfiles detectados de Firefox. Si falta certutil, instala el paquete libnss3-tools / nss-tools.",
                                            "On Linux, the button above uses certutil on ~/.pki/nssdb (Chrome/Chromium/Edge) and your detected Firefox profiles. If certutil is missing, install libnss3-tools / nss-tools.",
                                        )}
                                    }
                                }
                            }
                        }
                    }
                }

                Card {
                    h2 { {t("2. Enlaces afirma:// desde el navegador", "2. Browser afirma:// links")} }
                    div { class: "list-row",
                        span {
                            match &handler_state {
                                HandlerState::FirmicaActive => t(
                                    "Firmica está configurado como aplicación predeterminada para afirma://.",
                                    "Firmica is set as the default application for afirma:// links.",
                                ).to_owned(),
                                HandlerState::OtherHandler(other) => if es {
                                    format!("Actualmente otro programa gestiona afirma:// ({other}).")
                                } else {
                                    format!("Another application currently handles afirma:// ({other}).")
                                },
                                HandlerState::NotRegistered => t(
                                    "Firmica aún no está registrado para enlaces afirma://.",
                                    "Firmica is not registered for afirma:// links yet.",
                                ).to_owned(),
                                HandlerState::Unavailable => t(
                                    "No se pudo comprobar el gestor predeterminado en este entorno.",
                                    "Could not query the default handler in this environment.",
                                ).to_owned(),
                            }
                        }
                        Badge {
                            variant: match handler_state {
                                HandlerState::FirmicaActive => BadgeVariant::Success,
                                HandlerState::OtherHandler(_) | HandlerState::NotRegistered => BadgeVariant::Warning,
                                HandlerState::Unavailable => BadgeVariant::Outline,
                            },
                            match handler_state {
                                HandlerState::FirmicaActive => t("Activo", "Active"),
                                HandlerState::OtherHandler(_) => t("Otro programa", "Other app"),
                                HandlerState::NotRegistered => t("Sin registrar", "Not set"),
                                HandlerState::Unavailable => t("Desconocido", "Unknown"),
                            }
                        }
                    }
                    if matches!(handler_state, HandlerState::OtherHandler(_) | HandlerState::NotRegistered)
                        && !cfg!(target_os = "macos")
                    {
                        div { class: "actions",
                            Button {
                                id: "browser-handler-register",
                                variant: ButtonVariant::Primary,
                                size: ButtonSize::Small,
                                disabled: busy(),
                                onclick: move |_| apply(Change::SetDefaultHandler),
                                {t("Establecer Firmica como predeterminado", "Set Firmica as default")}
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
                }
            } else if loaded() {
                Card {
                    h2 { {t("Crear perfil TLS local", "Create local TLS profile")} }
                    p { class: "supporting-text",
                        {t(
                            "Para firmar desde páginas web compatibles con AutoFirma, Firmica crea un certificado local privado en 127.0.0.1 válido durante un año.",
                            "To sign from AutoFirma-compatible websites, Firmica creates a private local certificate on 127.0.0.1 valid for one year.",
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

fn setup_error_text(error: &SetupError, es: bool) -> &'static str {
    match error {
        SetupError::Tls(tls) => tls_error_text(tls, es),
        SetupError::Trust(trust) => {
            let (spanish, english) = match trust {
                browser_trust::Error::ToolUnavailable => (
                    "No se encontró la herramienta del sistema para instalar la confianza (en Linux, instala libnss3-tools / nss-tools) o usa la configuración manual inferior.",
                    "The system tool required to install browser trust was not found (on Linux, install libnss3-tools / nss-tools), or use manual setup below.",
                ),
                browser_trust::Error::InvalidCa => (
                    "El certificado local de Firmica no superó la validación de seguridad.",
                    "Firmica's local certificate failed security validation.",
                ),
                browser_trust::Error::OperationFailed | browser_trust::Error::Io(_) => (
                    "No se pudo actualizar la confianza del navegador (¿se canceló el diálogo del sistema?). Puedes reintentarlo o usar la configuración manual.",
                    "Could not update browser trust (was the system prompt cancelled?). Retry or use manual setup below.",
                ),
            };
            if es {
                spanish
            } else {
                english
            }
        }
        SetupError::Handler(handler) => {
            let (spanish, english) = match handler {
                HandlerError::DesktopEntryMissing => (
                    "No se encontró el archivo de integración de escritorio (firmica.desktop o handler.ps1). Instala el paquete oficial de Firmica.",
                    "Desktop integration file (firmica.desktop or handler.ps1) was not found. Install the packaged Firmica bundle.",
                ),
                HandlerError::NotSupported => (
                    "El registro automático no está disponible en esta plataforma.",
                    "Automatic handler registration is not available on this platform.",
                ),
                HandlerError::Failed => (
                    "No se pudo registrar Firmica como gestor predeterminado para afirma://.",
                    "Could not register Firmica as the default handler for afirma://.",
                ),
            };
            if es {
                spanish
            } else {
                english
            }
        }
    }
}

fn tls_error_text(error: &local_tls::Error, es: bool) -> &'static str {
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
