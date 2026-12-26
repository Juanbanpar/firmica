use dioxus::prelude::*;
use firmica_core::preferences::{
    AppPreferences, DefaultFileFormat, OverwriteBehavior, ValidationModelPreference,
};
use ui::{
    tr, use_sidebar, Alert, AlertVariant, AppIcon, Button, ButtonSize, ButtonVariant, Card,
    Collapsible, DiagnosticCheck, DiagnosticStatus, Icon, Input, Item, PageHeading,
    PreferencesPanel, PreferencesRoot, SavedDrawingSettings, SavedTemplatesSettings, Sidebar,
    SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent, SidebarGroupLabel,
    SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuItem, SidebarMenuLabel, SidebarProvider,
    SidebarTopbar,
};
use views::{Home, Sign};

mod bridges;
mod browser_io;
mod views;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
pub(crate) enum Route {
    #[layout(WebNavbar)]
    #[route("/")]
    Home {},
    #[route("/sign")]
    Sign {},
    #[route("/diagnostics")]
    Diagnostics {},
    #[route("/settings")]
    Settings {},
}

const FAVICON: Asset = asset!("/assets/favicon.ico");

fn main() {
    dioxus::launch(App);
}

#[component]
fn Diagnostics() -> Element {
    let es = ui::use_spanish();
    let mut caps = use_signal(bridges::BrowserBridgeCapabilities::default);
    let mut uri_sample =
        use_signal(|| "afirma://sign?ver=4&format=PAdES&algorithm=SHA256withRSA".to_owned());
    let mut uri_parse_result = use_signal(|| None::<String>);

    use_future(move || async move {
        caps.set(bridges::probe_capabilities().await);
    });

    let c = caps();
    let checks = vec![
        DiagnosticCheck {
            label: tr(es, "Motor criptográfico WASM local", "Local WASM crypto engine").to_owned(),
            status: DiagnosticStatus::Ok,
            detail: tr(
                es,
                "PAdES, CAdES, XAdES, FacturaE, ASiC, JAdES, CB-AdES, PDF/A, eIDAS 2.0 y PKCS#12 en puro Rust sin subir archivos.",
                "Pure-Rust PAdES, CAdES, XAdES, FacturaE, ASiC, JAdES, CB-AdES, PDF/A, eIDAS 2.0, and PKCS#12 with zero uploads.",
            )
            .to_owned(),
        },
        DiagnosticCheck {
            label: tr(es, "Contexto seguro (HTTPS / localhost)", "Secure context (HTTPS / localhost)").to_owned(),
            status: if c.secure_context { DiagnosticStatus::Ok } else { DiagnosticStatus::Warn },
            detail: if c.secure_context {
                tr(es, "Activo: WebCrypto y puentes locales disponibles.", "Active: WebCrypto and local bridges available.").to_owned()
            } else {
                tr(es, "Abre la aplicación por HTTPS o localhost para habilitar todas las APIs.", "Serve over HTTPS or localhost to enable all browser crypto APIs.").to_owned()
            },
        },
        DiagnosticCheck {
            label: tr(es, "WebCrypto", "WebCrypto").to_owned(),
            status: if c.web_crypto { DiagnosticStatus::Ok } else { DiagnosticStatus::Unavailable },
            detail: tr(es, "Generación segura de sesiones y retos criptográficos.", "Cryptographically secure session and challenge generation.").to_owned(),
        },
        DiagnosticCheck {
            label: tr(es, "Extensión Web eID (UE PKCS#11)", "Web eID extension (EU PKCS#11)").to_owned(),
            status: if c.web_eid_detected { DiagnosticStatus::Ok } else { DiagnosticStatus::Info },
            detail: if c.web_eid_detected {
                tr(es, "Extensión Web eID detectada y lista.", "Web eID browser extension detected and ready.").to_owned()
            } else {
                tr(es, "No detectada. Opcional para tarjetas eID europeas (o usa el puente Firmica Escritorio).", "Not detected. Optional for EU eID cards (or use the Firmica Desktop bridge).").to_owned()
            },
        },
        DiagnosticCheck {
            label: tr(es, "WebUSB CCID (experimental)", "WebUSB CCID (experimental)").to_owned(),
            status: if c.web_usb { DiagnosticStatus::Info } else { DiagnosticStatus::Unavailable },
            detail: if c.web_usb {
                tr(es, "API WebUSB disponible en este navegador Chromium.", "WebUSB API available in this Chromium browser.").to_owned()
            } else {
                tr(es, "Solo disponible en navegadores Chromium; usa Firmica Escritorio en Firefox o Safari.", "Chromium browsers only; use Firmica Desktop on Firefox or Safari.").to_owned()
            },
        },
        DiagnosticCheck {
            label: tr(es, "Almacenamiento local de preferencias", "Local preferences storage").to_owned(),
            status: if c.local_storage { DiagnosticStatus::Ok } else { DiagnosticStatus::Warn },
            detail: if c.local_storage {
                tr(es, "Idioma, plantillas y ajustes guardados en este navegador.", "Language, templates, and defaults saved locally in this browser.").to_owned()
            } else {
                tr(es, "localStorage bloqueado; los ajustes serán temporales.", "localStorage blocked; settings will apply for this session only.").to_owned()
            },
        },
    ];

    rsx! {
        ui::Diagnostics { capabilities: ui::Capabilities::Web, checks }
        div { class: "page",
            Collapsible { title: tr(es, "Inspector de enlaces afirma:// (desarrolladores)", "afirma:// URI inspector (developers)").to_owned(),
                label { class: "field-label", "URI"
                    Input {
                        value: "{uri_sample}",
                        oninput: move |ev: FormEvent| uri_sample.set(ev.value()),
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        onclick: move |_| {
                            match firmica_protocol::ProtocolRequest::parse(&uri_sample.read()) {
                                Ok(req) => uri_parse_result.set(Some(format!(
                                    "OK · operation={} · version={}",
                                    req.operation.as_str(),
                                    req.version
                                ))),
                                Err(_) => uri_parse_result.set(Some(
                                    tr(es, "Enlace afirma:// no válido.", "Invalid afirma:// URI.").to_owned(),
                                )),
                            }
                        },
                        {tr(es, "Analizar enlace", "Parse URI")}
                    }
                }
                if let Some(res) = uri_parse_result() {
                    Alert { variant: AlertVariant::Info, "{res}" }
                }
            }
        }
    }
}

#[component]
fn App() -> Element {
    use_context_provider(firmica_core::Inbox::default);
    let verification_input = use_signal(|| None::<ui::SelectedDocument>);
    use_context_provider(|| ui::VerificationInput(verification_input));
    rsx! {
        document::Link { rel: "icon", href: FAVICON }
        ui::Stylesheet {}

        PreferencesRoot { Router::<Route> {} }
    }
}

#[component]
fn WebNavbar() -> Element {
    rsx! {
        SidebarProvider { class: "desktop-shell",
            WebSidebarLayout {}
        }
    }
}

#[component]
fn WebSidebarLayout() -> Element {
    let es = ui::use_spanish();
    let route = use_route::<Route>();
    let sidebar = use_sidebar();
    use_effect(use_reactive((&route,), move |_| {
        sidebar.close_mobile();
    }));

    let in_verify = matches!(route, Route::Home {});
    let in_sign = matches!(route, Route::Sign {});
    let in_settings = matches!(route, Route::Settings {} | Route::Diagnostics {});
    let section_title = if in_verify {
        tr(es, "Verificar", "Verify")
    } else if in_sign {
        tr(es, "Firmar", "Sign")
    } else {
        tr(es, "Ajustes", "Settings")
    };

    rsx! {
        Sidebar {
            SidebarHeader {
                div { class: "app-brand",
                    span { class: "brand-mark", AppIcon { icon: Icon::Sign } }
                    span { class: "app-brand-name", "Firmica" }
                }
            }
            SidebarContent {
                SidebarGroup {
                    SidebarGroupLabel { {tr(es, "Aplicación", "Application")} }
                    SidebarGroupContent {
                        SidebarMenu {
                            SidebarMenuItem {
                                Link {
                                    class: "dx-sidebar-menu-button",
                                    to: Route::Home {},
                                    aria_current: in_verify.then_some("page"),
                                    "data-active": if in_verify { "true" } else { "false" },
                                    title: tr(es, "Verificar", "Verify"),
                                    SidebarMenuLabel { icon: Icon::Verify, label: tr(es, "Verificar", "Verify").to_owned() }
                                }
                            }
                            SidebarMenuItem {
                                Link {
                                    class: "dx-sidebar-menu-button",
                                    to: Route::Sign {},
                                    aria_current: in_sign.then_some("page"),
                                    "data-active": if in_sign { "true" } else { "false" },
                                    title: tr(es, "Firmar", "Sign"),
                                    SidebarMenuLabel { icon: Icon::Sign, label: tr(es, "Firmar", "Sign").to_owned() }
                                }
                            }
                        }
                    }
                }
            }
            SidebarFooter {
                SidebarMenu {
                    SidebarMenuItem {
                        Link {
                            class: "dx-sidebar-menu-button",
                            to: Route::Settings {},
                            aria_current: in_settings.then_some("page"),
                            "data-active": if in_settings { "true" } else { "false" },
                            title: tr(es, "Ajustes", "Settings"),
                            SidebarMenuLabel { icon: Icon::Settings, label: tr(es, "Ajustes", "Settings").to_owned() }
                        }
                    }
                }
            }
        }
        SidebarInset {
            SidebarTopbar { title: section_title.to_owned() }
            div { class: "app-content", Outlet::<Route> {} }
        }
    }
}

#[component]
fn Settings() -> Element {
    let es = ui::use_spanish();
    let mut prefs = use_signal(AppPreferences::default);
    let mut feedback = use_signal(|| None::<(AlertVariant, String)>);

    use_future(move || async move {
        prefs.set(browser_io::load_preferences().await);
    });

    let mut persist = move |next: AppPreferences| {
        if let Err(err) = next.validate() {
            feedback.set(Some((AlertVariant::Destructive, err.to_string())));
            return;
        }
        prefs.set(next.clone());
        spawn(async move {
            let ok = browser_io::save_preferences(&next).await;
            feedback.set(Some(if ok {
                (
                    AlertVariant::Success,
                    tr(
                        es,
                        "Preferencias guardadas en este navegador.",
                        "Preferences saved in this browser.",
                    )
                    .to_owned(),
                )
            } else {
                (
                    AlertVariant::Warning,
                    tr(
                        es,
                        "No se pudo guardar en localStorage.",
                        "Could not write to localStorage.",
                    )
                    .to_owned(),
                )
            }));
        });
    };

    let current = prefs();

    rsx! {
        main { class: "page settings-page",
            PageHeading {
                title: tr(es, "Ajustes", "Settings").to_owned(),
                subtitle: tr(
                    es,
                    "Personaliza el idioma, el aspecto, las plantillas de firma y las preferencias avanzadas.",
                    "Customize language, appearance, signature templates, and advanced defaults.",
                )
                .to_owned(),
            }
            PreferencesPanel {}
            SavedDrawingSettings {}
            SavedTemplatesSettings {}

            Card {
                h2 { {tr(es, "Preferencias de firma y verificación", "Signing & verification defaults")} }
                label { class: "field-label", {tr(es, "Patrón de nombre de salida", "Output filename pattern")}
                    Input {
                        value: "{current.general.output_filename_template}",
                        placeholder: "{{stem}}-signed.{{ext}}",
                        oninput: move |ev: FormEvent| {
                            let mut next = prefs.peek().clone();
                            next.general.output_filename_template = ev.value();
                            prefs.set(next);
                        },
                    }
                }
                p { class: "supporting-text",
                    {tr(es, "Variables disponibles: {stem}, {ext}, {format}, {date}", "Available placeholders: {stem}, {ext}, {format}, {date}")}
                }
                Collapsible { title: tr(es, "Opciones avanzadas de formato y validación", "Advanced format & validation defaults").to_owned(),
                    label { class: "field-label", {tr(es, "Formato por defecto para otros archivos", "Default format for generic files")}
                        select {
                            class: "dx-input",
                            onchange: move |ev: FormEvent| {
                                let mut next = prefs.peek().clone();
                                next.signing.formats.other = match ev.value().as_str() {
                                    "asics_cades" => DefaultFileFormat::AsicSCades,
                                    "asice_cades" => DefaultFileFormat::AsicECades,
                                    "jades_flattened" => DefaultFileFormat::JadesFlattened,
                                    "cbades_attached" => DefaultFileFormat::CbadesAttached,
                                    _ => DefaultFileFormat::Cades,
                                };
                                persist(next);
                            },
                            option { value: "cades", selected: current.signing.formats.other == DefaultFileFormat::Cades, "CAdES (.csig)" }
                            option { value: "asics_cades", selected: current.signing.formats.other == DefaultFileFormat::AsicSCades, "ASiC-S (.asics)" }
                            option { value: "asice_cades", selected: current.signing.formats.other == DefaultFileFormat::AsicECades, "ASiC-E (.asice)" }
                            option { value: "jades_flattened", selected: current.signing.formats.other == DefaultFileFormat::JadesFlattened, "JAdES (.json)" }
                            option { value: "cbades_attached", selected: current.signing.formats.other == DefaultFileFormat::CbadesAttached, "CB-AdES (.cose)" }
                        }
                    }
                    label { class: "field-label", {tr(es, "Modelo de validación ETSI", "ETSI validation model")}
                        select {
                            class: "dx-input",
                            onchange: move |ev: FormEvent| {
                                let mut next = prefs.peek().clone();
                                next.verification.default_validation_model = match ev.value().as_str() {
                                    "chain" => ValidationModelPreference::Chain,
                                    "hybrid" => ValidationModelPreference::Hybrid,
                                    _ => ValidationModelPreference::Shell,
                                };
                                persist(next);
                            },
                            option { value: "shell", selected: current.verification.default_validation_model == ValidationModelPreference::Shell, "Shell" }
                            option { value: "chain", selected: current.verification.default_validation_model == ValidationModelPreference::Chain, "Chain" }
                            option { value: "hybrid", selected: current.verification.default_validation_model == ValidationModelPreference::Hybrid, "Hybrid" }
                        }
                    }
                    label { class: "field-label", {tr(es, "Colisiones de archivo", "Filename collisions")}
                        select {
                            class: "dx-input",
                            onchange: move |ev: FormEvent| {
                                let mut next = prefs.peek().clone();
                                next.general.overwrite_behavior = if ev.value() == "fail" {
                                    OverwriteBehavior::Fail
                                } else {
                                    OverwriteBehavior::AutoIncrement
                                };
                                persist(next);
                            },
                            option { value: "auto_increment", selected: current.general.overwrite_behavior == OverwriteBehavior::AutoIncrement, {tr(es, "Añadir sufijo numérico automáticamente", "Auto-increment suffix")} }
                            option { value: "fail", selected: current.general.overwrite_behavior == OverwriteBehavior::Fail, {tr(es, "Rechazar si existe", "Fail if destination exists")} }
                        }
                    }
                }
                div { class: "actions",
                    Button { variant: ButtonVariant::Primary, size: ButtonSize::Small, onclick: move |_| persist(prefs.peek().clone()),
                        {tr(es, "Guardar preferencias", "Save preferences")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        onclick: move |_| {
                            let snap = prefs.peek().clone();
                            spawn(async move {
                                if let Ok(json) = snap.to_json_pretty() {
                                    let _ = browser_io::download_bytes("firmica-preferences.json", "application/json", json.as_bytes()).await;
                                }
                            });
                        },
                        {tr(es, "Exportar JSON…", "Export JSON…")}
                    }
                    Button {
                        variant: ButtonVariant::Outline,
                        size: ButtonSize::Small,
                        onclick: move |_| {
                            spawn(async move {
                                if let Ok(Some(file)) = browser_io::pick_single_file(firmica_core::preferences::MAX_PREFERENCES_BYTES, ".json").await {
                                    if let Ok(text) = std::str::from_utf8(file.bytes()) {
                                        match AppPreferences::from_json_str(text) {
                                            Ok(loaded) => {
                                                let _ = browser_io::save_preferences(&loaded).await;
                                                prefs.set(loaded);
                                                feedback.set(Some((AlertVariant::Success, tr(es, "Preferencias importadas.", "Preferences imported.").to_owned())));
                                            }
                                            Err(e) => feedback.set(Some((AlertVariant::Destructive, e.to_string()))),
                                        }
                                    }
                                }
                            });
                        },
                        {tr(es, "Importar JSON…", "Import JSON…")}
                    }
                    Button { variant: ButtonVariant::Ghost, size: ButtonSize::Small, onclick: move |_| persist(AppPreferences::default()),
                        {tr(es, "Restablecer", "Reset defaults")}
                    }
                }
                if let Some((variant, msg)) = feedback() {
                    Alert { variant, "{msg}" }
                }
            }

            Card { class: "settings-group",
                Link { class: "settings-row", to: Route::Diagnostics {},
                    Item { label: tr(es, "Diagnóstico y estado del navegador", "Diagnostics & browser status").to_owned() }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}
