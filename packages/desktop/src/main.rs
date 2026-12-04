use dioxus::prelude::*;

use ui::{tr, AppIcon, Icon, Item, Navbar, PageHeading, PreferencesPanel, PreferencesRoot};
use views::Home;

mod invocation;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
use desktop::{local_tls, module_config, nss_config, signing};
mod views;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
enum Route {
    #[layout(DesktopNavbar)]
    #[route("/")]
    Home {},
    #[route("/sign")]
    LocalSigning {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/sign/java")]
    JavaSigning {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/sign/pkcs8")]
    Pkcs8Signing {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/certificates")]
    PublicCertificates {},
    #[route("/verify")]
    Verify {},
    #[route("/settings")]
    Settings {},
    #[route("/diagnostics")]
    Diagnostics {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/browser")]
    BrowserSetup {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/pkcs11")]
    Pkcs11Setup {},
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    #[route("/firefox")]
    NssSetup {},
}

fn main() {
    if let Err(error) = invocation::launch(App) {
        eprintln!("Firmica: {error}");
        std::process::exit(1);
    }
}

#[component]
fn App() -> Element {
    let input = use_signal(|| None);
    use_context_provider(|| ui::VerificationInput(input));
    use_context_provider(invocation::inbox);
    rsx! {
        ui::Stylesheet {}

        PreferencesRoot { Router::<Route> {} }
    }
}

#[component]
fn DesktopNavbar() -> Element {
    let es = ui::use_spanish();
    let route = use_route::<Route>();
    let verifying = matches!(route, Route::Verify {});
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let signing = matches!(
        route,
        Route::Home {} | Route::LocalSigning {} | Route::JavaSigning {} | Route::Pkcs8Signing {}
    );
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let signing = matches!(route, Route::Home {} | Route::LocalSigning {});
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let certificate_page = matches!(route, Route::PublicCertificates {});
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let certificate_page = false;
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let certificates = rsx! {
        Link { to: Route::PublicCertificates {}, aria_current: certificate_page.then_some("page"),
            Item { label: tr(es, "Certificados", "Certificates").to_owned(), icon: Icon::Certificate }
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let certificates = VNode::empty();
    rsx! {
        div { class: "app-shell desktop-shell",
            aside { class: "app-sidebar",
                div { class: "app-brand", span { class: "brand-mark", AppIcon { icon: Icon::Sign } } span { "Firmica" } }
                Navbar {
                    Link { to: Route::Home {}, aria_current: signing.then_some("page"),
                        Item { label: tr(es, "Firmar", "Sign").to_owned(), icon: Icon::Sign }
                    }
                    {certificates}
                    Link { to: Route::Verify {}, aria_current: verifying.then_some("page"),
                        Item { label: tr(es, "Verificar", "Verify").to_owned(), icon: Icon::Verify }
                    }
                    Link { to: Route::Settings {}, aria_current: (!verifying && !signing && !certificate_page).then_some("page"),
                        Item { label: tr(es, "Ajustes", "Settings").to_owned(), icon: Icon::Settings }
                    }
                }
            }
            div { class: "app-content", Outlet::<Route> {} }
        }
    }
}

#[component]
fn Verify() -> Element {
    rsx! { ui::VerificationPage { on_pick: verification_pick } }
}

fn verification_pick(limit: usize) -> ui::DocumentPicker {
    Box::pin(async move {
        #[cfg(any(target_os = "linux", target_os = "macos", windows))]
        {
            use secrecy::ExposeSecretMut;
            let Some(file) = rfd::AsyncFileDialog::new().pick_file().await else {
                return Ok(None);
            };
            let path = file.path().to_owned();
            let name = path.file_name().ok_or(())?.to_string_lossy().into_owned();
            let bytes = tokio::task::spawn_blocking(move || {
                let mut bytes = signing::read_bounded(&path, limit).map_err(|_| ())?;
                Ok(std::mem::take(bytes.expose_secret_mut()))
            })
            .await
            .map_err(|_| ())??;
            Ok(Some(ui::SelectedDocument::new(name, bytes)))
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
        {
            let _ = limit;
            Err(())
        }
    })
}

#[component]
fn Settings() -> Element {
    let es = ui::use_spanish();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let providers = rsx! {
        Link { class: "settings-row", to: Route::BrowserSetup {},
            Item { label: tr(es, "Firma desde el navegador", "Browser signing").to_owned() }
            AppIcon { icon: Icon::Next }
        }
        Link { class: "settings-row", to: Route::Pkcs11Setup {},
            Item { label: tr(es, "Módulos PKCS#11", "PKCS#11 modules").to_owned() }
            AppIcon { icon: Icon::Next }
        }
        Link { class: "settings-row", to: Route::NssSetup {},
            Item { label: tr(es, "Perfil de Firefox", "Firefox profile").to_owned() }
            AppIcon { icon: Icon::Next }
        }
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let providers = VNode::empty();
    rsx! {
        main { class: "page settings-page",
            PageHeading { title: tr(es, "Ajustes", "Settings").to_owned() }
            PreferencesPanel {}
            ui::SavedDrawingSettings {}
            ui::Card { class: "settings-group",
                {providers}
                Link { class: "settings-row", to: Route::Diagnostics {},
                    Item { label: tr(es, "Diagnóstico", "Diagnostics").to_owned() }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}

#[component]
fn Diagnostics() -> Element {
    let capabilities = if cfg!(any(target_os = "linux", target_os = "macos", windows)) {
        ui::Capabilities::Desktop
    } else {
        ui::Capabilities::ReviewOnly
    };
    rsx! { ui::Diagnostics { capabilities } }
}

#[component]
fn LocalSigning() -> Element {
    rsx! { Home {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn BrowserSetup() -> Element {
    rsx! { views::BrowserSetup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn Pkcs11Setup() -> Element {
    rsx! { views::Pkcs11Setup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn NssSetup() -> Element {
    rsx! { views::NssSetup {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn JavaSigning() -> Element {
    rsx! { views::LocalSigning { java_file: true } }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn Pkcs8Signing() -> Element {
    rsx! { views::LocalSigning { pkcs8_file: true } }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
fn PublicCertificates() -> Element {
    rsx! { views::PublicCertificates {} }
}
