use dioxus::prelude::*;

use ui::Navbar;
use views::Home;

mod invocation;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod local_tls;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod module_config;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod nss_config;
#[cfg(target_os = "macos")]
mod private_fs;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod signing;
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

const MAIN_CSS: Asset = asset!("/assets/tailwind.css");

fn main() {
    if let Err(error) = invocation::launch(App) {
        eprintln!("Firmica: {error}");
        std::process::exit(1);
    }
}

#[component]
fn App() -> Element {
    use_context_provider(invocation::inbox);
    rsx! {
        document::Link { rel: "stylesheet", href: MAIN_CSS }

        Router::<Route> {}
    }
}

/// A desktop-specific Router around the shared `Navbar` component
/// which allows us to use the desktop-specific `Route` enum.
#[component]
fn DesktopNavbar() -> Element {
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let browser_setup = rsx! { Link { to: Route::BrowserSetup {}, "Browser setup" } };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let browser_setup = VNode::empty();
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    let pkcs11_setup = rsx! { Link { to: Route::Pkcs11Setup {}, "PKCS#11" } };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let pkcs11_setup = VNode::empty();
    rsx! {
        Navbar {
            Link {
                to: Route::Home {},
                "Home"
            }
            Link {
                to: Route::LocalSigning {},
                "Sign a document"
            }
            Link {
                to: Route::Diagnostics {},
                "Diagnostics"
            }
            {browser_setup}
            {pkcs11_setup}
        }

        Outlet::<Route> {}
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
    rsx! { views::LocalSigning {} }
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
