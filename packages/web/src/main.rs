use dioxus::prelude::*;

use ui::Navbar;
use views::Home;

mod views;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
enum Route {
    #[layout(WebNavbar)]
    #[route("/")]
    Home {},
    #[route("/diagnostics")]
    Diagnostics {},
}

const FAVICON: Asset = asset!("/assets/favicon.ico");

fn main() {
    dioxus::launch(App);
}

#[component]
fn Diagnostics() -> Element {
    rsx! { ui::Diagnostics { capabilities: ui::Capabilities::Web } }
}

#[component]
fn App() -> Element {
    use_context_provider(firmica_core::Inbox::default);
    rsx! {
        document::Link { rel: "icon", href: FAVICON }
        ui::Stylesheet {}

        Router::<Route> {}
    }
}

/// A web-specific Router around the shared `Navbar` component
/// which allows us to use the web-specific `Route` enum.
#[component]
fn WebNavbar() -> Element {
    rsx! {
        Navbar {
            Link {
                to: Route::Home {},
                "Home"
            }
            Link {
                to: Route::Diagnostics {},
                "Diagnostics"
            }
        }

        Outlet::<Route> {}
    }
}
