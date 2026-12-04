use dioxus::prelude::*;

use ui::{tr, AppIcon, Icon, Item, Navbar, PageHeading, PreferencesPanel, PreferencesRoot};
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
    #[route("/settings")]
    Settings {},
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

        PreferencesRoot { Router::<Route> {} }
    }
}

#[component]
fn WebNavbar() -> Element {
    let es = ui::use_spanish();
    let settings = !matches!(use_route::<Route>(), Route::Home {});
    rsx! {
        div { class: "app-shell desktop-shell",
            aside { class: "app-sidebar",
                div { class: "app-brand", span { class: "brand-mark", AppIcon { icon: Icon::Sign } } span { "Firmica" } }
                Navbar {
                    Link { to: Route::Home {}, aria_current: (!settings).then_some("page"),
                        Item { label: tr(es, "Solicitudes", "Requests").to_owned(), icon: Icon::Sign }
                    }
                    Link { to: Route::Settings {}, aria_current: settings.then_some("page"),
                        Item { label: tr(es, "Ajustes", "Settings").to_owned(), icon: Icon::Settings }
                    }
                }
            }
            div { class: "app-content", Outlet::<Route> {} }
        }
    }
}

#[component]
fn Settings() -> Element {
    let es = ui::use_spanish();
    rsx! {
        main { class: "page settings-page",
            PageHeading { title: tr(es, "Ajustes", "Settings").to_owned() }
            PreferencesPanel {}
            ui::Card { class: "settings-group",
                Link { class: "settings-row", to: Route::Diagnostics {},
                    Item { label: tr(es, "Diagnóstico", "Diagnostics").to_owned() }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}
