use dioxus::prelude::*;

use ui::{
    tr, use_sidebar, AppIcon, Icon, Item, PageHeading, PreferencesPanel, PreferencesRoot, Sidebar,
    SidebarCollapsible, SidebarContent, SidebarFooter, SidebarGroup, SidebarGroupContent,
    SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu, SidebarMenuItem, SidebarMenuLabel,
    SidebarProvider, SidebarTopbar,
};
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

    let in_requests = matches!(route, Route::Home {});
    let in_settings = !in_requests;
    let section_title = if in_requests {
        tr(es, "Solicitudes", "Requests")
    } else {
        tr(es, "Ajustes", "Settings")
    };

    rsx! {
        Sidebar { collapsible: SidebarCollapsible::Icon,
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
                                    aria_current: in_requests.then_some("page"),
                                    "data-active": if in_requests { "true" } else { "false" },
                                    title: tr(es, "Solicitudes", "Requests"),
                                    SidebarMenuLabel { icon: Icon::Sign, label: tr(es, "Solicitudes", "Requests").to_owned() }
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
