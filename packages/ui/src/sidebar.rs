//! Collapsible Sidebar layout adapted from Dioxus Components (v0.7).

use crate::{tr, use_spanish, AppIcon, Button, ButtonSize, ButtonVariant, Icon};
use dioxus::prelude::*;

const SIDEBAR_STORAGE_KEY: &str = "org.firmica.sidebar-open";

fn persist_sidebar(open: bool) {
    let value = if open { "1" } else { "0" };
    let _ = document::eval(&format!(
        "try {{ localStorage.setItem('{SIDEBAR_STORAGE_KEY}', '{value}'); }} catch {{}}"
    ));
}

/// How the desktop sidebar collapses when toggled.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum SidebarCollapsible {
    /// Shrinks to an icon-only rail on wide viewports.
    #[default]
    Icon,
    /// Hides completely off-canvas when collapsed.
    Offcanvas,
    /// Always expanded on wide viewports.
    None,
}

impl SidebarCollapsible {
    fn attr(self) -> &'static str {
        match self {
            Self::Icon => "icon",
            Self::Offcanvas => "offcanvas",
            Self::None => "none",
        }
    }
}

/// Reactive state shared across the [`SidebarProvider`] subtree.
#[derive(Clone, Copy)]
pub struct SidebarContext {
    open: Signal<bool>,
    mobile_open: Signal<bool>,
}

impl SidebarContext {
    /// Whether the desktop sidebar is currently expanded.
    pub fn is_open(self) -> bool {
        (self.open)()
    }

    /// Toggle desktop expansion or narrow-viewport drawer visibility.
    pub fn toggle(mut self) {
        let next = !*self.open.peek();
        self.open.set(next);
        persist_sidebar(next);
    }

    /// Toggle the narrow-viewport drawer sheet.
    pub fn toggle_mobile(mut self) {
        self.mobile_open.toggle();
    }

    /// Close the narrow-viewport drawer (for example, after navigating).
    pub fn close_mobile(mut self) {
        if *self.mobile_open.peek() {
            self.mobile_open.set(false);
        }
    }
}

/// Access the enclosing [`SidebarProvider`] state.
pub fn use_sidebar() -> SidebarContext {
    use_context::<SidebarContext>()
}

/// Root provider managing sidebar expansion, mobile drawer state and Ctrl/Cmd+B shortcut.
#[component]
pub fn SidebarProvider(
    #[props(default = true)] default_open: bool,
    #[props(default)] class: String,
    children: Element,
) -> Element {
    let mut open = use_signal(|| default_open);
    let mut mobile_open = use_signal(|| false);
    let ctx = SidebarContext { open, mobile_open };
    use_context_provider(|| ctx);
    use_future(move || async move {
        let stored = document::eval(&format!(
            "try {{ return localStorage.getItem('{SIDEBAR_STORAGE_KEY}'); }} catch {{ return null; }}"
        ))
        .join::<Option<String>>()
        .await;
        if let Ok(Some(value)) = stored {
            match value.as_str() {
                "0" => open.set(false),
                "1" => open.set(true),
                _ => {}
            }
        }
    });
    let state = if open() { "expanded" } else { "collapsed" };
    rsx! {
        div {
            class: "dx-sidebar-wrapper {class}",
            "data-slot": "sidebar-wrapper",
            "data-state": state,
            "data-mobile-open": if mobile_open() { "true" } else { "false" },
            onkeydown: move |event: KeyboardEvent| {
                let modifiers = event.modifiers();
                if (modifiers.ctrl() || modifiers.meta())
                    && matches!(event.key(), Key::Character(ref c) if c.eq_ignore_ascii_case("b"))
                {
                    event.prevent_default();
                    ctx.toggle();
                } else if event.key() == Key::Escape && *mobile_open.peek() {
                    mobile_open.set(false);
                }
            },
            {children}
        }
    }
}

/// Vertical navigation sidebar with collapsible rail and narrow-screen slide-over drawer.
#[component]
pub fn Sidebar(
    #[props(default)] collapsible: SidebarCollapsible,
    #[props(default)] class: String,
    children: Element,
) -> Element {
    let ctx = use_sidebar();
    let es = use_spanish();
    let state = if (ctx.open)() {
        "expanded"
    } else {
        "collapsed"
    };
    let mobile_open = (ctx.mobile_open)();
    rsx! {
        if mobile_open {
            div {
                class: "dx-sidebar-backdrop",
                "aria-hidden": "true",
                onclick: move |_| ctx.close_mobile(),
            }
        }
        aside {
            class: "dx-sidebar {class}",
            "data-slot": "sidebar",
            "data-state": state,
            "data-collapsible": collapsible.attr(),
            "data-mobile-open": if mobile_open { "true" } else { "false" },
            aria_label: tr(es, "Navegación principal", "Main navigation"),
            {children}
        }
    }
}

/// Top header region inside [`Sidebar`].
#[component]
pub fn SidebarHeader(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        div { class: "dx-sidebar-header {class}", "data-slot": "sidebar-header", {children} }
    }
}

/// Scrollable body region inside [`Sidebar`].
#[component]
pub fn SidebarContent(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        nav { class: "dx-sidebar-content {class}", "data-slot": "sidebar-content", {children} }
    }
}

/// Bottom footer region inside [`Sidebar`].
#[component]
pub fn SidebarFooter(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        div { class: "dx-sidebar-footer {class}", "data-slot": "sidebar-footer", {children} }
    }
}

/// Logical group of navigation items inside [`SidebarContent`].
#[component]
pub fn SidebarGroup(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        div { class: "dx-sidebar-group {class}", "data-slot": "sidebar-group", {children} }
    }
}

/// Small uppercase heading for a [`SidebarGroup`].
#[component]
pub fn SidebarGroupLabel(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        div { class: "dx-sidebar-group-label {class}", "data-slot": "sidebar-group-label", {children} }
    }
}

/// Container for the menu items within a [`SidebarGroup`].
#[component]
pub fn SidebarGroupContent(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        div { class: "dx-sidebar-group-content {class}", "data-slot": "sidebar-group-content", {children} }
    }
}

/// Unordered list of [`SidebarMenuItem`] rows.
#[component]
pub fn SidebarMenu(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        ul { class: "dx-sidebar-menu {class}", "data-slot": "sidebar-menu", {children} }
    }
}

/// Single list item inside [`SidebarMenu`].
#[component]
pub fn SidebarMenuItem(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        li { class: "dx-sidebar-menu-item {class}", "data-slot": "sidebar-menu-item", {children} }
    }
}

/// Styled navigation label + icon used inside a [`SidebarMenuItem`] link or button.
#[component]
pub fn SidebarMenuLabel(icon: Icon, label: String) -> Element {
    rsx! {
        span { class: "dx-sidebar-menu-inner",
            AppIcon { icon }
            span { class: "dx-sidebar-menu-text", "{label}" }
        }
    }
}

/// Button to collapse/expand the desktop sidebar or open the narrow-screen drawer.
#[component]
pub fn SidebarTrigger(#[props(default)] class: String) -> Element {
    let ctx = use_sidebar();
    let es = use_spanish();
    rsx! {
        Button {
            variant: ButtonVariant::Ghost,
            size: ButtonSize::Icon,
            class: "dx-sidebar-trigger dx-sidebar-trigger-desktop {class}",
            aria_label: tr(es, "Alternar barra lateral", "Toggle sidebar"),
            title: tr(es, "Alternar barra lateral (Ctrl+B)", "Toggle sidebar (Ctrl+B)"),
            onclick: move |_| ctx.toggle(),
            AppIcon { icon: Icon::PanelLeft }
        }
        Button {
            variant: ButtonVariant::Ghost,
            size: ButtonSize::Icon,
            class: "dx-sidebar-trigger dx-sidebar-trigger-mobile {class}",
            aria_label: tr(es, "Abrir navegación", "Open navigation"),
            onclick: move |_| ctx.toggle_mobile(),
            AppIcon { icon: Icon::PanelLeft }
        }
    }
}

/// Main content region beside the [`Sidebar`].
#[component]
pub fn SidebarInset(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        div { class: "dx-sidebar-inset {class}", "data-slot": "sidebar-inset", {children} }
    }
}

/// Compact top bar inside [`SidebarInset`] with the [`SidebarTrigger`] and current section name.
#[component]
pub fn SidebarTopbar(title: String, #[props(default)] class: String) -> Element {
    rsx! {
        header { class: "dx-sidebar-topbar {class}", "data-slot": "sidebar-topbar",
            SidebarTrigger {}
            span { class: "dx-sidebar-topbar-divider", "aria-hidden": "true" }
            span { class: "dx-sidebar-topbar-title", "{title}" }
        }
    }
}
