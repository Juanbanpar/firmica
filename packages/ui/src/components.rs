//! Adapted from Dioxus Components (v0.7, <https://dioxuslabs.com/components/>).
//! The bundled stylesheet carries the upstream MIT notice.

use crate::{AppIcon, Icon};
use dioxus::prelude::*;

const STYLE: Asset = asset!(
    "/assets/firmica.css",
    AssetOptions::css().with_minify(false)
);

/// Load the local theme and component styles once at the application root.
#[component]
pub fn Stylesheet() -> Element {
    rsx! {
        document::Meta { name: "color-scheme", content: "light dark" }
        document::Link { rel: "stylesheet", href: STYLE }
    }
}

/// Visual treatment for an action.
#[derive(Clone, Copy, Default, PartialEq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    #[default]
    Outline,
    Ghost,
    Destructive,
}

impl ButtonVariant {
    fn style(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
            Self::Outline => "outline",
            Self::Ghost => "ghost",
            Self::Destructive => "destructive",
        }
    }
}

/// Size density for a [`Button`].
#[derive(Clone, Copy, Default, PartialEq)]
pub enum ButtonSize {
    #[default]
    Default,
    Small,
    Icon,
}

impl ButtonSize {
    fn attr(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Small => "sm",
            Self::Icon => "icon",
        }
    }
}

/// Render a native button. Form submission requires an explicit `type="submit"`.
#[component]
pub fn Button(
    #[props(default)] variant: ButtonVariant,
    #[props(default)] size: ButtonSize,
    #[props(default = "button")] r#type: &'static str,
    #[props(default)] class: String,
    onclick: Option<EventHandler<MouseEvent>>,
    #[props(extends = GlobalAttributes)]
    #[props(extends = button)]
    attributes: Vec<Attribute>,
    children: Element,
) -> Element {
    rsx! {
        button {
            class: "dx-button {class}",
            "data-slot": "button",
            "data-style": variant.style(),
            "data-size": size.attr(),
            r#type,
            onclick: move |event| {
                if let Some(handler) = onclick {
                    handler.call(event);
                }
            },
            ..attributes,
            {children}
        }
    }
}

/// Group related content in a card. Supply an accessible name for landmark sections.
#[component]
pub fn Card(
    #[props(default)] class: String,
    ondragover: Option<EventHandler<DragEvent>>,
    ondragleave: Option<EventHandler<DragEvent>>,
    ondrop: Option<EventHandler<DragEvent>>,
    #[props(extends = GlobalAttributes)] attributes: Vec<Attribute>,
    children: Element,
) -> Element {
    rsx! {
        section {
            class: "dx-card {class}",
            "data-slot": "card",
            ondragover: move |event| {
                if let Some(handler) = ondragover {
                    handler.call(event);
                }
            },
            ondragleave: move |event| {
                if let Some(handler) = ondragleave {
                    handler.call(event);
                }
            },
            ondrop: move |event| {
                if let Some(handler) = ondrop {
                    handler.call(event);
                }
            },
            ..attributes,
            {children}
        }
    }
}

/// Render a native text, password or number input with the shared field style.
#[component]
pub fn Input(
    oninput: EventHandler<FormEvent>,
    spellcheck: Option<&'static str>,
    #[props(extends = GlobalAttributes)]
    #[props(extends = input)]
    attributes: Vec<Attribute>,
) -> Element {
    rsx! { input { class: "dx-input", "data-slot": "input", spellcheck, oninput: move |event| oninput.call(event), ..attributes } }
}

/// A labeled native checkbox for signature options and explicit consent.
#[component]
pub fn CheckField(
    id: Option<String>,
    checked: bool,
    #[props(default)] disabled: bool,
    on_change: EventHandler<bool>,
    children: Element,
) -> Element {
    rsx! {
        label { class: "check-label", "data-slot": "checkbox",
            input { id, r#type: "checkbox", checked, disabled, onchange: move |event| on_change.call(event.checked()) }
            span { {children} }
        }
    }
}

/// Accessible toggle switch.
#[component]
pub fn Switch(
    id: Option<String>,
    checked: bool,
    #[props(default)] disabled: bool,
    label: String,
    description: Option<String>,
    on_change: EventHandler<bool>,
) -> Element {
    let state = if checked { "checked" } else { "unchecked" };
    rsx! {
        div { class: "dx-switch-field", "data-slot": "switch-field",
            button {
                id,
                r#type: "button",
                role: "switch",
                aria_label: label.clone(),
                class: "dx-switch",
                "data-slot": "switch",
                "data-state": state,
                "aria-checked": if checked { "true" } else { "false" },
                disabled,
                onclick: move |_| {
                    if !disabled {
                        on_change.call(!checked);
                    }
                },
                span { class: "dx-switch-thumb", "data-slot": "switch-thumb" }
            }
            div { class: "dx-switch-copy",
                span {
                    class: "dx-switch-label",
                    onclick: move |_| {
                        if !disabled {
                            on_change.call(!checked);
                        }
                    },
                    "{label}"
                }
                if let Some(description) = description {
                    span { class: "dx-switch-description", "{description}" }
                }
            }
        }
    }
}

/// Visual variant for a [`Badge`].
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum BadgeVariant {
    #[default]
    Secondary,
    Primary,
    Outline,
    Success,
    Warning,
    Destructive,
}

impl BadgeVariant {
    fn style(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Secondary => "secondary",
            Self::Outline => "outline",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Destructive => "destructive",
        }
    }
}

/// Compact pill for certificate status, page counts, and verification summaries.
#[component]
pub fn Badge(
    #[props(default)] variant: BadgeVariant,
    #[props(default)] class: String,
    children: Element,
) -> Element {
    rsx! {
        span { class: "dx-badge {class}", "data-slot": "badge", "data-style": variant.style(), {children} }
    }
}

/// Severity for an inline [`Alert`] callout.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum AlertVariant {
    #[default]
    Info,
    Success,
    Warning,
    Destructive,
}

impl AlertVariant {
    fn style(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Success => "success",
            Self::Warning => "warning",
            Self::Destructive => "destructive",
        }
    }

    fn icon(self) -> Icon {
        match self {
            Self::Info => Icon::Info,
            Self::Success => Icon::Done,
            Self::Warning | Self::Destructive => Icon::AlertCircle,
        }
    }
}

/// Status, warning or error callout with semantic ARIA role.
#[component]
pub fn Alert(
    id: Option<String>,
    #[props(default)] variant: AlertVariant,
    #[props(default)] class: String,
    children: Element,
) -> Element {
    let role = match variant {
        AlertVariant::Warning | AlertVariant::Destructive => "alert",
        AlertVariant::Info | AlertVariant::Success => "status",
    };
    rsx! {
        div {
            id,
            role,
            class: "dx-alert {class}",
            "data-slot": "alert",
            "data-style": variant.style(),
            AppIcon { icon: variant.icon() }
            div { class: "dx-alert-body",
                div { class: "dx-alert-content", {children} }
            }
        }
    }
}

/// Expandable disclosure section.
#[component]
pub fn Collapsible(
    title: String,
    #[props(default)] class: String,
    #[props(default)] default_open: bool,
    children: Element,
) -> Element {
    let mut open = use_signal(move || default_open);
    let panel_id = use_hook(|| format!("dx-col-{}", crate::platform::now_unix_millis()));
    let state = if open() { "open" } else { "closed" };
    rsx! {
        div { class: "dx-collapsible {class}", "data-slot": "collapsible", "data-state": state,
            button {
                r#type: "button",
                class: "dx-collapsible-trigger",
                "data-slot": "collapsible-trigger",
                "aria-expanded": if open() { "true" } else { "false" },
                "aria-controls": "{panel_id}",
                onclick: move |_| open.toggle(),
                span { "{title}" }
                AppIcon { icon: Icon::ChevronDown }
            }
            if open() {
                div { id: "{panel_id}", class: "dx-collapsible-content", "data-slot": "collapsible-content",
                    {children}
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
struct TabsState {
    active: Signal<String>,
    order: Signal<Vec<String>>,
}

/// Tabbed section container with roving tabindex and arrow-key navigation.
#[component]
pub fn Tabs(default_value: String, #[props(default)] class: String, children: Element) -> Element {
    let active = use_signal(|| default_value);
    let order = use_signal(Vec::<String>::new);
    use_context_provider(|| TabsState { active, order });
    rsx! {
        div { class: "dx-tabs {class}", "data-slot": "tabs", {children} }
    }
}

/// Horizontal tab strip inside [`Tabs`].
#[component]
pub fn TabList(#[props(default)] class: String, children: Element) -> Element {
    rsx! {
        div { class: "dx-tabs-list {class}", role: "tablist", "data-slot": "tabs-list", {children} }
    }
}

/// Selectable trigger inside [`TabList`].
#[component]
pub fn TabTrigger(value: String, #[props(default)] class: String, children: Element) -> Element {
    let mut state = use_context::<TabsState>();
    let reg_value = value.clone();
    use_effect(move || {
        let mut list = state.order.write();
        if !list.iter().any(|v| v == &reg_value) {
            list.push(reg_value.clone());
        }
    });
    let selected = state.active.read().as_str() == value.as_str();
    let target = value.clone();
    let key_value = value.clone();
    let trigger_id = format!("tab-trigger-{value}");
    let panel_id = format!("tab-panel-{value}");
    rsx! {
        button {
            id: "{trigger_id}",
            r#type: "button",
            role: "tab",
            tabindex: if selected { "0" } else { "-1" },
            class: "dx-tabs-trigger {class}",
            "data-slot": "tabs-trigger",
            "data-state": if selected { "active" } else { "inactive" },
            "aria-selected": if selected { "true" } else { "false" },
            "aria-controls": "{panel_id}",
            onclick: move |_| state.active.set(target.clone()),
            onkeydown: move |event: KeyboardEvent| {
                let list = state.order.read().clone();
                if list.is_empty() {
                    return;
                }
                let Some(idx) = list.iter().position(|v| v == &key_value) else {
                    return;
                };
                let next_idx = match event.key() {
                    Key::ArrowRight => Some((idx + 1) % list.len()),
                    Key::ArrowLeft => Some((idx + list.len() - 1) % list.len()),
                    Key::Home => Some(0),
                    Key::End => Some(list.len() - 1),
                    _ => None,
                };
                if let Some(ni) = next_idx {
                    event.prevent_default();
                    let next_val = list[ni].clone();
                    state.active.set(next_val.clone());
                    let _ = document::eval(&format!(
                        "document.getElementById('tab-trigger-{next_val}')?.focus();"
                    ));
                }
            },
            {children}
        }
    }
}

/// Tab panel rendered when its value matches the active [`Tabs`] value.
#[component]
pub fn TabContent(value: String, #[props(default)] class: String, children: Element) -> Element {
    let state = use_context::<TabsState>();
    if state.active.read().as_str() != value.as_str() {
        return VNode::empty();
    }
    let trigger_id = format!("tab-trigger-{value}");
    let panel_id = format!("tab-panel-{value}");
    rsx! {
        div {
            id: "{panel_id}",
            class: "dx-tabs-content {class}",
            role: "tabpanel",
            "aria-labelledby": "{trigger_id}",
            "data-slot": "tabs-content",
            {children}
        }
    }
}
