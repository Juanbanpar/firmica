//! Adapted from Dioxus Components (v0.7, 8db95e8d6e024f3181547100ba74724db0793780).
//! The bundled stylesheet carries the upstream MIT notice.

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
    #[default]
    Outline,
    Ghost,
    Destructive,
}

impl ButtonVariant {
    fn style(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Outline => "outline",
            Self::Ghost => "ghost",
            Self::Destructive => "destructive",
        }
    }
}

/// Render a native button. Form submission requires an explicit `type="submit"`.
#[component]
pub fn Button(
    #[props(default)] variant: ButtonVariant,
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
            "data-style": variant.style(),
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
    #[props(extends = GlobalAttributes)] attributes: Vec<Attribute>,
    children: Element,
) -> Element {
    rsx! { section { class: "dx-card {class}", "data-slot": "card", ..attributes, {children} } }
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
    rsx! { input { class: "dx-input", spellcheck, oninput: move |event| oninput.call(event), ..attributes } }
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
            {children}
        }
    }
}
