use dioxus::prelude::*;

/// Icons from Lucide 0.468.0. The stylesheet includes its ISC notice.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Sign,
    Certificate,
    Settings,
    Back,
    Next,
    Document,
    Verify,
    Done,
}

#[component]
pub fn AppIcon(icon: Icon) -> Element {
    let paths = match icon {
        Icon::Sign => "m18 5-2.414-2.414A2 2 0 0 0 14.172 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2 M21.378 12.626a1 1 0 0 0-3.004-3.004l-4.01 4.012a2 2 0 0 0-.506.854l-.837 2.87a.5.5 0 0 0 .62.62l2.87-.837a2 2 0 0 0 .854-.506z M8 18h1",
        Icon::Certificate => "M3.85 8.62a4 4 0 0 1 4.78-4.77 4 4 0 0 1 6.74 0 4 4 0 0 1 4.78 4.78 4 4 0 0 1 0 6.74 4 4 0 0 1-4.77 4.78 4 4 0 0 1-6.75 0 4 4 0 0 1-4.77-4.77 4 4 0 0 1 0-6.76Z M9 12l2 2 4-4",
        Icon::Settings => "M21 4h-7 M10 4H3 M21 12h-9 M8 12H3 M21 20h-5 M12 20H3 M14 2v4 M8 10v4 M16 18v4",
        Icon::Back => "m15 18-6-6 6-6",
        Icon::Next => "m9 18 6-6-6-6",
        Icon::Document => "M15 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7Z M14 2v4a2 2 0 0 0 2 2h4 M12 12v6 m3-3-3-3-3 3",
        Icon::Verify => "M10 16l2 2 4-4 M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6",
        Icon::Done => "M20 6 9 17l-5-5",
    };
    rsx! {
        svg {
            class: "app-icon", view_box: "0 0 24 24", fill: "none", stroke: "currentColor",
            stroke_width: "1.75", stroke_linecap: "round", stroke_linejoin: "round",
            "aria-hidden": "true",
            path { d: paths }
        }
    }
}

/// A labeled row for navigation and grouped settings, adapted from the Dioxus Item component.
#[component]
pub fn Item(label: String, icon: Option<Icon>, description: Option<String>) -> Element {
    rsx! {
        span { class: "dx-item", "data-slot": "item",
            if let Some(icon) = icon { AppIcon { icon } }
            span { class: "dx-item-content",
                span { class: "dx-item-title", "{label}" }
                if let Some(description) = description {
                    span { class: "dx-item-description", "{description}" }
                }
            }
        }
    }
}

/// The app's heading on top-level screens.
#[component]
pub fn PageHeading(title: String) -> Element {
    rsx! {
        header { class: "page-heading", h1 { "{title}" } }
    }
}
