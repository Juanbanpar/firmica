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
    PanelLeft,
    Plus,
    Trash,
    PenTool,
    Type,
    Layers,
    ChevronDown,
    AlertCircle,
    Info,
    Refresh,
    Key,
    Close,
    Copy,
    Bookmark,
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
        Icon::PanelLeft => "M3 5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2v14a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z M9 3v18",
        Icon::Plus => "M5 12h14 M12 5v14",
        Icon::Trash => "M3 6h18 M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6 M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2",
        Icon::PenTool => "M15.707 21.293a1 1 0 0 1-1.414 0l-1.586-1.586a1 1 0 0 1 0-1.414l5.586-5.586a1 1 0 0 1 1.414 0l1.586 1.586a1 1 0 0 1 0 1.414z M18 13l-1.375-6.874a1 1 0 0 0-.746-.776L3.235 2.028a1 1 0 0 0-1.207 1.207L5.35 15.879a1 1 0 0 0 .776.746L13 18 M2.3 2.3l7.286 7.286",
        Icon::Type => "M4 7V4h16v3 M9 20h6 M12 4v16",
        Icon::Layers => "m12.83 2.18a2 2 0 0 0-1.66 0L2.6 6.08a1 1 0 0 0 0 1.83l8.58 3.91a2 2 0 0 0 1.66 0l8.58-3.9a1 1 0 0 0 0-1.83Z M2 12l8.58 3.91a2 2 0 0 0 1.66 0L21 12 M2 17l8.58 3.91a2 2 0 0 0 1.66 0L21 17",
        Icon::ChevronDown => "m6 9 6 6 6-6",
        Icon::AlertCircle => "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Z M12 8v4 M12 16h.01",
        Icon::Info => "M12 22a10 10 0 1 0 0-20 10 10 0 0 0 0 20Z M12 16v-4 M12 8h.01",
        Icon::Refresh => "M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8 M21 3v5h-5 M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16 M8 16H3v5",
        Icon::Key => "m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4 M21 2l-9.6 9.6 M7.5 19.5a4.5 4.5 0 1 0 0-9 4.5 4.5 0 0 0 0 9Z",
        Icon::Close => "M18 6 6 18 M6 6l12 12",
        Icon::Copy => "M8 8h12a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2V10a2 2 0 0 1 2-2Z M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2",
        Icon::Bookmark => "m19 21-7-4-7 4V5a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v16z",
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
pub fn PageHeading(title: String, subtitle: Option<String>) -> Element {
    rsx! {
        header { class: "page-heading",
            div { class: "page-heading-text",
                h1 { "{title}" }
                if let Some(subtitle) = subtitle {
                    p { class: "supporting-text", "{subtitle}" }
                }
            }
        }
    }
}
