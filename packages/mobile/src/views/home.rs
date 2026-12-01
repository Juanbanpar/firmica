use dioxus::prelude::*;

#[component]
pub fn Home() -> Element {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return rsx! {
        super::browser_signing::BrowserSigning {}
        ui::InvocationReview {}
    };
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    rsx! { ui::InvocationReview {} }
}
