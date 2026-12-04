use dioxus::prelude::*;

#[component]
pub fn Home() -> Element {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    {
        let browser_active = use_signal(|| false);
        let mut direct_active = use_signal(|| false);
        let local_active = use_signal(|| false);
        let mut navigation = use_context::<crate::FlowNavigation>().0;
        use_effect(move || navigation.set(browser_active() || direct_active() || local_active()));
        use_drop(move || navigation.set(false));
        return rsx! {
            super::browser_signing::BrowserSigning { active_review: browser_active }
            ui::InvocationReview { hide_idle: true, on_pending: move |pending| direct_active.set(pending) }
            if !browser_active() && !direct_active() {
                super::signing::SignDocument { flow_active: local_active }
            }
        };
    }
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    rsx! { ui::InvocationReview {} }
}
