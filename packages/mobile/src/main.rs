use dioxus::prelude::*;

use ui::{tr, AppIcon, Icon, Item, Navbar, PageHeading, PreferencesPanel, PreferencesRoot};
use views::Home;

#[cfg(any(target_os = "android", target_os = "ios", test))]
mod browser_signing;
mod views;

// Host tests also compile the JNI API boundary; Android runtime tests remain separate.
#[cfg(any(target_os = "android", test))]
mod android;

#[derive(Debug, Clone, Routable, PartialEq)]
#[rustfmt::skip]
enum Route {
    #[layout(MobileNavbar)]
    #[route("/")]
    Home {},
    #[cfg(any(target_os = "android", target_os = "ios"))]
    #[route("/sign")]
    SignDocument {},
    #[route("/verify")]
    Verify {},
    #[route("/settings")]
    Settings {},
    #[route("/diagnostics")]
    Diagnostics {},
}

#[derive(Clone, Copy)]
struct FlowNavigation(Signal<bool>);

static INBOX: std::sync::OnceLock<firmica_core::Inbox> = std::sync::OnceLock::new();

fn main() {
    let config = dioxus::mobile::Config::new().with_custom_event_handler(|event, _| {
        #[cfg(any(target_os = "android", target_os = "ios"))]
        match event {
            dioxus::mobile::tao::event::Event::Resumed => browser_signing::foreground(true),
            dioxus::mobile::tao::event::Event::Suspended => browser_signing::foreground(false),
            _ => {}
        }
        // Tao emits this for iOS custom URLs; Android uses the activity/JNI adapter.
        if let dioxus::mobile::tao::event::Event::Opened { urls } = event {
            for url in urls {
                receive_invocation(url.as_str());
            }
        }
    });
    dioxus::LaunchBuilder::mobile().with_cfg(config).launch(App);
}

/// Share the parser/queue boundary between native URL events and Android JNI.
fn receive_invocation(uri: &str) -> bool {
    let Ok(request) = firmica_protocol::ProtocolRequest::parse(uri) else {
        return false;
    };
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if request.operation == firmica_protocol::Operation::Sign
        && ["id", "rid", "fileid", "rtservlet", "stservlet", "cipher"]
            .into_iter()
            .any(|field| request.parameter(field).is_some())
    {
        return browser_signing::receive(request);
    }
    #[cfg(any(target_os = "android", target_os = "ios"))]
    if browser_signing::LocalDraft::active() {
        return false;
    }
    INBOX
        .get_or_init(Default::default)
        .sender
        .try_send(firmica_core::IncomingReview {
            request,
            browser_origin: None,
            reply: None,
        })
        .is_ok()
}

#[component]
fn App() -> Element {
    let input = use_signal(|| None);
    use_context_provider(|| ui::VerificationInput(input));
    use_context_provider(|| INBOX.get_or_init(Default::default).clone());
    let flow = use_signal(|| false);
    use_context_provider(|| FlowNavigation(flow));
    #[cfg(all(
        target_os = "ios",
        target_abi = "sim",
        debug_assertions,
        feature = "ios-simulator-checks"
    ))]
    use_future(|| async {
        if let Some(output) = std::env::var_os("FIRMICA_IOS_TEST_OUTPUT") {
            tokio::task::spawn_blocking(move || {
                mobile::ios::run_simulator_checks(std::path::Path::new(&output));
            })
            .await
            .expect("run simulator signing checks");
        }
    });
    rsx! {
        ui::Stylesheet {}

        document::Meta { name: "viewport", content: "width=device-width, initial-scale=1, viewport-fit=cover" }
        PreferencesRoot { Router::<Route> {} }
    }
}

#[component]
fn MobileNavbar() -> Element {
    let es = ui::use_spanish();
    let route = use_route::<Route>();
    let verifying = matches!(route, Route::Verify {});
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let signing = matches!(route, Route::Home {} | Route::SignDocument {});
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let signing = matches!(route, Route::Home {});
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let browser_redirect = (!signing).then(|| rsx! { BrowserSigningRedirect {} });
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let browser_redirect = None::<Element>;
    let in_workflow = use_context::<FlowNavigation>().0;
    let focused = signing && in_workflow();
    let subpage = matches!(route, Route::Diagnostics {});
    rsx! {
        div { class: "app-shell mobile-shell", "data-focused": (focused || subpage).to_string(),
            if subpage {
                header { class: "mobile-toolbar",
                    Link { to: Route::Settings {}, class: "toolbar-back", "data-native-back": "true",
                        AppIcon { icon: Icon::Back }
                        {tr(es, "Ajustes", "Settings")}
                    }
                }
            } else if !focused {
                header { class: "mobile-toolbar app-brand",
                    span { class: "brand-mark", AppIcon { icon: Icon::Sign } }
                    span { "Firmica" }
                }
            }
            {browser_redirect}
            div { class: "app-content", Outlet::<Route> {} }
            if !focused && !subpage {
                Navbar {
                    Link { to: Route::Home {}, aria_current: signing.then_some("page"), "data-native-back": (!signing).then_some("true"),
                        Item { label: tr(es, "Firmar", "Sign").to_owned(), icon: Icon::Sign }
                    }
                    Link { to: Route::Verify {}, aria_current: verifying.then_some("page"),
                        Item { label: tr(es, "Verificar", "Verify").to_owned(), icon: Icon::Verify }
                    }
                    Link { to: Route::Settings {}, aria_current: (!verifying && !signing).then_some("page"),
                        Item { label: tr(es, "Ajustes", "Settings").to_owned(), icon: Icon::Settings }
                    }
                }
            }
        }
    }
}

#[component]
fn Diagnostics() -> Element {
    let capabilities = if cfg!(target_os = "android") {
        ui::Capabilities::Android
    } else if cfg!(target_os = "ios") {
        ui::Capabilities::Ios
    } else {
        ui::Capabilities::ReviewOnly
    };
    rsx! { ui::Diagnostics { capabilities } }
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[component]
fn BrowserSigningRedirect() -> Element {
    let navigator = use_navigator();
    use_future(move || async move {
        browser_signing::wait_for_pending().await;
        let _ = navigator.replace(Route::Home {});
    });
    VNode::empty()
}

#[cfg(any(target_os = "android", target_os = "ios"))]
#[component]
fn SignDocument() -> Element {
    rsx! { Home {} }
}

#[component]
fn Verify() -> Element {
    rsx! { ui::VerificationPage { on_pick: verification_pick } }
}

fn verification_pick(limit: usize) -> ui::DocumentPicker {
    Box::pin(async move {
        #[cfg(target_os = "android")]
        {
            use android::signing::{Action, Activity, Failure, Reply};
            match Activity::current()
                .ok_or(())?
                .request(Action::Open { limit })
                .await
            {
                Ok(Reply::Document(file)) => {
                    Ok(Some(ui::SelectedDocument::new(file.name, file.bytes)))
                }
                Err(Failure::Cancelled) => Ok(None),
                _ => Err(()),
            }
        }
        #[cfg(target_os = "ios")]
        {
            use mobile::ios::documents::{self, PickerError};
            match documents::open(limit).await {
                Ok(mut file) => Ok(Some(ui::SelectedDocument::new(
                    file.name,
                    std::mem::take(&mut *file.bytes),
                ))),
                Err(PickerError::Cancelled) => Ok(None),
                _ => Err(()),
            }
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            let _ = limit;
            Err(())
        }
    })
}

#[component]
fn Settings() -> Element {
    let es = ui::use_spanish();
    rsx! {
        main { class: "page settings-page",
            PageHeading { title: tr(es, "Ajustes", "Settings").to_owned() }
            PreferencesPanel {}
            ui::SavedDrawingSettings {}
            ui::SavedTemplatesSettings {}
            ui::Card { class: "settings-group",
                Link { class: "settings-row", to: Route::Diagnostics {},
                    Item { label: tr(es, "Diagnóstico", "Diagnostics").to_owned() }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_intake_parses_before_enqueueing_and_bounds_pending_delivery() {
        assert!(!receive_invocation("https://example.invalid/"));
        assert!(!receive_invocation("afirma://sign?dat=%00"));
        assert!(!receive_invocation(&format!(
            "afirma://sign?dat={}",
            "x".repeat(firmica_protocol::MAX_URI_BYTES)
        )));
        for _ in 0..8 {
            assert!(receive_invocation("afirma://sign?ver=4&format=CAdES"));
        }
        assert!(!receive_invocation("afirma://save?ver=4"));
        let inbox = INBOX.get().unwrap();
        for _ in 0..8 {
            let incoming = inbox.receiver.try_recv().unwrap();
            assert_eq!(
                incoming.request.operation,
                firmica_protocol::Operation::Sign
            );
            assert!(incoming.reply.is_none());
        }
        assert!(inbox.receiver.try_recv().is_err());
    }
}
