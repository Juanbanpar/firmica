use dioxus::prelude::*;

use ui::Navbar;
#[cfg(any(target_os = "android", target_os = "ios"))]
use views::signing::SignDocument;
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
    #[route("/diagnostics")]
    Diagnostics {},
}

const MAIN_CSS: Asset = asset!("/assets/tailwind.css");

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
    use_context_provider(|| INBOX.get_or_init(Default::default).clone());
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
        document::Link { rel: "stylesheet", href: MAIN_CSS }

        Router::<Route> {}
    }
}

/// A mobile-specific Router around the shared `Navbar` component
/// which allows us to use the mobile-specific `Route` enum.
#[component]
fn MobileNavbar() -> Element {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    let browser_redirect = if matches!(use_route::<Route>(), Route::Home {}) {
        None
    } else {
        Some(rsx! { BrowserSigningRedirect {} })
    };
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    let browser_redirect = None::<Element>;
    rsx! {
        Navbar {
            Link {
                to: Route::Home {},
                "Home"
            }
            if cfg!(any(target_os = "android", target_os = "ios")) {
                {signing_link()}
            }
            Link {
                to: Route::Diagnostics {},
                "Diagnostics"
            }
        }

        {browser_redirect}
        Outlet::<Route> {}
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
fn signing_link() -> Element {
    rsx! { Link { to: Route::SignDocument {}, "Sign a document" } }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
fn signing_link() -> Element {
    VNode::empty()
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
