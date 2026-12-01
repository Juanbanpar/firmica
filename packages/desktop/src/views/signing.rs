use super::home::{BrowserCompletion, BrowserOperation};
use crate::signing::{
    keystore::{requested_format, FileType, KeyStoreSelection},
    native::{browser_allows_file, NativeSource},
    Prepared,
};
use dioxus::prelude::*;
use firmica_signing::format::{ContentMode, Format};
use secrecy::SecretString;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

mod browser;
pub(super) mod form;
mod messages;
mod native;
mod operations;
pub(super) mod review;
mod selection;

use browser::{browser_reply, finish_browser, BrowserConsent, RequestSummary};
use form::{Inputs, SigningForm};
pub(super) use messages::tr;
use messages::Status;
use operations::Operations;
use review::{algorithm_name, Details, Review};
use selection::CertificateSource;

const BUTTON: &str = "rounded border px-4 py-3 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-4";
const FIELD: &str = "mt-2 block w-full rounded border bg-transparent px-3 py-2";

#[component]
pub fn LocalSigning(
    browser: Option<Signal<Option<BrowserOperation>>>,
    completion: Option<Signal<Option<BrowserCompletion>>>,
    #[props(default)] java_file: bool,
    #[props(default)] pkcs8_file: bool,
) -> Element {
    let mut es = use_signal(|| true);
    let document = use_signal(|| None::<PathBuf>);
    let initial_source = if pkcs8_file {
        CertificateSource::Pkcs8
    } else if java_file {
        CertificateSource::Java
    } else if browser.is_none() {
        CertificateSource::Native(NativeSource::ALL[0])
    } else {
        CertificateSource::Pkcs12
    };
    let mut input_source = use_signal(|| initial_source);
    let mut certificate = use_signal(|| None::<PathBuf>);
    let mut key_file = use_signal(|| None::<PathBuf>);
    let mut chain_file = use_signal(|| None::<PathBuf>);
    let mut password = use_signal(SecretString::default);
    let mut context_pin = use_signal(|| None::<SecretString>);
    let mut password_generation = use_signal(|| 0_u64);
    let native_certificates = use_signal(|| native::Picker::for_source(initial_source.native()));
    let format = use_signal(|| Format::Cades(ContentMode::Detached));
    let mut keystore = use_signal(|| None::<KeyStoreSelection>);
    let mut prepared = use_signal(|| None::<Prepared>);
    let busy = use_signal(|| false);
    let acknowledged = use_signal(|| false);
    let status = use_signal(|| Status::Idle);
    let cancelled = use_hook(|| Arc::new(AtomicBool::new(false)));
    let on_unmount = cancelled.clone();
    use_drop(move || on_unmount.store(true, Ordering::Release));
    let expiry_cancellation = cancelled.clone();
    use_future(move || {
        let expiry_cancellation = expiry_cancellation.clone();
        async move {
            if let Some(mut browser) = browser {
                let reply = browser
                    .peek()
                    .as_ref()
                    .map(|operation| operation.reply.clone());
                if let Some(reply) = reply {
                    reply.closed().await;
                    if browser
                        .peek()
                        .as_ref()
                        .is_some_and(|current| current.reply.same_channel(&reply))
                    {
                        expiry_cancellation.store(true, Ordering::Release);
                        password.set(SecretString::default());
                        context_pin.set(None);
                        prepared.set(None);
                        keystore.set(None);
                        if let Some(mut completion) = completion {
                            completion.set(Some(BrowserCompletion::Expired));
                        }
                        browser.set(None);
                    }
                }
            }
        }
    });
    let spanish = es();
    let external = browser.is_some();
    let browser_request = browser.and_then(|browser| {
        browser.read().as_ref().map(|operation| {
            (
                operation.version,
                operation.browser_origin.clone(),
                RequestSummary {
                    size: operation.request.document().len(),
                    algorithm: algorithm_name(operation.request.algorithm()),
                    format: operation.request.format().label(),
                },
                native::BrowserStore {
                    store: operation.request.store(),
                    algorithm: operation.request.algorithm(),
                },
            )
        })
    });
    let browser_store = browser_request.as_ref().map(|(_, _, _, store)| *store);
    let expected_java = browser_store.and_then(|request| requested_format(request.store));
    let source = if expected_java.is_some() {
        CertificateSource::Java
    } else if browser_store.is_some_and(|request| !browser_allows_file(request.store))
        && input_source() == CertificateSource::Pkcs12
    {
        CertificateSource::ChooseNative
    } else {
        input_source()
    };
    let java_mode = source == CertificateSource::Java;
    let pkcs8_mode = source == CertificateSource::Pkcs8;
    let file_type = if java_mode {
        FileType::Java(expected_java)
    } else {
        FileType::Pkcs12
    };
    let request_reply = browser_reply(browser);
    let report_store_error = EventHandler::new(move |outcome| {
        finish_browser(browser, completion, request_reply.clone(), outcome);
    });
    let reject_cancellation = cancelled.clone();

    let details = prepared.read().as_ref().map(|pending| {
        let file = if pkcs8_mode {
            tr(spanish, "PKCS#8 cifrado", "Encrypted PKCS#8")
        } else if java_mode {
            tr(spanish, "Almacén Java", "Java keystore")
        } else {
            "PKCS#12 / PFX"
        };
        let source = pending
            .native_source()
            .map_or(file, |store| native::source_label(store, spanish));
        Details::from_review(pending.review(), source)
    });
    let text = status.read().text(external, spanish);
    let failed = matches!(&*status.read(), Status::Failed(_));
    let can_stop = matches!(
        &*status.read(),
        Status::Discovering | Status::Opening | Status::Signing
    );
    let inputs = Inputs {
        document,
        certificate,
        password,
        context_pin,
        password_generation,
        format,
        native_certificates,
        keystore,
        key_file,
        chain_file,
    };
    let actions = Operations {
        browser,
        completion,
        prepared,
        busy,
        acknowledged,
        status,
    };
    let signing_cancellation = cancelled.clone();
    let stop_cancellation = cancelled.clone();
    let keystore_cancellation = cancelled.clone();

    let discovery_cancellation = cancelled.clone();
    let on_select_source = move |next: CertificateSource| {
        if busy()
            || prepared.peek().is_some()
            || keystore.peek().is_some()
            || !next.allowed(browser_store.map(|request| request.store))
        {
            return;
        }
        let browser_discovery = if let Some(requested) = browser_store {
            let Some(reply) = browser_reply(browser).filter(|reply| !reply.is_closed()) else {
                return;
            };
            Some(native::BrowserDiscovery {
                reply,
                requested,
                on_outcome: report_store_error,
            })
        } else if external {
            return;
        } else {
            None
        };
        if next != source {
            certificate.set(None);
            key_file.set(None);
            chain_file.set(None);
        }
        password.set(SecretString::default());
        context_pin.set(None);
        *password_generation.write() += 1;
        input_source.set(next);
        native::load(
            native_certificates,
            busy,
            status,
            next.native(),
            discovery_cancellation.clone(),
            browser_discovery,
        );
    };
    let open_cancellation = cancelled;

    rsx! {
        main { class: "mx-auto max-w-3xl p-6 sm:p-12", lang: if spanish { "es" } else { "en" },
            header { class: "mb-6 flex items-center justify-between gap-4",
                h1 { class: "text-3xl font-semibold tracking-tight", {tr(spanish, "Firmar un documento", "Sign a document")} }
                button { id: "sign-language", class: BUTTON, onclick: move |_| es.toggle(), if spanish { "English" } else { "Español" } }
            }
            if let Some((version, origin, summary, request)) = browser_request {
                BrowserConsent { spanish, busy: busy(), version, origin, store: request.store, summary: details.is_none().then_some(summary), on_reject: move |_| actions.reject(inputs, &reject_cancellation) }
            } else if !external {
                p { class: "mb-6", {tr(spanish, "Firma local. Revisa el documento y el certificado antes de autorizar la operación.", "Local signing. Review the document and certificate before authorizing the operation.")} }
            }
            div { class: "mb-6 flex flex-wrap items-center gap-3",
                p { id: "sign-status", role: if failed { "alert" } else { "status" }, "{text}" }
                if can_stop {
                    button { id: "sign-stop", class: BUTTON, onclick: move |_| actions.stop(&stop_cancellation),
                        {tr(spanish, "Detener operación", "Stop operation")}
                    }
                }
            }
            if let Some(details) = details {
                Review { details, spanish, external, busy: busy(), acknowledged, on_sign: move |_| actions.sign(inputs, spanish, &signing_cancellation),
                    on_cancel: move |_| actions.cancel() }
            } else {
                SigningForm {
                    inputs,
                    spanish, external, busy, browser_store, source,
                    on_change_keystore: move |_| actions.change_keystore(inputs, source, file_type, browser_store, &keystore_cancellation),
                    on_report_store_error: report_store_error,
                    on_prepare: move |_| actions.prepare(inputs, source, browser_store, &open_cancellation),
                    on_select_source,
                }
            }
        }
    }
}
