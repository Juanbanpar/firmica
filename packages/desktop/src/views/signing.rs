use super::home::{BrowserCompletion, BrowserOperation};
use crate::signing::{
    keystore::{requested_format, FileType, KeyStoreSelection},
    native::{browser_allows_file, NativeSource},
    read_document, Error, Prepared,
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
mod result;
pub(super) mod review;
mod selection;

use browser::{browser_reply, finish_browser, BrowserConsent, RequestSummary};
use form::{FileSelection, Inputs, SigningForm};
use messages::Status;
use operations::Operations;
use review::{Details, Review};
use selection::CertificateSource;
use ui::{
    algorithm_name, tr, Button, ButtonVariant, Card, ContinueSigning, SelectedDocument,
    SignatureStep, SigningLayout, SigningStep,
};

#[component]
pub fn LocalSigning(
    browser: Option<Signal<Option<BrowserOperation>>>,
    completion: Option<Signal<Option<BrowserCompletion>>>,
    local_active: Option<Signal<bool>>,
    #[props(default)] java_file: bool,
    #[props(default)] pkcs8_file: bool,
) -> Element {
    let mut selected_path = use_signal(|| None::<PathBuf>);
    let mut document = use_signal(|| None::<SelectedDocument>);
    let mut step = use_signal(|| SigningStep::Document);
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
    let mut format = use_signal(|| Format::Cades(ContentMode::Attached));
    let mut keystore = use_signal(|| None::<KeyStoreSelection>);
    let mut prepared = use_signal(|| None::<Prepared>);
    let mut busy = use_signal(|| false);
    let acknowledged = use_signal(|| false);
    let mut status = use_signal(|| Status::Idle);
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
    let spanish = ui::use_spanish();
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
    let saved_output = match &*status.read() {
        Status::Saved(path) => Some(path.clone()),
        _ => None,
    };
    let saved = saved_output.is_some();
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
    let select_source = EventHandler::new(on_select_source);
    let enter_certificates = move |_| {
        step.set(SigningStep::Certificate);
        if native_certificates.peek().source().is_some()
            && !native_certificates.peek().has_selection()
        {
            select_source.call(source);
        }
    };
    let open_cancellation = cancelled;
    let snapshot = document.read().clone();
    let document_summary = snapshot
        .as_ref()
        .map(|value| (value.name().to_owned(), value.bytes().len()));
    let current_step = if details.is_some() || saved || matches!(&*status.read(), Status::Signing) {
        SigningStep::Review
    } else {
        step()
    };
    use_effect(move || {
        if matches!(&*status.read(), Status::Saved(_)) {
            if let Some(mut active) = local_active {
                active.set(false);
            }
        }
    });
    let reset_document = move |_| {
        document.set(None);
        selected_path.set(None);
        keystore.set(None);
        password.set(SecretString::default());
        context_pin.set(None);
        *password_generation.write() += 1;
        status.set(Status::Idle);
        step.set(SigningStep::Document);
        if let Some(mut active) = local_active {
            active.set(false);
        }
    };
    let choose_document = move |path: PathBuf| {
        if busy() {
            return;
        }
        if let Some(mut active) = local_active {
            active.set(true);
        }
        document.set(None);
        busy.set(true);
        status.set(Status::ReadingDocument);
        spawn(async move {
            match tokio::task::spawn_blocking(move || read_document(&path))
                .await
                .unwrap_or(Err(Error::Task))
            {
                Ok((name, bytes)) => {
                    let snapshot = SelectedDocument::new(name, bytes);
                    format.set(snapshot.default_format());
                    document.set(Some(snapshot));
                    step.set(SigningStep::Signature);
                    status.set(Status::Idle);
                }
                Err(error) => {
                    selected_path.set(None);
                    status.set(Status::Failed(error));
                    if let Some(mut active) = local_active {
                        active.set(false);
                    }
                }
            }
            busy.set(false);
        });
    };

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            header { class: "page-heading",
                h1 {
                    if saved { {tr(spanish, "Resultado", "Result")} }
                    else if external { {tr(spanish, "Solicitud de firma", "Signing request")} }
                    else { {tr(spanish, "Firmar un documento", "Sign a document")} }
                }
            }
            if let Some((version, origin, summary, request)) = browser_request {
                BrowserConsent { spanish, busy: busy(), version, origin, store: request.store, summary: details.is_none().then_some(summary), on_reject: move |_| actions.reject(inputs, &reject_cancellation) }
            }
            div { class: "status-row",
                if !text.is_empty() {
                    p { id: "sign-status", role: if failed { "alert" } else { "status" }, "{text}" }
                }
                if can_stop {
                    Button { variant: ButtonVariant::Destructive, id: "sign-stop", onclick: move |_| actions.stop(&stop_cancellation),
                        {tr(spanish, "Detener operación", "Stop operation")}
                    }
                }
            }
            if external {
                if let Some(details) = details {
                    Review { details, spanish, external, busy: busy(), acknowledged,
                        on_sign: move |_| actions.sign(inputs, spanish, &signing_cancellation),
                        on_cancel: move |_| actions.cancel(),
                    }
                } else {
                    SigningForm { inputs, spanish, external, busy, browser_store, source,
                        on_change_keystore: move |_| actions.change_keystore(inputs, source, file_type, browser_store, &keystore_cancellation),
                        on_report_store_error: report_store_error,
                        on_prepare: move |_| actions.prepare(inputs, source, browser_store, &open_cancellation),
                        on_select_source: select_source,
                    }
                }
            } else {
                SigningLayout { step: current_step, es: spanish, finished: saved, document: document_summary, busy: busy(),
                    on_back: move |_| {
                        if !busy() {
                            if let Some(previous) = current_step.previous() { step.set(previous); }
                        }
                    },
                    match current_step {
                        SigningStep::Document => rsx! {
                            Card { class: "document-entry",
                                span { class: "entry-icon", ui::AppIcon { icon: ui::Icon::Document } }
                                h2 { {tr(spanish, "Elige un documento", "Choose a document")} }
                                p { class: "supporting-text", {tr(spanish, "PDF, XML y otros archivos de hasta 16 MiB.", "PDF, XML, and other files up to 16 MiB.")} }
                                label { class: "field-label",
                                    FileSelection { id: "sign-document", selected: selected_path, busy,
                                        certificate: false, spanish, on_select: choose_document,
                                    }
                                }
                                div { class: "actions",
                                    if snapshot.is_some() {
                                        ContinueSigning { es: spanish, disabled: busy(), onclick: move |_| step.set(SigningStep::Signature) }
                                        Button { variant: ButtonVariant::Ghost, disabled: busy(), onclick: reset_document,
                                            {tr(spanish, "Quitar documento", "Remove document")}
                                        }
                                    }
                                }
                            }
                        },
                        SigningStep::Signature => rsx! {
                            if let Some(document) = snapshot {
                                SignatureStep { document, format, es: spanish, desktop: true, on_next: enter_certificates }
                            }
                        },
                        SigningStep::Certificate => rsx! {
                            SigningForm { inputs, spanish, external, busy, browser_store, source,
                                on_change_keystore: move |_| actions.change_keystore(inputs, source, file_type, browser_store, &keystore_cancellation),
                                on_report_store_error: report_store_error,
                                on_prepare: move |_| actions.prepare(inputs, source, browser_store, &open_cancellation),
                                on_select_source: select_source,
                            }
                        },
                        SigningStep::Review => rsx! {
                            if let Some(details) = details {
                                Review { details, spanish, external, busy: busy(), acknowledged,
                                    on_sign: move |_| actions.sign(inputs, spanish, &signing_cancellation),
                                    on_cancel: move |_| actions.cancel(),
                                }
                            } else if let Some(output) = saved_output {
                                result::SavedResult { es: spanish, path: output, on_reset: reset_document }
                            }
                        },
                    }
                }
            }
        }
    }
}
