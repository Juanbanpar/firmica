use super::home::{BrowserCompletion, BrowserOperation};
use crate::signing::{
    keystore::{requested_format, FileType, KeyStoreSelection},
    native::{browser_allows_file, NativeSource},
    read_document, Error, Prepared,
};
use dioxus::{html::HasFileData, prelude::*};
use firmica_providers::{Error as ProviderError, WorkerError};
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
use selection::{holder_display, template_fields_from_assessment, CertificateSource};
use ui::{
    algorithm_name, tr, Alert, AlertVariant, Button, ButtonVariant, Card, ContinueSigning,
    PageHeading, SelectedDocument, SignatureStep, SigningLayout, SigningStep,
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
    let mut drop_active = use_signal(|| false);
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

    // Extract selected certificate preview info for Step 3 (Signature placement).
    let selected_certificate_fields = if java_mode || source == CertificateSource::Pkcs12 {
        keystore
            .read()
            .as_ref()
            .and_then(KeyStoreSelection::selected_assessment)
            .map(template_fields_from_assessment)
    } else {
        native_certificates.read().selected_template_fields()
    };
    let selected_certificate_label = if pkcs8_mode {
        certificate
            .read()
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
    } else if java_mode || source == CertificateSource::Pkcs12 {
        keystore.read().as_ref().map(|ks| {
            holder_display(
                ks.selected_assessment(),
                ks.selected_alias().unwrap_or(tr(
                    spanish,
                    "Certificado seleccionado",
                    "Selected certificate",
                )),
            )
        })
    } else {
        native_certificates.read().selected_holder(spanish)
    };

    // If review preparation fails because of authentication or a stale/unloaded certificate,
    // return to the Certificate step so the user can fix credentials immediately.
    use_effect(move || {
        if !external && *step.peek() == SigningStep::Signature {
            let needs_cert_step = matches!(
                &*status.read(),
                Status::Failed(
                    Error::Provider(
                        ProviderError::AuthenticationRequired
                            | ProviderError::StaleIdentity
                            | ProviderError::NotSigningIdentity
                            | ProviderError::Worker(
                                WorkerError::Import(_)
                                    | WorkerError::TokenAuthentication
                                    | WorkerError::NssAuthentication
                            )
                    ) | Error::Approval(
                        firmica_core::signing::ApprovalError::CertificateRestricted(_)
                            | firmica_core::signing::ApprovalError::UnsupportedAlgorithm
                    )
                )
            );
            if needs_cert_step {
                step.set(SigningStep::Certificate);
            }
        }
    });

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

    let enter_certificates = EventHandler::new(move |()| {
        step.set(SigningStep::Certificate);
        if native_certificates.peek().source().is_some() && !native_certificates.peek().loaded() {
            select_source.call(source);
        }
    });

    let choose_document = EventHandler::new(move |path: PathBuf| {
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
                    status.set(Status::Idle);
                    busy.set(false);
                    enter_certificates.call(());
                    return;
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
    });

    let on_cancel_review = move |_| {
        let needs_reload =
            (java_mode || source == CertificateSource::Pkcs12) && keystore.peek().is_none();
        actions.cancel();
        if !external && needs_reload {
            step.set(SigningStep::Certificate);
        }
    };

    let page_title = if saved {
        tr(spanish, "Firma completada", "Signing complete")
    } else if external {
        tr(spanish, "Solicitud de firma", "Signing request")
    } else {
        tr(spanish, "Firmar documento", "Sign a document")
    }
    .to_owned();

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            PageHeading { title: page_title }
            if let Some((version, origin, summary, request)) = browser_request {
                BrowserConsent { spanish, busy: busy(), version, origin, store: request.store, summary: details.is_none().then_some(summary), on_reject: move |_| actions.reject(inputs, &reject_cancellation) }
            }
            if !text.is_empty() || can_stop {
                div { class: "status-row",
                    if !text.is_empty() {
                        Alert {
                            id: "sign-status".to_owned(),
                            variant: if failed { AlertVariant::Destructive } else { AlertVariant::Info },
                            "{text}"
                        }
                    }
                    if can_stop {
                        Button { variant: ButtonVariant::Destructive, id: "sign-stop", onclick: move |_| actions.stop(&stop_cancellation),
                            {tr(spanish, "Detener", "Stop")}
                        }
                    }
                }
            }
            if external {
                if let Some(details) = details {
                    Review { details, spanish, external, busy: busy(), acknowledged,
                        on_sign: move |_| actions.sign(inputs, spanish, &signing_cancellation),
                        on_cancel: on_cancel_review,
                    }
                } else {
                    SigningForm { inputs, spanish, external, busy, browser_store, source,
                        on_change_keystore: move |_| actions.change_keystore(inputs, source, file_type, browser_store, &keystore_cancellation),
                        on_report_store_error: report_store_error,
                        on_continue: move |_| actions.prepare(inputs, source, browser_store, &open_cancellation),
                        on_select_source: select_source,
                    }
                }
            } else {
                SigningLayout {
                    step: current_step,
                    es: spanish,
                    finished: saved,
                    document: document_summary,
                    certificate_label: selected_certificate_label,
                    busy: busy(),
                    on_back: move |_| {
                        if !busy() {
                            if let Some(previous) = current_step.previous() {
                                step.set(previous);
                            }
                        }
                    },
                    match current_step {
                        SigningStep::Document => rsx! {
                            Card {
                                class: "document-entry drop-zone".to_owned(),
                                "data-drop-active": if drop_active() { "true" } else { "false" },
                                ondragover: move |event: DragEvent| {
                                    event.prevent_default();
                                    if !busy() && !*drop_active.peek() {
                                        drop_active.set(true);
                                    }
                                },
                                ondragleave: move |_| drop_active.set(false),
                                ondrop: move |event: DragEvent| {
                                    event.prevent_default();
                                    drop_active.set(false);
                                    if busy() {
                                        return;
                                    }
                                    if let Some(file) = event.files().into_iter().next() {
                                        let path = file.path();
                                        selected_path.set(Some(path.clone()));
                                        choose_document.call(path);
                                    }
                                },
                                span { class: "entry-icon", ui::AppIcon { icon: ui::Icon::Document } }
                                h2 { {tr(spanish, "Elige o arrastra el archivo", "Choose or drop a file")} }
                                p { class: "supporting-text", {tr(spanish, "PDF, XML u otros documentos de hasta 16 MiB.", "PDF, XML or other documents up to 16 MiB.")} }
                                label { class: "field-label",
                                    FileSelection { id: "sign-document", selected: selected_path, busy,
                                        certificate: false, spanish, on_select: choose_document,
                                    }
                                }
                                if snapshot.is_some() {
                                    div { class: "actions",
                                        ContinueSigning { es: spanish, disabled: busy(), onclick: move |_| enter_certificates.call(()) }
                                        Button { variant: ButtonVariant::Ghost, disabled: busy(), onclick: reset_document,
                                            {tr(spanish, "Quitar", "Remove")}
                                        }
                                    }
                                }
                            }
                        },
                        SigningStep::Certificate => rsx! {
                            SigningForm { inputs, spanish, external, busy, browser_store, source,
                                on_change_keystore: move |_| actions.change_keystore(inputs, source, file_type, browser_store, &keystore_cancellation),
                                on_report_store_error: report_store_error,
                                on_continue: move |_| step.set(SigningStep::Signature),
                                on_select_source: select_source,
                            }
                        },
                        SigningStep::Signature => rsx! {
                            if let Some(document) = snapshot {
                                SignatureStep {
                                    document,
                                    format,
                                    certificate: selected_certificate_fields,
                                    es: spanish,
                                    desktop: true,
                                    busy: busy(),
                                    on_next: move |_| actions.prepare(inputs, source, browser_store, &open_cancellation),
                                }
                            }
                        },
                        SigningStep::Review => rsx! {
                            if let Some(details) = details {
                                Review { details, spanish, external, busy: busy(), acknowledged,
                                    on_sign: move |_| actions.sign(inputs, spanish, &signing_cancellation),
                                    on_cancel: on_cancel_review,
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
