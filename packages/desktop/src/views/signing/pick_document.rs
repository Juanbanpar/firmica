use super::{
    browser::{browser_reply, finish_browser, BrowserConsent},
    form::file_dialog,
    messages::Status,
    tr,
};
use crate::{
    signing::{read_document, Error},
    views::home::{BrowserCompletion, BrowserOperation, BrowserRequest},
};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_signing::format::SignOperation;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use ui::{algorithm_name, Alert, AlertVariant, Button, ButtonVariant, Card, PageHeading};

#[component]
pub(crate) fn BrowserPickDocument(
    mut browser: Signal<Option<BrowserOperation>>,
    completion: Signal<Option<BrowserCompletion>>,
) -> Element {
    let mut busy = use_signal(|| false);
    let mut status = use_signal(|| Status::Idle);
    let mut incompatible = use_signal(|| false);
    let cancelled = use_hook(|| Arc::new(AtomicBool::new(false)));
    let on_unmount = cancelled.clone();
    use_drop(move || on_unmount.store(true, Ordering::Release));

    let expiry_cancellation = cancelled.clone();
    use_future(move || {
        let expiry_cancellation = expiry_cancellation.clone();
        async move {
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
                    let mut completion = completion;
                    completion.set(Some(BrowserCompletion::Expired));
                    browser.set(None);
                }
            }
        }
    });

    let spanish = ui::use_spanish();
    let request_meta = browser.read().as_ref().and_then(|operation| {
        let (op_name, deferred) = match &operation.request {
            BrowserRequest::DeferredSign(req) => (
                match req.operation() {
                    SignOperation::Sign => "sign",
                    SignOperation::Cosign => "cosign",
                    SignOperation::Countersign => "countersign",
                },
                req.as_ref(),
            ),
            BrowserRequest::DeferredSignAndSave(req) => ("signandsave", req.sign()),
            _ => return None,
        };
        Some((
            op_name,
            operation.version,
            operation.browser_origin.clone(),
            deferred.store(),
            deferred.filters().clause_count(),
            algorithm_name(deferred.algorithm()),
            deferred.format_name().to_owned(),
        ))
    });
    let Some((op_name, version, origin, store, filter_count, algorithm, format_name)) =
        request_meta
    else {
        return rsx! {};
    };

    let text = status.read().text(true, spanish);
    let failed = matches!(&*status.read(), Status::Failed(_));

    let reject_cancellation = cancelled.clone();
    let on_reject = move |_| {
        if busy() {
            return;
        }
        reject_cancellation.store(true, Ordering::Release);
        let reply = browser_reply(Some(browser));
        finish_browser(
            Some(browser),
            Some(completion),
            reply,
            ReviewOutcome::Rejected,
        );
    };

    let pick_cancellation = cancelled.clone();
    let on_pick = move |_| {
        if busy() {
            return;
        }
        let reply = browser_reply(Some(browser));
        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        busy.set(true);
        incompatible.set(false);
        status.set(Status::ReadingDocument);
        let active_cancel = pick_cancellation.clone();
        spawn(async move {
            let picked = file_dialog()
                .set_title(tr(
                    spanish,
                    "Elegir documento a firmar",
                    "Choose document to sign",
                ))
                .pick_file()
                .await
                .map(|file| file.path().to_owned());
            if reply.as_ref().is_none_or(|reply| reply.is_closed())
                || active_cancel.load(Ordering::Acquire)
            {
                busy.set(false);
                return;
            }
            let Some(path) = picked else {
                status.set(Status::Idle);
                busy.set(false);
                return;
            };
            let result = tokio::task::spawn_blocking(move || read_document(&path))
                .await
                .unwrap_or(Err(Error::Task));
            match result {
                Ok((_, bytes)) => {
                    let mut slot = browser.write();
                    if let Some(mut operation) = slot.take() {
                        let resolved = match operation.request {
                            BrowserRequest::DeferredSign(deferred) => {
                                match deferred.with_document(bytes) {
                                    Ok(req) => Ok(BrowserRequest::Sign(Box::new(req))),
                                    Err(_) => {
                                        // Re-decode not needed: keep user in picker error state if incompatible?
                                        // `with_document` consumes `deferred`, so fail closed cleanly on format mismatch.
                                        Err(())
                                    }
                                }
                            }
                            BrowserRequest::DeferredSignAndSave(deferred) => {
                                match deferred.with_document(bytes) {
                                    Ok(req) => Ok(BrowserRequest::SignAndSave(Box::new(req))),
                                    Err(_) => Err(()),
                                }
                            }
                            other => Ok(other),
                        };
                        match resolved {
                            Ok(next_request) => {
                                operation.request = next_request;
                                *slot = Some(operation);
                                status.set(Status::Idle);
                            }
                            Err(()) => {
                                drop(slot);
                                incompatible.set(true);
                                let _ = operation.reply.try_send(ReviewOutcome::Unsupported);
                                let mut completion = completion;
                                completion.set(Some(BrowserCompletion::Failed));
                            }
                        }
                    }
                }
                Err(error) => {
                    status.set(Status::Failed(error));
                }
            }
            busy.set(false);
        });
    };

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            PageHeading {
                title: tr(spanish, "Elegir documento a firmar", "Choose document to sign").to_owned(),
            }
            BrowserConsent {
                spanish,
                busy: busy(),
                operation: op_name,
                version,
                origin: origin.clone(),
                store,
                filter_count,
                summary: None,
                on_reject,
            }
            if !text.is_empty() {
                Alert {
                    id: "pick-doc-status".to_owned(),
                    variant: if failed { AlertVariant::Destructive } else { AlertVariant::Info },
                    "{text}"
                }
            }
            if incompatible() {
                Alert {
                    id: "pick-doc-incompatible".to_owned(),
                    variant: AlertVariant::Destructive,
                    {tr(
                        spanish,
                        "El archivo elegido no es compatible con el formato solicitado por el sitio web.",
                        "The selected file is not compatible with the format requested by the website.",
                    )}
                }
            }
            Card { aria_label: tr(spanish, "Documento local", "Local document"),
                h2 { {tr(spanish, "El sitio web solicita firmar un archivo local", "The website asked to sign a local file")} }
                p { class: "supporting-text",
                    {tr(
                        spanish,
                        "Después de elegir el archivo podrás revisar su huella, formato y certificado antes de autorizar la firma.",
                        "After choosing the file you will review its digest, format, and certificate before authorizing the signature.",
                    )}
                }
                dl { class: "details",
                    dt { {tr(spanish, "Formato solicitado", "Requested format")} }
                    dd { "{format_name}" }
                    dt { {tr(spanish, "Algoritmo", "Algorithm")} }
                    dd { "{algorithm}" }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        id: "pick-local-document",
                        disabled: busy(),
                        onclick: on_pick,
                        {tr(spanish, "Elegir archivo…", "Choose file…")}
                    }
                }
            }
        }
    }
}
