use super::tr;
use crate::views::home::{BrowserCompletion, BrowserOperation, BrowserRequest};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_protocol::{
    mobile::{MobileInvocation, SigningPayload},
    Operation,
};
use firmica_transport::mobile::{EndpointPair, MobileSession};
use std::{sync::Arc, time::Instant};
use ui::{Alert, AlertVariant, Button, ButtonVariant, Card, PageHeading};

pub struct IntermediatePending {
    pub invocation: Option<MobileInvocation>,
    pub received: Instant,
}

#[component]
pub(crate) fn BrowserIntermediate(
    mut browser: Signal<Option<BrowserOperation>>,
    mut completion: Signal<Option<BrowserCompletion>>,
) -> Element {
    let mut authorized = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut error_message = use_signal(|| None::<String>);

    let active_proxy = use_hook(|| {
        crate::signing_config::load()
            .ok()
            .and_then(|cfg| cfg.active_proxy())
    });
    let proxy_display = active_proxy.as_ref().map(|p| p.redacted_url());
    let spanish = ui::use_spanish();
    let meta = browser.read().as_ref().and_then(|operation| {
        let BrowserRequest::Intermediate(pending) = &operation.request else {
            return None;
        };
        let inv = pending.invocation.as_ref()?;
        let op_name = match inv.operation() {
            Operation::Sign => "sign",
            Operation::Cosign => "cosign",
            Operation::Countersign => "countersign",
            _ => "sign",
        };
        let retrieval_url = match inv.payload() {
            SigningPayload::Indirect(r) => Some(r.servlet().url().as_str().to_owned()),
            SigningPayload::Inline(_) => None,
        };
        Some((
            op_name,
            inv.session().as_str().to_owned(),
            inv.storage().url().as_str().to_owned(),
            retrieval_url,
            operation.version,
        ))
    });
    let Some((op_name, session_id, storage_url, retrieval_url, version)) = meta else {
        return rsx! {};
    };

    let on_reject = move |_| {
        if busy() {
            return;
        }
        // Rejecting before endpoint authorization never contacts any remote servlet.
        authorized.set(false);
        completion.set(Some(BrowserCompletion::Rejected));
        browser.set(None);
    };

    let on_authorize = move |_| {
        if busy() || !authorized() {
            return;
        }
        let taken = {
            let mut slot = browser.write();
            slot.as_mut().and_then(|op| {
                let BrowserRequest::Intermediate(pending) = &mut op.request else {
                    return None;
                };
                pending.invocation.take().map(|inv| (inv, pending.received))
            })
        };
        let Some((invocation, received)) = taken else {
            return;
        };
        busy.set(true);
        error_message.set(None);
        spawn(async move {
            let endpoints = match invocation.payload() {
                SigningPayload::Indirect(r) => {
                    EndpointPair::new(invocation.storage().clone(), r.servlet().clone())
                }
                SigningPayload::Inline(_) => {
                    EndpointPair::storage_only(invocation.storage().clone())
                }
            };
            let session = match MobileSession::authorize(invocation, &endpoints, received) {
                Ok(session) => {
                    let proxy = crate::signing_config::load()
                        .ok()
                        .and_then(|cfg| cfg.active_proxy());
                    Arc::new(session.with_proxy(proxy))
                }
                Err(_) => {
                    completion.set(Some(BrowserCompletion::Expired));
                    browser.set(None);
                    busy.set(false);
                    return;
                }
            };
            let sign_request = match session.invocation().clone_inline_request() {
                Some(req) => Ok(req),
                None => session.retrieve().await,
            };
            match sign_request {
                Ok(sign_request) => {
                    use crate::signing::native::{browser_allows_file, NativeSource};
                    let store = sign_request.store();
                    if !browser_allows_file(store) && NativeSource::for_browser(store).is_empty() {
                        let delivery = Arc::new(session.invocation().encode_unsupported());
                        let _ = session.deliver(delivery).await;
                        completion.set(Some(BrowserCompletion::StoreUnavailable));
                        browser.set(None);
                        busy.set(false);
                        return;
                    }
                    let (reply_tx, reply_rx) = async_channel::bounded::<ReviewOutcome>(1);
                    let bridge_session = Arc::clone(&session);
                    spawn(async move {
                        let deadline = bridge_session.deadline();
                        let outcome = tokio::time::timeout_at(deadline, reply_rx.recv())
                            .await
                            .ok()
                            .and_then(Result::ok);
                        let delivery = match outcome {
                            Some(ReviewOutcome::Signed(response)) => {
                                match bridge_session.invocation().encode_sign_response(&response) {
                                    Ok(d) => d,
                                    Err(_) => bridge_session.invocation().encode_unsupported(),
                                }
                            }
                            Some(ReviewOutcome::Rejected) | None => {
                                bridge_session.invocation().encode_cancellation()
                            }
                            Some(_) => bridge_session.invocation().encode_unsupported(),
                        };
                        if bridge_session.deliver(Arc::new(delivery)).await.is_err() {
                            completion.set(Some(BrowserCompletion::Failed));
                        }
                    });
                    let mut slot = browser.write();
                    if let Some(op) = slot.as_mut() {
                        op.request = BrowserRequest::Sign(Box::new(sign_request));
                        op.reply = reply_tx;
                    }
                }
                Err(_) => {
                    error_message.set(Some(
                        tr(
                            spanish,
                            "No se pudo recuperar o verificar la solicitud del servidor intermedio.",
                            "Could not retrieve or verify the request from the intermediate server.",
                        )
                        .to_owned(),
                    ));
                    completion.set(Some(BrowserCompletion::Failed));
                    browser.set(None);
                }
            }
            busy.set(false);
        });
    };

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            PageHeading {
                title: tr(
                    spanish,
                    "Solicitud mediante servidor intermedio",
                    "Intermediate-server signing request",
                )
                .to_owned(),
            }
            if let Some(err) = error_message() {
                Alert {
                    id: "intermediate-error".to_owned(),
                    variant: AlertVariant::Destructive,
                    "{err}"
                }
            }
            Card { aria_label: tr(spanish, "Autorización de servidor intermedio", "Intermediate server authorization"),
                h2 {
                    {tr(
                        spanish,
                        "Autoriza el servidor HTTPS antes de continuar",
                        "Authorize the HTTPS server before continuing",
                    )}
                }
                Alert { variant: AlertVariant::Warning,
                    {tr(
                        spanish,
                        "Esta solicitud llegó por un enlace afirma:// con servidor intermedio (forceWSMode). El enlace no demuestra la identidad del sitio web. Autoriza solo servidores HTTPS que reconozcas; la respuesta se cifrará con AES-256-CBC.",
                        "This request arrived via an afirma:// intermediate-server link (forceWSMode). The URI does not authenticate the website. Only authorize HTTPS servers you recognize; the response will be encrypted with AES-256-CBC.",
                    )}
                }
                dl { class: "details",
                    dt { {tr(spanish, "Operación", "Operation")} }
                    dd { "{op_name}" }
                    dt { {tr(spanish, "Versión del protocolo", "Protocol version")} }
                    dd { "{version}" }
                    dt { {tr(spanish, "Sesión", "Session")} }
                    dd { class: "technical-value", "{session_id}" }
                    if let Some(rt) = &retrieval_url {
                        dt { {tr(spanish, "Servidor de descarga (HTTPS)", "Retrieval servlet (HTTPS)")} }
                        dd { class: "technical-value wrap-value", "{rt}" }
                    }
                    dt { {tr(spanish, "Servidor de entrega (HTTPS)", "Storage servlet (HTTPS)")} }
                    dd { class: "technical-value wrap-value", "{storage_url}" }
                    if let Some(proxy) = &proxy_display {
                        dt { {tr(spanish, "Proxy HTTP(S)", "HTTP(S) proxy")} }
                        dd { class: "technical-value wrap-value", "{proxy}" }
                    }
                }
                ui::CheckField {
                    id: "intermediate-authorize".to_owned(),
                    checked: authorized(),
                    disabled: busy(),
                    on_change: move |checked| authorized.set(checked),
                    {tr(
                        spanish,
                        "Reconozco este servidor HTTPS y autorizo a Firmica a conectar con él para revisar el documento.",
                        "I recognize this HTTPS server and authorize Firmica to connect to it to review the document.",
                    )}
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        id: "intermediate-continue",
                        disabled: busy() || !authorized(),
                        onclick: on_authorize,
                        if busy() {
                            {tr(spanish, "Conectando…", "Connecting…")}
                        } else {
                            {tr(spanish, "Autorizar y continuar", "Authorize and continue")}
                        }
                    }
                    Button {
                        variant: ButtonVariant::Destructive,
                        id: "intermediate-reject",
                        disabled: busy(),
                        onclick: on_reject,
                        {tr(spanish, "Rechazar", "Reject")}
                    }
                }
            }
        }
    }
}
