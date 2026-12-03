//! Shared application UI. Native entry points supply requests through a bounded inbox.
use dioxus::prelude::*;
use firmica_core::{Inbox, Review, ReviewOutcome, ReviewState};

mod components;
mod diagnostics;
mod presentation;

pub use components::{Button, ButtonVariant, Card, Input, Stylesheet};
pub use diagnostics::{Capabilities, Diagnostics};
pub use presentation::{algorithm_name, hex_lower, hex_upper, tr};

/// Shared screen, with no cryptographic or transport logic.
#[component]
pub fn InvocationReview(on_pending: Option<EventHandler<bool>>) -> Element {
    let inbox = use_context::<Inbox>();
    let mut review = use_signal(Review::default);
    let mut reply = use_signal(|| None::<async_channel::Sender<ReviewOutcome>>);
    let mut browser_origin = use_signal(|| None::<String>);
    let mut spanish = use_signal(|| true);
    use_future(move || {
        let inbox = inbox.clone();
        async move {
            while let Ok(incoming) = inbox.receiver.recv().await {
                // Reclaim an expired review even if its closure task has not run yet.
                if reply
                    .peek()
                    .as_ref()
                    .is_some_and(|sender| sender.is_closed())
                {
                    reply.set(None);
                    review.write().expire();
                    if let Some(handler) = on_pending {
                        handler.call(false);
                    }
                }
                if incoming
                    .reply
                    .as_ref()
                    .is_some_and(|sender| sender.is_closed())
                {
                    continue;
                }
                if review.write().receive(incoming.request) {
                    if let Some(handler) = on_pending {
                        handler.call(true);
                    }
                    reply.set(incoming.reply.clone());
                    browser_origin.set(incoming.browser_origin);
                    if let Some(sender) = incoming.reply {
                        spawn(async move {
                            sender.closed().await;
                            let current = reply
                                .peek()
                                .as_ref()
                                .is_some_and(|current| current.same_channel(&sender));
                            if current {
                                reply.set(None);
                                review.write().expire();
                                if let Some(handler) = on_pending {
                                    handler.call(false);
                                }
                            }
                        });
                    }
                } else if let Some(reply) = incoming.reply {
                    let _ = reply.try_send(ReviewOutcome::Unsupported);
                }
            }
        }
    });
    let request = review.read().request().cloned();
    let state = review.read().state;
    let origin = browser_origin.read().clone();
    let es = spanish();
    let mut decide = move |outcome| {
        let rejected = matches!(outcome, ReviewOutcome::Rejected);
        if let Some(handler) = on_pending {
            handler.call(false);
        }
        if let Some(sender) = reply.write().take() {
            if sender.try_send(outcome).is_err() {
                review.write().expire();
                return;
            }
        }
        if rejected {
            review.write().reject();
        } else {
            review.write().acknowledge();
        }
    };
    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            header { class: "page-heading",
                h1 { "Firmica" }
                Button { variant: ButtonVariant::Ghost,
                    onclick: move |_| spanish.toggle(),
                    if es { "English" } else { "Español" }
                }
            }
            p { class: "supporting-text",
                if es { "Las solicitudes externas solo permiten revisión y cancelación" }
                else { "External requests support review and cancellation only" }
            }
            Card { aria_label: if es { "Solicitud externa" } else { "External request" },
                h2 {
                    if es { "Solicitud externa" } else { "External request" }
                }
                if let Some(request) = request {
                    p { role: "alert",
                        if origin.is_none() {
                            if es { "El origen de esta solicitud no está autenticado. No se ha autorizado ninguna firma." }
                            else { "The request origin is unauthenticated. No signature has been authorized." }
                        } else if es { "Esta operación solo admite revisión y cancelación." }
                        else { "This operation supports review and cancellation only." }
                    }
                    dl { class: "details",
                        dt { if es { "Operación" } else { "Operation" } }
                        dd { id: "request-operation", class: "technical-value", "{request.operation.as_str()}" }
                        dt { if es { "Versión del protocolo" } else { "Protocol version" } }
                        dd { id: "request-version", "{request.version}" }
                        if let Some(origin) = origin {
                            dt { if es { "Origen autorizado" } else { "Authorized origin" } }
                            dd { id: "request-origin", class: "wrap-value", "{origin}" }
                        }
                    }
                    p { class: "supporting-text",
                        if es { "Solo se ha analizado la estructura de la invocación. No se han leído documentos ni accedido a certificados." }
                        else { "Only the invocation envelope has been parsed. No documents or certificates have been accessed." }
                    }
                    div { class: "actions",
                        Button { variant: ButtonVariant::Destructive, id: "reject-request",
                            onclick: move |_| decide(ReviewOutcome::Rejected),
                            if es { "Rechazar" } else { "Reject" }
                        }
                        Button { variant: ButtonVariant::Primary, id: "acknowledge-request",
                            onclick: move |_| decide(ReviewOutcome::Unsupported),
                            if es { "Confirmar lectura" } else { "Acknowledge review" }
                        }
                    }
                } else {
                    p { id: "review-status", role: "status",
                        match (state, es) {
                            (ReviewState::Rejected, true) => "Solicitud rechazada.",
                            (ReviewState::Rejected, false) => "Request rejected.",
                            (ReviewState::Unsupported, true) => "Lectura confirmada. Esta operación todavía no está implementada.",
                            (ReviewState::Unsupported, false) => "Review acknowledged. This operation is not implemented yet.",
                            (ReviewState::Expired, true) => "La solicitud ha caducado. Inicia una nueva operación desde el navegador.",
                            (ReviewState::Expired, false) => "The request has expired. Start a new operation from the browser.",
                            (_, true) => "Esperando una invocación afirma://.",
                            (_, false) => "Waiting for an afirma:// invocation.",
                        }
                    }
                }
            }
        }
    }
}

/// Generated platform routers supply their own links through this shared component.
#[component]
pub fn Navbar(children: Element) -> Element {
    rsx! { nav { class: "navigation", aria_label: "Navigation", {children} } }
}
