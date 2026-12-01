#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "android")]
use android as native;
#[cfg(target_os = "ios")]
use ios as native;

use crate::browser_signing::{self, Lease, Pending};
use dioxus::{dioxus_core::Task, prelude::*};
use firmica_core::signing::SigningReview;
use firmica_protocol::{
    mobile::{Delivery, SigningPayload},
    signing::{CertificateStore, SignRequest},
};
#[cfg(target_os = "android")]
use firmica_signing::SigningKey;
use firmica_transport::mobile::{Error as TransportError, MobileSession, SESSION_LIFETIME};
use std::{future::Future, sync::Arc, time::Duration};

use super::signing_review::{algorithm_name, hex, tr, BUTTON};

enum NativeError {
    Cancelled,
    Failed,
}

#[derive(Clone, Copy, PartialEq)]
enum Status {
    Idle,
    Working,
    SelectionFailed,
    ReviewFailed,
    Failed,
    Retry,
    Delivered,
    Cancelled,
    Expired,
}

#[component]
pub(super) fn BrowserSigning() -> Element {
    let mut spanish = use_signal(|| true);
    let es = spanish();
    let mut pending = use_signal(|| None::<Pending>);
    let mut lease = use_signal(|| None::<Lease>);
    let mut session = use_signal(|| None::<Arc<MobileSession>>);
    let mut retrieved = use_signal(|| None::<Arc<SignRequest>>);
    let mut review = use_signal(|| None::<(SigningReview, native::Identity)>);
    let mut authorization = use_signal(|| None::<Arc<native::Authorization>>);
    let mut operation = use_signal(|| None::<Task>);
    let mut delivery = use_signal(|| None::<Arc<Delivery>>);
    let mut consent = use_signal(|| false);
    let mut generation = use_signal(|| 0u64);
    let visible_generation = generation();
    let mut status = use_signal(|| Status::Idle);
    #[cfg(target_os = "ios")]
    let mut identities = use_signal(Vec::<(String, native::Identity)>::new);

    use_drop(move || {
        if let Some(session) = session.peek().as_ref() {
            session.cancel();
        }
        if let Some(authorization) = authorization.peek().as_ref() {
            authorization.cancel();
        }
    });

    let mut finish = move |outcome: Status| {
        if let Some(session) = session.write().take() {
            session.cancel();
        }
        if let Some(auth) = authorization.write().take() {
            auth.cancel();
        }
        pending.set(None);
        retrieved.set(None);
        review.set(None);
        delivery.set(None);
        consent.set(false);
        #[cfg(target_os = "ios")]
        identities.write().clear();
        status.set(outcome);
        lease.set(None);
    };

    use_future(move || async move {
        loop {
            let incoming = browser_signing::next().await;
            generation.with_mut(|value| *value = value.wrapping_add(1));
            pending.set(Some(incoming));
            status.set(Status::Idle);
        }
    });

    use_future(move || async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let expired = pending
                .peek()
                .as_ref()
                .is_some_and(|pending| pending.received.elapsed() >= SESSION_LIFETIME)
                || session
                    .peek()
                    .as_ref()
                    .is_some_and(|session| session.check_active().is_err());
            if expired {
                if let Some(task) = operation.write().take() {
                    task.cancel();
                }
                finish(Status::Expired);
            }
        }
    });

    let authorize_endpoints = move |_| {
        if *generation.peek() != visible_generation || operation.peek().is_some() {
            return;
        }
        let Some(pending) = pending.write().take() else {
            return;
        };
        let Ok((authorized, active_lease)) = pending.authorize() else {
            finish(Status::Expired);
            return;
        };
        let authorized = Arc::new(authorized);
        lease.set(Some(active_lease));
        session.set(Some(Arc::clone(&authorized)));
        let task = spawn(async move {
            let result = match authorized.invocation().payload() {
                SigningPayload::Inline(_) => Ok(None),
                SigningPayload::Indirect(_) => {
                    let fetch = Arc::clone(&authorized);
                    network_task(async move { fetch.retrieve().await })
                        .await
                        .map(Arc::new)
                        .map(Some)
                }
            };
            match result {
                Ok(data) if authorized.check_active().is_ok() => {
                    if !matches!(
                        signing_request(&authorized, data.as_deref()).map(SignRequest::store),
                        Some(CertificateStore::Default | CertificateStore::Pkcs12)
                    ) {
                        let message = Arc::new(authorized.invocation().encode_unsupported());
                        let _ = deliver(Arc::clone(&authorized), message).await;
                        finish(Status::Failed);
                    } else {
                        retrieved.set(data);
                        status.set(Status::Idle);
                    }
                }
                Err(TransportError::Protocol(_)) if authorized.check_active().is_ok() => {
                    let message = Arc::new(authorized.invocation().encode_unsupported());
                    let _ = deliver(authorized, message).await;
                    finish(Status::Failed);
                }
                _ => finish(Status::Failed),
            }
            operation.set(None);
        });
        status.set(Status::Working);
        operation.set(Some(task));
    };

    let prepare = move |identity: native::Identity,
                        active: Arc<MobileSession>,
                        indirect: Option<Arc<SignRequest>>| {
        let active_session = Arc::clone(&active);
        async move {
            let prepared = tokio::task::spawn_blocking(move || {
                let request = signing_request(&active, indirect.as_deref()).ok_or(())?;
                SigningReview::prepare(
                    "AutoScript".into(),
                    request.document().to_vec(),
                    identity.identity(),
                    identity.capabilities(),
                    request.algorithm(),
                    request.format().clone(),
                )
                .map(|prepared| (prepared, identity))
                .map_err(|_| ())
            })
            .await;
            if active_session.check_active().is_err() {
                finish(Status::Expired);
            } else if let Ok(Ok(prepared)) = prepared {
                consent.set(false);
                review.set(Some(prepared));
                status.set(Status::Idle);
            } else {
                status.set(Status::ReviewFailed);
            }
        }
    };

    #[cfg(target_os = "android")]
    let mut select = move |managed: bool| {
        if operation.peek().is_some() || review.peek().is_some() {
            return;
        }
        let Some(active) = session
            .peek()
            .clone()
            .filter(|active| active.check_active().is_ok())
        else {
            return;
        };
        let indirect = retrieved.peek().clone();
        if !managed
            && signing_request(&active, indirect.as_deref())
                .is_some_and(|request| request.store() == CertificateStore::Pkcs12)
        {
            return;
        }
        let task = spawn(async move {
            match native::select(managed, es).await {
                Ok(identity) => prepare(identity, active, indirect).await,
                Err(()) => status.set(Status::SelectionFailed),
            }
            operation.set(None);
        });
        status.set(Status::Working);
        operation.set(Some(task));
    };

    #[cfg(target_os = "ios")]
    let load_certificates = move |_| {
        if operation.peek().is_some() || review.peek().is_some() || session.peek().is_none() {
            return;
        }
        let task = spawn(async move {
            match native::list().await {
                Ok(found) if !found.is_empty() => {
                    identities.set(found);
                    status.set(Status::Idle);
                }
                _ => status.set(Status::SelectionFailed),
            }
            operation.set(None);
        });
        operation.set(Some(task));
        status.set(Status::Working);
    };

    #[cfg(target_os = "ios")]
    let mut select = move |index: usize| {
        if operation.peek().is_some() || review.peek().is_some() {
            return;
        }
        let Some(active) = session
            .peek()
            .clone()
            .filter(|active| active.check_active().is_ok())
        else {
            return;
        };
        let Some(identity) = identities
            .peek()
            .get(index)
            .map(|(_, identity)| identity.clone())
        else {
            return;
        };
        let indirect = retrieved.peek().clone();
        let task = spawn(async move {
            prepare(identity, active, indirect).await;
            operation.set(None);
        });
        status.set(Status::Working);
        operation.set(Some(task));
    };

    let approve = move |_| {
        if *generation.peek() != visible_generation || operation.peek().is_some() || !consent() {
            return;
        }
        let Some(active) = session
            .peek()
            .clone()
            .filter(|active| active.check_active().is_ok())
        else {
            return;
        };
        let Some((prepared, identity)) = review.write().take() else {
            return;
        };
        let native = Arc::new(native::Authorization::default());
        authorization.set(Some(Arc::clone(&native)));
        consent.set(false);
        let task = spawn(async move {
            let signed = tokio::time::timeout_at(
                active.deadline(),
                native.sign(identity, prepared, Arc::clone(&active), es),
            )
            .await;
            native.cancel();
            authorization.set(None);
            match signed {
                Ok(Ok((certificate, signature))) if active.check_active().is_ok() => {
                    let encoder = Arc::clone(&active);
                    let encoded = tokio::task::spawn_blocking(move || {
                        encoder
                            .invocation()
                            .encode_signature(&certificate, &signature)
                    })
                    .await;
                    if let Ok(Ok(result)) = encoded {
                        let result = Arc::new(result);
                        delivery.set(Some(Arc::clone(&result)));
                        if deliver(Arc::clone(&active), result).await.is_ok() {
                            finish(Status::Delivered);
                        } else if active.check_active().is_ok() {
                            status.set(Status::Retry);
                        } else {
                            finish(Status::Expired);
                        }
                    } else {
                        finish(Status::Failed);
                    }
                }
                Ok(Err(NativeError::Cancelled)) if active.check_active().is_ok() => {
                    let message = Arc::new(active.invocation().encode_cancellation());
                    let _ = deliver(active, message).await;
                    finish(Status::Cancelled);
                }
                _ if active.check_active().is_err() => finish(Status::Expired),
                _ => finish(Status::Failed),
            }
            operation.set(None);
        });
        operation.set(Some(task));
        status.set(Status::Working);
    };

    let retry = move |_| {
        if operation.peek().is_some() {
            return;
        }
        let (Some(active), Some(result)) = (session.peek().clone(), delivery.peek().clone()) else {
            return;
        };
        let task = spawn(async move {
            if deliver(Arc::clone(&active), result).await.is_ok() {
                finish(Status::Delivered);
            } else if active.check_active().is_ok() {
                status.set(Status::Retry);
            } else {
                finish(Status::Expired);
            }
            operation.set(None);
        });
        operation.set(Some(task));
        status.set(Status::Working);
    };

    let cancel = move |_| {
        if *generation.peek() != visible_generation {
            return;
        }
        if let Some(auth) = authorization.write().take() {
            auth.cancel();
        }
        if let Some(task) = operation.write().take() {
            task.cancel();
        }
        let active = session.peek().clone();
        if let Some(active) =
            active.filter(|active| active.check_active().is_ok() && delivery.peek().is_none())
        {
            review.set(None);
            consent.set(false);
            let task = spawn(async move {
                let message = Arc::new(active.invocation().encode_cancellation());
                let _ = deliver(active, message).await;
                finish(Status::Cancelled);
                operation.set(None);
            });
            operation.set(Some(task));
            status.set(Status::Working);
        } else {
            finish(Status::Cancelled);
        }
    };

    #[cfg(target_os = "android")]
    let picker = rsx! {
        button { class: BUTTON, onclick: move |_| select(false), {tr(es, "Elegir certificado de Android", "Choose Android certificate")} }
        button { class: BUTTON, onclick: move |_| select(true), {tr(es, "Elegir identidad importada", "Choose imported identity")} }
    };
    #[cfg(target_os = "ios")]
    let picker = rsx! {
        button { class: BUTTON, onclick: load_certificates, {tr(es, "Cargar certificados", "Load certificates")} }
        for (index, (label, _)) in identities.read().iter().enumerate() {
            button { class: BUTTON, onclick: move |_| select(index), "{label}" }
        }
    };

    let busy = operation.read().is_some();
    let active = session.read();
    let pending = pending.read();
    let prepared = review.read();
    let result_staged = delivery.read().is_some();
    if active.is_none() && pending.is_none() && status() == Status::Idle {
        return rsx! {};
    }
    rsx! {
        section { key: "{visible_generation}", class: "mx-auto max-w-2xl space-y-4 p-5",
            h1 { class: "text-2xl font-semibold", {tr(es, "Firma solicitada por el navegador", "Browser signing request")} }
            button { class: BUTTON, onclick: move |_| spanish.toggle(), if es { "English" } else { "Español" } }
            if let Some(incoming) = pending.as_ref() {
                p { {tr(es, "Destino del resultado", "Result destination")} " · " "{incoming.invocation.storage().url()}" }
                if let SigningPayload::Indirect(source) = incoming.invocation.payload() {
                    p { {tr(es, "Destino de descarga", "Request download destination")} " · " "{source.servlet().url()}" }
                }
                p { {tr(es, "El sitio web que inició la solicitud no está autenticado.", "The requesting website is unauthenticated.")} }
                button { class: BUTTON, onclick: authorize_endpoints, {tr(es, "Autorizar destinos y cargar", "Authorize destinations and load")} }
            }
            if let Some(active) = active.as_ref() {
                p { {tr(es, "Destino del resultado", "Result destination")} " · " "{active.invocation().storage().url()}" }
                if let Some((prepared, _)) = prepared.as_ref() {
                    dl { class: "space-y-2 break-all",
                        dt { {tr(es, "Documento", "Document")} }
                        dd { "{prepared.document_size()} bytes · SHA-256 " {hex(prepared.document_hash())} }
                        dt { {tr(es, "Certificado y huella", "Certificate and fingerprint")} }
                        dd { "{prepared.certificate().subject()} · " {hex(prepared.certificate().fingerprint())} }
                        dt { {tr(es, "Formato y algoritmo", "Format and algorithm")} }
                        dd { "{prepared.format().label()} · " {algorithm_name(prepared.algorithm())} }
                    }
                    label { class: "flex gap-3",
                        input { r#type: "checkbox", checked: consent(), onchange: move |event| {
                            if *generation.peek() == visible_generation {
                                consent.set(event.checked());
                            }
                        } }
                        {tr(es, "Autorizo la firma de estos datos con el certificado mostrado y su envío al destino indicado.",
                                "I approve signing these bytes with the displayed certificate and sending the result to the displayed destination.")}
                    }
                    button { class: BUTTON, onclick: approve, disabled: !consent() || busy,
                        {tr(es, "Firmar y enviar", "Sign and deliver")}
                    }
                } else if !busy && !result_staged {
                    {picker}
                }
            }
            if status() == Status::Retry {
                button { class: BUTTON, onclick: retry, {tr(es, "Reintentar envío", "Retry delivery")} }
            }
            if pending.is_some() || active.is_some() {
                button { class: BUTTON, onclick: cancel, {tr(es, "Cancelar", "Cancel")} }
            }
            p { role: "status", {status_text(status(), es)} }
        }
    }
}

async fn deliver(active: Arc<MobileSession>, result: Arc<Delivery>) -> Result<(), TransportError> {
    network_task(async move {
        if !browser_signing::wait_for_foreground(active.deadline()).await {
            return Err(TransportError::Expired);
        }
        active.deliver(result).await
    })
    .await
}

async fn network_task<T: Send + 'static>(
    operation: impl Future<Output = Result<T, TransportError>> + Send + 'static,
) -> Result<T, TransportError> {
    struct Abort(tokio::task::AbortHandle);
    impl Drop for Abort {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let task = tokio::spawn(operation);
    let _abort = Abort(task.abort_handle());
    task.await.map_err(|_| TransportError::Connection)?
}

fn signing_request<'a>(
    session: &'a MobileSession,
    indirect: Option<&'a SignRequest>,
) -> Option<&'a SignRequest> {
    match session.invocation().payload() {
        SigningPayload::Inline(request) => Some(request),
        SigningPayload::Indirect(_) => indirect,
    }
}

fn status_text(status: Status, es: bool) -> &'static str {
    match status {
        Status::Idle => "",
        Status::Working => tr(es, "Operación en curso…", "Operation in progress…"),
        Status::SelectionFailed => tr(
            es,
            "No se seleccionó un certificado.",
            "No certificate was selected.",
        ),
        Status::ReviewFailed => tr(
            es,
            "El certificado no permite esta operación.",
            "This certificate cannot sign the request.",
        ),
        Status::Failed => tr(
            es,
            "No se completó la solicitud.",
            "The request did not complete.",
        ),
        Status::Retry => tr(
            es,
            "El servidor no confirmó el envío.",
            "The server did not acknowledge delivery.",
        ),
        Status::Delivered => tr(
            es,
            "El servidor confirmó el envío.",
            "The server acknowledged delivery.",
        ),
        Status::Cancelled => tr(es, "Solicitud cancelada.", "Request cancelled."),
        Status::Expired => tr(es, "La solicitud ha caducado.", "The request expired."),
    }
}
