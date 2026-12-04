use dioxus::prelude::*;

#[component]
#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub fn Home() -> Element {
    rsx! { ui::InvocationReview {} }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone, Copy, PartialEq)]
pub enum BrowserCompletion {
    Sent,
    Rejected,
    Failed,
    Expired,
    StoreUnavailable,
    NoCertificates,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub struct BrowserOperation {
    generation: u64,
    pub request: firmica_protocol::signing::SignRequest,
    pub version: firmica_protocol::ProtocolVersion,
    pub browser_origin: String,
    pub reply: async_channel::Sender<firmica_core::ReviewOutcome>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
pub fn Home() -> Element {
    use firmica_core::{Inbox, ReviewOutcome};
    use firmica_protocol::signing::{RequestError, SignRequest};
    use firmica_protocol::Operation;
    let es = ui::use_spanish();
    let incoming = use_context::<Inbox>();
    // The generic review retains unsupported/direct URI behavior. Only a live
    // transport reply can receive signing output; a bare URI never supplies one.
    let fallback = use_context_provider(Inbox::default);
    let mut browser = use_signal(|| None::<BrowserOperation>);
    let mut completion = use_signal(|| None::<BrowserCompletion>);
    let mut fallback_busy = use_signal(|| false);
    let drafts = use_context::<super::SigningDrafts>();
    let local_active = use_signal(|| drafts.has_documents());
    use_future(move || {
        let incoming = incoming.clone();
        let fallback = fallback.clone();
        async move {
            let mut generation = 0_u64;
            while let Ok(incoming) = incoming.receiver.recv().await {
                if browser.peek().is_some() || *fallback_busy.peek() || *local_active.peek() {
                    if let Some(reply) = incoming.reply {
                        let _ = reply.try_send(ReviewOutcome::Unsupported);
                    }
                    continue;
                }
                if let (Some(reply), Some(browser_origin)) =
                    (incoming.reply.as_ref(), incoming.browser_origin.as_ref())
                {
                    if reply.is_closed() {
                        continue;
                    }
                    match SignRequest::decode(&incoming.request) {
                        Ok(request) => {
                            use crate::signing::native::{browser_allows_file, NativeSource};
                            let store = request.store();
                            if !browser_allows_file(store)
                                && NativeSource::for_browser(store).is_empty()
                            {
                                let _ = reply.try_send(ReviewOutcome::StoreUnavailable);
                                completion.set(Some(BrowserCompletion::StoreUnavailable));
                                continue;
                            }
                            generation = generation.wrapping_add(1);
                            completion.set(None);
                            browser.set(Some(BrowserOperation {
                                generation,
                                request,
                                version: incoming.request.version,
                                browser_origin: browser_origin.clone(),
                                reply: reply.clone(),
                            }));
                            continue;
                        }
                        Err(RequestError::Invalid) => {
                            let _ = reply.try_send(ReviewOutcome::InvalidParameters);
                            continue;
                        }
                        Err(RequestError::Unsupported)
                            if incoming.request.operation == Operation::Sign =>
                        {
                            let _ = reply.try_send(ReviewOutcome::Unsupported);
                            continue;
                        }
                        Err(RequestError::Unsupported) => {}
                    }
                }
                fallback_busy.set(true);
                if let Err(error) = fallback.sender.try_send(incoming) {
                    fallback_busy.set(false);
                    if let Some(reply) = error.into_inner().reply {
                        let _ = reply.try_send(ReviewOutcome::Unsupported);
                    }
                }
            }
        }
    });
    let generation = browser
        .read()
        .as_ref()
        .map(|operation| operation.generation);
    rsx! {
        if let Some(generation) = generation {
            // A new request must get fresh password, consent and cancellation
            // state even when the previous request ends within the same render.
            for generation in [generation] {
                super::signing::LocalSigning { key: "browser-{generation}", browser: Some(browser), completion: Some(completion) }
            }
        } else {
            if let Some(result) = completion() {
                ui::Alert {
                    id: "browser-status".to_owned(),
                    class: "page-banner".to_owned(),
                    variant: match result {
                        BrowserCompletion::Sent => ui::AlertVariant::Success,
                        BrowserCompletion::Failed
                        | BrowserCompletion::StoreUnavailable
                        | BrowserCompletion::NoCertificates => ui::AlertVariant::Destructive,
                        BrowserCompletion::Rejected | BrowserCompletion::Expired => ui::AlertVariant::Warning,
                    },
                    match result {
                        BrowserCompletion::Sent => ui::tr(es, "Firma enviada. Comprueba el resultado en el navegador.", "Signature sent. Check the result in your browser."),
                        BrowserCompletion::Rejected => ui::tr(es, "Solicitud rechazada.", "Request rejected."),
                        BrowserCompletion::Failed => ui::tr(es, "No se pudo completar la firma.", "Signing failed. No result was sent."),
                        BrowserCompletion::Expired => ui::tr(es, "La solicitud ha caducado. Inicia una nueva desde el navegador.", "The request expired. Start a new one from your browser."),
                        BrowserCompletion::StoreUnavailable => ui::tr(es, "El almacén de certificados solicitado no está disponible.", "The requested certificate store is unavailable."),
                        BrowserCompletion::NoCertificates => ui::tr(es, "No hay certificados aptos para esta firma.", "No eligible certificates found for this signature."),
                    }
                }
            }
            ui::InvocationReview { hide_idle: true, on_pending: move |pending| fallback_busy.set(pending) }
            if !fallback_busy() {
                super::signing::LocalSigning { local_active }
            }
        }
    }
}
