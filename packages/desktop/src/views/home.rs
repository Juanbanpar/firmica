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
    CertificateSent,
    Rejected,
    Failed,
    Expired,
    StoreUnavailable,
    NoCertificates,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub enum BrowserRequest {
    Sign(Box<firmica_protocol::signing::SignRequest>),
    SelectCert(firmica_protocol::signing::SelectCertRequest),
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub struct BrowserOperation {
    generation: u64,
    pub request: BrowserRequest,
    pub version: firmica_protocol::ProtocolVersion,
    pub browser_origin: String,
    pub reply: async_channel::Sender<firmica_core::ReviewOutcome>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
pub fn Home() -> Element {
    use crate::invocation::{BrowserAlert, BrowserAlerts};
    use crate::local_tls::Profiles;
    use crate::Route;
    use firmica_core::{Inbox, ReviewOutcome};
    use firmica_protocol::signing::{RequestError, SelectCertRequest, SignRequest};
    use firmica_protocol::Operation;
    let es = ui::use_spanish();
    let incoming = use_context::<Inbox>();
    let alerts = use_context::<BrowserAlerts>();
    // The generic review retains unsupported/direct URI behavior. Only a live
    // transport reply can receive signing output; a bare URI never supplies one.
    let fallback = use_context_provider(Inbox::default);
    let mut browser = use_signal(|| None::<BrowserOperation>);
    let mut completion = use_signal(|| None::<BrowserCompletion>);
    let mut browser_alert = use_signal(|| None::<BrowserAlert>);
    let mut authorizing = use_signal(|| false);
    let mut authorized_origin = use_signal(|| None::<String>);
    let mut auth_error = use_signal(|| false);
    let mut fallback_busy = use_signal(|| false);
    let drafts = use_context::<super::SigningDrafts>();
    use_future(move || {
        let alerts = alerts.clone();
        async move {
            while let Ok(alert) = alerts.receiver.recv().await {
                authorized_origin.set(None);
                auth_error.set(false);
                browser_alert.set(Some(alert));
            }
        }
    });
    use_future(move || {
        let incoming = incoming.clone();
        let fallback = fallback.clone();
        async move {
            let mut generation = 0_u64;
            while let Ok(incoming) = incoming.receiver.recv().await {
                if browser.peek().is_some() || *fallback_busy.peek() || drafts.is_active() {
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
                    let decoded = match incoming.request.operation {
                        Operation::Sign => SignRequest::decode(&incoming.request).map(|request| {
                            (request.store(), BrowserRequest::Sign(Box::new(request)))
                        }),
                        Operation::SelectCert => SelectCertRequest::decode(&incoming.request)
                            .map(|request| (request.store(), BrowserRequest::SelectCert(request))),
                        _ => Err(RequestError::Unsupported),
                    };
                    match decoded {
                        Ok((store, request)) => {
                            use crate::signing::native::{browser_allows_file, NativeSource};
                            if !browser_allows_file(store)
                                && NativeSource::for_browser(store).is_empty()
                            {
                                let _ = reply.try_send(ReviewOutcome::StoreUnavailable);
                                completion.set(Some(BrowserCompletion::StoreUnavailable));
                                continue;
                            }
                            generation = generation.wrapping_add(1);
                            completion.set(None);
                            browser_alert.set(None);
                            authorized_origin.set(None);
                            auth_error.set(false);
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
                            if matches!(
                                incoming.request.operation,
                                Operation::Sign | Operation::SelectCert
                            ) =>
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
    let active_browser = browser.read().as_ref().map(|operation| {
        (
            operation.generation,
            matches!(operation.request, BrowserRequest::SelectCert(_)),
        )
    });
    let active_alert = browser_alert.read().clone();
    let saved_origin = authorized_origin.read().clone();
    rsx! {
        if let Some((generation, is_select_cert)) = active_browser {
            // A new request must get fresh password, consent and cancellation
            // state even when the previous request ends within the same render.
            for generation in [generation] {
                if is_select_cert {
                    super::signing::BrowserSelectCert { key: "browser-select-{generation}", browser, completion }
                } else {
                    super::signing::LocalSigning { key: "browser-{generation}", browser: Some(browser), completion: Some(completion) }
                }
            }
        } else {
            if let Some(alert) = active_alert {
                match alert {
                    BrowserAlert::MissingTlsProfile => rsx! {
                        ui::Alert {
                            id: "browser-tls-missing".to_owned(),
                            class: "page-banner".to_owned(),
                            variant: ui::AlertVariant::Warning,
                            div { class: "stack",
                                p {
                                    {ui::tr(
                                        es,
                                        "Se recibió una solicitud del navegador, pero aún no existe un perfil TLS local.",
                                        "A browser signing request arrived, but no local TLS profile exists yet.",
                                    )}
                                }
                                div { class: "actions",
                                    Link { class: "dx-button", "data-style": "primary", "data-size": "sm", to: Route::BrowserSetup {},
                                        {ui::tr(es, "Configurar firma del navegador", "Set up browser signing")}
                                    }
                                    ui::Button {
                                        size: ui::ButtonSize::Small,
                                        variant: ui::ButtonVariant::Ghost,
                                        onclick: move |_| browser_alert.set(None),
                                        {ui::tr(es, "Descartar", "Dismiss")}
                                    }
                                }
                            }
                        }
                    },
                    BrowserAlert::BlockedOrigin(origin) => {
                        let origin_to_save = origin.clone();
                        rsx! {
                            ui::Alert {
                                id: "browser-origin-blocked".to_owned(),
                                class: "page-banner".to_owned(),
                                variant: ui::AlertVariant::Warning,
                                div { class: "stack",
                                    p {
                                        {ui::tr(
                                            es,
                                            "Conexión bloqueada desde un sitio no autorizado: ",
                                            "Blocked a connection from an unauthorized website: ",
                                        )}
                                        span { class: "technical-value", "{origin}" }
                                    }
                                    p { class: "supporting-text",
                                        {ui::tr(
                                            es,
                                            "Autorízalo solo si acabas de iniciar una firma en esa dirección.",
                                            "Authorize it only if you just started signing on that address.",
                                        )}
                                    }
                                    div { class: "actions",
                                        ui::Button {
                                            id: "authorize-blocked-origin",
                                            size: ui::ButtonSize::Small,
                                            variant: ui::ButtonVariant::Primary,
                                            disabled: authorizing(),
                                            onclick: move |_| {
                                                if authorizing() {
                                                    return;
                                                }
                                                authorizing.set(true);
                                                auth_error.set(false);
                                                let target = origin_to_save.clone();
                                                spawn(async move {
                                                    let saved = target.clone();
                                                    let result = tokio::task::spawn_blocking(move || {
                                                        Profiles::system()?.update_origin(saved, true)
                                                    })
                                                    .await;
                                                    match result {
                                                        Ok(Ok(_)) => {
                                                            browser_alert.set(None);
                                                            authorized_origin.set(Some(target));
                                                        }
                                                        _ => auth_error.set(true),
                                                    }
                                                    authorizing.set(false);
                                                });
                                            },
                                            if authorizing() {
                                                {ui::tr(es, "Autorizando…", "Authorizing…")}
                                            } else {
                                                {ui::tr(es, "Autorizar sitio web", "Authorize website")}
                                            }
                                        }
                                        ui::Button {
                                            size: ui::ButtonSize::Small,
                                            variant: ui::ButtonVariant::Ghost,
                                            disabled: authorizing(),
                                            onclick: move |_| {
                                                browser_alert.set(None);
                                                auth_error.set(false);
                                            },
                                            {ui::tr(es, "Descartar", "Dismiss")}
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(origin) = saved_origin {
                ui::Alert {
                    id: "browser-origin-authorized".to_owned(),
                    class: "page-banner".to_owned(),
                    variant: ui::AlertVariant::Success,
                    div { class: "stack",
                        p {
                            {ui::tr(es, "Sitio autorizado: ", "Website authorized: ")}
                            span { class: "technical-value", "{origin}" }
                            {ui::tr(
                                es,
                                ". Pulsa firmar de nuevo en el navegador.",
                                ". Click Sign again in your browser.",
                            )}
                        }
                        div { class: "actions",
                            ui::Button {
                                size: ui::ButtonSize::Small,
                                variant: ui::ButtonVariant::Ghost,
                                onclick: move |_| authorized_origin.set(None),
                                {ui::tr(es, "Cerrar", "Dismiss")}
                            }
                        }
                    }
                }
            }
            if auth_error() {
                ui::Alert {
                    id: "browser-origin-auth-error".to_owned(),
                    class: "page-banner".to_owned(),
                    variant: ui::AlertVariant::Destructive,
                    {ui::tr(
                        es,
                        "No se pudo autorizar el sitio web. Comprueba Ajustes → Firma desde el navegador.",
                        "Could not authorize this website. Check Settings → Browser signing.",
                    )}
                }
            }
            if let Some(result) = completion() {
                ui::Alert {
                    id: "browser-status".to_owned(),
                    class: "page-banner".to_owned(),
                    variant: match result {
                        BrowserCompletion::Sent | BrowserCompletion::CertificateSent => ui::AlertVariant::Success,
                        BrowserCompletion::Failed
                        | BrowserCompletion::StoreUnavailable
                        | BrowserCompletion::NoCertificates => ui::AlertVariant::Destructive,
                        BrowserCompletion::Rejected | BrowserCompletion::Expired => ui::AlertVariant::Warning,
                    },
                    match result {
                        BrowserCompletion::Sent => ui::tr(es, "Firma enviada. Comprueba el resultado en el navegador.", "Signature sent. Check the result in your browser."),
                        BrowserCompletion::CertificateSent => ui::tr(es, "Certificado enviado. Comprueba el resultado en el navegador.", "Certificate sent. Check the result in your browser."),
                        BrowserCompletion::Rejected => ui::tr(es, "Solicitud rechazada.", "Request rejected."),
                        BrowserCompletion::Failed => ui::tr(es, "No se pudo completar la operación.", "The operation failed. No result was sent."),
                        BrowserCompletion::Expired => ui::tr(es, "La solicitud ha caducado. Inicia una nueva desde el navegador.", "The request expired. Start a new one from your browser."),
                        BrowserCompletion::StoreUnavailable => ui::tr(es, "El almacén de certificados solicitado no está disponible.", "The requested certificate store is unavailable."),
                        BrowserCompletion::NoCertificates => ui::tr(es, "No hay certificados aptos disponibles.", "No eligible certificates found."),
                    }
                }
            }
            ui::InvocationReview { hide_idle: true, on_pending: move |pending| fallback_busy.set(pending) }
            if !fallback_busy() {
                super::signing::LocalSigning {}
            }
        }
    }
}
