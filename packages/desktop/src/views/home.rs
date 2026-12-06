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
    SignedAndSaved,
    BatchSent,
    CertificateSent,
    FileSaved,
    FilesLoaded,
    Rejected,
    Failed,
    Expired,
    StoreUnavailable,
    NoCertificates,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub enum BrowserRequest {
    Sign(Box<firmica_protocol::signing::SignRequest>),
    DeferredSign(Box<firmica_protocol::signing::DeferredSignRequest>),
    SignAndSave(Box<firmica_protocol::signing::SignAndSaveRequest>),
    DeferredSignAndSave(Box<firmica_protocol::signing::DeferredSignAndSaveRequest>),
    Batch(Box<firmica_protocol::signing::BatchRequest>),
    SelectCert(firmica_protocol::signing::SelectCertRequest),
    Save(Box<firmica_protocol::signing::SaveRequest>),
    Load(Box<firmica_protocol::signing::LoadRequest>),
    Intermediate(Box<super::signing::IntermediatePending>),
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
#[derive(Clone, Copy)]
struct BrowserUiState {
    browser: Signal<Option<BrowserOperation>>,
    completion: Signal<Option<BrowserCompletion>>,
    browser_alert: Signal<Option<crate::invocation::BrowserAlert>>,
    authorizing: Signal<bool>,
    authorized_origin: Signal<Option<String>>,
    auth_error: Signal<bool>,
    fallback_busy: Signal<bool>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone)]
struct FallbackInbox(firmica_core::Inbox);

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn bring_window_to_front() {
    let window = dioxus::desktop::window();
    window.set_minimized(false);
    window.set_visible(true);
    window.set_focus();
}

/// Mounts the app-wide browser invocation and alert dispatcher so incoming
/// `afirma://` requests wake Firmica, bring the window to front, and navigate
/// to the signing view regardless of which tab the user currently has open.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
pub(crate) fn use_browser_dispatcher(current_route: Signal<crate::Route>) {
    use crate::invocation::{BrowserAlert, BrowserAlerts};
    use crate::Route;
    use firmica_core::{Inbox, ReviewOutcome};
    use firmica_protocol::signing::{
        BatchRequest, LoadRequest, RequestError, SaveRequest, SelectCertRequest, SignAndSaveInput,
        SignAndSaveRequest, SignInput, SignRequest,
    };
    use firmica_protocol::Operation;

    let incoming = use_context::<Inbox>();
    let alerts = use_context::<BrowserAlerts>();
    let drafts = use_context::<super::SigningDrafts>();
    let navigator = use_navigator();
    // The generic review retains unsupported/direct URI behavior. Only a live
    // transport reply can receive signing output; a bare URI never supplies one.
    let fallback = use_context_provider(|| FallbackInbox(Inbox::default())).0;
    let mut browser = use_signal(|| None::<BrowserOperation>);
    let mut completion = use_signal(|| None::<BrowserCompletion>);
    let mut browser_alert = use_signal(|| None::<BrowserAlert>);
    let authorizing = use_signal(|| false);
    let mut authorized_origin = use_signal(|| None::<String>);
    let mut auth_error = use_signal(|| false);
    let mut fallback_busy = use_signal(|| false);

    use_context_provider(|| BrowserUiState {
        browser,
        completion,
        browser_alert,
        authorizing,
        authorized_origin,
        auth_error,
        fallback_busy,
    });

    let focus_and_show_home = move || {
        bring_window_to_front();
        if !matches!(*current_route.peek(), Route::Home {}) {
            navigator.push(Route::Home {});
        }
    };

    use_future(move || {
        let alerts = alerts.clone();
        async move {
            while let Ok(alert) = alerts.receiver.recv().await {
                authorized_origin.set(None);
                auth_error.set(false);
                browser_alert.set(Some(alert));
                focus_and_show_home();
            }
        }
    });

    use_future(move || {
        let incoming = incoming.clone();
        let fallback = fallback.clone();
        async move {
            let mut generation = 0_u64;
            while let Ok(incoming) = incoming.receiver.recv().await {
                if browser.peek().is_some()
                    || *fallback_busy.peek()
                    || drafts.is_local_review_active()
                {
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
                        Operation::Sign | Operation::Cosign | Operation::Countersign => {
                            SignRequest::decode_or_defer(&incoming.request).map(|input| match input
                            {
                                SignInput::Inline(request) => (
                                    Some(request.store()),
                                    BrowserRequest::Sign(Box::new(request)),
                                ),
                                SignInput::NeedsDocument(request) => (
                                    Some(request.store()),
                                    BrowserRequest::DeferredSign(Box::new(request)),
                                ),
                            })
                        }
                        Operation::SignAndSave => {
                            SignAndSaveRequest::decode_or_defer(&incoming.request).map(|input| {
                                match input {
                                    SignAndSaveInput::Inline(request) => (
                                        Some(request.sign().store()),
                                        BrowserRequest::SignAndSave(Box::new(request)),
                                    ),
                                    SignAndSaveInput::NeedsDocument(request) => (
                                        Some(request.sign().store()),
                                        BrowserRequest::DeferredSignAndSave(Box::new(request)),
                                    ),
                                }
                            })
                        }
                        Operation::Batch => {
                            BatchRequest::decode(&incoming.request).map(|request| {
                                (
                                    Some(request.store()),
                                    BrowserRequest::Batch(Box::new(request)),
                                )
                            })
                        }
                        Operation::SelectCert => {
                            SelectCertRequest::decode(&incoming.request).map(|request| {
                                (Some(request.store()), BrowserRequest::SelectCert(request))
                            })
                        }
                        Operation::Save => SaveRequest::decode(&incoming.request)
                            .map(|request| (None, BrowserRequest::Save(Box::new(request)))),
                        Operation::Load => LoadRequest::decode(&incoming.request)
                            .map(|request| (None, BrowserRequest::Load(Box::new(request)))),
                        _ => Err(RequestError::Unsupported),
                    };
                    match decoded {
                        Ok((store, request)) => {
                            use crate::signing::native::{browser_allows_file, NativeSource};
                            if let Some(store) = store {
                                if !browser_allows_file(store)
                                    && NativeSource::for_browser(store).is_empty()
                                {
                                    let _ = reply.try_send(ReviewOutcome::StoreUnavailable);
                                    completion.set(Some(BrowserCompletion::StoreUnavailable));
                                    focus_and_show_home();
                                    continue;
                                }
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
                            focus_and_show_home();
                            continue;
                        }
                        Err(RequestError::Invalid) => {
                            let _ = reply.try_send(ReviewOutcome::InvalidParameters);
                            continue;
                        }
                        Err(RequestError::Unsupported)
                            if matches!(
                                incoming.request.operation,
                                Operation::Sign
                                    | Operation::Cosign
                                    | Operation::Countersign
                                    | Operation::SignAndSave
                                    | Operation::Batch
                                    | Operation::SelectCert
                                    | Operation::Save
                                    | Operation::Load
                            ) =>
                        {
                            let _ = reply.try_send(ReviewOutcome::Unsupported);
                            continue;
                        }
                        Err(RequestError::Unsupported) => {}
                    }
                }
                if incoming.reply.is_none()
                    && incoming.browser_origin.is_none()
                    && matches!(
                        incoming.request.operation,
                        Operation::Sign | Operation::Cosign | Operation::Countersign
                    )
                    && incoming.request.parameter("stservlet").is_some()
                {
                    let version = incoming.request.version;
                    if let Ok(invocation) =
                        firmica_protocol::mobile::MobileInvocation::decode(incoming.request)
                    {
                        let origin_label =
                            format!("HTTPS servlet: {}", invocation.storage().url().as_str());
                        let (reply, _) = async_channel::bounded(1);
                        generation = generation.wrapping_add(1);
                        completion.set(None);
                        browser_alert.set(None);
                        authorized_origin.set(None);
                        auth_error.set(false);
                        browser.set(Some(BrowserOperation {
                            generation,
                            request: BrowserRequest::Intermediate(Box::new(
                                super::signing::IntermediatePending {
                                    invocation: Some(invocation),
                                    received: std::time::Instant::now(),
                                },
                            )),
                            version,
                            browser_origin: origin_label,
                            reply,
                        }));
                        focus_and_show_home();
                        continue;
                    }
                    continue;
                }
                fallback_busy.set(true);
                if let Err(error) = fallback.sender.try_send(incoming) {
                    fallback_busy.set(false);
                    if let Some(reply) = error.into_inner().reply {
                        let _ = reply.try_send(ReviewOutcome::Unsupported);
                    }
                } else {
                    focus_and_show_home();
                }
            }
        }
    });
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[component]
pub fn Home() -> Element {
    use crate::invocation::BrowserAlert;
    use crate::local_tls::Profiles;
    use crate::Route;
    let es = ui::use_spanish();
    let BrowserUiState {
        browser,
        completion,
        mut browser_alert,
        mut authorizing,
        mut authorized_origin,
        mut auth_error,
        mut fallback_busy,
    } = use_context::<BrowserUiState>();
    let fallback = use_context::<FallbackInbox>().0;
    use_context_provider(|| fallback);
    #[derive(Clone, Copy, PartialEq)]
    enum ActiveBrowserKind {
        Sign,
        PickDocument,
        Intermediate,
        SelectCert,
        Save,
        Load,
    }
    let active_browser = browser.read().as_ref().map(|operation| {
        let kind = match operation.request {
            BrowserRequest::Sign(_) | BrowserRequest::SignAndSave(_) | BrowserRequest::Batch(_) => {
                ActiveBrowserKind::Sign
            }
            BrowserRequest::DeferredSign(_) | BrowserRequest::DeferredSignAndSave(_) => {
                ActiveBrowserKind::PickDocument
            }
            BrowserRequest::Intermediate(_) => ActiveBrowserKind::Intermediate,
            BrowserRequest::SelectCert(_) => ActiveBrowserKind::SelectCert,
            BrowserRequest::Save(_) => ActiveBrowserKind::Save,
            BrowserRequest::Load(_) => ActiveBrowserKind::Load,
        };
        (operation.generation, kind)
    });
    let active_alert = browser_alert.read().clone();
    let saved_origin = authorized_origin.read().clone();
    rsx! {
        if let Some((generation, kind)) = active_browser {
            // A new request must get fresh password, consent and cancellation
            // state even when the previous request ends within the same render.
            for generation in [generation] {
                match kind {
                    ActiveBrowserKind::SelectCert => rsx! {
                        super::signing::BrowserSelectCert { key: "browser-select-{generation}", browser, completion }
                    },
                    ActiveBrowserKind::Save => rsx! {
                        super::signing::BrowserSave { key: "browser-save-{generation}", browser, completion }
                    },
                    ActiveBrowserKind::Load => rsx! {
                        super::signing::BrowserLoad { key: "browser-load-{generation}", browser, completion }
                    },
                    ActiveBrowserKind::PickDocument => rsx! {
                        super::signing::BrowserPickDocument { key: "browser-pick-{generation}", browser, completion }
                    },
                    ActiveBrowserKind::Intermediate => rsx! {
                        super::signing::BrowserIntermediate { key: "browser-intermediate-{generation}", browser, completion }
                    },
                    ActiveBrowserKind::Sign => rsx! {
                        super::signing::LocalSigning { key: "browser-{generation}", browser: Some(browser), completion: Some(completion) }
                    },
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
                    BrowserAlert::LegacyServiceUnsupported => rsx! {
                        ui::Alert {
                            id: "browser-legacy-service".to_owned(),
                            class: "page-banner".to_owned(),
                            variant: ui::AlertVariant::Warning,
                            div { class: "stack",
                                p {
                                    {ui::tr(
                                        es,
                                        "Este sitio web solicitó un modo antiguo de AutoFirma (afirma://service) que Firmica todavía no admite.",
                                        "This website requested a legacy AutoFirma transport (afirma://service) that Firmica does not support yet.",
                                    )}
                                }
                                div { class: "actions",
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
                                                        Ok(Ok(status)) => {
                                                            crate::invocation::refresh_browser_origins(&status.origins);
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
                                ". Si el navegador no continúa automáticamente, pulsa firmar de nuevo.",
                                ". If your browser does not continue automatically, click Sign again.",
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
                        BrowserCompletion::Sent
                        | BrowserCompletion::SignedAndSaved
                        | BrowserCompletion::BatchSent
                        | BrowserCompletion::CertificateSent
                        | BrowserCompletion::FileSaved
                        | BrowserCompletion::FilesLoaded => ui::AlertVariant::Success,
                        BrowserCompletion::Failed
                        | BrowserCompletion::StoreUnavailable
                        | BrowserCompletion::NoCertificates => ui::AlertVariant::Destructive,
                        BrowserCompletion::Rejected | BrowserCompletion::Expired => ui::AlertVariant::Warning,
                    },
                    match result {
                        BrowserCompletion::Sent => ui::tr(es, "Firma enviada. Comprueba el resultado en el navegador.", "Signature sent. Check the result in your browser."),
                        BrowserCompletion::SignedAndSaved => ui::tr(es, "Documento firmado y guardado. Comprueba el resultado en el navegador.", "Document signed and saved. Check the result in your browser."),
                        BrowserCompletion::BatchSent => ui::tr(es, "Lote firmado y enviado. Comprueba el resultado en el navegador.", "Batch signed and sent. Check the result in your browser."),
                        BrowserCompletion::CertificateSent => ui::tr(es, "Certificado enviado. Comprueba el resultado en el navegador.", "Certificate sent. Check the result in your browser."),
                        BrowserCompletion::FileSaved => ui::tr(es, "Archivo guardado. Comprueba el resultado en el navegador.", "File saved. Check the result in your browser."),
                        BrowserCompletion::FilesLoaded => ui::tr(es, "Archivo(s) enviado(s) al navegador.", "File(s) sent to your browser."),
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
