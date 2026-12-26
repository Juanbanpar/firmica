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
impl BrowserRequest {
    pub(crate) fn sticky(&self) -> bool {
        match self {
            Self::Sign(request) => request.sticky(),
            Self::DeferredSign(request) => request.sticky(),
            Self::SignAndSave(request) => request.sign().sticky(),
            Self::DeferredSignAndSave(request) => request.sign().sticky(),
            Self::Batch(request) => request.sticky(),
            Self::SelectCert(request) => request.sticky(),
            Self::Save(_) | Self::Load(_) | Self::Intermediate(_) => false,
        }
    }

    pub(crate) fn reset_sticky(&self) -> bool {
        match self {
            Self::Sign(request) => request.reset_sticky(),
            Self::DeferredSign(request) => request.reset_sticky(),
            Self::SignAndSave(request) => request.sign().reset_sticky(),
            Self::DeferredSignAndSave(request) => request.sign().reset_sticky(),
            Self::Batch(request) => request.reset_sticky(),
            Self::SelectCert(request) => request.reset_sticky(),
            Self::Save(_) | Self::Load(_) | Self::Intermediate(_) => false,
        }
    }
}

/// In-memory, origin-scoped last-used certificate fingerprint for AutoFirma `sticky=true`.
/// Never persisted to disk and never authorizes signing without fresh review and consent.
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Clone, Copy)]
pub(crate) struct StickyCertificates {
    by_origin: Signal<std::collections::HashMap<String, [u8; 32]>>,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl StickyCertificates {
    const MAX_ORIGINS: usize = 32;

    fn new() -> Self {
        Self {
            by_origin: Signal::new(std::collections::HashMap::new()),
        }
    }

    pub(crate) fn get(&self, origin: &str) -> Option<[u8; 32]> {
        self.by_origin.peek().get(origin).copied()
    }

    pub(crate) fn remember(&mut self, origin: &str, fingerprint: [u8; 32]) {
        let mut map = self.by_origin.write();
        if !map.contains_key(origin) && map.len() >= Self::MAX_ORIGINS {
            if let Some(first) = map.keys().next().cloned() {
                map.remove(&first);
            }
        }
        map.insert(origin.to_owned(), fingerprint);
    }

    pub(crate) fn clear_origin(&mut self, origin: &str) {
        self.by_origin.write().remove(origin);
    }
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
#[derive(Clone, Debug, PartialEq)]
enum ReadinessBanner {
    NeedsSetup {
        needs_trust: bool,
        needs_handler: bool,
        other_handler: Option<String>,
        can_install_trust: bool,
    },
    ExpiringSoon {
        expires: String,
    },
    SetupDone,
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
    readiness: Signal<Option<ReadinessBanner>>,
    readiness_busy: Signal<bool>,
    readiness_error: Signal<bool>,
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
    let mut readiness = use_signal(|| None::<ReadinessBanner>);
    let readiness_busy = use_signal(|| false);
    let readiness_error = use_signal(|| false);
    let mut sticky_certs = use_context_provider(StickyCertificates::new);

    use_context_provider(|| BrowserUiState {
        browser,
        completion,
        browser_alert,
        authorizing,
        authorized_origin,
        auth_error,
        fallback_busy,
        readiness,
        readiness_busy,
        readiness_error,
    });

    use_future(move || async move {
        let detected = tokio::task::spawn_blocking(inspect_browser_readiness)
            .await
            .ok()
            .flatten();
        readiness.set(detected);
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
                            if request.reset_sticky() {
                                sticky_certs.clear_origin(browser_origin);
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
        mut readiness,
        mut readiness_busy,
        mut readiness_error,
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
    let has_active_alert = active_alert.is_some();
    let saved_origin = authorized_origin.read().clone();
    let active_readiness = readiness.read().clone();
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
            if !has_active_alert && completion().is_none() && !fallback_busy() {
                if let Some(banner) = active_readiness {
                    match banner {
                        ReadinessBanner::NeedsSetup {
                            needs_trust,
                            needs_handler,
                            other_handler,
                            can_install_trust,
                        } => rsx! {
                            ui::Alert {
                                id: "browser-readiness-banner".to_owned(),
                                class: "page-banner".to_owned(),
                                variant: ui::AlertVariant::Info,
                                div { class: "stack",
                                    p {
                                        if needs_trust && needs_handler {
                                            {ui::tr(
                                                es,
                                                "Configuración rápida para portales web: 1) Instalar certificado local · 2) Registrar enlaces afirma:// · 3) Probar en tu navegador.",
                                                "Quick browser portal setup: 1) Trust local certificate · 2) Register afirma:// links · 3) Test in your browser.",
                                            )}
                                        } else if needs_trust {
                                            {ui::tr(
                                                es,
                                                "Tu navegador todavía no confía en el certificado local de Firmica.",
                                                "Your browser does not yet trust Firmica's local certificate.",
                                            )}
                                        } else if let Some(other) = &other_handler {
                                            {ui::tr(
                                                es,
                                                "Los enlaces afirma:// están asociados actualmente a otra aplicación: ",
                                                "afirma:// links are currently handled by another application: ",
                                            )}
                                            span { class: "technical-value", "{other}" }
                                        } else {
                                            {ui::tr(
                                                es,
                                                "Los enlaces afirma:// todavía no están registrados para Firmica.",
                                                "afirma:// links are not yet registered to Firmica.",
                                            )}
                                        }
                                    }
                                    if cfg!(target_os = "linux") && needs_trust && !can_install_trust {
                                        p { class: "supporting-text",
                                            {ui::tr(
                                                es,
                                                "Para instalar la confianza automáticamente en Firefox y Chromium en Linux, instala la herramienta certutil (Debian/Ubuntu: sudo apt install libnss3-tools · Fedora: sudo dnf install nss-tools · Arch: sudo pacman -S nss) y reinicia Firmica.",
                                                "To install Firefox and Chromium trust automatically on Linux, install certutil (Debian/Ubuntu: sudo apt install libnss3-tools · Fedora: sudo dnf install nss-tools · Arch: sudo pacman -S nss) and restart Firmica.",
                                            )}
                                        }
                                    }
                                    if readiness_error() {
                                        p { class: "supporting-text",
                                            {ui::tr(
                                                es,
                                                "No se pudo completar automáticamente. Abre Ajustes → Firma desde el navegador para ver los detalles.",
                                                "Could not finish automatically. Open Settings → Browser signing for details.",
                                            )}
                                        }
                                    }
                                    div { class: "actions",
                                        if can_install_trust || needs_handler {
                                            ui::Button {
                                                id: "enable-browser-signing-one-click",
                                                size: ui::ButtonSize::Small,
                                                variant: ui::ButtonVariant::Primary,
                                                disabled: readiness_busy(),
                                                onclick: move |_| {
                                                    if readiness_busy() {
                                                        return;
                                                    }
                                                    readiness_busy.set(true);
                                                    readiness_error.set(false);
                                                    spawn(async move {
                                                        let res = tokio::task::spawn_blocking(move || {
                                                            apply_one_click_browser_setup(
                                                                can_install_trust,
                                                                needs_handler,
                                                            )
                                                        })
                                                        .await
                                                        .unwrap_or(Err(()));
                                                        match res {
                                                            Ok(next) => readiness.set(Some(next)),
                                                            Err(()) => readiness_error.set(true),
                                                        }
                                                        readiness_busy.set(false);
                                                    });
                                                },
                                                if readiness_busy() {
                                                    {ui::tr(es, "Activando…", "Enabling…")}
                                                } else {
                                                    {ui::tr(es, "Activar firma en navegadores", "Enable browser signing")}
                                                }
                                            }
                                        }
                                        Link { class: "dx-button", "data-style": "outline", "data-size": "sm", to: Route::BrowserSetup {},
                                            {ui::tr(es, "Configurar", "Configure")}
                                        }
                                        ui::Button {
                                            size: ui::ButtonSize::Small,
                                            variant: ui::ButtonVariant::Ghost,
                                            disabled: readiness_busy(),
                                            onclick: move |_| readiness.set(None),
                                            {ui::tr(es, "Ahora no", "Not now")}
                                        }
                                    }
                                }
                            }
                        },
                        ReadinessBanner::ExpiringSoon { expires } => rsx! {
                            ui::Alert {
                                id: "browser-tls-expiring-banner".to_owned(),
                                class: "page-banner".to_owned(),
                                variant: ui::AlertVariant::Warning,
                                div { class: "stack",
                                    p {
                                        {ui::tr(
                                            es,
                                            "El certificado TLS local para navegadores caduca pronto (",
                                            "Your local browser TLS certificate expires soon (",
                                        )}
                                        "{expires}"
                                        {ui::tr(es, "). Renuévalo en un clic para evitar errores en los portales.", "). Renew it in one click to avoid portal errors.")}
                                    }
                                    div { class: "actions",
                                        ui::Button {
                                            id: "renew-browser-tls-one-click",
                                            size: ui::ButtonSize::Small,
                                            variant: ui::ButtonVariant::Primary,
                                            disabled: readiness_busy(),
                                            onclick: move |_| {
                                                if readiness_busy() {
                                                    return;
                                                }
                                                readiness_busy.set(true);
                                                readiness_error.set(false);
                                                spawn(async move {
                                                    let res = tokio::task::spawn_blocking(apply_one_click_renewal)
                                                        .await
                                                        .unwrap_or(Err(()));
                                                    match res {
                                                        Ok(()) => readiness.set(Some(ReadinessBanner::SetupDone)),
                                                        Err(()) => readiness_error.set(true),
                                                    }
                                                    readiness_busy.set(false);
                                                });
                                            },
                                            if readiness_busy() {
                                                {ui::tr(es, "Renovando…", "Renewing…")}
                                            } else {
                                                {ui::tr(es, "Renovar certificado local", "Renew local certificate")}
                                            }
                                        }
                                        ui::Button {
                                            size: ui::ButtonSize::Small,
                                            variant: ui::ButtonVariant::Ghost,
                                            disabled: readiness_busy(),
                                            onclick: move |_| readiness.set(None),
                                            {ui::tr(es, "Descartar", "Dismiss")}
                                        }
                                    }
                                }
                            }
                        },
                        ReadinessBanner::SetupDone => rsx! {
                            ui::Alert {
                                id: "browser-readiness-done".to_owned(),
                                class: "page-banner".to_owned(),
                                variant: ui::AlertVariant::Success,
                                div { class: "stack",
                                    p {
                                        {ui::tr(
                                            es,
                                            "Firma en navegadores activada y lista para portales AutoFirma.",
                                            "Browser signing is enabled and ready for AutoFirma portals.",
                                        )}
                                    }
                                    div { class: "actions",
                                        ui::Button {
                                            size: ui::ButtonSize::Small,
                                            variant: ui::ButtonVariant::Ghost,
                                            onclick: move |_| readiness.set(None),
                                            {ui::tr(es, "Cerrar", "Dismiss")}
                                        }
                                    }
                                }
                            }
                        },
                    }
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

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn inspect_browser_readiness() -> Option<ReadinessBanner> {
    use crate::{browser_trust, handler_status, local_tls::Profiles};

    let status = Profiles::system()
        .and_then(|profiles| profiles.ensure_initialized())
        .and_then(crate::local_tls::Profile::status)
        .ok()?;
    if status.expires_soon {
        return Some(ReadinessBanner::ExpiringSoon {
            expires: status.expires,
        });
    }
    let trust = browser_trust::inspect(&status.trust_certificate, &status.fingerprint).ok();
    let can_install_trust = trust.as_ref().is_some_and(|r| r.can_install_any());
    let needs_trust = can_install_trust
        || trust
            .as_ref()
            .is_some_and(|r| !r.targets.is_empty() && !r.all_trusted());
    let handler = handler_status::inspect();
    let (needs_handler, other_handler) = match handler {
        handler_status::HandlerState::NotRegistered => (true, None),
        handler_status::HandlerState::OtherHandler(other) => (true, Some(other)),
        handler_status::HandlerState::FirmicaActive | handler_status::HandlerState::Unavailable => {
            (false, None)
        }
    };
    if needs_trust || needs_handler {
        Some(ReadinessBanner::NeedsSetup {
            needs_trust,
            needs_handler,
            other_handler,
            can_install_trust,
        })
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn apply_one_click_browser_setup(
    install_trust: bool,
    register_handler: bool,
) -> Result<ReadinessBanner, ()> {
    use crate::{browser_trust, handler_status, local_tls::Profiles};

    let profiles = Profiles::system().map_err(|_| ())?;
    let status = profiles
        .ensure_initialized()
        .and_then(crate::local_tls::Profile::status)
        .map_err(|_| ())?;
    let mut any_ok = false;
    if install_trust {
        let report = browser_trust::install_all(&status.trust_certificate, &status.fingerprint)
            .map_err(|_| ())?;
        if report.any_trusted() {
            any_ok = true;
        }
    }
    if register_handler && handler_status::set_default().is_ok() {
        any_ok = true;
    }
    if !any_ok {
        return Err(());
    }
    match inspect_browser_readiness() {
        Some(remaining) => Ok(remaining),
        None => Ok(ReadinessBanner::SetupDone),
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn apply_one_click_renewal() -> Result<(), ()> {
    use crate::{browser_trust, local_tls::Profiles};

    let profiles = Profiles::system().map_err(|_| ())?;
    let status = profiles
        .renew()
        .and_then(crate::local_tls::Profile::status)
        .map_err(|_| ())?;
    let _ = browser_trust::install_all(&status.trust_certificate, &status.fingerprint);
    Ok(())
}
