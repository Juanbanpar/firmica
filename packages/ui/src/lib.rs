//! Shared application UI. Native entry points supply requests through a bounded inbox.
use dioxus::prelude::*;
use firmica_core::{Inbox, Review, ReviewOutcome, ReviewState};

mod chrome;
mod components;
mod diagnostics;
mod i18n;
#[cfg(feature = "verification")]
mod pdf_placement;
mod platform;
mod preferences;
mod presentation;
mod sidebar;
#[cfg(feature = "local-signing")]
mod signature_drawing;
#[cfg(feature = "local-signing")]
mod signature_templates;
#[cfg(feature = "local-signing")]
mod signing_flow;
mod storage;
#[cfg(feature = "verification")]
mod verification;

pub use chrome::{AppIcon, Icon, Item, PageHeading};
pub use components::{
    Alert, AlertVariant, Badge, BadgeVariant, Button, ButtonSize, ButtonVariant, Card, CheckField,
    Collapsible, Input, Stylesheet, Switch, TabContent, TabList, TabTrigger, Tabs,
};
pub use diagnostics::{Capabilities, DiagnosticCheck, DiagnosticStatus, Diagnostics};
pub use i18n::{t, Locale, TextKey};
#[cfg(feature = "verification")]
pub use pdf_placement::{
    register_external_pdf_opener, ExternalPdfOpener, PdfDocumentViewer, PdfOverlayBox,
    PdfOverlayTone,
};
#[cfg(feature = "local-signing")]
pub use pdf_placement::{PdfPlacementBlueprint, ReviewAppearance};
pub use preferences::{
    try_use_locale, use_language_control, use_locale, use_spanish, LanguageControl,
    PreferencesPanel, PreferencesRoot,
};
pub use presentation::{algorithm_name, format_bytes, hex_lower, hex_upper, signed_filename, tr};
pub use sidebar::{
    use_sidebar, Sidebar, SidebarContent, SidebarContext, SidebarFooter, SidebarGroup,
    SidebarGroupContent, SidebarGroupLabel, SidebarHeader, SidebarInset, SidebarMenu,
    SidebarMenuItem, SidebarMenuLabel, SidebarProvider, SidebarTopbar,
};
#[cfg(feature = "local-signing")]
pub use signature_drawing::SavedDrawingSettings;
#[cfg(feature = "local-signing")]
pub use signature_templates::SavedTemplatesSettings;
#[cfg(feature = "local-signing")]
pub use signing_flow::{
    appearance_summary, ContinueSigning, SelectedDocument, SignatureStep, SigningLayout,
    SigningResult, SigningStep,
};
#[cfg(feature = "verification")]
pub use verification::{
    use_verification_input, DocumentPicker, LotlSyncRequest, LtvUpgradeOutcome, LtvUpgradeRequest,
    LtvUpgradeResult, MultiDocumentPicker, QwacProbeOutcome, QwacProbeRequest, QwacProbeResult,
    ReportSaveOutcome, ReportSaveResult, TrustCheckOutcome, TrustCheckRequest, TrustCheckResult,
    VerificationInput, VerificationPage, VerificationReportFile,
};

/// Shared screen, with no cryptographic or transport logic.
#[component]
pub fn InvocationReview(
    on_pending: Option<EventHandler<bool>>,
    #[props(default)] hide_idle: bool,
) -> Element {
    let inbox = use_context::<Inbox>();
    let mut review = use_signal(Review::default);
    let mut reply = use_signal(|| None::<async_channel::Sender<ReviewOutcome>>);
    let mut browser_origin = use_signal(|| None::<String>);
    let locale = use_locale();
    let es = locale.is_spanish_family();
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
    let outcome = match (state, es) {
        (ReviewState::Rejected, true) => Some("Solicitud rechazada."),
        (ReviewState::Rejected, false) => Some("Request rejected."),
        (ReviewState::Unsupported, true) => {
            Some("Lectura confirmada. Esta operación no está disponible.")
        }
        (ReviewState::Unsupported, false) => {
            Some("Review acknowledged. This operation is not supported.")
        }
        (ReviewState::Expired, true) => {
            Some("La solicitud ha caducado. Inicia una nueva desde el navegador.")
        }
        (ReviewState::Expired, false) => {
            Some("The request has expired. Start a new one from the browser.")
        }
        _ => None,
    };
    if hide_idle && request.is_none() {
        return rsx! {
            if let Some(message) = outcome {
                Alert { id: "review-status".to_owned(), class: "page-banner".to_owned(), "{message}" }
            }
        };
    }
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
        main { class: "page", lang: locale.code(),
            PageHeading {
                title: tr(es, "Solicitudes externas", "External requests").to_owned(),
                subtitle: tr(es, "Las invocaciones directas solo admiten revisión y cancelación.", "Direct invocations support review and cancellation only.").to_owned(),
            }
            Card { aria_label: if es { "Solicitud externa" } else { "External request" },
                if let Some(request) = request {
                    Alert { variant: AlertVariant::Warning,
                        if origin.is_none() {
                            {tr(es, "Origen sin autenticar. No se ha autorizado ninguna firma.", "Unauthenticated origin. No signature has been authorized.")}
                        } else {
                            {tr(es, "Esta operación solo admite revisión y cancelación.", "This operation supports review and cancellation only.")}
                        }
                    }
                    dl { class: "details",
                        dt { {tr(es, "Operación", "Operation")} }
                        dd { id: "request-operation", class: "technical-value", "{request.operation.as_str()}" }
                        dt { {tr(es, "Protocolo", "Protocol")} }
                        dd { id: "request-version", "{request.version}" }
                        if let Some(origin) = origin {
                            dt { {tr(es, "Origen", "Origin")} }
                            dd { id: "request-origin", class: "wrap-value", "{origin}" }
                        }
                    }
                    p { class: "supporting-text",
                        {tr(es, "No se han leído documentos ni accedido a certificados.", "No documents or certificates have been accessed.")}
                    }
                    div { class: "actions",
                        Button { variant: ButtonVariant::Destructive, id: "reject-request", "data-native-back": "true",
                            onclick: move |_| decide(ReviewOutcome::Rejected),
                            {tr(es, "Rechazar", "Reject")}
                        }
                        Button { variant: ButtonVariant::Primary, id: "acknowledge-request",
                            onclick: move |_| decide(ReviewOutcome::Unsupported),
                            {tr(es, "Confirmar lectura", "Acknowledge")}
                        }
                    }
                } else {
                    Alert { id: "review-status".to_owned(), variant: AlertVariant::Info,
                        {outcome.unwrap_or_else(|| tr(es, "Esperando una invocación afirma://.", "Waiting for an afirma:// invocation."))}
                    }
                }
            }
        }
    }
}

/// Platform routers supply their navigation links through this shared component.
#[component]
pub fn Navbar(children: Element) -> Element {
    let locale = use_locale();
    rsx! { nav { class: "navigation", aria_label: t(locale, TextKey::NavMain), {children} } }
}
