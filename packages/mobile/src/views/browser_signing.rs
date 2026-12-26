#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "ios")]
mod ios;
#[cfg(target_os = "android")]
use android as native;
#[cfg(target_os = "ios")]
use ios as native;

use super::nfc_dnie::{
    error_message as nfc_error_message, NfcDniePinInput, NfcDnieSelection, NfcDnieSelector,
};
use super::signing_review::{ReviewDetails, ReviewSummary};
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
use secrecy::{ExposeSecret, SecretString};
use std::{future::Future, sync::Arc, time::Duration};
use ui::{tr, Alert, AlertVariant, Badge, BadgeVariant, Button, ButtonVariant, Card};

enum NativeError {
    Cancelled,
    Failed,
}

enum BrowserIdentity {
    Native(native::Identity),
    NfcDnie(NfcDnieSelection),
}

impl BrowserIdentity {
    fn identity(&self) -> firmica_signing::CertificateIdentity {
        match self {
            Self::Native(id) => id.identity().clone(),
            Self::NfcDnie(sel) => sel.cert.identity(),
        }
    }

    fn capabilities(&self) -> &[firmica_signing::SigningCapability] {
        match self {
            Self::Native(id) => id.capabilities(),
            Self::NfcDnie(sel) => &sel.cert.capabilities,
        }
    }

    fn is_nfc(&self) -> bool {
        matches!(self, Self::NfcDnie(_))
    }

    fn nfc_retries_left(&self) -> Option<u8> {
        match self {
            Self::NfcDnie(sel) => sel.cert.pin_retries_left,
            Self::Native(_) => None,
        }
    }
}

#[derive(Clone, PartialEq)]
enum Status {
    Idle,
    Working,
    #[cfg_attr(target_os = "ios", allow(dead_code))]
    SelectionFailed,
    ReviewFailed,
    NfcMessage(String),
    Failed,
    Retry,
    Delivered,
    Cancelled,
    Expired,
}

fn load_mobile_proxy() -> Option<firmica_transport::ProxyConfig> {
    #[cfg(target_os = "android")]
    let dir = crate::android::signing::Activity::current().and_then(|a| a.app_files_dir());
    #[cfg(target_os = "ios")]
    let dir = mobile::config::ios_storage_dir();
    let prefs = dir
        .and_then(|d| mobile::config::load_from_dir(&d).ok())
        .unwrap_or_default();
    mobile::config::active_proxy(&prefs)
}

fn portal_host(raw_url: &str) -> String {
    firmica_validation::extract_hostname(raw_url).unwrap_or_else(|| raw_url.to_owned())
}

#[component]
pub(super) fn BrowserSigning(mut active_review: Signal<bool>) -> Element {
    let es = ui::use_spanish();
    let mut pending = use_signal(|| None::<Pending>);
    let mut lease = use_signal(|| None::<Lease>);
    let mut session = use_signal(|| None::<Arc<MobileSession>>);
    let mut retrieved = use_signal(|| None::<Arc<SignRequest>>);
    let mut review = use_signal(|| None::<(SigningReview, BrowserIdentity)>);
    let mut authorization = use_signal(|| None::<Arc<native::Authorization>>);
    let mut operation = use_signal(|| None::<Task>);
    let mut delivery = use_signal(|| None::<Arc<Delivery>>);
    let mut consent = use_signal(|| false);
    let mut preview_ready = use_signal(|| false);
    let mut nfc_pin = use_signal(String::new);
    let mut nfc_pin_gen = use_signal(|| 0_u64);
    let mut generation = use_signal(|| 0u64);
    let mut remaining_secs = use_signal(|| SESSION_LIFETIME.as_secs());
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
        nfc_pin.set(String::new());
        *nfc_pin_gen.write() += 1;
        #[cfg(target_os = "ios")]
        identities.write().clear();
        status.set(outcome);
        lease.set(None);
        active_review.set(false);
    };

    use_future(move || async move {
        loop {
            let incoming = browser_signing::next().await;
            generation.with_mut(|value| *value = value.wrapping_add(1));
            remaining_secs.set(SESSION_LIFETIME.as_secs());
            pending.set(Some(incoming));
            status.set(Status::Idle);
            active_review.set(true);
        }
    });

    use_future(move || async move {
        loop {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if let Some(p) = pending.peek().as_ref() {
                let left = SESSION_LIFETIME
                    .saturating_sub(p.received.elapsed())
                    .as_secs();
                if *remaining_secs.peek() != left {
                    remaining_secs.set(left);
                }
            } else if let Some(s) = session.peek().as_ref() {
                let now = tokio::time::Instant::now();
                let left = s.deadline().saturating_duration_since(now).as_secs();
                if *remaining_secs.peek() != left {
                    remaining_secs.set(left);
                }
            }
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
        let proxy = load_mobile_proxy();
        let Ok((authorized, active_lease)) = pending.authorize_with_proxy(proxy) else {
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
                    let store_ok = match signing_request(&authorized, data.as_deref())
                        .map(SignRequest::store)
                    {
                        Some(
                            CertificateStore::Default
                            | CertificateStore::Pkcs12
                            | CertificateStore::Dnie,
                        ) => true,
                        #[cfg(target_os = "ios")]
                        Some(CertificateStore::Apple) => true,
                        _ => false,
                    };
                    if !store_ok {
                        let message = Arc::new(authorized.invocation().encode_unsupported());
                        let _ = deliver(Arc::clone(&authorized), message).await;
                        finish(Status::Failed);
                    } else {
                        retrieved.set(data);
                        #[cfg(target_os = "ios")]
                        {
                            // Auto-load iOS Keychain certificates immediately (no extra tap!).
                            if let Ok(found) = native::list().await {
                                identities.set(found);
                            }
                        }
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

    let prepare = move |identity: BrowserIdentity,
                        active: Arc<MobileSession>,
                        indirect: Option<Arc<SignRequest>>| {
        let active_session = Arc::clone(&active);
        async move {
            let prepared = tokio::task::spawn_blocking(move || {
                let request = signing_request(&active, indirect.as_deref()).ok_or(())?;
                let cert_id = identity.identity();
                let review = SigningReview::prepare(
                    "AutoScript".into(),
                    request.document().to_vec(),
                    &cert_id,
                    identity.capabilities(),
                    request.algorithm(),
                    request.format().clone(),
                )
                .map_err(|_| ())?;
                if !firmica_core::signing::matches_certificate_filters(
                    review.certificate(),
                    request.filters(),
                ) {
                    return Err(());
                }
                Ok((review, identity))
            })
            .await;
            if active_session.check_active().is_err() {
                finish(Status::Expired);
            } else if let Ok(Ok(prepared)) = prepared {
                consent.set(false);
                nfc_pin.set(String::new());
                *nfc_pin_gen.write() += 1;
                preview_ready.set(prepared.0.pdf_preview().is_none());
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
            && signing_request(&active, indirect.as_deref()).is_some_and(|request| {
                matches!(
                    request.store(),
                    CertificateStore::Pkcs12 | CertificateStore::Dnie
                )
            })
        {
            return;
        }
        let task = spawn(async move {
            match native::select(managed, es).await {
                Ok(identity) => prepare(BrowserIdentity::Native(identity), active, indirect).await,
                Err(()) => status.set(Status::SelectionFailed),
            }
            operation.set(None);
        });
        status.set(Status::Working);
        operation.set(Some(task));
    };

    #[cfg(target_os = "android")]
    let import_p12 = move |_| {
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
        let task = spawn(async move {
            let imported = async {
                let act = crate::android::signing::Activity::current().ok_or(())?;
                match act
                    .request(crate::android::signing::Action::Import { spanish: es })
                    .await
                {
                    Ok(crate::android::signing::Reply::Imported(identity)) => Ok(identity),
                    _ => Err(()),
                }
            }
            .await;
            match imported {
                Ok(identity) => prepare(BrowserIdentity::Native(identity), active, indirect).await,
                Err(()) => status.set(Status::SelectionFailed),
            }
            operation.set(None);
        });
        status.set(Status::Working);
        operation.set(Some(task));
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
            prepare(BrowserIdentity::Native(identity), active, indirect).await;
            operation.set(None);
        });
        status.set(Status::Working);
        operation.set(Some(task));
    };

    let select_nfc = EventHandler::new(move |sel: NfcDnieSelection| {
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
        let task = spawn(async move {
            prepare(BrowserIdentity::NfcDnie(sel), active, indirect).await;
            operation.set(None);
        });
        status.set(Status::Working);
        operation.set(Some(task));
    });

    let approve = move |_| {
        if *generation.peek() != visible_generation || operation.peek().is_some() || !consent() {
            return;
        }
        let is_nfc = review.peek().as_ref().is_some_and(|(_, id)| id.is_nfc());
        if is_nfc && nfc_pin.peek().is_empty() {
            status.set(Status::NfcMessage(
                tr(
                    es,
                    "Introduce el PIN de tu DNIe antes de firmar.",
                    "Enter your DNIe PIN before signing.",
                )
                .to_owned(),
            ));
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
        consent.set(false);
        let pin_secret = if is_nfc {
            let raw = std::mem::take(&mut *nfc_pin.write());
            *nfc_pin_gen.write() += 1;
            Some(SecretString::from(raw))
        } else {
            None
        };
        match identity {
            BrowserIdentity::Native(native_id) => {
                let native_auth = Arc::new(native::Authorization::default());
                authorization.set(Some(Arc::clone(&native_auth)));
                let task = spawn(async move {
                    let signed = tokio::time::timeout_at(
                        active.deadline(),
                        native_auth.sign(native_id, prepared, Arc::clone(&active), es),
                    )
                    .await;
                    native_auth.cancel();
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
            }
            BrowserIdentity::NfcDnie(sel) => {
                let pin_val = pin_secret.expect("checked non-empty PIN");
                let can_val = SecretString::from(sel.can.expose_secret().to_owned());
                let cert_der = sel.cert.der.clone();
                let cert_clone = sel.cert.clone();
                let task = spawn(async move {
                    let approved = prepared.approve();
                    #[cfg(target_os = "android")]
                    let signed = tokio::time::timeout_at(
                        active.deadline(),
                        crate::android::nfc::sign_with_dnie(
                            cert_clone,
                            can_val,
                            pin_val,
                            move |key| {
                                approved
                                    .sign(key)
                                    .map_err(|_| firmica_signing::SigningError::BackendFailure)
                            },
                        ),
                    )
                    .await;
                    #[cfg(target_os = "ios")]
                    let signed = tokio::time::timeout_at(
                        active.deadline(),
                        tokio::task::spawn_blocking(move || {
                            mobile::ios::nfc::sign_with_dnie(
                                &cert_clone,
                                can_val,
                                pin_val,
                                es,
                                move |key| {
                                    approved
                                        .sign(key)
                                        .map_err(|_| firmica_signing::SigningError::BackendFailure)
                                },
                            )
                        }),
                    )
                    .await
                    .map(|joined| {
                        joined.unwrap_or(Err(mobile::nfc_dnie::NfcDnieError::SigningFailed))
                    });

                    match signed {
                        Ok(Ok(signature)) if active.check_active().is_ok() => {
                            let encoder = Arc::clone(&active);
                            let encoded = tokio::task::spawn_blocking(move || {
                                encoder.invocation().encode_signature(&cert_der, &signature)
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
                        Ok(Err(mobile::nfc_dnie::NfcDnieError::Cancelled))
                            if active.check_active().is_ok() =>
                        {
                            let message = Arc::new(active.invocation().encode_cancellation());
                            let _ = deliver(active, message).await;
                            finish(Status::Cancelled);
                        }
                        Ok(Err(err)) => {
                            status.set(Status::NfcMessage(nfc_error_message(err, es)));
                        }
                        Err(_) => finish(Status::Expired),
                        _ if active.check_active().is_err() => finish(Status::Expired),
                        _ => finish(Status::Failed),
                    }
                    operation.set(None);
                });
                operation.set(Some(task));
                status.set(Status::Working);
            }
        }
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

    let busy = operation.read().is_some();
    let active = session.read();
    let pending = pending.read();
    let prepared = review.read();
    let result_staged = delivery.read().is_some();
    let requested_store = active
        .as_ref()
        .and_then(|s| signing_request(s, retrieved.read().as_deref()).map(SignRequest::store));
    let dnie_only = requested_store == Some(CertificateStore::Dnie);
    #[cfg(target_os = "android")]
    let pkcs12_only = requested_store == Some(CertificateStore::Pkcs12);

    #[cfg(target_os = "android")]
    let picker = rsx! {
        div { class: "stack",
            if !dnie_only && !pkcs12_only {
                Button { onclick: move |_| select(false), {tr(es, "Certificado del dispositivo (KeyChain)", "Device certificate (KeyChain)")} }
            }
            if !dnie_only {
                Button { onclick: move |_| select(true), {tr(es, "Certificado importado en Firmica", "Imported certificate in Firmica")} }
                Button { variant: ButtonVariant::Outline, onclick: import_p12, {tr(es, "Importar archivo .p12 ahora…", "Import .p12 file now…")} }
            }
            NfcDnieSelector {
                es,
                busy,
                selected: None,
                on_select: select_nfc,
            }
        }
    };
    #[cfg(target_os = "ios")]
    let picker = rsx! {
        div { class: "stack",
            if !dnie_only {
                for (index, (label, _)) in identities.read().iter().enumerate() {
                    Button { key: "ios-bcert-{index}", onclick: move |_| select(index), "{label}" }
                }
                if identities.read().is_empty() {
                    Alert { variant: AlertVariant::Info,
                        {tr(
                            es,
                            "No hay certificados importados en el llavero de Firmica. Puedes firmar con tu DNIe por NFC abajo o importar un archivo .p12 desde Firmar.",
                            "No certificates saved in Firmica's Keychain yet. You can sign with your NFC DNIe below or import a .p12 file from Sign.",
                        )}
                    }
                }
            }
            NfcDnieSelector {
                es,
                busy,
                selected: None,
                on_select: select_nfc,
            }
        }
    };

    if active.is_none() && pending.is_none() && status() == Status::Idle {
        return rsx! {};
    }

    // Dismissible completion card after a finished browser request (so it never sticks above Sign).
    if active.is_none() && pending.is_none() && status() != Status::Retry {
        let variant = match status() {
            Status::Delivered => AlertVariant::Success,
            Status::Cancelled | Status::Expired => AlertVariant::Warning,
            _ => AlertVariant::Destructive,
        };
        #[cfg(target_os = "android")]
        let return_to_browser_btn = if status() == Status::Delivered {
            rsx! {
                Button {
                    variant: ButtonVariant::Primary,
                    onclick: move |_| {
                        status.set(Status::Idle);
                        if let Some(act) = crate::android::signing::Activity::current() {
                            act.return_to_browser();
                        }
                    },
                    {tr(es, "Volver al navegador", "Return to browser")}
                }
            }
        } else {
            VNode::empty()
        };
        #[cfg(not(target_os = "android"))]
        let return_to_browser_btn = VNode::empty();
        return rsx! {
            div { class: "page-banner",
                Alert { variant,
                    div { class: "stack",
                        p { {status_text(&status(), es)} }
                        div { class: "actions",
                            {return_to_browser_btn}
                            Button {
                                variant: ButtonVariant::Ghost,
                                onclick: move |_| status.set(Status::Idle),
                                {tr(es, "Cerrar", "Dismiss")}
                            }
                        }
                    }
                }
            }
        };
    }

    let secs_left = remaining_secs();
    rsx! {
        section { key: "{visible_generation}", class: "page", lang: if es { "es" } else { "en" },
            div { class: "card-header-row",
                h1 { {tr(es, "Firma solicitada por el navegador", "Browser signing request")} }
                Badge {
                    variant: if secs_left <= 15 { BadgeVariant::Warning } else { BadgeVariant::Secondary },
                    if es { "{secs_left} s restantes" } else { "{secs_left}s left" }
                }
            }
            if pending.is_some() || active.is_some() || status() == Status::Retry {
                Card {
                    if let Some(incoming) = pending.as_ref() {
                        {
                            let host = portal_host(incoming.invocation.storage().url().as_str());
                            rsx! {
                                h2 {
                                    if es { "Solicitud del portal {host}" } else { "Request from portal {host}" }
                                }
                                p { class: "supporting-text",
                                    {tr(
                                        es,
                                        "Comprueba que reconoces este portal antes de descargar el documento y enviar tu firma.",
                                        "Make sure you recognize this portal before downloading the document and sending your signature.",
                                    )}
                                }
                                dl { class: "details",
                                    dt { {tr(es, "Destino del resultado", "Result destination")} }
                                    dd { class: "technical-value wrap-value", "{incoming.invocation.storage().url()}" }
                                    if let SigningPayload::Indirect(source) = incoming.invocation.payload() {
                                        dt { {tr(es, "Origen del documento", "Document download URL")} }
                                        dd { class: "technical-value wrap-value", "{source.servlet().url()}" }
                                    }
                                }
                                Button { variant: ButtonVariant::Primary, onclick: authorize_endpoints, {tr(es, "Continuar y cargar solicitud", "Continue and load request")} }
                            }
                        }
                    }
                    if let Some(active) = active.as_ref() {
                        p { class: "supporting-text",
                            {tr(es, "Portal destino:", "Destination portal:")} " "
                            strong { {portal_host(active.invocation().storage().url().as_str())} }
                        }
                        if let Some((prepared, identity)) = prepared.as_ref() {
                            ReviewSummary { review: ReviewDetails::from(prepared), es, on_preview: move |ready| preview_ready.set(ready) }
                            if identity.is_nfc() {
                                NfcDniePinInput {
                                    es,
                                    busy,
                                    retries_left: identity.nfc_retries_left(),
                                    pin: nfc_pin,
                                    pin_generation: nfc_pin_gen(),
                                }
                            }
                            ui::CheckField { checked: consent(), disabled: busy || !preview_ready(),
                                on_change: move |checked| {
                                    if *generation.peek() == visible_generation {
                                        consent.set(checked);
                                    }
                                },
                                {tr(es, "Autorizo la firma de estos datos con el certificado mostrado y su envío al destino indicado.",
                                        "I approve signing these bytes with the displayed certificate and sending the result to the displayed destination.")}
                            }
                            Button {
                                variant: ButtonVariant::Primary,
                                onclick: approve,
                                disabled: !preview_ready() || !consent() || busy || (identity.is_nfc() && nfc_pin().is_empty()),
                                if identity.is_nfc() {
                                    {tr(es, "Acercar DNIe, firmar y enviar", "Tap DNIe, sign & send")}
                                } else {
                                    {tr(es, "Firmar y enviar", "Sign and deliver")}
                                }
                            }
                        } else if !busy && !result_staged {
                            {picker}
                        }
                    }
                    if status() == Status::Retry {
                        Button { onclick: retry, {tr(es, "Reintentar envío", "Retry delivery")} }
                    }
                    if pending.is_some() || active.is_some() {
                        Button { variant: ButtonVariant::Ghost, onclick: cancel, "data-native-back": "true", {tr(es, "Cancelar", "Cancel")} }
                    }
                }
            }
            if !status_text(&status(), es).is_empty() {
                p { role: "status", {status_text(&status(), es)} }
            }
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

fn status_text(status: &Status, es: bool) -> String {
    match status {
        Status::Idle => String::new(),
        Status::Working => tr(es, "Operación en curso…", "Operation in progress…").to_owned(),
        Status::SelectionFailed => tr(
            es,
            "No se seleccionó un certificado.",
            "No certificate was selected.",
        )
        .to_owned(),
        Status::ReviewFailed => tr(
            es,
            "El certificado no cumple los filtros o no permite esta operación.",
            "This certificate does not match the filters or cannot sign the request.",
        )
        .to_owned(),
        Status::NfcMessage(msg) => msg.clone(),
        Status::Failed => tr(
            es,
            "No se completó la solicitud.",
            "The request did not complete.",
        )
        .to_owned(),
        Status::Retry => tr(
            es,
            "El servidor no confirmó el envío.",
            "The server did not acknowledge delivery.",
        )
        .to_owned(),
        Status::Delivered => tr(
            es,
            "Firma enviada correctamente. Vuelve a tu navegador para continuar el trámite.",
            "Signature delivered successfully. Return to your browser to continue.",
        )
        .to_owned(),
        Status::Cancelled => tr(es, "Solicitud cancelada.", "Request cancelled.").to_owned(),
        Status::Expired => tr(
            es,
            "La solicitud ha caducado (límite de 60 segundos). Inicia una nueva desde el navegador.",
            "The request expired (60-second limit). Start a new one from your browser.",
        )
        .to_owned(),
    }
}
