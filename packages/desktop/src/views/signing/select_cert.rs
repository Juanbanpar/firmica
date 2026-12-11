use super::{
    browser::{browser_reply, finish_browser, BrowserConsent},
    form::KeystoreCredentials,
    messages::Status,
    native,
    review::date,
    selection::{holder_display, CertificateSource, SourcePicker},
    tr,
};
use crate::{
    signing::{
        keystore::{requested_format, FileType, KeyStoreSelection},
        native::NativeSource,
        packaged_worker, Error,
    },
    views::home::{BrowserCompletion, BrowserOperation, BrowserRequest},
};
use dioxus::prelude::*;
use firmica_core::{signing::matches_certificate_filters, ReviewOutcome};
use firmica_protocol::signing::{CertificateFilters, SelectCertResponse};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use secrecy::SecretString;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::SystemTime,
};
use ui::{
    hex_lower as hex, Alert, AlertVariant, AppIcon, Button, ButtonVariant, Card, Collapsible, Icon,
    PageHeading,
};

#[derive(Clone, PartialEq)]
struct CertificateSelectionReview {
    certificate_der: Vec<u8>,
    holder: String,
    issuer_display: String,
    subject: String,
    issuer: String,
    serial: String,
    fingerprint: String,
    start: String,
    end: String,
    source: &'static str,
    location: Option<String>,
}

impl CertificateSelectionReview {
    fn from_der(
        certificate_der: Vec<u8>,
        assessment: Option<CertificateAssessment>,
        filters: &CertificateFilters,
        source: &'static str,
        location: Option<String>,
        spanish: bool,
    ) -> Result<Self, Error> {
        let assessment = match assessment {
            Some(assessment) => assessment,
            None => assess_document_signing(&certificate_der, SystemTime::now())
                .map_err(|_| firmica_providers::Error::NotSigningIdentity)?,
        };
        if !matches_certificate_filters(&assessment, filters) {
            return Err(firmica_providers::Error::NotSigningIdentity.into());
        }
        SelectCertResponse::new(&certificate_der)
            .map_err(|_| firmica_providers::Error::NotSigningIdentity)?;
        let holder = holder_display(
            Some(&assessment),
            tr(spanish, "Certificado seleccionado", "Selected certificate"),
        );
        let issuer_display = assessment
            .issuer_name()
            .unwrap_or(assessment.issuer())
            .to_owned();
        Ok(Self {
            certificate_der,
            holder,
            issuer_display,
            subject: assessment.subject().to_owned(),
            issuer: assessment.issuer().to_owned(),
            serial: hex(assessment.serial()),
            fingerprint: hex(assessment.fingerprint()),
            start: date(assessment.not_before()),
            end: date(assessment.not_after()),
            source,
            location,
        })
    }
}

#[component]
pub(crate) fn BrowserSelectCert(
    mut browser: Signal<Option<BrowserOperation>>,
    completion: Signal<Option<BrowserCompletion>>,
) -> Element {
    let initial_config = use_hook(|| crate::signing_config::load().unwrap_or_default());
    let initial_source = browser
        .peek()
        .as_ref()
        .and_then(|operation| match &operation.request {
            BrowserRequest::SelectCert(request) => {
                Some(CertificateSource::default_for_browser_with_config(
                    request.store(),
                    &initial_config.keystore,
                ))
            }
            _ => None,
        })
        .unwrap_or(CertificateSource::Pkcs12);
    let mut input_source = use_signal(|| initial_source);
    let mut certificate = use_signal(|| None::<PathBuf>);
    let mut password = use_signal(SecretString::default);
    let mut password_generation = use_signal(|| 0_u64);
    let native_certificates = use_signal(|| native::Picker::for_selection(initial_source.native()));
    let mut keystore = use_signal(|| None::<KeyStoreSelection>);
    let mut selected_review = use_signal(|| None::<CertificateSelectionReview>);
    let mut acknowledged = use_signal(|| false);
    let mut busy = use_signal(|| false);
    let mut status = use_signal(|| Status::Idle);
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
                    password.set(SecretString::default());
                    selected_review.set(None);
                    acknowledged.set(false);
                    let loaded = keystore.write().take();
                    if let Some(loaded) = loaded {
                        let _ = tokio::task::spawn_blocking(move || loaded.close()).await;
                    }
                    let mut completion = completion;
                    completion.set(Some(BrowserCompletion::Expired));
                    browser.set(None);
                }
            }
        }
    });

    let spanish = ui::use_spanish();
    let mut sticky_certs = try_use_context::<crate::views::home::StickyCertificates>();
    let browser_request = browser.read().as_ref().and_then(|operation| {
        let BrowserRequest::SelectCert(request) = &operation.request else {
            return None;
        };
        let sticky_fp = (request.sticky() && !request.reset_sticky())
            .then(|| sticky_certs.and_then(|certs| certs.get(&operation.browser_origin)))
            .flatten();
        Some((
            operation.version,
            operation.browser_origin.clone(),
            request.sticky(),
            native::BrowserStore {
                store: request.store(),
                algorithm: None,
                filters: request.filters().clone(),
                sticky_fingerprint: sticky_fp,
            },
        ))
    });
    let Some((version, origin, is_sticky, browser_store)) = browser_request else {
        return rsx! {};
    };
    let expected_java = requested_format(browser_store.store);
    let source = if expected_java.is_some() {
        CertificateSource::Java
    } else if input_source().allowed(Some(browser_store.store)) {
        input_source()
    } else {
        CertificateSource::default_for_browser_with_config(
            browser_store.store,
            &initial_config.keystore,
        )
    };
    let java_mode = source == CertificateSource::Java;
    let use_pkcs12 = source == CertificateSource::Pkcs12;
    let native_source = source.native();
    let file_type = if java_mode {
        FileType::Java(expected_java)
    } else {
        FileType::Pkcs12
    };
    let request_reply = browser_reply(Some(browser));
    let report_store_error = EventHandler::new(move |outcome| {
        finish_browser(
            Some(browser),
            Some(completion),
            request_reply.clone(),
            outcome,
        );
    });

    let text = status.read().text(true, spanish);
    let failed = matches!(&*status.read(), Status::Failed(_));
    let can_stop = matches!(&*status.read(), Status::Discovering | Status::Opening);

    let discovery_cancellation = cancelled.clone();
    let select_store = browser_store.clone();
    let select_source = EventHandler::new(move |next: CertificateSource| {
        if busy()
            || selected_review.peek().is_some()
            || keystore.peek().is_some()
            || !next.allowed(Some(select_store.store))
        {
            return;
        }
        let Some(reply) = browser_reply(Some(browser)).filter(|reply| !reply.is_closed()) else {
            return;
        };
        if next != source {
            certificate.set(None);
        }
        password.set(SecretString::default());
        *password_generation.write() += 1;
        input_source.set(next);
        native::load(
            native_certificates,
            busy,
            status,
            next.native(),
            discovery_cancellation.clone(),
            Some(native::BrowserDiscovery {
                reply,
                requested: select_store.clone(),
                on_outcome: report_store_error,
            }),
        );
    });
    let mut auto_loaded = use_signal(|| false);
    use_effect(move || {
        if !*auto_loaded.peek()
            && source.native().is_some()
            && !native_certificates.peek().loaded()
            && !*busy.peek()
        {
            auto_loaded.set(true);
            select_source.call(source);
        }
    });

    let keystore_cancellation = cancelled.clone();
    let keystore_filters = browser_store.filters.clone();
    let on_change_keystore = move |_| {
        if busy() || !(java_mode || use_pkcs12) {
            return;
        }
        let reply = browser_reply(Some(browser));
        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        let closing = keystore.write().take();
        let Some(path) = certificate.peek().clone() else {
            return;
        };
        let secret = std::mem::take(&mut *password.write());
        *password_generation.write() += 1;
        keystore_cancellation.store(false, Ordering::Release);
        let active = keystore_cancellation.clone();
        let filters = keystore_filters.clone();
        busy.set(true);
        status.set(if closing.is_some() {
            Status::Cancelling
        } else {
            Status::Opening
        });
        spawn(async move {
            let original = reply.clone();
            let opening = active.clone();
            let result = tokio::task::spawn_blocking(move || {
                if let Some(closing) = closing {
                    closing.close()?;
                    return Ok(None);
                }
                KeyStoreSelection::load_for_selection(
                    &packaged_worker()?,
                    &path,
                    secret,
                    file_type,
                    Some(&filters),
                    &|| {
                        opening.load(Ordering::Acquire)
                            || original.as_ref().is_some_and(|reply| reply.is_closed())
                    },
                )
                .map(Some)
            })
            .await
            .unwrap_or(Err(Error::Task));
            let invalidated = active.load(Ordering::Acquire)
                || reply.as_ref().is_some_and(|reply| reply.is_closed());
            let result = match result {
                Ok(Some(loaded)) if invalidated => {
                    let cleaned = tokio::task::spawn_blocking(move || loaded.close())
                        .await
                        .unwrap_or(Err(Error::Task));
                    Err(cleaned.err().unwrap_or(Error::Cancelled))
                }
                result => result,
            };
            match result {
                Ok(loaded) => {
                    if loaded.is_none() {
                        certificate.set(None);
                    }
                    keystore.set(loaded);
                    status.set(Status::Idle);
                }
                Err(Error::Cancelled) => {
                    status.set(Status::Cancelled);
                    finish_browser(
                        Some(browser),
                        Some(completion),
                        reply,
                        ReviewOutcome::Rejected,
                    );
                }
                Err(error) => status.set(Status::Failed(error)),
            }
            busy.set(false);
        });
    };

    let reject_cancellation = cancelled.clone();
    let on_reject = move |_| {
        if busy() {
            return;
        }
        reject_cancellation.store(true, Ordering::Release);
        let reply = browser_reply(Some(browser));
        selected_review.set(None);
        acknowledged.set(false);
        let loaded = keystore.write().take();
        password.set(SecretString::default());
        *password_generation.write() += 1;
        busy.set(true);
        status.set(Status::Cancelling);
        spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                if let Some(loaded) = loaded {
                    loaded.close()?;
                }
                Ok::<(), Error>(())
            })
            .await
            .unwrap_or(Err(Error::Task));
            let outcome = match result {
                Ok(()) => ReviewOutcome::Rejected,
                Err(error) => {
                    status.set(Status::Failed(error));
                    ReviewOutcome::Failed
                }
            };
            finish_browser(Some(browser), Some(completion), reply, outcome);
            busy.set(false);
        });
    };

    let stop_cancellation = cancelled.clone();
    let on_stop = move |_| {
        if matches!(&*status.peek(), Status::Discovering | Status::Opening) {
            stop_cancellation.store(true, Ordering::Release);
            status.set(Status::Cancelling);
        }
    };

    let prepare_cancellation = cancelled.clone();
    let review_store = browser_store.clone();
    let on_review = move |_| {
        if busy() {
            return;
        }
        let reply = browser_reply(Some(browser));
        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        if java_mode || use_pkcs12 {
            if !keystore
                .peek()
                .as_ref()
                .is_some_and(KeyStoreSelection::ready)
            {
                return;
            }
            let Some(loaded) = keystore.write().take() else {
                return;
            };
            let source_label = if java_mode {
                tr(spanish, "Almacén Java", "Java keystore")
            } else {
                "PKCS#12 / PFX"
            };
            prepare_cancellation.store(false, Ordering::Release);
            let active = prepare_cancellation.clone();
            let filters = review_store.filters.clone();
            busy.set(true);
            status.set(Status::Opening);
            spawn(async move {
                let result = tokio::task::spawn_blocking(move || {
                    let (der, assessment, alias) = loaded.into_selected_certificate()?;
                    CertificateSelectionReview::from_der(
                        der,
                        assessment,
                        &filters,
                        source_label,
                        (!alias.is_empty()).then_some(alias),
                        spanish,
                    )
                })
                .await
                .unwrap_or(Err(Error::Task));
                let invalidated = active.load(Ordering::Acquire)
                    || reply.as_ref().is_some_and(|reply| reply.is_closed());
                match result {
                    Ok(_) if invalidated => {
                        status.set(Status::Cancelled);
                        finish_browser(
                            Some(browser),
                            Some(completion),
                            reply,
                            ReviewOutcome::Rejected,
                        );
                    }
                    Ok(review) => {
                        acknowledged.set(false);
                        selected_review.set(Some(review));
                        status.set(Status::Idle);
                    }
                    Err(error) => {
                        let cleanup_failed =
                            matches!(error, Error::Provider(firmica_providers::Error::Cleanup));
                        status.set(Status::Failed(error));
                        if cleanup_failed {
                            finish_browser(
                                Some(browser),
                                Some(completion),
                                reply,
                                ReviewOutcome::Failed,
                            );
                        }
                    }
                }
                busy.set(false);
            });
            return;
        }
        let Some((der, source_label, location)) = native_certificates
            .peek()
            .selected()
            .filter(|(native_src, _)| {
                NativeSource::for_browser(review_store.store).contains(native_src)
            })
            .and_then(|_| {
                native_certificates
                    .peek()
                    .selected_public_certificate(spanish)
            })
        else {
            return;
        };
        match CertificateSelectionReview::from_der(
            der,
            None,
            &review_store.filters,
            source_label,
            location,
            spanish,
        ) {
            Ok(review) => {
                acknowledged.set(false);
                selected_review.set(Some(review));
                status.set(Status::Idle);
            }
            Err(error) => status.set(Status::Failed(error)),
        }
    };

    let confirm_filters = browser_store.filters.clone();
    let confirm_origin = origin.clone();
    let on_confirm = move |_| {
        if busy() || !acknowledged() {
            return;
        }
        let reply = browser_reply(Some(browser));
        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        let Some(review) = selected_review.write().take() else {
            return;
        };
        acknowledged.set(false);
        let outcome = match assess_document_signing(&review.certificate_der, SystemTime::now()) {
            Ok(assessment) if matches_certificate_filters(&assessment, &confirm_filters) => {
                match SelectCertResponse::new(&review.certificate_der) {
                    Ok(response) => {
                        if is_sticky {
                            if let Some(certs) = sticky_certs.as_mut() {
                                certs.remember(&confirm_origin, *assessment.fingerprint());
                            }
                        }
                        ReviewOutcome::SelectedCertificate(response)
                    }
                    Err(_) => ReviewOutcome::Failed,
                }
            }
            _ => ReviewOutcome::Failed,
        };
        finish_browser(Some(browser), Some(completion), reply, outcome);
    };

    let certificate_ready = if java_mode || use_pkcs12 {
        keystore
            .read()
            .as_ref()
            .is_some_and(KeyStoreSelection::ready)
    } else {
        native_certificates.read().has_selection()
    };

    let active_review = selected_review.read().clone();

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            PageHeading {
                title: tr(spanish, "Selección de certificado", "Certificate selection").to_owned(),
            }
            BrowserConsent {
                spanish,
                busy: busy(),
                operation: "selectcert",
                version,
                origin: origin.clone(),
                store: browser_store.store,
                filter_count: browser_store.filters.clause_count(),
                summary: None,
                on_reject,
            }
            if !text.is_empty() || can_stop {
                div { class: "status-row",
                    if !text.is_empty() {
                        Alert {
                            id: "select-cert-status".to_owned(),
                            variant: if failed { AlertVariant::Destructive } else { AlertVariant::Info },
                            "{text}"
                        }
                    }
                    if can_stop {
                        Button { variant: ButtonVariant::Destructive, id: "select-cert-stop", onclick: on_stop,
                            {tr(spanish, "Detener", "Stop")}
                        }
                    }
                }
            }
            if let Some(review) = active_review {
                Card { aria_label: tr(spanish, "Revisión de selección de certificado", "Certificate selection review"),
                    h2 { {tr(spanish, "Confirma el certificado que vas a compartir", "Confirm the certificate to share")} }
                    dl { class: "details",
                        dt { {tr(spanish, "Origen autorizado", "Authorized origin")} }
                        dd { class: "technical-value", "{origin}" }
                        dt { {tr(spanish, "Certificado", "Certificate")} }
                        dd { id: "select-cert-subject", "{review.holder}" }
                        dt { {tr(spanish, "Emisor", "Issuer")} }
                        dd { "{review.issuer_display}" }
                        dt { {tr(spanish, "Origen local", "Local source")} }
                        dd { "{review.source}" if let Some(location) = &review.location { " · {location}" } }
                    }
                    Collapsible { title: tr(spanish, "Detalles técnicos del certificado", "Technical certificate details").to_owned(),
                        dl { class: "details",
                            dt { {tr(spanish, "Titular (DN)", "Subject (DN)")} }
                            dd { "{review.subject}" }
                            dt { {tr(spanish, "Emisor (DN)", "Issuer (DN)")} }
                            dd { "{review.issuer}" }
                            dt { {tr(spanish, "Número de serie", "Serial number")} }
                            dd { class: "technical-value", "{review.serial}" }
                            dt { {tr(spanish, "Validez", "Validity")} }
                            dd { "{review.start} – {review.end}" }
                            dt { {tr(spanish, "Huella SHA-256", "SHA-256 fingerprint")} }
                            dd { class: "technical-value", "{review.fingerprint}" }
                        }
                    }
                    Alert { id: "select-cert-unchecked".to_owned(), variant: AlertVariant::Warning,
                        {tr(
                            spanish,
                            "Solo se enviará este certificado público. No se firmará ningún documento ni se accederá a tu clave privada. La cadena de confianza, la revocación y la cualificación legal no se verifican aquí.",
                            "Only this public certificate will be sent. No document will be signed and your private key will not be used. Trust chain, revocation and legal qualification are not verified here.",
                        )}
                    }
                    ui::CheckField {
                        id: "select-cert-acknowledge".to_owned(),
                        checked: acknowledged(),
                        disabled: busy(),
                        on_change: move |checked| acknowledged.set(checked),
                        {tr(
                            spanish,
                            "Confirmo que quiero compartir este certificado público con el sitio solicitante.",
                            "I confirm that I want to share this public certificate with the requesting site.",
                        )}
                    }
                    div { class: "actions",
                        Button {
                            variant: ButtonVariant::Primary,
                            id: "select-cert-confirm",
                            disabled: busy() || !acknowledged(),
                            onclick: on_confirm,
                            {tr(spanish, "Enviar certificado", "Send certificate")}
                        }
                        Button {
                            variant: ButtonVariant::Ghost,
                            id: "select-cert-back",
                            disabled: busy(),
                            onclick: move |_| {
                                if !busy() {
                                    selected_review.set(None);
                                    acknowledged.set(false);
                                }
                            },
                            {tr(spanish, "Cambiar certificado", "Change certificate")}
                        }
                    }
                }
            } else {
                Card {
                    h2 { {tr(spanish, "Elige el certificado a compartir", "Choose the certificate to share")} }
                    SourcePicker {
                        source,
                        busy: busy(),
                        source_locked: keystore.read().is_some(),
                        store: Some(browser_store.store),
                        spanish,
                        on_select: select_source,
                    }
                    if let Some(native_source) = native_source {
                        native::CertificatePicker {
                            picker: native_certificates,
                            busy,
                            spanish,
                            browser_store: Some(browser_store),
                            on_report_store_error: report_store_error,
                            on_refresh: move |_| select_source.call(CertificateSource::Native(native_source)),
                            on_selection_change: move |_| {},
                        }
                    }
                    if java_mode || use_pkcs12 {
                        KeystoreCredentials {
                            keystore,
                            certificate,
                            password,
                            password_generation,
                            spanish,
                            busy,
                            on_change_keystore,
                            java_mode,
                            show_entry_password: false,
                        }
                    }
                    div { class: "actions",
                        Button {
                            variant: ButtonVariant::Primary,
                            id: "select-cert-review",
                            disabled: busy() || !certificate_ready,
                            onclick: on_review,
                            {tr(spanish, "Revisar selección", "Review selection")}
                            AppIcon { icon: Icon::Next }
                        }
                    }
                }
            }
        }
    }
}
