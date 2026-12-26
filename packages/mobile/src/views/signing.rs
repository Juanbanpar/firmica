use super::nfc_dnie::{
    error_message as nfc_error_message, NfcDniePinInput, NfcDnieSelection, NfcDnieSelector,
};
use super::signing_review::{template_fields_from_der, ReviewDetails, ReviewSummary};
use crate::android::signing::{Action, Activity, AndroidKey, Failure, Reply};
use crate::browser_signing::LocalDraft;
use dioxus::{dioxus_core::Task, prelude::*};
use firmica_core::preferences::SignatureLevel;
use firmica_core::signing::{ApprovalError, SigningReview};
use firmica_signing::{
    format::{ContentMode, Format},
    DigestAlgorithm, SigningKey,
};
use secrecy::{ExposeSecret, SecretString};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use ui::{
    tr, Alert, AlertVariant, Button, ButtonVariant, Card, ContinueSigning, SelectedDocument,
    SignatureStep, SigningLayout, SigningStep,
};

enum SelectedIdentity {
    Android(AndroidKey),
    NfcDnie(NfcDnieSelection),
}

impl SelectedIdentity {
    fn identity(&self) -> firmica_signing::CertificateIdentity {
        match self {
            Self::Android(k) => k.identity().clone(),
            Self::NfcDnie(n) => n.cert.identity(),
        }
    }

    fn capabilities(&self) -> &[firmica_signing::SigningCapability] {
        match self {
            Self::Android(k) => k.capabilities(),
            Self::NfcDnie(n) => &n.cert.capabilities,
        }
    }

    fn algorithm(&self) -> firmica_signing::SignatureAlgorithm {
        match self {
            Self::Android(k) => k.algorithm(),
            Self::NfcDnie(n) => n.cert.default_algorithm,
        }
    }

    fn holder(&self) -> String {
        match self {
            Self::Android(k) => k.holder(),
            Self::NfcDnie(n) => n.cert.holder_display(),
        }
    }

    fn source_name(&self, es: bool) -> &'static str {
        match self {
            Self::Android(k) if k.managed() => tr(es, "PKCS#12 importado", "Imported PKCS#12"),
            Self::Android(_) => "Android KeyChain",
            Self::NfcDnie(_) => tr(es, "DNIe 3.0 / 4.0 (NFC)", "Spanish DNIe 3.0 / 4.0 (NFC)"),
        }
    }

    fn nfc_retries_left(&self) -> Option<u8> {
        match self {
            Self::NfcDnie(n) => n.cert.pin_retries_left,
            Self::Android(_) => None,
        }
    }

    fn is_nfc(&self) -> bool {
        matches!(self, Self::NfcDnie(_))
    }
}

fn load_android_prefs() -> firmica_core::preferences::AppPreferences {
    Activity::current()
        .and_then(|a| a.app_files_dir())
        .and_then(|dir| mobile::config::load_from_dir(&dir).ok())
        .unwrap_or_default()
}

#[component]
pub(crate) fn SignDocument(mut flow_active: Signal<bool>) -> Element {
    let es = ui::use_spanish();
    let mut verify_input = ui::use_verification_input();
    let navigator = use_navigator();
    let mut result_error = use_signal(|| false);
    let mut document = use_signal(|| None::<SelectedDocument>);
    let mut step = use_signal(|| SigningStep::Document);
    let mut draft = use_signal(|| None::<LocalDraft>);
    let mut key = use_signal(|| None::<SelectedIdentity>);
    let mut review = use_signal(|| None::<(SigningReview, SelectedIdentity)>);
    let mut format = use_signal(|| Format::cades(ContentMode::Attached));
    let mut operation = use_signal(|| None::<(Task, Arc<AtomicBool>)>);
    let mut acknowledged = use_signal(|| false);
    let mut preview_ready = use_signal(|| false);
    let mut nfc_pin = use_signal(String::new);
    let mut nfc_pin_gen = use_signal(|| 0_u64);
    let mut status = use_signal(|| Status::Idle);
    let signing_view = use_hook(|| Rc::new(RefCell::new(None::<tokio::sync::oneshot::Sender<()>>)));
    let await_signing_view = signing_view.clone();
    let mounted = use_hook(|| Arc::new(AtomicBool::new(true)));
    let lifetime = mounted.clone();
    use_drop(move || {
        lifetime.store(false, Ordering::Release);
        if let Some((_, cancelled)) = operation.peek().as_ref() {
            cancelled.store(true, Ordering::Release);
        }
    });

    let busy = operation.read().is_some();

    let select = move |action: Action<'static>| {
        if operation.peek().is_some() || review.peek().is_some() {
            return;
        }
        let Some(activity) = Activity::current() else {
            status.set(Status::Failed);
            return;
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        if matches!(action, Action::Open { .. }) && draft.peek().is_none() {
            let Some(local) = LocalDraft::begin() else {
                return;
            };
            draft.set(Some(local));
        }
        let task = spawn(async move {
            match activity.request(action).await {
                Ok(Reply::Identity(selected)) => {
                    key.set(Some(SelectedIdentity::Android(selected)));
                    status.set(Status::Idle);
                }
                Ok(Reply::Document(selected)) => {
                    let snapshot = SelectedDocument::new(selected.name, selected.bytes);
                    format.set(snapshot.default_format());
                    document.set(Some(snapshot));
                    step.set(SigningStep::Certificate);
                    status.set(Status::Idle);
                }
                Ok(Reply::Imported(selected)) => {
                    key.set(Some(SelectedIdentity::Android(selected)));
                    status.set(Status::Imported);
                }
                Ok(Reply::Deleted) => {
                    key.write().take_if(
                        |selected| matches!(selected, SelectedIdentity::Android(k) if k.managed()),
                    );
                    status.set(Status::Deleted);
                }
                Err(error) => status.set(Status::from(error)),
                Ok(_) => status.set(Status::Failed),
            }
            if document.peek().is_none() {
                draft.set(None);
            }
            operation.set(None);
        });
        operation.set(Some((task, cancelled)));
        status.set(Status::Waiting);
    };
    let mut pick_document = select;
    let mut pick_key = select;
    let mut import_key = select;
    let mut select_imported = select;
    let mut delete_imported = select;

    let prepare = move |_| {
        if operation.peek().is_some() || review.peek().is_some() {
            return;
        }
        let Some(input) = document.peek().clone() else {
            return;
        };
        let Some(selected) = key.write().take() else {
            return;
        };
        let mode = format();
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                let (name, bytes) = input.into_signing_input();
                let identity = selected.identity();
                match SigningReview::prepare(
                    name,
                    bytes,
                    &identity,
                    selected.capabilities(),
                    selected.algorithm(),
                    mode,
                ) {
                    Ok(review) => Ok((review, selected)),
                    Err(error) => Err((error, selected)),
                }
            })
            .await;
            match result {
                Ok(Ok(pending)) => {
                    preview_ready.set(pending.0.pdf_preview().is_none());
                    review.set(Some(pending));
                    acknowledged.set(false);
                    nfc_pin.set(String::new());
                    *nfc_pin_gen.write() += 1;
                    status.set(Status::Idle);
                }
                Ok(Err((error, selected))) => {
                    key.set(Some(selected));
                    if matches!(
                        error,
                        ApprovalError::CertificateRestricted(_)
                            | ApprovalError::UnsupportedAlgorithm
                    ) {
                        step.set(SigningStep::Certificate);
                    }
                    status.set(Status::ReviewError(review_error_text(&error, es)));
                }
                Err(_) => {
                    status.set(Status::ReviewError(
                        tr(
                            es,
                            "El documento o el certificado no cumplen las condiciones de firma.",
                            "The document or certificate does not meet the signing requirements.",
                        )
                        .to_owned(),
                    ));
                }
            }
            operation.set(None);
        });
        operation.set(Some((task, cancelled)));
        status.set(Status::Waiting);
    };

    let mut export_signed_bytes = move |signed_doc: SelectedDocument, is_pdf: bool| {
        if operation.peek().is_some() {
            return;
        }
        let Some(activity) = Activity::current() else {
            result_error.set(true);
            return;
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let mime = if is_pdf {
            "application/pdf"
        } else {
            "application/octet-stream"
        };
        let filename = signed_doc.name().to_owned();
        let bytes = signed_doc.bytes().to_vec();
        let task = spawn(async move {
            match activity
                .request(Action::Export {
                    filename: &filename,
                    mime,
                    bytes: &bytes,
                })
                .await
            {
                Ok(Reply::Exported(output)) => {
                    let name = output.clone().unwrap_or(filename);
                    status.set(Status::Saved {
                        output,
                        saved_to_disk: true,
                        document: SelectedDocument::new(name, bytes),
                    });
                }
                Err(Failure::Cancelled) => {
                    status.set(Status::Saved {
                        output: None,
                        saved_to_disk: false,
                        document: signed_doc,
                    });
                }
                Err(_) | Ok(_) => {
                    result_error.set(true);
                    status.set(Status::Saved {
                        output: None,
                        saved_to_disk: false,
                        document: signed_doc,
                    });
                }
            }
            operation.set(None);
        });
        operation.set(Some((task, cancelled)));
    };

    let sign = move |_| {
        if !acknowledged() || operation.peek().is_some() {
            return;
        }
        let is_nfc = review
            .peek()
            .as_ref()
            .is_some_and(|(_, selected)| selected.is_nfc());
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
        let Some((pending, selected_id)) = review.write().take() else {
            return;
        };
        let Some(activity) = Activity::current() else {
            status.set(Status::Failed);
            return;
        };
        acknowledged.set(false);
        let pin_secret = if is_nfc {
            let raw = std::mem::take(&mut *nfc_pin.write());
            *nfc_pin_gen.write() += 1;
            Some(SecretString::from(raw))
        } else {
            None
        };
        let fmt = pending.format().clone();
        let filename = ui::signed_filename(pending.document_name(), fmt.extension());
        let prefs = load_android_prefs();
        let level = prefs.signing.default_level;
        let tsa_url = mobile::config::active_tsa_url(&prefs);
        let proxy = mobile::config::active_proxy(&prefs);
        let cancelled = Arc::new(AtomicBool::new(false));
        let signing = cancelled.clone();
        let mounted = mounted.clone();

        match selected_id {
            SelectedIdentity::Android(mut android_key) => {
                let (view_ready, wait_for_view) = tokio::sync::oneshot::channel();
                *await_signing_view.borrow_mut() = Some(view_ready);
                let worker = tokio::spawn(async move {
                    if !matches!(
                        tokio::time::timeout(std::time::Duration::from_secs(10), wait_for_view)
                            .await,
                        Ok(Ok(()))
                    ) {
                        return Status::Failed;
                    }
                    if let Err(error) = android_key.authorize(es).await {
                        return error.into();
                    }
                    android_key.begin_signing(signing.clone());
                    let tsa_for_sign = tsa_url.clone();
                    let proxy_for_sign = proxy.clone();
                    let handle = tokio::runtime::Handle::current();
                    let signed = tokio::task::spawn_blocking(move || {
                        sign_approved_with_optional_tsa(
                            pending,
                            &mut android_key,
                            tsa_for_sign.as_deref(),
                            proxy_for_sign.as_ref(),
                            &handle,
                        )
                    });
                    let outcome =
                        tokio::time::timeout(std::time::Duration::from_secs(120), signed).await;
                    match outcome {
                        Ok(Ok(Ok(mut bytes)))
                            if !signing.load(Ordering::Acquire)
                                && mounted.load(Ordering::Acquire)
                                && activity.active() =>
                        {
                            if level.requires_ltv() {
                                let archive_tsa = (level == SignatureLevel::BaselineLta)
                                    .then_some(tsa_url)
                                    .flatten();
                                if let Ok(upgraded) = mobile::verify::upgrade_document_ltv(
                                    bytes.clone(),
                                    None,
                                    Vec::new(),
                                    true,
                                    archive_tsa,
                                    DigestAlgorithm::Sha256,
                                    proxy,
                                )
                                .await
                                {
                                    bytes = upgraded;
                                }
                            }
                            let mime = match fmt {
                                Format::Pades(_) => "application/pdf",
                                _ => "application/octet-stream",
                            };
                            match activity
                                .request(Action::Export {
                                    filename: &filename,
                                    mime,
                                    bytes: &bytes,
                                })
                                .await
                            {
                                Ok(Reply::Exported(output)) => {
                                    let name = output.clone().unwrap_or(filename);
                                    Status::Saved {
                                        output,
                                        saved_to_disk: true,
                                        document: SelectedDocument::new(name, bytes),
                                    }
                                }
                                Err(Failure::Cancelled) => Status::Saved {
                                    output: None,
                                    saved_to_disk: false,
                                    document: SelectedDocument::new(filename, bytes),
                                },
                                Err(_) | Ok(_) => Status::Saved {
                                    output: None,
                                    saved_to_disk: false,
                                    document: SelectedDocument::new(filename, bytes),
                                },
                            }
                        }
                        Err(_) => {
                            signing.store(true, Ordering::Release);
                            Status::Cancelled
                        }
                        _ => Status::Failed,
                    }
                });
                let abort = AbortWhenDropped(worker.abort_handle());
                let task = spawn(async move {
                    let _abort = abort;
                    status.set(worker.await.unwrap_or(Status::Failed));
                    operation.set(None);
                });
                operation.set(Some((task, cancelled)));
                status.set(Status::Signing);
            }
            SelectedIdentity::NfcDnie(sel) => {
                let pin_val = pin_secret.expect("checked non-empty PIN");
                let can_val = SecretString::from(sel.can.expose_secret().to_owned());
                let cert_clone = sel.cert.clone();
                let sel_for_retry = sel.clone();
                let doc_snapshot = document.peek().clone();
                let fmt_for_retry = fmt.clone();
                let task = spawn(async move {
                    let tsa_for_sign = tsa_url.clone();
                    let proxy_for_sign = proxy.clone();
                    let handle = tokio::runtime::Handle::current();
                    let signed = crate::android::nfc::sign_with_dnie(
                        cert_clone,
                        can_val,
                        pin_val,
                        move |nfc_key| {
                            sign_approved_with_optional_tsa(
                                pending,
                                nfc_key,
                                tsa_for_sign.as_deref(),
                                proxy_for_sign.as_ref(),
                                &handle,
                            )
                            .map_err(|_| firmica_signing::SigningError::BackendFailure)
                        },
                    )
                    .await;
                    match signed {
                        Ok(mut bytes) => {
                            if level.requires_ltv() {
                                let archive_tsa = (level == SignatureLevel::BaselineLta)
                                    .then_some(tsa_url)
                                    .flatten();
                                if let Ok(upgraded) = mobile::verify::upgrade_document_ltv(
                                    bytes.clone(),
                                    None,
                                    Vec::new(),
                                    true,
                                    archive_tsa,
                                    DigestAlgorithm::Sha256,
                                    proxy,
                                )
                                .await
                                {
                                    bytes = upgraded;
                                }
                            }
                            let mime = match fmt {
                                Format::Pades(_) => "application/pdf",
                                _ => "application/octet-stream",
                            };
                            match activity
                                .request(Action::Export {
                                    filename: &filename,
                                    mime,
                                    bytes: &bytes,
                                })
                                .await
                            {
                                Ok(Reply::Exported(output)) => {
                                    let name = output.clone().unwrap_or(filename);
                                    status.set(Status::Saved {
                                        output,
                                        saved_to_disk: true,
                                        document: SelectedDocument::new(name, bytes),
                                    });
                                }
                                _ => {
                                    status.set(Status::Saved {
                                        output: None,
                                        saved_to_disk: false,
                                        document: SelectedDocument::new(filename, bytes),
                                    });
                                }
                            }
                        }
                        Err(err) => {
                            // Keep user on Review for immediate PIN/tap retry without losing placement!
                            if let Some(doc) = doc_snapshot {
                                let mut retry_sel = sel_for_retry;
                                if let mobile::nfc_dnie::NfcDnieError::PinIncorrect {
                                    retries_left,
                                } = err
                                {
                                    if retries_left.is_some() {
                                        retry_sel.cert.pin_retries_left = retries_left;
                                    }
                                }
                                let (name, bytes) = doc.into_signing_input();
                                let id = retry_sel.cert.identity();
                                if let Ok(rebuilt) = SigningReview::prepare(
                                    name,
                                    bytes,
                                    &id,
                                    &retry_sel.cert.capabilities,
                                    retry_sel.cert.default_algorithm,
                                    fmt_for_retry,
                                ) {
                                    review
                                        .set(Some((rebuilt, SelectedIdentity::NfcDnie(retry_sel))));
                                }
                            }
                            status.set(Status::NfcMessage(nfc_error_message(err, es)));
                        }
                    }
                    operation.set(None);
                });
                operation.set(Some((task, cancelled)));
                status.set(Status::NfcWaitingTap);
            }
        }
    };

    let cancel = move |_| {
        if let Some((task, cancelled)) = operation.write().take() {
            cancelled.store(true, Ordering::Release);
            task.cancel();
        }
        if let Some((_, restored_key)) = review.write().take() {
            key.set(Some(restored_key));
        }
        acknowledged.set(false);
        nfc_pin.set(String::new());
        *nfc_pin_gen.write() += 1;
        if document.peek().is_none() {
            draft.set(None);
        }
        status.set(Status::Cancelled);
    };

    let cancel = EventHandler::new(cancel);
    let review = review.read();
    let snapshot = document.read().clone();
    let summary = snapshot
        .as_ref()
        .map(|value| (value.name().to_owned(), value.bytes().len()));
    let saved_state = match &*status.read() {
        Status::Saved {
            output,
            saved_to_disk,
            document,
        } => Some((output.clone(), *saved_to_disk, document.clone())),
        _ => None,
    };
    let saved = saved_state.is_some();
    let show_export = move |share| {
        let success =
            Activity::current().is_some_and(|activity| activity.show_export(share, es).is_ok());
        result_error.set(!success);
    };
    let mut open_export = show_export;
    let mut share_export = show_export;
    use_effect(move || {
        let is_saved = matches!(&*status.read(), Status::Saved { .. });
        if is_saved {
            draft.set(None);
        }
        flow_active.set(step() != SigningStep::Document);
    });
    let current_step = if review.is_some()
        || (busy && matches!(&*status.read(), Status::Signing | Status::NfcWaitingTap))
        || saved
    {
        SigningStep::Review
    } else {
        step()
    };
    let cert_fields = key
        .read()
        .as_ref()
        .and_then(|k| template_fields_from_der(&k.identity().certificate_der));
    let cert_label = key.read().as_ref().map(|k| {
        cert_fields
            .as_ref()
            .and_then(|f| f.subject_cn.clone())
            .unwrap_or_else(|| k.holder())
    });
    let selected_nfc = match key.read().as_ref() {
        Some(SelectedIdentity::NfcDnie(sel)) => Some(sel.clone()),
        _ => None,
    };

    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            if current_step == SigningStep::Document {
                ui::PageHeading { title: tr(es, "Firmar documento", "Sign a document").to_owned() }
            }
            SigningLayout {
                step: current_step,
                es,
                mobile: true,
                finished: saved,
                document: summary,
                certificate_label: cert_label,
                on_close_review: cancel,
                busy,
                on_back: move |_| {
                    if !busy {
                        if let Some(previous) = current_step.previous() { step.set(previous); }
                    }
                },
                match current_step {
                    SigningStep::Document => rsx! {
                        Card { class: "document-entry",
                            span { class: "entry-icon", ui::AppIcon { icon: ui::Icon::Document } }
                            h2 { {tr(es, "Elige el documento", "Choose the document")} }
                            Button { variant: ButtonVariant::Primary, onclick: move |_| pick_document(Action::Open { limit: firmica_signing::limits::MAX_CONTENT_BYTES }), disabled: busy,
                                {tr(es, "Seleccionar documento…", "Choose document…")}
                            }
                            if let Some(document) = &snapshot {
                                p { class: "wrap-value", {document.name()} }
                            }
                            div { class: "actions",
                                if snapshot.is_some() {
                                    ContinueSigning { es, disabled: busy, onclick: move |_| step.set(SigningStep::Certificate) }
                                    Button { variant: ButtonVariant::Ghost, disabled: busy, onclick: move |_| {
                                            document.set(None);
                                            draft.set(None);
                                            status.set(Status::Idle);
                                        },
                                        {tr(es, "Quitar", "Remove")}
                                    }
                                }
                            }
                        }
                    },
                    SigningStep::Certificate => rsx! {
                        Card {
                            h2 { {tr(es, "Elige tu certificado", "Choose your certificate")} }
                            div { class: "provider-list",
                                Button { class: "provider-row", disabled: busy, onclick: move |_| pick_key(Action::ChooseIdentity),
                                    ui::Item { icon: ui::Icon::Certificate,
                                        label: tr(es, "Certificado del dispositivo", "Device certificate").to_owned(),
                                        description: "Android KeyChain".to_owned(),
                                    }
                                    ui::AppIcon { icon: ui::Icon::Next }
                                }
                                Button { class: "provider-row", disabled: busy, onclick: move |_| select_imported(Action::ManagedIdentities { delete: false, spanish: es }),
                                    ui::Item { icon: ui::Icon::Certificate,
                                        label: tr(es, "Certificado importado", "Imported certificate").to_owned(),
                                        description: tr(es, "Guardado en Firmica", "Saved in Firmica").to_owned(),
                                    }
                                    ui::AppIcon { icon: ui::Icon::Next }
                                }
                                NfcDnieSelector {
                                    es,
                                    busy,
                                    selected: selected_nfc,
                                    on_select: move |sel| {
                                        key.set(Some(SelectedIdentity::NfcDnie(sel)));
                                        status.set(Status::Idle);
                                    },
                                }
                            }
                            if let Some(selected_key) = key.read().as_ref() {
                                p { class: "selected-provider", role: "status",
                                    ui::Item {
                                        icon: ui::Icon::Done,
                                        label: cert_fields.as_ref().and_then(|f| f.subject_cn.clone()).unwrap_or_else(|| selected_key.holder()),
                                        description: selected_key.source_name(es).to_owned(),
                                    }
                                }
                            }
                            ui::Collapsible { title: tr(es, "Gestionar certificados", "Manage certificates").to_owned(),
                                div { class: "actions",
                                    Button { disabled: busy, onclick: move |_| import_key(Action::Import { spanish: es }),
                                        {tr(es, "Importar archivo .p12…", "Import .p12 file…")}
                                    }
                                    Button { variant: ButtonVariant::Destructive, disabled: busy,
                                        onclick: move |_| delete_imported(Action::ManagedIdentities { delete: true, spanish: es }),
                                        {tr(es, "Eliminar importado…", "Delete imported…")}
                                    }
                                }
                            }
                            ContinueSigning { es, disabled: busy || key.read().is_none(), onclick: move |_| step.set(SigningStep::Signature) }
                        }
                    },
                    SigningStep::Signature => rsx! {
                        if let Some(document) = snapshot {
                            SignatureStep {
                                document,
                                format,
                                certificate: cert_fields,
                                es,
                                busy,
                                on_next: prepare,
                            }
                        }
                    },
                    SigningStep::Review => rsx! {
                        if let Some((pending, selected_id)) = review.as_ref() {
                            Card {
                                ReviewSummary { review: ReviewDetails::from(pending), source: selected_id.source_name(es), es, on_preview: move |ready| preview_ready.set(ready) }
                                if selected_id.is_nfc() {
                                    NfcDniePinInput {
                                        es,
                                        busy,
                                        retries_left: selected_id.nfc_retries_left(),
                                        pin: nfc_pin,
                                        pin_generation: nfc_pin_gen(),
                                    }
                                }
                                ui::CheckField { checked: acknowledged(), disabled: busy || !preview_ready(),
                                    on_change: move |checked| acknowledged.set(checked),
                                    {tr(es, "Autorizo firmar este documento con el certificado mostrado.", "I authorize signing this document with the certificate shown.")}
                                }
                                Button {
                                    variant: ButtonVariant::Primary,
                                    disabled: !preview_ready() || !acknowledged() || busy || (selected_id.is_nfc() && nfc_pin().is_empty()),
                                    onclick: sign,
                                    if selected_id.is_nfc() {
                                        {tr(es, "Acercar DNIe y firmar", "Tap DNIe and sign")}
                                    } else {
                                        {tr(es, "Firmar y guardar", "Sign and save")}
                                    }
                                }
                            }
                        } else if let Some((output, saved_to_disk, file)) = saved_state {
                            if !saved_to_disk {
                                Alert { variant: AlertVariant::Warning,
                                    div { class: "stack",
                                        p {
                                            {tr(
                                                es,
                                                "Tu documento ya está firmado en memoria, pero cancelaste el guardado. Puedes guardarlo ahora o verificarlo sin volver a firmar.",
                                                "Your document is signed in memory, though saving was cancelled. You can save it now or verify it without re-signing.",
                                            )}
                                        }
                                        Button {
                                            variant: ButtonVariant::Primary,
                                            disabled: busy,
                                            onclick: {
                                                let doc_save = file.clone();
                                                let is_pdf = matches!(format(), Format::Pades(_));
                                                move |_| export_signed_bytes(doc_save.clone(), is_pdf)
                                            },
                                            {tr(es, "Guardar copia firmada…", "Save signed copy…")}
                                        }
                                    }
                                }
                            }
                            ui::SigningResult { es, output, action_error: result_error(),
                                on_open: move |_| {
                                    if saved_to_disk {
                                        open_export(false);
                                    }
                                },
                                on_share: move |_| {
                                    if saved_to_disk {
                                        share_export(true);
                                    }
                                },
                                on_verify: move |_| {
                                    verify_input.set(Some(file.clone()));
                                    flow_active.set(false);
                                    navigator.push(crate::Route::Verify {});
                                },
                                on_reset: move |_| {
                                    document.set(None);
                                    key.set(None);
                                    draft.set(None);
                                    step.set(SigningStep::Document);
                                    status.set(Status::Idle);
                                }
                            }
                        }
                    },
                }
                if busy {
                    Button { onclick: cancel, "data-native-back": "true", {tr(es, "Cancelar", "Cancel")} }
                }
            }
            if matches!(&*status.read(), Status::Signing) {
                p { role: "status",
                    onmounted: move |_| {
                        let Some(ready) = signing_view.borrow_mut().take() else { return; };
                        spawn(async move {
                            let frame = dioxus::document::eval("await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));");
                            if frame.await.is_ok() {
                                let _ = ready.send(());
                            }
                        });
                    },
                    {status.read().text(es)}
                }
            } else if !saved && !status.read().text(es).is_empty() {
                p { role: "status", {status.read().text(es)} }
            }
        }
    }
}

fn sign_approved_with_optional_tsa(
    pending: SigningReview,
    key: &mut dyn SigningKey,
    tsa_url: Option<&str>,
    proxy: Option<&firmica_net::ProxyConfig>,
    handle: &tokio::runtime::Handle,
) -> Result<Vec<u8>, ApprovalError> {
    if let Some(url) = tsa_url {
        if let Ok(validated) = firmica_net::validate_tsa_url(url) {
            let nonce = mobile::verify::random_tsa_nonce();
            return pending.approve().sign_with_timestamp_digest(
                key,
                DigestAlgorithm::Sha256,
                nonce,
                |req_der| {
                    handle
                        .block_on(firmica_net::request_timestamp_with_proxy(
                            &validated, req_der, proxy,
                        ))
                        .map_err(|_| ApprovalError::TimestampFailed)
                },
            );
        }
    }
    pending.approve().sign(key)
}

fn review_error_text(error: &ApprovalError, es: bool) -> String {
    match error {
        ApprovalError::CertificateRestricted(_) => tr(
            es,
            "El certificado está caducado o no es apto para firmar documentos.",
            "The selected certificate is expired or restricted from document signing.",
        ),
        ApprovalError::UnsupportedAlgorithm => tr(
            es,
            "El certificado no admite el algoritmo requerido.",
            "The selected certificate does not support the required algorithm.",
        ),
        ApprovalError::Pades(_) => tr(
            es,
            "No se puede firmar este PDF (puede estar protegido, bloqueado o tener una posición inválida).",
            "Cannot sign this PDF (it may be locked, encrypted, or have an invalid signature placement).",
        ),
        ApprovalError::Xades(_) => tr(
            es,
            "No se puede firmar este XML (comprueba que sea un XML válido sin DTD).",
            "Cannot sign this XML (check that it is valid XML without a DTD).",
        ),
        _ => tr(
            es,
            "El documento o el certificado no cumplen las condiciones de firma.",
            "The document or certificate does not meet the signing requirements.",
        ),
    }
    .to_owned()
}

struct AbortWhenDropped(tokio::task::AbortHandle);

impl Drop for AbortWhenDropped {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Clone)]
enum Status {
    Idle,
    Waiting,
    Signing,
    NfcWaitingTap,
    NfcMessage(String),
    Saved {
        output: Option<String>,
        saved_to_disk: bool,
        document: SelectedDocument,
    },
    Cancelled,
    Failed,
    ReviewError(String),
    TooLarge,
    Imported,
    Deleted,
    ImportFailed,
    NoManagedIdentities,
    ScreenLockRequired,
}

impl From<Failure> for Status {
    fn from(value: Failure) -> Self {
        match value {
            Failure::Cancelled => Self::Cancelled,
            Failure::Unavailable => Self::Failed,
            Failure::TooLarge => Self::TooLarge,
            Failure::ImportFailed => Self::ImportFailed,
            Failure::NoManagedIdentities => Self::NoManagedIdentities,
            Failure::ScreenLockRequired => Self::ScreenLockRequired,
        }
    }
}

impl Status {
    fn text(&self, es: bool) -> String {
        match self {
            Self::Imported => tr(es, "Identidad importada y seleccionada.", "Identity imported and selected.").to_owned(),
            Self::Deleted => tr(es, "Identidad eliminada.", "Identity deleted.").to_owned(),
            Self::ImportFailed => tr(
                es,
                "No se pudo importar el archivo. Comprueba la contraseña y que contenga una clave RSA, P-256, P-384 o P-521 admitida.",
                "Import failed. Check the password and that the file contains a supported RSA, P-256, P-384, or P-521 key.",
            ).to_owned(),
            Self::NoManagedIdentities => tr(es, "No hay identidades importadas.", "There are no imported identities.").to_owned(),
            Self::ScreenLockRequired => tr(es, "Activa el bloqueo de pantalla de Android para usar identidades importadas.", "Set an Android screen lock to use imported identities.").to_owned(),
            Self::Idle => String::new(),
            Self::Waiting => tr(es, "Esperando…", "Waiting…").to_owned(),
            Self::Signing => tr(es, "Firmando y preparando el archivo…", "Signing and preparing file…").to_owned(),
            Self::NfcWaitingTap => tr(es, "Acerca tu DNIe a la antena NFC y mantenlo inmóvil para firmar…", "Hold your DNIe flat against the NFC antenna to sign…").to_owned(),
            Self::NfcMessage(msg) | Self::ReviewError(msg) => msg.clone(),
            Self::Saved { .. } => tr(es, "Firma completada.", "Signing complete.").to_owned(),
            Self::Cancelled => tr(es, "Operación cancelada.", "Operation cancelled.").to_owned(),
            Self::Failed => tr(es, "La operación no se pudo completar.", "The operation could not be completed.").to_owned(),
            Self::TooLarge => tr(es, "El archivo supera el tamaño permitido.", "The file exceeds the size limit.").to_owned(),
        }
    }
}
