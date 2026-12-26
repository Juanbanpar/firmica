use super::nfc_dnie::NfcDniePanel;
use super::signing_review::{template_fields_from_der, ReviewDetails, ReviewSummary};
use crate::android::signing::{Action, Activity, AndroidKey, Failure, Reply};
use crate::browser_signing::LocalDraft;
use dioxus::{dioxus_core::Task, prelude::*};
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{ContentMode, Format},
    SigningKey,
};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};
use ui::{
    tr, Button, ButtonVariant, Card, ContinueSigning, SelectedDocument, SignatureStep,
    SigningLayout, SigningStep,
};

#[component]
pub(crate) fn SignDocument(mut flow_active: Signal<bool>) -> Element {
    let es = ui::use_spanish();
    let mut verify_input = ui::use_verification_input();
    let navigator = use_navigator();
    let mut result_error = use_signal(|| false);
    let mut document = use_signal(|| None::<SelectedDocument>);
    let mut step = use_signal(|| SigningStep::Document);
    let mut draft = use_signal(|| None::<LocalDraft>);
    let mut key = use_signal(|| None::<AndroidKey>);
    let mut review = use_signal(|| None::<(SigningReview, AndroidKey)>);
    let mut format = use_signal(|| Format::cades(ContentMode::Attached));
    let mut operation = use_signal(|| None::<(Task, Arc<AtomicBool>)>);
    let mut acknowledged = use_signal(|| false);
    let mut preview_ready = use_signal(|| false);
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
                    key.set(Some(selected));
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
                    key.set(Some(selected));
                    status.set(Status::Imported);
                }
                Ok(Reply::Deleted) => {
                    key.write().take_if(|selected| selected.managed());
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
                match SigningReview::prepare(
                    name,
                    bytes,
                    selected.identity(),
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
                    status.set(Status::Idle);
                }
                Ok(Err((error, selected))) => {
                    key.set(Some(selected));
                    if matches!(
                        error,
                        firmica_core::signing::ApprovalError::CertificateRestricted(_)
                            | firmica_core::signing::ApprovalError::UnsupportedAlgorithm
                    ) {
                        step.set(SigningStep::Certificate);
                    }
                    status.set(Status::ReviewFailed);
                }
                Err(_) => {
                    status.set(Status::ReviewFailed);
                }
            }
            operation.set(None);
        });
        operation.set(Some((task, cancelled)));
        status.set(Status::Waiting);
    };

    let sign = move |_| {
        if !acknowledged() || operation.peek().is_some() {
            return;
        }
        let Some((pending, mut key)) = review.write().take() else {
            return;
        };
        let Some(activity) = Activity::current() else {
            status.set(Status::Failed);
            return;
        };
        acknowledged.set(false);
        let format = pending.format().clone();
        let filename = ui::signed_filename(pending.document_name(), format.extension());
        let cancelled = Arc::new(AtomicBool::new(false));
        let signing = cancelled.clone();
        let mounted = mounted.clone();
        let (view_ready, wait_for_view) = tokio::sync::oneshot::channel();
        *await_signing_view.borrow_mut() = Some(view_ready);
        let worker = tokio::spawn(async move {
            if !matches!(
                tokio::time::timeout(std::time::Duration::from_secs(10), wait_for_view).await,
                Ok(Ok(()))
            ) {
                return Status::Failed;
            }
            if let Err(error) = key.authorize(es).await {
                return error.into();
            }
            key.begin_signing(signing.clone());
            let signed = tokio::task::spawn_blocking(move || pending.approve().sign(&mut key));
            let outcome = tokio::time::timeout(std::time::Duration::from_secs(120), signed).await;
            match outcome {
                Ok(Ok(Ok(bytes)))
                    if !signing.load(Ordering::Acquire)
                        && mounted.load(Ordering::Acquire)
                        && activity.active() =>
                {
                    let mime = match format {
                        Format::Pades(_) => "application/pdf",
                        // Android can append its preferred extension for a known MIME type.
                        Format::Cades(_)
                        | Format::Xades(_)
                        | Format::Asic(_)
                        | Format::Jades(_)
                        | _ => "application/octet-stream",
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
                            Status::Saved(output, SelectedDocument::new(name, bytes))
                        }
                        Err(error) => error.into(),
                        _ => Status::Failed,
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
    let saved = matches!(&*status.read(), Status::Saved(..));
    let signed_copy = match &*status.read() {
        Status::Saved(output, file) => Some((output.clone(), file.clone())),
        _ => None,
    };
    let show_export = move |share| {
        let success =
            Activity::current().is_some_and(|activity| activity.show_export(share, es).is_ok());
        result_error.set(!success);
    };
    let mut open_export = show_export;
    let mut share_export = show_export;
    use_effect(move || {
        let saved = matches!(&*status.read(), Status::Saved(..));
        if saved {
            draft.set(None);
        }
        flow_active.set(step() != SigningStep::Document);
    });
    let current_step = if review.is_some() || (busy && matches!(status(), Status::Signing)) || saved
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
                            }
                            if let Some(selected_key) = key.read().as_ref() {
                                p { class: "selected-provider", role: "status",
                                    ui::Item {
                                        icon: ui::Icon::Done,
                                        label: cert_fields.as_ref().and_then(|f| f.subject_cn.clone()).unwrap_or_else(|| selected_key.holder()),
                                        description: source_name(selected_key, es).to_owned(),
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
                            NfcDniePanel {
                                es,
                                busy,
                                document: snapshot.clone(),
                                format: format(),
                                on_signed: move |(filename, bytes): (String, Vec<u8>)| {
                                    let Some(activity) = Activity::current() else {
                                        status.set(Status::Failed);
                                        return;
                                    };
                                    let mime = match format() {
                                        Format::Pades(_) => "application/pdf",
                                        _ => "application/octet-stream",
                                    };
                                    spawn(async move {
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
                                                status.set(Status::Saved(output, SelectedDocument::new(name, bytes)));
                                            }
                                            Err(err) => status.set(err.into()),
                                            _ => status.set(Status::Failed),
                                        }
                                    });
                                },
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
                        if let Some((pending, key)) = review.as_ref() {
                            Card {
                                ReviewSummary { review: ReviewDetails::from(pending), source: source_name(key, es), es, on_preview: move |ready| preview_ready.set(ready) }
                                ui::CheckField { checked: acknowledged(), disabled: busy || !preview_ready(),
                                    on_change: move |checked| acknowledged.set(checked),
                                    {tr(es, "Autorizo firmar este documento con el certificado mostrado.", "I authorize signing this document with the certificate shown.")}
                                }
                                Button { variant: ButtonVariant::Primary, disabled: !preview_ready() || !acknowledged() || busy, onclick: sign,
                                    {tr(es, "Firmar y exportar", "Sign and export")}
                                }
                            }
                        } else if let Some((output, file)) = signed_copy {
                            ui::SigningResult { es, output, action_error: result_error(),
                                on_open: move |_| open_export(false),
                                on_share: move |_| share_export(true),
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
            if matches!(status(), Status::Signing) {
                p { role: "status",
                    onmounted: move |_| {
                        let Some(ready) = signing_view.borrow_mut().take() else { return; };
                        spawn(async move {
                            // Let Wry acknowledge the rendered view before another Activity covers it.
                            let frame = dioxus::document::eval("await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));");
                            if frame.await.is_ok() {
                                let _ = ready.send(());
                            }
                        });
                    },
                    {status().text(es)}
                }
            } else if !saved && !status().text(es).is_empty() {
                p { role: "status", {status().text(es)} }
            }
        }
    }
}

struct AbortWhenDropped(tokio::task::AbortHandle);

impl Drop for AbortWhenDropped {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn source_name(key: &AndroidKey, es: bool) -> &'static str {
    if key.managed() {
        tr(es, "PKCS#12 importado", "Imported PKCS#12")
    } else {
        "Android KeyChain"
    }
}

#[derive(Clone)]
enum Status {
    Idle,
    Waiting,
    Signing,
    Saved(Option<String>, SelectedDocument),
    Cancelled,
    Failed,
    ReviewFailed,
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
    fn text(&self, es: bool) -> &'static str {
        match self {
            Self::Imported => tr(es, "Identidad importada y seleccionada.", "Identity imported and selected."),
            Self::Deleted => tr(es, "Identidad eliminada.", "Identity deleted."),
            Self::ImportFailed => tr(es, "No se pudo importar el archivo. Comprueba la contraseña y que contenga una clave RSA o P-256 admitida.", "Import failed. Check the password and that the file contains a supported RSA or P-256 key."),
            Self::NoManagedIdentities => tr(es, "No hay identidades importadas.", "There are no imported identities."),
            Self::ScreenLockRequired => tr(es, "Activa el bloqueo de pantalla de Android para usar identidades importadas.", "Set an Android screen lock to use imported identities."),
            Self::Idle => "",
            Self::Waiting => tr(es, "Esperando…", "Waiting…"),
            Self::Signing => tr(
                es,
                "Firmando o esperando el destino…",
                "Signing or waiting for an export destination…",
            ),
            Self::Saved(..) => tr(es, "Firma guardada.", "Signature saved."),
            Self::Cancelled => tr(es, "Operación cancelada.", "Operation cancelled."),
            Self::Failed => tr(
                es,
                "La operación no se pudo completar.",
                "The operation could not be completed.",
            ),
            Self::ReviewFailed => tr(
                es,
                "El documento o el certificado no cumplen las condiciones de firma.",
                "The document or certificate does not meet the signing requirements.",
            ),
            Self::TooLarge => tr(
                es,
                "El archivo supera el tamaño permitido.",
                "The file exceeds the size limit.",
            ),
        }
    }
}
