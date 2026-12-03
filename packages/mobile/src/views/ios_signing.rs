use std::{cell::RefCell, rc::Rc, sync::Arc};

use dioxus::{dioxus_core::Task, prelude::*};
use firmica_core::signing::SigningReview;
use firmica_signing::{certificate_fingerprint, limits::MAX_CONTENT_BYTES, SigningKey};
use mobile::ios::{
    documents::{self, DeviceAuthorization, Document, PickerError},
    import_pkcs12, ImportedSigningIdentity, Keychain, StoredSigningIdentity, MAX_PKCS12_BYTES,
};
use secrecy::SecretString;
use security_framework::certificate::SecCertificate;
use ui::{hex_upper as hex, tr, Button, ButtonVariant, Card, Input};
use zeroize::Zeroizing;

use super::signing_review::{signing_format, ReviewDetails, ReviewSummary};

type Identities = Vec<(String, StoredSigningIdentity)>;

#[component]
pub(crate) fn SignDocument() -> Element {
    let mut spanish = use_signal(|| true);
    let es = spanish();
    let mut document = use_signal(|| None::<Document>);
    let mut container = use_signal(|| None::<Document>);
    let mut password = use_signal(|| Zeroizing::new(String::new()));
    let mut candidates = use_signal(Vec::<String>::new);
    let pending_import = use_hook(|| Rc::new(RefCell::new(Vec::<ImportedSigningIdentity>::new())));
    let accept_import = pending_import.clone();
    let cancel_import = pending_import.clone();
    let mut identities = use_signal(Identities::new);
    let mut selected = use_signal(|| None::<StoredSigningIdentity>);
    let mut delete_confirmation = use_signal(|| false);
    let mut format = use_signal(|| "cades");
    let mut pending = use_signal(|| None::<(SigningReview, StoredSigningIdentity)>);
    let mut review = use_signal(|| None::<ReviewDetails>);
    let mut consent = use_signal(|| false);
    let mut operation = use_signal(|| None::<Operation>);
    let mut status = use_signal(|| Status::Idle);

    let authorization = use_hook(|| Rc::new(RefCell::new(None::<Arc<DeviceAuthorization>>)));
    let start_authorization = authorization.clone();
    let unmount_authorization = authorization.clone();

    use_drop(move || {
        if let Some(context) = unmount_authorization.borrow_mut().take() {
            context.cancel();
        }
    });
    use_future(move || async move {
        if operation.peek().is_some() {
            return;
        }
        if let Ok(Ok(items)) = tokio::task::spawn_blocking(load_identities).await {
            if operation.peek().is_none() {
                identities.set(items);
            }
        } else if operation.peek().is_none() {
            status.set(Status::Failed);
        }
    });

    let mut choose_document = move |is_container| {
        if operation.peek().is_some() || review.peek().is_some() {
            return;
        }
        let task = spawn(async move {
            let size = if is_container {
                MAX_PKCS12_BYTES
            } else {
                MAX_CONTENT_BYTES
            };
            match documents::open(size).await {
                Ok(input) => {
                    if is_container {
                        container.set(Some(input));
                    } else {
                        document.set(Some(input));
                    }
                    status.set(Status::Idle);
                }
                Err(error) => status.set(error.into()),
            }
            operation.set(None);
        });
        operation.set(Some(Operation::cancellable(task)));
    };
    let mut choose_container = choose_document;

    let unlock = move |_| {
        if operation.peek().is_some() {
            return;
        }
        let Some(input) = container.write().take() else {
            return;
        };
        let password = SecretString::from(std::mem::take(&mut **password.write()));
        let imported = pending_import.clone();
        let task = spawn(async move {
            match tokio::task::spawn_blocking(move || {
                let keys = import_pkcs12(&input.bytes, &password)?;
                let labels = keys
                    .iter()
                    .map(|key| identity_label(&key.identity().certificate_der))
                    .collect();
                Ok::<_, mobile::ios::ImportError>((keys, labels))
            })
            .await
            {
                Ok(Ok((keys, labels))) => {
                    *imported.borrow_mut() = keys;
                    candidates.set(labels);
                    status.set(Status::Idle);
                }
                _ => status.set(Status::ImportFailed),
            }
            operation.set(None);
        });
        operation.set(Some(Operation::cancellable(task)));
    };

    let store = use_callback(move |index: usize| {
        if operation.peek().is_some() || index >= accept_import.borrow().len() {
            return;
        }
        let identity = accept_import.borrow_mut().swap_remove(index);
        accept_import.borrow_mut().clear();
        candidates.write().clear();
        let task = spawn(async move {
            match tokio::task::spawn_blocking(move || {
                Keychain::store(identity)
                    .map(|item| (identity_label(&item.identity().certificate_der), item))
            })
            .await
            {
                Ok(Ok((label, item))) => {
                    let fingerprint = *item.fingerprint();
                    selected.set(Some(item.clone()));
                    if !identities
                        .peek()
                        .iter()
                        .any(|(_, candidate)| candidate.fingerprint() == &fingerprint)
                    {
                        identities.write().push((label, item));
                    }
                    status.set(Status::Imported);
                }
                _ => status.set(Status::StorageFailed),
            }
            operation.set(None);
        });
        operation.set(Some(Operation::maintenance(task)));
    });

    let delete = move |_| {
        if operation.peek().is_some() || !delete_confirmation() {
            return;
        }
        let Some(item) = selected.peek().clone() else {
            return;
        };
        delete_confirmation.set(false);
        let fingerprint = *item.fingerprint();
        let task = spawn(async move {
            match tokio::task::spawn_blocking(move || Keychain::delete(&item)).await {
                Ok(Ok(())) => {
                    identities
                        .write()
                        .retain(|(_, item)| item.fingerprint() != &fingerprint);
                    selected.set(None);
                    status.set(Status::Deleted);
                }
                _ => status.set(Status::Failed),
            }
            operation.set(None);
        });
        operation.set(Some(Operation::maintenance(task)));
    };

    let prepare = move |_| {
        if operation.peek().is_some() || review.peek().is_some() {
            return;
        }
        let Some(identity) = selected.peek().clone() else {
            return;
        };
        let Some(mut input) = document.write().take() else {
            return;
        };
        let format = signing_format(format());
        let task = spawn(async move {
            match tokio::task::spawn_blocking(move || {
                SigningReview::prepare(
                    input.name,
                    std::mem::take(&mut *input.bytes),
                    identity.identity(),
                    identity.capabilities(),
                    identity.algorithm(),
                    format,
                )
                .map(|review| (review, identity))
            })
            .await
            {
                Ok(Ok((prepared, identity))) => {
                    review.set(Some(ReviewDetails::from(&prepared)));
                    pending.set(Some((prepared, identity)));
                    consent.set(false);
                    status.set(Status::Idle);
                }
                _ => status.set(Status::ReviewFailed),
            }
            operation.set(None);
        });
        operation.set(Some(Operation::cancellable(task)));
    };

    let sign = move |_| {
        if !consent() || operation.peek().is_some() {
            return;
        }
        let Some((approved, identity)) = pending.write().take() else {
            return;
        };
        consent.set(false);
        let Some(authorization) = DeviceAuthorization::new(es).map(Arc::new) else {
            status.set(Status::Failed);
            review.set(None);
            return;
        };
        let context = authorization.clone();
        *start_authorization.borrow_mut() = Some(authorization);
        let finish_authorization = start_authorization.clone();
        let extension = approved.format().extension();
        let approved = approved.approve();
        status.set(Status::Authorizing);
        let task = spawn(async move {
            let output = tokio::task::spawn_blocking(move || {
                if !context.authorize() {
                    return Err(Status::AuthorizationDenied);
                }
                let result = approved.sign(&mut identity.with_authorization(&context));
                context.cancel();
                result.map_err(|_| Status::Failed)
            })
            .await;
            let result = match output {
                Ok(Ok(bytes)) => {
                    status.set(Status::Exporting);
                    // Hold the immutable review until signing and export both complete.
                    match documents::export(extension, bytes).await {
                        Ok(()) => Status::Saved,
                        Err(error) => error.into(),
                    }
                }
                Ok(Err(error)) => error,
                Err(_) => Status::Failed,
            };
            finish_authorization.borrow_mut().take();
            review.set(None);
            status.set(result);
            operation.set(None);
        });
        operation.set(Some(Operation::cancellable(task)));
    };

    let cancel = move |_| {
        if operation
            .peek()
            .as_ref()
            .is_some_and(|active| !active.can_cancel)
        {
            return;
        }
        if let Some(active) = operation.write().take() {
            if let Some(context) = authorization.borrow_mut().take() {
                context.cancel();
            }
            active.task.cancel();
        }
        container.set(None);
        password.set(Zeroizing::new(String::new()));
        candidates.write().clear();
        cancel_import.borrow_mut().clear();
        delete_confirmation.set(false);
        pending.set(None);
        review.set(None);
        consent.set(false);
        status.set(Status::Cancelled);
    };

    let busy = operation.read().is_some();
    let cancellable = operation
        .read()
        .as_ref()
        .is_some_and(|active| active.can_cancel);
    let review = review.read();
    let show_cancel = cancellable
        || review.is_some()
        || container.read().is_some()
        || !candidates.read().is_empty()
        || delete_confirmation();
    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            header { class: "page-heading",
                h1 { {tr(es, "Firmar un documento", "Sign a document")} }
                Button { variant: ButtonVariant::Ghost, onclick: move |_| spanish.toggle(), if es { "English" } else { "Español" } }
            }
            if !busy || show_cancel {
                Card {
                    if let Some(review) = review.as_ref() {
                        ReviewSummary {
                            review: review.clone(),
                            source: tr(es, "Llavero de iOS", "iOS Keychain"),
                            es,
                        }
                        if !busy {
                            label { class: "check-label",
                                input { r#type: "checkbox", checked: consent(), onchange: move |event| consent.set(event.checked()) }
                                {tr(es, "Autorizo firmar este documento con el certificado mostrado.", "I authorize signing this document with the certificate shown.")}
                            }
                            Button { variant: ButtonVariant::Primary, disabled: !consent(), onclick: sign, {tr(es, "Firmar y exportar", "Sign and export")} }
                        }
                    } else if !busy {
                        if delete_confirmation() {
                            p { {tr(es, "¿Eliminar la identidad seleccionada del llavero de Firmica?", "Delete the selected identity from Firmica’s Keychain?")} }
                            Button { variant: ButtonVariant::Destructive, onclick: delete, {tr(es, "Eliminar", "Delete")} }
                        } else if let Some(input) = container.read().as_ref() {
                            p { class: "wrap-value", "{input.name}" }
                            form { class: "stack", onsubmit: unlock,
                                label { class: "field-label", {tr(es, "Contraseña del archivo PKCS#12", "PKCS#12 file password")}
                                    Input { r#type: "password", autocomplete: "off", maxlength: "4096",
                                        oninput: move |event: FormEvent| password.set(Zeroizing::new(event.value())),
                                    }
                                }
                                Button { variant: ButtonVariant::Primary, r#type: "submit", {tr(es, "Abrir archivo", "Open file")} }
                            }
                        } else if !candidates.read().is_empty() {
                            p { {tr(es, "Elige la identidad que quieres guardar en el llavero de iOS.", "Choose the identity to save in the iOS Keychain.")} }
                            ul { class: "stack",
                                for (index, identity) in candidates.read().iter().enumerate() {
                                    li { key: "{index}",
                                        Button { class: "identity-option", onclick: move |_| store.call(index), "{identity}" }
                                    }
                                }
                            }
                        } else {
                            Button { onclick: move |_| choose_document(false), {tr(es, "Seleccionar documento…", "Choose document…")} }
                            if let Some(input) = document.read().as_ref() {
                                p { class: "wrap-value", "{input.name}" }
                            }
                            Button { onclick: move |_| choose_container(true), {tr(es, "Importar PKCS#12…", "Import PKCS#12…")} }
                            label { class: "field-label", {tr(es, "Identidad del llavero", "Keychain identity")}
                                select {
                                    class: "dx-input",
                                    value: selected.read().as_ref().map(|item| hex(item.fingerprint())).unwrap_or_default(),
                                    onchange: move |event| selected.set(identities.peek().iter()
                                        .find(|(_, item)| hex(item.fingerprint()) == event.value()).map(|(_, item)| item.clone())),
                                    option { value: "", {tr(es, "Seleccionar identidad", "Choose an identity")} }
                                    for (label, item) in identities.read().iter() {
                                        option { key: "{hex(item.fingerprint())}", value: hex(item.fingerprint()), "{label}" }
                                    }
                                }
                            }
                            if selected.read().is_some() {
                                Button { onclick: move |_| delete_confirmation.set(true), {tr(es, "Eliminar identidad…", "Delete identity…")} }
                            }
                            label { class: "field-label", {tr(es, "Formato", "Format")}
                                select {
                                    class: "dx-input", value: format(),
                                    onchange: move |event| format.set(match event.value().as_str() {
                                        "pades" => "pades", "xades" => "xades", "detached" => "detached", _ => "cades",
                                    }),
                                    option { value: "cades", "CAdES" }
                                    option { value: "detached", {tr(es, "CAdES separado", "Detached CAdES")} }
                                    option { value: "pades", "PAdES" }
                                    option { value: "xades", "XAdES" }
                                }
                            }
                            Button { variant: ButtonVariant::Primary, disabled: document.read().is_none() || selected.read().is_none(), onclick: prepare,
                                {tr(es, "Revisar", "Review")}
                            }
                        }
                    }
                    if show_cancel {
                        Button { onclick: cancel, {tr(es, "Cancelar", "Cancel")} }
                    }
                }
            }
            p { role: "status", {status().text(es, busy)} }
        }
    }
}

struct Operation {
    task: Task,
    can_cancel: bool,
}

impl Operation {
    fn cancellable(task: Task) -> Self {
        Self {
            task,
            can_cancel: true,
        }
    }

    fn maintenance(task: Task) -> Self {
        Self {
            can_cancel: false,
            ..Self::cancellable(task)
        }
    }
}

fn identity_label(der: &[u8]) -> String {
    let subject = SecCertificate::from_der(der)
        .map(|cert| cert.subject_summary())
        .unwrap_or_default();
    format!("{subject} · {}", hex(&certificate_fingerprint(der)))
}

pub(super) fn load_identities() -> Result<Identities, mobile::ios::KeychainError> {
    Keychain::identities().map(|items| {
        items
            .into_iter()
            .map(|item| (identity_label(&item.identity().certificate_der), item))
            .collect()
    })
}

#[derive(Clone, Copy)]
enum Status {
    Idle,
    Authorizing,
    Exporting,
    Saved,
    Cancelled,
    Unavailable,
    TooLarge,
    Failed,
    ReviewFailed,
    ImportFailed,
    StorageFailed,
    Imported,
    Deleted,
    AuthorizationDenied,
}

impl From<PickerError> for Status {
    fn from(error: PickerError) -> Self {
        match error {
            PickerError::Cancelled => Self::Cancelled,
            PickerError::Unavailable => Self::Unavailable,
            PickerError::TooLarge => Self::TooLarge,
        }
    }
}

impl Status {
    fn text(self, es: bool, busy: bool) -> &'static str {
        match self {
            Self::Idle if busy => tr(es, "Esperando…", "Waiting…"),
            Self::Idle => "",
            Self::Authorizing => tr(es, "Esperando la autorización del dispositivo…", "Waiting for device authorization…"),
            Self::Exporting => tr(es, "Selecciona dónde guardar la firma.", "Choose where to save the signature."),
            Self::Saved => tr(es, "Firma guardada.", "Signature saved."),
            Self::Cancelled => tr(es, "Operación cancelada.", "Operation cancelled."),
            Self::Unavailable => tr(es, "No se pudo acceder al archivo o destino.", "The file or destination could not be accessed."),
            Self::TooLarge => tr(es, "El archivo supera el tamaño permitido.", "The file exceeds the size limit."),
            Self::Failed => tr(es, "No se pudo completar la operación.", "The operation could not be completed."),
            Self::ReviewFailed => tr(es, "El documento o el certificado no cumplen las condiciones de firma.", "The document or certificate does not meet the signing requirements."),
            Self::ImportFailed => tr(es, "Comprueba la contraseña y que el archivo contenga una clave RSA o P-256 admitida.", "Check the password and that the file contains a supported RSA or P-256 key."),
            Self::StorageFailed => tr(es, "No se pudo guardar la identidad. Comprueba que el dispositivo tenga un código activo.", "The identity could not be saved. Check that the device has a passcode."),
            Self::Imported => tr(es, "Identidad guardada en el llavero de Firmica.", "Identity saved in Firmica’s Keychain."),
            Self::Deleted => tr(es, "Identidad eliminada.", "Identity deleted."),
            Self::AuthorizationDenied => tr(es, "La autorización del dispositivo se canceló o no está disponible.", "Device authorization was cancelled or unavailable."),
        }
    }
}
