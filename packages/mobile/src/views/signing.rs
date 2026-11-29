use crate::android::signing::{Action, Activity, AndroidKey, Document, Failure, Reply};
use dioxus::{dioxus_core::Task, prelude::*};
use firmica_core::signing::SigningReview;
use firmica_signing::{
    format::{ContentMode, Format, PdfOptions, XmlMode},
    SignatureAlgorithm,
};
use std::{
    cell::RefCell,
    rc::Rc,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

const BUTTON: &str = "rounded border px-4 py-3 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-4";

#[component]
pub(crate) fn SignDocument() -> Element {
    let mut spanish = use_signal(|| true);
    let es = spanish();
    let mut document = use_signal(|| None::<Document>);
    let mut key = use_signal(|| None::<AndroidKey>);
    let mut review = use_signal(|| None::<(SigningReview, AndroidKey)>);
    let mut format = use_signal(|| "cades");
    let mut operation = use_signal(|| None::<(Task, Arc<AtomicBool>)>);
    let mut acknowledged = use_signal(|| false);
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
        if matches!(action, Action::Open) {
            document.set(None);
        }
        let task = spawn(async move {
            match activity.request(action).await {
                Ok(Reply::Identity(selected)) => {
                    key.set(Some(selected));
                    status.set(Status::Idle);
                }
                Ok(Reply::Document(selected)) => {
                    document.set(Some(selected));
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
        let Some(input) = document.write().take() else {
            return;
        };
        let Some(selected) = key.write().take() else {
            document.set(Some(input));
            return;
        };
        let mode = match format() {
            "pades" => Format::Pades(PdfOptions::default()),
            "xades" => Format::Xades(XmlMode::Enveloped),
            "detached" => Format::Cades(ContentMode::Detached),
            _ => Format::Cades(ContentMode::Attached),
        };
        let cancelled = Arc::new(AtomicBool::new(false));
        let task = spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                SigningReview::prepare(
                    input.name,
                    input.bytes,
                    &selected,
                    selected.algorithm(),
                    mode,
                )
                .map(|review| (review, selected))
            })
            .await;
            match result {
                Ok(Ok(pending)) => {
                    review.set(Some(pending));
                    acknowledged.set(false);
                    status.set(Status::Idle);
                }
                _ => status.set(Status::ReviewFailed),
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
                    let filename = format!("signed.{}", format.extension());
                    let mime = match format {
                        Format::Pades(_) => "application/pdf",
                        // Android can append its preferred extension for a known MIME type.
                        Format::Cades(_) | Format::Xades(_) => "application/octet-stream",
                    };
                    match activity
                        .request(Action::Export {
                            filename: &filename,
                            mime,
                            bytes: &bytes,
                        })
                        .await
                    {
                        Ok(Reply::Exported) => Status::Saved,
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
        review.set(None);
        acknowledged.set(false);
        status.set(Status::Cancelled);
    };

    let review = review.read();
    rsx! {
        main { class: "mx-auto max-w-2xl space-y-5 p-5",
            header { class: "flex items-start justify-between gap-3",
                h1 { class: "text-2xl font-semibold", {tr(es, "Firmar un documento", "Sign a document")} }
                button { class: BUTTON, onclick: move |_| spanish.toggle(), if es { "English" } else { "Español" } }
            }
            if let Some((pending, key)) = review.as_ref() {
                dl { class: "grid grid-cols-1 gap-2 sm:grid-cols-[9rem_1fr]",
                    dt { {tr(es, "Documento", "Document")} }
                    dd { class: "break-all", "{pending.document_name()} · {pending.document_size()} bytes" }
                    dt { "SHA-256" }
                    dd { class: "break-all font-mono text-xs", {hex(pending.document_hash())} }
                    dt { {tr(es, "Origen", "Source")} }
                    dd { {source_name(key, es)} }
                    dt { {tr(es, "Titular declarado", "Claimed subject")} }
                    dd { class: "break-all", "{pending.certificate().subject()}" }
                    dt { {tr(es, "Emisor declarado", "Claimed issuer")} }
                    dd { class: "break-all", "{pending.certificate().issuer()}" }
                    dt { {tr(es, "Huella del certificado", "Certificate fingerprint")} }
                    dd { class: "break-all font-mono text-xs", {hex(pending.certificate().fingerprint())} }
                    dt { {tr(es, "Formato", "Format")} }
                    dd { "{pending.format().label()}" }
                    dt { {tr(es, "Algoritmo", "Algorithm")} }
                    dd { {algorithm_name(pending.algorithm())} }
                }
                p {
                    {tr(es,
                        "La revisión comprueba las restricciones locales. La aplicación no comprueba la cadena de confianza, la revocación ni la cualificación legal.",
                        "Review checks local certificate restrictions. The app does not check chain trust, revocation, or legal qualification.")}
                }
                label { class: "flex gap-3",
                    input { r#type: "checkbox", checked: acknowledged(), onchange: move |event| acknowledged.set(event.checked()) }
                    {tr(es, "Autorizo firmar este documento con el certificado mostrado.", "I authorize signing this document with the certificate shown.")}
                }
                button { class: BUTTON, disabled: !acknowledged() || busy, onclick: sign, {tr(es, "Firmar y exportar", "Sign and export")} }
                button { class: BUTTON, onclick: cancel, {tr(es, "Cancelar revisión", "Cancel review")} }
            } else {
                if !busy {
                    button { class: BUTTON, onclick: move |_| pick_document(Action::Open),
                        {tr(es, "Seleccionar documento…", "Choose document…")}
                    }
                    if let Some(input) = document.read().as_ref() {
                        p { class: "break-all", "{input.name}" }
                    }
                    button { class: BUTTON, onclick: move |_| pick_key(Action::ChooseIdentity),
                        {tr(es, "Elegir certificado de Android…", "Choose Android certificate…")}
                    }
                    div { class: "flex flex-wrap gap-3",
                        button { class: BUTTON, onclick: move |_| select_imported(Action::ManagedIdentities { delete: false, spanish: es }),
                            {tr(es, "Elegir identidad importada…", "Choose imported identity…")}
                        }
                        button { class: BUTTON, onclick: move |_| import_key(Action::Import { spanish: es }),
                            {tr(es, "Importar PKCS#12…", "Import PKCS#12…")}
                        }
                        button { class: BUTTON, onclick: move |_| delete_imported(Action::ManagedIdentities { delete: true, spanish: es }),
                            {tr(es, "Eliminar identidad importada…", "Delete imported identity…")}
                        }
                    }
                    if let Some(key) = key.read().as_ref() {
                        p { "{source_name(key, es)} · {algorithm_name(key.algorithm())}" }
                    }
                    label { class: "block", {tr(es, "Formato", "Format")}
                        select { class: "mt-2 block w-full rounded border bg-transparent px-3 py-2",
                            value: format(), onchange: move |event| format.set(match event.value().as_str() {
                                "pades" => "pades", "xades" => "xades", "detached" => "detached", _ => "cades",
                            }),
                            option { value: "cades", "CAdES" }
                            option { value: "detached", {tr(es, "CAdES separado", "Detached CAdES")} }
                            option { value: "pades", "PAdES" }
                            option { value: "xades", "XAdES" }
                        }
                    }
                    button { class: BUTTON, disabled: document.read().is_none() || key.read().is_none(),
                        onclick: prepare, {tr(es, "Revisar", "Review")}
                    }
                } else {
                    button { class: BUTTON, onclick: cancel, {tr(es, "Cancelar", "Cancel")} }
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
            } else {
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

fn tr(es: bool, spanish: &'static str, english: &'static str) -> &'static str {
    if es {
        spanish
    } else {
        english
    }
}

fn source_name(key: &AndroidKey, es: bool) -> &'static str {
    if key.managed() {
        tr(es, "PKCS#12 importado", "Imported PKCS#12")
    } else {
        "Android KeyChain"
    }
}

fn algorithm_name(algorithm: SignatureAlgorithm) -> &'static str {
    match algorithm {
        SignatureAlgorithm::RsaPkcs1v15Sha256 => "RSA PKCS#1 v1.5 / SHA-256",
        SignatureAlgorithm::EcdsaP256Sha256 => "ECDSA P-256 / SHA-256",
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut value, byte| {
            let _ = write!(value, "{byte:02X}");
            value
        })
}

#[derive(Clone, Copy)]
enum Status {
    Idle,
    Waiting,
    Signing,
    Saved,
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
    fn text(self, es: bool) -> &'static str {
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
            Self::Saved => tr(es, "Firma guardada.", "Signature saved."),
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
