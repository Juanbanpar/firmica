use super::{
    browser::{browser_reply, finish_browser, BrowserConsent},
    form::file_dialog,
    messages::Status,
    tr,
};
use crate::{
    signing::{read_document, Error},
    views::home::{BrowserCompletion, BrowserOperation, BrowserRequest},
};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_protocol::signing::{CertificateStore, LoadResponse, MAX_LOAD_FILES};
use firmica_signing::limits::MAX_CONTENT_BYTES;
use openssl::sha::sha256;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use ui::{
    format_bytes, hex_lower as hex, Alert, AlertVariant, Button, ButtonVariant, Card, PageHeading,
};

#[derive(Clone, PartialEq)]
struct SelectedLoadFile {
    name: String,
    bytes: Vec<u8>,
    hash: String,
}

#[component]
pub(crate) fn BrowserLoad(
    mut browser: Signal<Option<BrowserOperation>>,
    completion: Signal<Option<BrowserCompletion>>,
) -> Element {
    let mut selected = use_signal(Vec::<SelectedLoadFile>::new);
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
                    acknowledged.set(false);
                    selected.write().clear();
                    let mut completion = completion;
                    completion.set(Some(BrowserCompletion::Expired));
                    browser.set(None);
                }
            }
        }
    });

    let spanish = ui::use_spanish();
    let request_meta = browser.read().as_ref().and_then(|operation| {
        let BrowserRequest::Load(request) = &operation.request else {
            return None;
        };
        Some((
            operation.version,
            operation.browser_origin.clone(),
            request.title().map(ToOwned::to_owned),
            request.extensions().to_vec(),
            request.description().map(ToOwned::to_owned),
            request.multiload(),
        ))
    });
    let Some((version, origin, title, extensions, description, multiload)) = request_meta else {
        return rsx! {};
    };

    let text = status.read().text(true, spanish);
    let failed = matches!(&*status.read(), Status::Failed(_));

    let reject_cancellation = cancelled.clone();
    let on_reject = move |_| {
        if busy() {
            return;
        }
        reject_cancellation.store(true, Ordering::Release);
        acknowledged.set(false);
        selected.write().clear();
        let reply = browser_reply(Some(browser));
        finish_browser(
            Some(browser),
            Some(completion),
            reply,
            ReviewOutcome::Rejected,
        );
    };

    let pick_title = title.clone();
    let pick_extensions = extensions.clone();
    let pick_description = description.clone();
    let pick_cancellation = cancelled.clone();
    let on_pick = move |_| {
        if busy() {
            return;
        }
        let reply = browser_reply(Some(browser));
        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        busy.set(true);
        status.set(Status::ReadingDocument);
        let dialog_title = pick_title.clone().unwrap_or_else(|| {
            if multiload {
                tr(spanish, "Elegir archivos", "Choose files").to_owned()
            } else {
                tr(spanish, "Elegir archivo", "Choose file").to_owned()
            }
        });
        let filter_desc = pick_description
            .clone()
            .unwrap_or_else(|| tr(spanish, "Archivos", "Files").to_owned());
        let filter_exts = pick_extensions.clone();
        let active_cancel = pick_cancellation.clone();
        spawn(async move {
            let mut dialog = file_dialog().set_title(dialog_title);
            if !filter_exts.is_empty() {
                let ext_refs: Vec<&str> = filter_exts.iter().map(String::as_str).collect();
                dialog = dialog.add_filter(filter_desc, &ext_refs);
            }
            let picked = if multiload {
                dialog
                    .pick_files()
                    .await
                    .map(|files| files.into_iter().map(|f| f.path().to_owned()).collect())
            } else {
                dialog
                    .pick_file()
                    .await
                    .map(|file| vec![file.path().to_owned()])
            };
            if reply.as_ref().is_none_or(|reply| reply.is_closed())
                || active_cancel.load(Ordering::Acquire)
            {
                busy.set(false);
                return;
            }
            let Some(paths) = picked else {
                status.set(Status::Idle);
                busy.set(false);
                return;
            };
            let result = tokio::task::spawn_blocking(move || {
                if paths.is_empty() || paths.len() > MAX_LOAD_FILES {
                    return Err(Error::TooManyDocuments);
                }
                let mut files = Vec::with_capacity(paths.len());
                let mut total = 0usize;
                for path in paths {
                    let (name, bytes) = read_document(&path)?;
                    total = total.checked_add(bytes.len()).ok_or(Error::InputTooLarge)?;
                    if total > MAX_CONTENT_BYTES {
                        return Err(Error::InputTooLarge);
                    }
                    let hash = hex(&sha256(&bytes));
                    files.push(SelectedLoadFile { name, bytes, hash });
                }
                Ok(files)
            })
            .await
            .unwrap_or(Err(Error::Task));
            match result {
                Ok(files) => {
                    acknowledged.set(false);
                    selected.set(files);
                    status.set(Status::Idle);
                }
                Err(error) => {
                    status.set(Status::Failed(error));
                }
            }
            busy.set(false);
        });
    };

    let on_send = move |_| {
        if busy() || !acknowledged() {
            return;
        }
        let reply = browser_reply(Some(browser));
        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        let files = selected.peek().clone();
        let pairs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|f| (f.name.as_str(), f.bytes.as_slice()))
            .collect();
        match LoadResponse::new(&pairs, multiload) {
            Ok(response) => {
                acknowledged.set(false);
                selected.write().clear();
                finish_browser(
                    Some(browser),
                    Some(completion),
                    reply,
                    ReviewOutcome::Loaded(response),
                );
            }
            Err(_) => {
                status.set(Status::Failed(Error::Response));
            }
        }
    };

    let files = selected.read().clone();
    let total_size: usize = files.iter().map(|f| f.bytes.len()).sum();

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            PageHeading {
                title: if multiload {
                    tr(spanish, "Cargar archivos para el navegador", "Load files for browser").to_owned()
                } else {
                    tr(spanish, "Cargar archivo para el navegador", "Load file for browser").to_owned()
                },
            }
            BrowserConsent {
                spanish,
                busy: busy(),
                operation: "load",
                version,
                origin: origin.clone(),
                store: CertificateStore::Default,
                summary: None,
                on_reject,
            }
            if !text.is_empty() {
                Alert {
                    id: "load-status".to_owned(),
                    variant: if failed { AlertVariant::Destructive } else { AlertVariant::Info },
                    "{text}"
                }
            }
            Card { aria_label: tr(spanish, "Selección de archivos", "File selection"),
                h2 {
                    if multiload {
                        {tr(spanish, "Elige los archivos que quieras enviar al sitio web", "Choose the files you want to send to the website")}
                    } else {
                        {tr(spanish, "Elige el archivo que quieras enviar al sitio web", "Choose the file you want to send to the website")}
                    }
                }
                dl { class: "details",
                    if let Some(title) = &title {
                        dt { {tr(spanish, "Título", "Title")} }
                        dd { "{title}" }
                    }
                    if let Some(desc) = &description {
                        dt { {tr(spanish, "Descripción", "Description")} }
                        dd { "{desc}" }
                    }
                    if !extensions.is_empty() {
                        dt { {tr(spanish, "Extensiones sugeridas", "Suggested extensions")} }
                        dd { {extensions.join(", ")} }
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        id: "load-choose-files",
                        disabled: busy(),
                        onclick: on_pick,
                        if files.is_empty() {
                            if multiload {
                                {tr(spanish, "Elegir archivos…", "Choose files…")}
                            } else {
                                {tr(spanish, "Elegir archivo…", "Choose file…")}
                            }
                        } else {
                            {tr(spanish, "Cambiar selección…", "Change selection…")}
                        }
                    }
                }
                if !files.is_empty() {
                    ul { class: "doc-queue-list", role: "list",
                        for (idx, file) in files.iter().enumerate() {
                            li { key: "load-file-{idx}", class: "doc-queue-item",
                                span { class: "doc-queue-index", "{idx + 1}" }
                                span { class: "doc-queue-meta",
                                    span { class: "doc-queue-name", "{file.name}" }
                                    span { class: "doc-queue-sub",
                                        "{format_bytes(file.bytes.len())} · SHA-256: {&file.hash[..16]}…"
                                    }
                                }
                            }
                        }
                    }
                    p { class: "supporting-text",
                        {tr(spanish, "Tamaño total: ", "Total size: ")}
                        "{format_bytes(total_size)}"
                    }
                    Alert { variant: AlertVariant::Warning,
                        {tr(
                            spanish,
                            "El contenido completo de los archivos seleccionados se enviará a esta sesión del navegador. No se usa ningún certificado ni clave privada.",
                            "The complete contents of the selected file(s) will be sent to this browser session. No certificate or private key is used.",
                        )}
                    }
                    ui::CheckField {
                        id: "load-acknowledge".to_owned(),
                        checked: acknowledged(),
                        disabled: busy(),
                        on_change: move |checked| acknowledged.set(checked),
                        {tr(
                            spanish,
                            "Confirmo que quiero enviar estos archivos al sitio solicitante.",
                            "I confirm that I want to send these file(s) to the requesting site.",
                        )}
                    }
                    div { class: "actions",
                        Button {
                            variant: ButtonVariant::Primary,
                            id: "load-confirm",
                            disabled: busy() || !acknowledged(),
                            onclick: on_send,
                            {tr(spanish, "Enviar al navegador", "Send to browser")}
                        }
                    }
                }
            }
        }
    }
}
