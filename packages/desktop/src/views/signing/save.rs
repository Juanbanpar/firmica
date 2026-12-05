use super::{
    browser::{browser_reply, finish_browser, BrowserConsent},
    form::file_dialog,
    messages::Status,
    tr,
};
use crate::{
    signing::{save_private_file, Error},
    views::home::{BrowserCompletion, BrowserOperation, BrowserRequest},
};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_protocol::signing::CertificateStore;
use openssl::sha::sha256;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use ui::{
    format_bytes, hex_lower as hex, Alert, AlertVariant, Button, ButtonVariant, Card, PageHeading,
};

#[component]
pub(crate) fn BrowserSave(
    mut browser: Signal<Option<BrowserOperation>>,
    completion: Signal<Option<BrowserCompletion>>,
) -> Element {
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
                    let mut completion = completion;
                    completion.set(Some(BrowserCompletion::Expired));
                    browser.set(None);
                }
            }
        }
    });

    let spanish = ui::use_spanish();
    let request_meta = browser.read().as_ref().and_then(|operation| {
        let BrowserRequest::Save(request) = &operation.request else {
            return None;
        };
        let hash = hex(&sha256(request.data()));
        Some((
            operation.version,
            operation.browser_origin.clone(),
            request.data().len(),
            hash,
            request.title().map(ToOwned::to_owned),
            request.filename().map(ToOwned::to_owned),
            request.extensions().to_vec(),
            request.description().map(ToOwned::to_owned),
        ))
    });
    let Some((version, origin, size, hash, title, filename, extensions, description)) =
        request_meta
    else {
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
        let reply = browser_reply(Some(browser));
        finish_browser(
            Some(browser),
            Some(completion),
            reply,
            ReviewOutcome::Rejected,
        );
    };

    let save_cancellation = cancelled.clone();
    let save_title = title.clone();
    let save_filename = filename.clone();
    let save_extensions = extensions.clone();
    let save_description = description.clone();
    let on_save = move |_| {
        if busy() || !acknowledged() {
            return;
        }
        let reply = browser_reply(Some(browser));
        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        let data = browser.peek().as_ref().and_then(|operation| {
            let BrowserRequest::Save(request) = &operation.request else {
                return None;
            };
            Some(request.data().to_vec())
        });
        let Some(data) = data else {
            return;
        };
        busy.set(true);
        status.set(Status::ChoosingDestination { batch: false });
        let dialog_title = save_title
            .clone()
            .unwrap_or_else(|| tr(spanish, "Guardar archivo", "Save file").to_owned());
        let suggested = save_filename
            .clone()
            .unwrap_or_else(|| tr(spanish, "documento.bin", "document.bin").to_owned());
        let filter_desc = save_description
            .clone()
            .unwrap_or_else(|| tr(spanish, "Archivo", "File").to_owned());
        let filter_exts = save_extensions.clone();
        let active_cancel = save_cancellation.clone();
        spawn(async move {
            let mut dialog = file_dialog()
                .set_title(dialog_title)
                .set_file_name(suggested);
            if !filter_exts.is_empty() {
                let ext_refs: Vec<&str> = filter_exts.iter().map(String::as_str).collect();
                dialog = dialog.add_filter(filter_desc, &ext_refs);
            }
            let target = dialog.save_file().await.map(|file| file.path().to_owned());
            if reply.as_ref().is_none_or(|reply| reply.is_closed())
                || active_cancel.load(Ordering::Acquire)
            {
                busy.set(false);
                return;
            }
            let Some(path) = target else {
                status.set(Status::Idle);
                busy.set(false);
                return;
            };
            let result = tokio::task::spawn_blocking(move || {
                save_private_file(&path, &data, &active_cancel)
            })
            .await
            .unwrap_or(Err(Error::Task));
            match result {
                Ok(()) => {
                    acknowledged.set(false);
                    finish_browser(Some(browser), Some(completion), reply, ReviewOutcome::Saved);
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
                Err(Error::DestinationExists) => {
                    status.set(Status::Failed(Error::DestinationExists));
                }
                Err(error) => {
                    status.set(Status::Failed(error));
                    finish_browser(
                        Some(browser),
                        Some(completion),
                        reply,
                        ReviewOutcome::Failed,
                    );
                }
            }
            busy.set(false);
        });
    };

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            PageHeading {
                title: tr(spanish, "Guardar archivo del navegador", "Save browser file").to_owned(),
            }
            BrowserConsent {
                spanish,
                busy: busy(),
                operation: "save",
                version,
                origin: origin.clone(),
                store: CertificateStore::Default,
                summary: None,
                on_reject,
            }
            if !text.is_empty() {
                Alert {
                    id: "save-status".to_owned(),
                    variant: if failed { AlertVariant::Destructive } else { AlertVariant::Info },
                    "{text}"
                }
            }
            Card { aria_label: tr(spanish, "Revisión de guardado", "Save review"),
                h2 { {tr(spanish, "Revisa el archivo antes de guardarlo", "Review the file before saving")} }
                dl { class: "details",
                    if let Some(title) = &title {
                        dt { {tr(spanish, "Título", "Title")} }
                        dd { "{title}" }
                    }
                    if let Some(name) = &filename {
                        dt { {tr(spanish, "Nombre sugerido", "Suggested filename")} }
                        dd { id: "save-suggested-name", "{name}" }
                    }
                    if let Some(desc) = &description {
                        dt { {tr(spanish, "Descripción", "Description")} }
                        dd { "{desc}" }
                    }
                    dt { {tr(spanish, "Tamaño", "Size")} }
                    dd { id: "save-size", "{format_bytes(size)} ({size} bytes)" }
                    dt { "SHA-256" }
                    dd { id: "save-hash", class: "technical-value", "{hash}" }
                }
                Alert { variant: AlertVariant::Warning,
                    {tr(
                        spanish,
                        "Este archivo procede del sitio web y no se ejecuta ni se sobrescriben archivos existentes. No se usa ningún certificado ni clave privada.",
                        "This file comes from the website. It will not be executed and existing files will never be overwritten. No certificate or private key is used.",
                    )}
                }
                ui::CheckField {
                    id: "save-acknowledge".to_owned(),
                    checked: acknowledged(),
                    disabled: busy(),
                    on_change: move |checked| acknowledged.set(checked),
                    {tr(
                        spanish,
                        "Confirmo que quiero guardar este archivo procedente del sitio solicitante.",
                        "I confirm that I want to save this file from the requesting site.",
                    )}
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        id: "save-confirm",
                        disabled: busy() || !acknowledged(),
                        onclick: on_save,
                        {tr(spanish, "Guardar archivo…", "Save file…")}
                    }
                }
            }
        }
    }
}
