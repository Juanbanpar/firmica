use super::{
    browser::{browser_reply, finish_browser},
    form::{file_dialog, Inputs},
    messages::Status,
    tr, BrowserCompletion, BrowserOperation,
};
use crate::signing::{Error, Prepared};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use secrecy::SecretString;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

mod preparation;

#[derive(Clone, Copy)]
pub(super) struct Operations {
    pub(super) browser: Option<Signal<Option<BrowserOperation>>>,
    pub(super) completion: Option<Signal<Option<BrowserCompletion>>>,
    pub(super) prepared: Signal<Option<Prepared>>,
    pub(super) busy: Signal<bool>,
    pub(super) acknowledged: Signal<bool>,
    pub(super) status: Signal<Status>,
}

impl Operations {
    pub(super) fn stop(&self, stop_cancellation: &AtomicBool) {
        let Self { mut status, .. } = *self;
        if matches!(
            &*status.peek(),
            Status::Discovering | Status::Opening | Status::Signing
        ) {
            stop_cancellation.store(true, Ordering::Release);
            status.set(Status::Cancelling);
        }
    }

    pub(super) fn reject(&self, inputs: Inputs, reject_cancellation: &AtomicBool) {
        let Self {
            browser,
            completion,
            mut prepared,
            mut busy,
            mut status,
            ..
        } = *self;
        let Inputs {
            mut keystore,
            mut password,
            mut context_pin,
            mut password_generation,
            ..
        } = inputs;
        if busy() {
            return;
        }
        reject_cancellation.store(true, Ordering::Release);
        let reply = browser_reply(browser);
        let pending = prepared.write().take();
        let loaded = keystore.write().take();
        password.set(SecretString::default());
        context_pin.set(None);
        *password_generation.write() += 1;
        busy.set(true);
        status.set(Status::Cancelling);
        spawn(async move {
            let result = tokio::task::spawn_blocking(move || {
                if let Some(pending) = pending {
                    pending.cancel()?;
                }
                if let Some(loaded) = loaded {
                    loaded.close()?;
                }
                Ok(())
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
            finish_browser(browser, completion, reply, outcome);
            busy.set(false);
        });
    }

    pub(super) fn sign(
        &self,
        inputs: Inputs,
        spanish: bool,
        signing_cancellation: &Arc<AtomicBool>,
    ) {
        let Self {
            browser,
            completion,
            mut prepared,
            mut busy,
            mut acknowledged,
            mut status,
        } = *self;
        let Inputs {
            mut documents,
            mut certificate,
            mut native_certificates,
            ..
        } = inputs;
        let external = browser.is_some();
        if busy() || !acknowledged() {
            return;
        }
        busy.set(true);
        let cancellation = signing_cancellation.clone();
        let reply = browser_reply(browser);
        spawn(async move {
            if external {
                let pending = prepared.write().take();
                if let Some(pending) = pending {
                    if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
                        cancellation.store(true, Ordering::Release);
                    }
                    status.set(Status::Signing);
                    let signing = cancellation.clone();
                    let original = reply.clone();
                    let result = tokio::task::spawn_blocking(move || {
                        pending.sign_for_browser_if_active(&|| {
                            signing.load(Ordering::Acquire)
                                || original.as_ref().is_none_or(|reply| reply.is_closed())
                        })
                    })
                    .await
                    .unwrap_or(Err(Error::Task));
                    match result {
                        Ok(_) if cancellation.load(Ordering::Acquire) => {
                            finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
                        }
                        Ok(result) => finish_browser(
                            browser,
                            completion,
                            reply,
                            ReviewOutcome::Signed(result),
                        ),
                        Err(Error::Cancelled) => {
                            finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
                        }
                        Err(error) => {
                            status.set(Status::Failed(error));
                            finish_browser(browser, completion, reply, ReviewOutcome::Failed);
                        }
                    }
                }
                busy.set(false);
                return;
            }
            let destination_mode = prepared.peek().as_ref().map(|pending| {
                let reviews = pending.reviews();
                if reviews.len() == 1 {
                    let review = &reviews[0];
                    let extension = review.format().extension();
                    Some((
                        ui::signed_filename(review.document_name(), extension),
                        extension,
                    ))
                } else {
                    None
                }
            });
            let Some(single_defaults) = destination_mode else {
                busy.set(false);
                return;
            };
            if let Some((filename, extension)) = single_defaults {
                status.set(Status::ChoosingDestination { batch: false });
                let destination = file_dialog()
                    .set_title(tr(spanish, "Guardar firma", "Save signature"))
                    .set_file_name(filename)
                    .add_filter(tr(spanish, "Firma", "Signature"), &[extension])
                    .save_file()
                    .await;
                if let Some(destination) = destination {
                    let pending = prepared.write().take();
                    if let Some(pending) = pending {
                        status.set(Status::Signing);
                        let destination = destination.path().to_owned();
                        let output = destination.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            pending.sign_and_save(&destination, &cancellation)
                        })
                        .await
                        .unwrap_or(Err(Error::Task));
                        status.set(match result {
                            Ok(()) => {
                                documents.write().clear();
                                certificate.set(None);
                                native_certificates.write().clear_selection();
                                Status::Saved(vec![output])
                            }
                            Err(Error::Cancelled) => Status::Cancelled,
                            Err(error) => Status::Failed(error),
                        });
                        acknowledged.set(false);
                    }
                } else {
                    status.set(Status::Ready);
                }
            } else {
                status.set(Status::ChoosingDestination { batch: true });
                let folder = file_dialog()
                    .set_title(tr(
                        spanish,
                        "Elegir carpeta de destino",
                        "Choose output folder",
                    ))
                    .pick_folder()
                    .await;
                if let Some(folder) = folder {
                    let pending = prepared.write().take();
                    if let Some(pending) = pending {
                        status.set(Status::Signing);
                        let directory = folder.path().to_owned();
                        let result = tokio::task::spawn_blocking(move || {
                            pending.sign_batch_and_save(&directory, &cancellation)
                        })
                        .await
                        .unwrap_or(Err(Error::Task));
                        status.set(match result {
                            Ok(outputs) => {
                                documents.write().clear();
                                certificate.set(None);
                                native_certificates.write().clear_selection();
                                Status::Saved(outputs)
                            }
                            Err(Error::Cancelled) => Status::Cancelled,
                            Err(error) => Status::Failed(error),
                        });
                        acknowledged.set(false);
                    }
                } else {
                    status.set(Status::Ready);
                }
            }
            busy.set(false);
        });
    }

    pub(super) fn cancel(&self) {
        let Self {
            browser,
            completion,
            mut prepared,
            mut busy,
            mut acknowledged,
            mut status,
        } = *self;
        let external = browser.is_some();
        if busy() {
            return;
        }
        let pending = prepared.write().take();
        if let Some(pending) = pending {
            busy.set(true);
            status.set(Status::Cancelling);
            let reply = browser_reply(browser);
            spawn(async move {
                let result = tokio::task::spawn_blocking(move || pending.cancel())
                    .await
                    .unwrap_or(Err(Error::Task));
                status.set(match result {
                    Ok(()) => Status::Cancelled,
                    Err(error) => Status::Failed(error),
                });
                acknowledged.set(false);
                if external {
                    finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
                }
                busy.set(false);
            });
        }
    }
}
