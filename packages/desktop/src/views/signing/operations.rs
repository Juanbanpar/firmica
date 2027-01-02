use super::{
    browser::{browser_reply, finish_browser},
    form::{file_dialog, Inputs},
    messages::Status,
    tr, BrowserCompletion, BrowserOperation, BrowserRequest,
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
        bundle_asice: bool,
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
        let mut sticky_certs = try_use_context::<crate::views::home::StickyCertificates>();
        if busy() || !acknowledged() {
            return;
        }
        busy.set(true);
        let cancellation = signing_cancellation.clone();
        let reply = browser_reply(browser);
        let sticky_origin = browser.and_then(|browser| {
            browser
                .peek()
                .as_ref()
                .filter(|operation| operation.request.sticky())
                .map(|operation| operation.browser_origin.clone())
        });
        let cert_fingerprint = prepared.peek().as_ref().and_then(|pending| {
            pending
                .reviews()
                .first()
                .map(|review| *review.certificate().fingerprint())
        });
        spawn(async move {
            if external {
                enum BatchExecutionInfo {
                    Local {
                        item_ids: Vec<String>,
                        stop_on_error: bool,
                        need_cert: bool,
                    },
                    Remote {
                        format: firmica_protocol::signing::RemoteBatchFormat,
                        raw_batch: Vec<u8>,
                        presigner_url: String,
                        postsigner_url: String,
                        algorithm: firmica_signing::SignatureAlgorithm,
                        need_cert: bool,
                    },
                }
                let batch_info = browser.and_then(|browser| {
                    browser
                        .peek()
                        .as_ref()
                        .and_then(|operation| match &operation.request {
                            BrowserRequest::Batch(request) => {
                                if let Some(remote) = request.remote() {
                                    Some(BatchExecutionInfo::Remote {
                                        format: remote.format(),
                                        raw_batch: remote.raw_batch().to_vec(),
                                        presigner_url: remote.presigner_url().to_owned(),
                                        postsigner_url: remote.postsigner_url().to_owned(),
                                        algorithm: request.algorithm(),
                                        need_cert: request.need_cert(),
                                    })
                                } else {
                                    Some(BatchExecutionInfo::Local {
                                        item_ids: request
                                            .items()
                                            .iter()
                                            .map(|item| item.id().to_owned())
                                            .collect::<Vec<_>>(),
                                        stop_on_error: request.stop_on_error(),
                                        need_cert: request.need_cert(),
                                    })
                                }
                            }
                            _ => None,
                        })
                });
                if let Some(batch_exec) = batch_info {
                    let pending = prepared.write().take();
                    if let Some(pending) = pending {
                        if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
                            cancellation.store(true, Ordering::Release);
                        }
                        status.set(Status::Signing);
                        let signing = cancellation.clone();
                        let original = reply.clone();
                        let result = tokio::task::spawn_blocking(move || {
                            let is_cancelled = || {
                                signing.load(Ordering::Acquire)
                                    || original.as_ref().is_none_or(|reply| reply.is_closed())
                            };
                            match batch_exec {
                                BatchExecutionInfo::Local {
                                    item_ids,
                                    stop_on_error,
                                    need_cert,
                                } => pending.sign_batch_for_browser_if_active(
                                    item_ids,
                                    stop_on_error,
                                    need_cert,
                                    &is_cancelled,
                                ),
                                BatchExecutionInfo::Remote {
                                    format,
                                    raw_batch,
                                    presigner_url,
                                    postsigner_url,
                                    algorithm,
                                    need_cert,
                                } => pending.sign_remote_triphase_batch_for_browser_if_active(
                                    format,
                                    raw_batch,
                                    presigner_url,
                                    postsigner_url,
                                    algorithm,
                                    need_cert,
                                    &is_cancelled,
                                ),
                            }
                        })
                        .await
                        .unwrap_or(Err(Error::Task));
                        match result {
                            Ok(_) if cancellation.load(Ordering::Acquire) => {
                                finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
                            }
                            Ok(result) => {
                                if let (Some(certs), Some(origin), Some(fp)) = (
                                    sticky_certs.as_mut(),
                                    sticky_origin.as_deref(),
                                    cert_fingerprint,
                                ) {
                                    certs.remember(origin, fp);
                                }
                                finish_browser(
                                    browser,
                                    completion,
                                    reply,
                                    ReviewOutcome::Batched(result),
                                );
                            }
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
                let save_info = browser.and_then(|browser| {
                    browser
                        .peek()
                        .as_ref()
                        .and_then(|operation| match &operation.request {
                            BrowserRequest::SignAndSave(request) => Some((
                                request.filename().map(ToOwned::to_owned),
                                request.sign().format().extension(),
                            )),
                            _ => None,
                        })
                });
                let save_path = if let Some((suggested_name, extension)) = save_info {
                    let filename = suggested_name
                        .unwrap_or_else(|| ui::signed_filename("document", extension));
                    status.set(Status::ChoosingDestination { batch: false });
                    let chosen = file_dialog()
                        .set_title(tr(spanish, "Guardar firma", "Save signature"))
                        .set_file_name(filename)
                        .add_filter(tr(spanish, "Firma", "Signature"), &[extension])
                        .save_file()
                        .await
                        .map(|file| file.path().to_owned());
                    if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
                        busy.set(false);
                        return;
                    }
                    let Some(path) = chosen else {
                        status.set(Status::Ready);
                        busy.set(false);
                        return;
                    };
                    if let Some(Err(error)) = prepared
                        .peek()
                        .as_ref()
                        .map(|pending| pending.check_destination(&path))
                    {
                        status.set(Status::Failed(error));
                        busy.set(false);
                        return;
                    }
                    Some(path)
                } else {
                    None
                };
                let pending = prepared.write().take();
                if let Some(pending) = pending {
                    if reply.as_ref().is_none_or(|reply| reply.is_closed()) {
                        cancellation.store(true, Ordering::Release);
                    }
                    status.set(Status::Signing);
                    let signing = cancellation.clone();
                    let original = reply.clone();
                    let result = tokio::task::spawn_blocking(move || match save_path {
                        Some(path) => {
                            pending.sign_and_save_for_browser_if_active(&path, &signing, &|| {
                                original.as_ref().is_none_or(|reply| reply.is_closed())
                            })
                        }
                        None => pending.sign_for_browser_if_active(&|| {
                            signing.load(Ordering::Acquire)
                                || original.as_ref().is_none_or(|reply| reply.is_closed())
                        }),
                    })
                    .await
                    .unwrap_or(Err(Error::Task));
                    match result {
                        Ok(_) if cancellation.load(Ordering::Acquire) => {
                            finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
                        }
                        Ok(result) => {
                            if let (Some(certs), Some(origin), Some(fp)) = (
                                sticky_certs.as_mut(),
                                sticky_origin.as_deref(),
                                cert_fingerprint,
                            ) {
                                certs.remember(origin, fp);
                            }
                            finish_browser(
                                browser,
                                completion,
                                reply,
                                ReviewOutcome::Signed(result),
                            );
                        }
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
            let cfg = crate::signing_config::load().unwrap_or_default();
            let bundled_files: Option<Vec<(String, Vec<u8>)>> =
                if bundle_asice && documents.peek().len() > 1 {
                    Some(
                        documents
                            .peek()
                            .iter()
                            .map(|item| {
                                (
                                    item.document.name().to_owned(),
                                    item.document.bytes().to_vec(),
                                )
                            })
                            .collect(),
                    )
                } else {
                    None
                };
            let destination_mode = prepared.peek().as_ref().map(|pending| {
                let reviews = pending.reviews();
                if reviews.len() == 1 {
                    let review = &reviews[0];
                    let extension = review.format().extension();
                    let suggested =
                        cfg.suggested_output_filename(review.document_name(), review.format());
                    Some((suggested, extension))
                } else {
                    None
                }
            });
            let Some(single_defaults) = destination_mode else {
                busy.set(false);
                return;
            };
            enum SaveTarget {
                File(std::path::PathBuf),
                Directory(std::path::PathBuf),
            }
            let target = if let Some((filename, extension)) = single_defaults {
                status.set(Status::ChoosingDestination { batch: false });
                let mut dialog = file_dialog()
                    .set_title(tr(spanish, "Guardar firma", "Save signature"))
                    .set_file_name(filename)
                    .add_filter(tr(spanish, "Firma", "Signature"), &[extension]);
                if let Some(dir) = cfg.default_output_directory() {
                    dialog = dialog.set_directory(dir);
                }
                dialog
                    .save_file()
                    .await
                    .map(|file| SaveTarget::File(cfg.resolve_non_colliding_path(file.path())))
            } else {
                status.set(Status::ChoosingDestination { batch: true });
                let mut dialog = file_dialog().set_title(tr(
                    spanish,
                    "Elegir carpeta de destino",
                    "Choose output folder",
                ));
                if let Some(dir) = cfg.default_output_directory() {
                    dialog = dialog.set_directory(dir);
                }
                dialog
                    .pick_folder()
                    .await
                    .map(|folder| SaveTarget::Directory(folder.path().to_owned()))
            };
            if let Some(target) = target {
                let check = prepared.peek().as_ref().map(|pending| match &target {
                    SaveTarget::File(path) => pending.check_destination(path),
                    SaveTarget::Directory(directory) => pending.check_batch_destinations(directory),
                });
                if let Some(Err(error)) = check {
                    status.set(Status::Failed(error));
                    busy.set(false);
                    return;
                }
                let pending = prepared.write().take();
                if let Some(pending) = pending {
                    let level = pending.signature_level();
                    let tsa_url = pending.tsa_url().map(ToOwned::to_owned);
                    let tsa_digest = pending.tsa_digest();
                    let proxy = pending.proxy();
                    let remember_cert = cfg.general.remember_last_certificate;
                    let anchor_paths = cfg.verification.trusted_anchor_paths.clone();
                    let batch_destinations = match &target {
                        SaveTarget::File(path) => Ok(vec![path.clone()]),
                        SaveTarget::Directory(directory) => {
                            crate::signing::resolve_batch_output_paths(
                                directory,
                                pending.reviews(),
                                &cfg,
                            )
                        }
                    };
                    let destinations = match batch_destinations {
                        Ok(paths) => paths,
                        Err(error) => {
                            let _ = tokio::task::spawn_blocking(move || pending.cancel()).await;
                            status.set(Status::Failed(error));
                            busy.set(false);
                            return;
                        }
                    };

                    status.set(Status::Signing);
                    let cancel_sign = cancellation.clone();
                    let signed_buffers: Result<Vec<Vec<u8>>, Error> =
                        tokio::task::spawn_blocking(move || {
                            if let Some(files) = bundled_files {
                                pending
                                    .sign_asic_e_multi_file_to_bytes(files, &cancel_sign)
                                    .map(|bytes| vec![bytes])
                            } else {
                                pending.sign_to_bytes(&cancel_sign)
                            }
                        })
                        .await
                        .unwrap_or(Err(Error::Task));

                    let final_buffers = match signed_buffers {
                        Ok(mut buffers) => {
                            if level.requires_ltv() {
                                status.set(Status::UpgradingLtv);
                                let anchors = tokio::task::spawn_blocking(move || {
                                    load_persisted_anchors(&anchor_paths)
                                })
                                .await
                                .unwrap_or_default();
                                let anchor_pool: firmica_core::verification::TrustAnchorPool =
                                    anchors.into();
                                let archive_tsa = (level
                                    == firmica_core::preferences::SignatureLevel::BaselineLta)
                                    .then_some(tsa_url)
                                    .flatten();
                                let mut upgraded = Vec::with_capacity(buffers.len());
                                let mut ltv_err = None;
                                match firmica_net::NetClient::for_proxy(proxy.clone()) {
                                    Ok(client) => {
                                        for buf in buffers.drain(..) {
                                            if cancellation.load(Ordering::Acquire) {
                                                ltv_err = Some(Error::Cancelled);
                                                break;
                                            }
                                            match crate::ltv::upgrade_document_ltv_with_client(
                                                &client,
                                                &buf,
                                                None,
                                                &anchor_pool,
                                                true,
                                                archive_tsa.as_deref(),
                                                tsa_digest,
                                            )
                                            .await
                                            {
                                                Ok(next) => upgraded.push(next),
                                                Err(crate::ltv::LtvError::NetworkFailed) => {
                                                    ltv_err = Some(Error::Timestamp);
                                                    break;
                                                }
                                                Err(_) => {
                                                    ltv_err = Some(Error::Save);
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                    Err(_) => {
                                        ltv_err = Some(Error::Timestamp);
                                    }
                                }
                                match ltv_err {
                                    Some(err) => Err(err),
                                    None => Ok(upgraded),
                                }
                            } else {
                                Ok(buffers)
                            }
                        }
                        Err(err) => Err(err),
                    };

                    let result: Result<Vec<std::path::PathBuf>, Error> = match final_buffers {
                        Ok(buffers) => {
                            let cancel_save = cancellation.clone();
                            let dests_clone = destinations.clone();
                            tokio::task::spawn_blocking(move || match target {
                                SaveTarget::File(path) => {
                                    let single = buffers.into_iter().next().ok_or(Error::Save)?;
                                    crate::signing::save_private_file(
                                        &path,
                                        &single,
                                        &cancel_save,
                                    )?;
                                    Ok(vec![path])
                                }
                                SaveTarget::Directory(directory) => {
                                    crate::signing::save_batch_private_files(
                                        &directory,
                                        &dests_clone,
                                        &buffers,
                                        &cancel_save,
                                    )?;
                                    Ok(dests_clone)
                                }
                            })
                            .await
                            .unwrap_or(Err(Error::Task))
                        }
                        Err(err) => Err(err),
                    };

                    status.set(match result {
                        Ok(outputs) => {
                            documents.write().clear();
                            if !remember_cert {
                                certificate.set(None);
                                native_certificates.write().clear_selection();
                            }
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

fn load_persisted_anchors(paths: &[String]) -> Vec<firmica_core::verification::TrustAnchor> {
    use secrecy::ExposeSecretMut;
    let mut anchors = Vec::new();
    for raw_path in paths {
        let trimmed = raw_path.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = std::path::Path::new(trimmed);
        if let Ok(mut secret) = crate::signing::read_bounded(path, 16 * 1024 * 1024) {
            let bytes = std::mem::take(secret.expose_secret_mut());
            if let Ok(loaded) = crate::ltv::load_trust_anchors(&bytes) {
                anchors.extend(loaded);
            }
        }
    }
    anchors
}
