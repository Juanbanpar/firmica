use super::home::{BrowserCompletion, BrowserOperation, BrowserRequest};
use crate::signing::{
    keystore::{requested_format, FileType, KeyStoreSelection},
    read_document, Error, Prepared, MAX_BATCH_DOCUMENTS, MAX_BATCH_TOTAL_BYTES,
};
use dioxus::{html::HasFileData, prelude::*};
use firmica_providers::{Error as ProviderError, WorkerError};
use secrecy::SecretString;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

mod browser;
pub(super) mod form;
mod intermediate;
mod load;
mod messages;
mod native;
mod operations;
mod pick_document;
mod queue;
mod result;
pub(super) mod review;
mod save;
mod select_cert;
mod selection;

pub(super) use intermediate::{BrowserIntermediate, IntermediatePending};
pub(super) use load::BrowserLoad;
pub(super) use pick_document::BrowserPickDocument;
pub(super) use save::BrowserSave;
pub(super) use select_cert::BrowserSelectCert;

use browser::{
    browser_reply, finish_browser, BrowserConsent, RemoteBatchEndpoints, RequestSummary,
};
use form::{DocumentPickerButton, Inputs, SigningForm};
use messages::Status;
use operations::Operations;
use queue::{QueueSignatureWorkspace, QueuedDocument};
use review::{Details, Review};
use selection::{holder_display, template_fields_from_assessment, CertificateSource};
use ui::{
    algorithm_name, format_bytes, tr, Alert, AlertVariant, AppIcon, Badge, BadgeVariant, Button,
    ButtonSize, ButtonVariant, Card, ContinueSigning, Icon, Input, PageHeading, SelectedDocument,
    SigningLayout, SigningStep,
};

#[derive(Clone, Copy)]
pub(crate) struct SigningDrafts {
    documents: Signal<Vec<QueuedDocument>>,
    reading: Signal<bool>,
    local_busy: Signal<bool>,
}

impl SigningDrafts {
    pub(crate) fn new() -> Self {
        Self {
            documents: Signal::new(Vec::new()),
            reading: Signal::new(false),
            local_busy: Signal::new(false),
        }
    }

    /// True only while a local read, key preparation, review, or signing
    /// operation is actively in progress. Idle queued documents do not block
    /// incoming browser requests.
    pub(super) fn is_local_review_active(self) -> bool {
        *self.reading.peek() || *self.local_busy.peek()
    }
}

#[component]
pub fn LocalSigning(
    browser: Option<Signal<Option<BrowserOperation>>>,
    completion: Option<Signal<Option<BrowserCompletion>>>,
) -> Element {
    let browser_documents = use_signal(Vec::<QueuedDocument>::new);
    let mut drafts = use_context::<SigningDrafts>();
    // Keep document snapshots and format choices in memory across routes.
    // Credentials, provider sessions and approvals belong to this mount.
    let mut documents = if browser.is_some() {
        browser_documents
    } else {
        drafts.documents
    };
    let mut active_doc_index = use_signal(|| 0_usize);
    let mut next_doc_id = use_signal(|| {
        documents
            .peek()
            .iter()
            .map(|document| document.id)
            .max()
            .unwrap_or(0)
            + 1
    });
    let mut drop_active = use_signal(|| false);
    let mut step = use_signal(|| SigningStep::Document);
    let initial_config = use_hook(|| crate::signing_config::load().unwrap_or_default());
    let initial_source = browser
        .and_then(|browser| {
            browser
                .peek()
                .as_ref()
                .and_then(|operation| match &operation.request {
                    BrowserRequest::Sign(request) => Some(request.store()),
                    BrowserRequest::SignAndSave(request) => Some(request.sign().store()),
                    BrowserRequest::Batch(request) => Some(request.store()),
                    BrowserRequest::DeferredSign(_)
                    | BrowserRequest::DeferredSignAndSave(_)
                    | BrowserRequest::Intermediate(_)
                    | BrowserRequest::SelectCert(_)
                    | BrowserRequest::Save(_)
                    | BrowserRequest::Load(_) => None,
                })
        })
        .map_or_else(
            || CertificateSource::default_for_local(&initial_config.keystore),
            |store| {
                CertificateSource::default_for_browser_with_config(store, &initial_config.keystore)
            },
        );
    let mut input_source = use_signal(|| initial_source);
    let mut certificate = use_signal(|| None::<PathBuf>);
    let mut key_file = use_signal(|| None::<PathBuf>);
    let mut chain_file = use_signal(|| None::<PathBuf>);
    let mut password = use_signal(SecretString::default);
    let mut context_pin = use_signal(|| None::<SecretString>);
    let mut csc_otp = use_signal(|| None::<SecretString>);
    let selected_csc = use_signal(|| None::<(String, String)>);
    let mut password_generation = use_signal(|| 0_u64);
    let csc_store = try_use_context::<super::CscSessionStore>();
    let native_certificates = use_signal(|| native::Picker::for_source(initial_source.native()));
    let mut keystore = use_signal(|| None::<KeyStoreSelection>);
    let mut prepared = use_signal(|| None::<Prepared>);
    let mut busy = use_signal(|| false);
    let acknowledged = use_signal(|| false);
    let mut status = use_signal(|| Status::Idle);
    let signature_level = use_signal(|| initial_config.effective_signature_level());
    let tsa_url = use_signal(|| initial_config.tsa.url.clone());
    let bundle_asice = use_signal(|| false);
    let cancelled = use_hook(|| Arc::new(AtomicBool::new(false)));
    let on_unmount = cancelled.clone();
    let unmount_external = browser.is_some();
    use_drop(move || {
        on_unmount.store(true, Ordering::Release);
        if !unmount_external {
            drafts.local_busy.set(false);
        }
    });
    let effect_external = browser.is_some();
    use_effect(move || {
        if !effect_external {
            let active = busy() || prepared.read().is_some();
            if *drafts.local_busy.peek() != active {
                drafts.local_busy.set(active);
            }
        }
    });
    let expiry_cancellation = cancelled.clone();
    use_future(move || {
        let expiry_cancellation = expiry_cancellation.clone();
        async move {
            if let Some(mut browser) = browser {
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
                        context_pin.set(None);
                        prepared.set(None);
                        keystore.set(None);
                        if let Some(mut completion) = completion {
                            completion.set(Some(BrowserCompletion::Expired));
                        }
                        browser.set(None);
                    }
                }
            }
        }
    });
    let spanish = ui::use_spanish();
    let sticky_certs = try_use_context::<super::home::StickyCertificates>();
    let external = browser.is_some();
    let browser_request = browser.and_then(|browser| {
        browser
            .read()
            .as_ref()
            .and_then(|operation| match &operation.request {
                BrowserRequest::Sign(request) => {
                    let op_name = match request.operation() {
                        firmica_signing::format::SignOperation::Sign => "sign",
                        firmica_signing::format::SignOperation::Cosign => "cosign",
                        firmica_signing::format::SignOperation::Countersign => "countersign",
                    };
                    let sticky_fp = (request.sticky() && !request.reset_sticky())
                        .then(|| {
                            sticky_certs.and_then(|certs| certs.get(&operation.browser_origin))
                        })
                        .flatten();
                    Some((
                        op_name,
                        false,
                        operation.version,
                        operation.browser_origin.clone(),
                        RequestSummary {
                            size: request.document().len(),
                            algorithm: algorithm_name(request.algorithm()),
                            format: request.format().label(),
                        },
                        native::BrowserStore {
                            store: request.store(),
                            algorithm: Some(request.algorithm()),
                            filters: request.filters().clone(),
                            sticky_fingerprint: sticky_fp,
                        },
                    ))
                }
                BrowserRequest::SignAndSave(request) => {
                    let sticky_fp = (request.sign().sticky() && !request.sign().reset_sticky())
                        .then(|| {
                            sticky_certs.and_then(|certs| certs.get(&operation.browser_origin))
                        })
                        .flatten();
                    Some((
                        "signandsave",
                        true,
                        operation.version,
                        operation.browser_origin.clone(),
                        RequestSummary {
                            size: request.sign().document().len(),
                            algorithm: algorithm_name(request.sign().algorithm()),
                            format: request.sign().format().label(),
                        },
                        native::BrowserStore {
                            store: request.sign().store(),
                            algorithm: Some(request.sign().algorithm()),
                            filters: request.sign().filters().clone(),
                            sticky_fingerprint: sticky_fp,
                        },
                    ))
                }
                BrowserRequest::Batch(request) => {
                    let (total_size, format_label) = if let Some(remote) = request.remote() {
                        let label = match remote.format() {
                            firmica_protocol::signing::RemoteBatchFormat::Json => {
                                "Remote Triphase Batch (JSON)"
                            }
                            firmica_protocol::signing::RemoteBatchFormat::Xml => {
                                "Remote Triphase Batch (XML)"
                            }
                        };
                        (remote.raw_batch().len(), label)
                    } else {
                        let size: usize = request.items().iter().map(|i| i.document().len()).sum();
                        let label = if request.items().len() == 1 {
                            request.items()[0].format().label()
                        } else {
                            "Batch (JSON)"
                        };
                        (size, label)
                    };
                    let sticky_fp = (request.sticky() && !request.reset_sticky())
                        .then(|| {
                            sticky_certs.and_then(|certs| certs.get(&operation.browser_origin))
                        })
                        .flatten();
                    Some((
                        "batch",
                        false,
                        operation.version,
                        operation.browser_origin.clone(),
                        RequestSummary {
                            size: total_size,
                            algorithm: algorithm_name(request.algorithm()),
                            format: format_label,
                        },
                        native::BrowserStore {
                            store: request.store(),
                            algorithm: Some(request.algorithm()),
                            filters: request.filters().clone(),
                            sticky_fingerprint: sticky_fp,
                        },
                    ))
                }
                BrowserRequest::DeferredSign(_)
                | BrowserRequest::DeferredSignAndSave(_)
                | BrowserRequest::Intermediate(_)
                | BrowserRequest::SelectCert(_)
                | BrowserRequest::Save(_)
                | BrowserRequest::Load(_) => None,
            })
    });
    let browser_save_copy = browser_request
        .as_ref()
        .is_some_and(|(_, save_copy, _, _, _, _)| *save_copy);
    let browser_store = browser_request
        .as_ref()
        .map(|(_, _, _, _, _, store)| store.clone());
    let expected_java = browser_store
        .as_ref()
        .and_then(|request| requested_format(request.store));
    let allow_csc_for_browser = initial_config.keystore.allow_csc_for_browser;
    let source = if expected_java.is_some() {
        CertificateSource::Java
    } else if let Some(requested) = browser_store.as_ref() {
        if input_source().allowed_with_config(Some(requested.store), allow_csc_for_browser) {
            input_source()
        } else {
            CertificateSource::default_for_browser_with_config(
                requested.store,
                &initial_config.keystore,
            )
        }
    } else {
        input_source()
    };
    let java_mode = source == CertificateSource::Java;
    let pkcs8_mode = source == CertificateSource::Pkcs8;
    let file_type = if java_mode {
        FileType::Java(expected_java)
    } else {
        FileType::Pkcs12
    };
    let request_reply = browser_reply(browser);
    let report_store_error = EventHandler::new(move |outcome| {
        finish_browser(browser, completion, request_reply.clone(), outcome);
    });
    let reject_cancellation = cancelled.clone();

    let details = prepared.read().as_ref().map(|pending| {
        let file = if source == CertificateSource::RemoteCsc {
            tr(
                spanish,
                "Firma remota (CSC API v2)",
                "Remote QES (CSC API v2)",
            )
        } else if pkcs8_mode {
            tr(spanish, "PKCS#8 cifrado", "Encrypted PKCS#8")
        } else if java_mode {
            tr(spanish, "Almacén Java", "Java keystore")
        } else {
            "PKCS#12 / PFX"
        };
        let source = pending
            .native_source()
            .map_or(file, |store| native::source_label(store, spanish));
        let remote_csc = pending
            .remote_csc_info()
            .map(|(n, u)| (n.to_owned(), u.to_owned()));
        let bundled_count = (!external && bundle_asice() && documents.read().len() > 1)
            .then(|| documents.read().len());
        Details::from_reviews(
            pending.reviews(),
            source,
            pending.signature_level(),
            bundled_count,
            pending.tsa_url(),
            pending.tsa_digest(),
            pending.proxy_display(),
            remote_csc,
        )
    });
    let text = status.read().text(external, spanish);
    let failed = matches!(&*status.read(), Status::Failed(_));
    let saved_outputs = match &*status.read() {
        Status::Saved(paths) => Some(paths.clone()),
        _ => None,
    };
    let saved = saved_outputs.is_some();
    let can_stop = matches!(
        &*status.read(),
        Status::Discovering | Status::Opening | Status::Signing | Status::UpgradingLtv
    );
    let inputs = Inputs {
        documents,
        certificate,
        password,
        context_pin,
        csc_otp,
        selected_csc,
        password_generation,
        native_certificates,
        keystore,
        key_file,
        chain_file,
    };
    let actions = Operations {
        browser,
        completion,
        prepared,
        busy,
        acknowledged,
        status,
    };
    let signing_cancellation = cancelled.clone();
    let stop_cancellation = cancelled.clone();
    let keystore_cancellation = cancelled.clone();

    let discovery_cancellation = cancelled.clone();
    let select_browser_store = browser_store.clone();
    let on_select_source = move |next: CertificateSource| {
        if busy()
            || prepared.peek().is_some()
            || keystore.peek().is_some()
            || !next.allowed_with_config(
                select_browser_store.as_ref().map(|request| request.store),
                allow_csc_for_browser,
            )
        {
            return;
        }
        let browser_discovery = if let Some(requested) = select_browser_store.clone() {
            let Some(reply) = browser_reply(browser).filter(|reply| !reply.is_closed()) else {
                return;
            };
            Some(native::BrowserDiscovery {
                reply,
                requested,
                on_outcome: report_store_error,
            })
        } else if external {
            return;
        } else {
            None
        };
        if next != source {
            certificate.set(None);
            key_file.set(None);
            chain_file.set(None);
        }
        password.set(SecretString::default());
        context_pin.set(None);
        csc_otp.set(None);
        *password_generation.write() += 1;
        input_source.set(next);
        native::load(
            native_certificates,
            busy,
            status,
            next.native(),
            discovery_cancellation.clone(),
            browser_discovery,
        );
    };
    let select_source = EventHandler::new(on_select_source);
    let mut browser_auto_loaded = use_signal(|| false);
    use_effect(move || {
        if external
            && !*browser_auto_loaded.peek()
            && source.native().is_some()
            && !native_certificates.peek().loaded()
            && !*busy.peek()
        {
            browser_auto_loaded.set(true);
            select_source.call(source);
        }
    });
    let open_cancellation = cancelled;
    let queued_docs = documents.read().clone();
    let total_queue_bytes: usize = queued_docs
        .iter()
        .map(|item| item.document.bytes().len())
        .sum();
    let document_summary = match queued_docs.as_slice() {
        [] => None,
        [single] => Some((
            single.document.name().to_owned(),
            single.document.bytes().len(),
        )),
        many => Some((
            if spanish {
                format!("{} documentos", many.len())
            } else {
                format!("{} documents", many.len())
            },
            total_queue_bytes,
        )),
    };
    let current_step = if details.is_some()
        || saved
        || matches!(&*status.read(), Status::Signing | Status::UpgradingLtv)
    {
        SigningStep::Review
    } else {
        step()
    };

    // Extract selected certificate preview info for Step 3 (Signature placement).
    let selected_csc_cred = (source == CertificateSource::RemoteCsc)
        .then(|| {
            let (pid, cid) = selected_csc.read().clone()?;
            let store = csc_store?;
            store
                .all_credentials()
                .into_iter()
                .find(|(p, c)| p == &pid && c.credential_id == cid)
                .map(|(_, c)| c)
        })
        .flatten();
    let selected_certificate_fields = if let Some(ref cred) = selected_csc_cred {
        firmica_validation::assess_document_signing(
            &cred.certificate_der,
            std::time::SystemTime::now(),
        )
        .ok()
        .as_ref()
        .map(template_fields_from_assessment)
    } else if java_mode || source == CertificateSource::Pkcs12 {
        keystore
            .read()
            .as_ref()
            .and_then(KeyStoreSelection::selected_assessment)
            .map(template_fields_from_assessment)
    } else {
        native_certificates.read().selected_template_fields()
    };
    let selected_certificate_label = if let Some(ref cred) = selected_csc_cred {
        Some(format!("{} (CSC v2)", cred.subject_display))
    } else if pkcs8_mode {
        certificate
            .read()
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
    } else if java_mode || source == CertificateSource::Pkcs12 {
        keystore.read().as_ref().map(|ks| {
            holder_display(
                ks.selected_assessment(),
                ks.selected_alias().unwrap_or(tr(
                    spanish,
                    "Certificado seleccionado",
                    "Selected certificate",
                )),
            )
        })
    } else {
        native_certificates.read().selected_holder(spanish)
    };

    // Inline smartcard/DNIe PIN retry keeps the user on Step 3 (preserving all PDF placements
    // and format edits) instead of bouncing back to Step 2.
    let inline_pin_retry = if !external && current_step == SigningStep::Signature {
        match &*status.read() {
            Status::Failed(Error::Provider(ProviderError::Worker(
                WorkerError::TokenPinIncorrect { retries_left },
            ))) => Some(*retries_left),
            Status::Failed(Error::Provider(ProviderError::Worker(
                WorkerError::TokenAuthentication,
            ))) => Some(None),
            _ => None,
        }
    } else {
        None
    };

    // If review preparation fails because of a non-PIN certificate/keystore problem
    // (stale identity, locked PIN, wrong file password, restricted cert), return to Step 2.
    use_effect(move || {
        if !external && *step.peek() == SigningStep::Signature {
            let needs_cert_step = matches!(
                &*status.read(),
                Status::Failed(
                    Error::Provider(
                        ProviderError::AuthenticationRequired
                            | ProviderError::StaleIdentity
                            | ProviderError::NotSigningIdentity
                            | ProviderError::Worker(
                                WorkerError::Import(_)
                                    | WorkerError::TokenPinLocked
                                    | WorkerError::TokenCanIncorrect
                                    | WorkerError::TokenRemoved
                                    | WorkerError::NssAuthentication
                            )
                    ) | Error::Approval(
                        firmica_core::signing::ApprovalError::CertificateRestricted(_)
                            | firmica_core::signing::ApprovalError::UnsupportedAlgorithm
                    )
                )
            );
            if needs_cert_step {
                step.set(SigningStep::Certificate);
            }
        }
    });

    let reset_documents = move |_| {
        documents.write().clear();
        active_doc_index.set(0);
        keystore.set(None);
        password.set(SecretString::default());
        context_pin.set(None);
        csc_otp.set(None);
        *password_generation.write() += 1;
        status.set(Status::Idle);
        step.set(SigningStep::Document);
    };

    let remove_document = EventHandler::new(move |index: usize| {
        if busy() {
            return;
        }
        let mut list = documents.write();
        if index < list.len() {
            list.remove(index);
        }
        let len = list.len();
        drop(list);
        if len == 0 {
            active_doc_index.set(0);
            step.set(SigningStep::Document);
        } else if active_doc_index() >= len {
            active_doc_index.set(len - 1);
        }
    });

    let enter_certificates = EventHandler::new(move |()| {
        if documents.peek().is_empty() {
            return;
        }
        step.set(SigningStep::Certificate);
        if native_certificates.peek().source().is_some() && !native_certificates.peek().loaded() {
            select_source.call(source);
        }
    });

    let add_documents = EventHandler::new(move |paths: Vec<PathBuf>| {
        if busy() || paths.is_empty() {
            return;
        }
        let existing_paths: Vec<Option<PathBuf>> = documents
            .peek()
            .iter()
            .map(|item| item.path.clone())
            .collect();
        let existing_count = existing_paths.len();
        let existing_bytes: usize = documents
            .peek()
            .iter()
            .map(|item| item.document.bytes().len())
            .sum();
        drafts.reading.set(true);
        busy.set(true);
        status.set(Status::ReadingDocument);
        spawn(async move {
            let outcome = tokio::task::spawn_blocking(move || {
                let mut added = Vec::new();
                let mut seen: Vec<PathBuf> = existing_paths.into_iter().flatten().collect();
                let mut total_count = existing_count;
                let mut total_bytes = existing_bytes;
                let mut first_error = None;
                for path in paths {
                    if seen.iter().any(|existing| existing == &path) {
                        continue;
                    }
                    if total_count >= MAX_BATCH_DOCUMENTS {
                        first_error.get_or_insert(Error::TooManyDocuments);
                        break;
                    }
                    match read_document(&path) {
                        Ok((name, bytes)) => {
                            let Some(next_bytes) = total_bytes.checked_add(bytes.len()) else {
                                first_error.get_or_insert(Error::TooManyDocuments);
                                continue;
                            };
                            if next_bytes > MAX_BATCH_TOTAL_BYTES {
                                first_error.get_or_insert(Error::TooManyDocuments);
                                continue;
                            }
                            total_count += 1;
                            total_bytes = next_bytes;
                            seen.push(path.clone());
                            added.push((path, name, bytes));
                        }
                        Err(error) => {
                            first_error.get_or_insert(error);
                        }
                    }
                }
                (added, first_error)
            })
            .await
            .unwrap_or_else(|_| (Vec::new(), Some(Error::Task)));

            let (added, first_error) = outcome;
            if !added.is_empty() {
                let current_cfg = crate::signing_config::load().unwrap_or_default();
                let mut list = documents.write();
                for (path, name, bytes) in added {
                    let id = *next_doc_id.peek();
                    *next_doc_id.write() += 1;
                    list.push(QueuedDocument::new_with_config(
                        id,
                        Some(path),
                        SelectedDocument::new(name, bytes),
                        &current_cfg,
                    ));
                }
            }
            drafts.reading.set(false);
            match first_error {
                Some(error) => status.set(Status::Failed(error)),
                None => status.set(Status::Idle),
            }
            busy.set(false);
        });
    });

    #[cfg(target_os = "linux")]
    crate::linux_drop::use_file_drop(
        "sign-drop-zone",
        EventHandler::new(move |paths| {
            if !external {
                add_documents.call(paths);
            }
        }),
    );

    let on_cancel_review = move |_| {
        let needs_reload =
            (java_mode || source == CertificateSource::Pkcs12) && keystore.peek().is_none();
        actions.cancel();
        if !external && needs_reload {
            step.set(SigningStep::Certificate);
        }
    };

    let page_title = if saved {
        tr(spanish, "Firma completada", "Signing complete")
    } else if external {
        tr(spanish, "Solicitud de firma", "Signing request")
    } else {
        tr(spanish, "Firmar documentos", "Sign documents")
    }
    .to_owned();

    let remote_batch_endpoints = browser.and_then(|b| {
        b.read().as_ref().and_then(|op| match &op.request {
            BrowserRequest::Batch(req) => req.remote().map(|r| {
                let origin_host = firmica_validation::extract_hostname(&op.browser_origin);
                let pre_host = firmica_validation::extract_hostname(r.presigner_url());
                let post_host = firmica_validation::extract_hostname(r.postsigner_url());
                let cross_origin =
                    origin_host.is_none() || pre_host != origin_host || post_host != origin_host;
                RemoteBatchEndpoints {
                    presigner_url: r.presigner_url().to_owned(),
                    postsigner_url: r.postsigner_url().to_owned(),
                    item_count: r.items().len(),
                    cross_origin,
                }
            }),
            _ => None,
        })
    });

    rsx! {
        main { class: "page", lang: if spanish { "es" } else { "en" },
            PageHeading { title: page_title }
            if let Some((op_name, _, version, origin, summary, request)) = browser_request {
                BrowserConsent {
                    spanish,
                    busy: busy(),
                    operation: op_name,
                    version,
                    origin,
                    store: request.store,
                    filter_count: request.filters.clause_count(),
                    summary: details.is_none().then_some(summary),
                    remote_batch: remote_batch_endpoints,
                    on_reject: move |_| actions.reject(inputs, &reject_cancellation),
                }
            }
            if !text.is_empty() || can_stop {
                div { class: "status-row",
                    if !text.is_empty() {
                        Alert {
                            id: "sign-status".to_owned(),
                            variant: if failed { AlertVariant::Destructive } else { AlertVariant::Info },
                            "{text}"
                        }
                    }
                    if can_stop {
                        Button { variant: ButtonVariant::Destructive, id: "sign-stop", onclick: move |_| actions.stop(&stop_cancellation),
                            {tr(spanish, "Detener", "Stop")}
                        }
                    }
                }
            }
            if external {
                if let Some(details) = details {
                    Review { details, spanish, external, save_browser_copy: browser_save_copy, busy: busy(), acknowledged,
                        on_sign: move |_| actions.sign(inputs, spanish, false, &signing_cancellation),
                        on_cancel: on_cancel_review,
                    }
                } else {
                    {
                        let change_store = browser_store.clone();
                        let prepare_store = browser_store.clone();
                        rsx! {
                            SigningForm { inputs, spanish, external, busy, browser_store: browser_store.clone(), source,
                                on_change_keystore: move |_| actions.change_keystore(inputs, source, file_type, change_store.clone(), &keystore_cancellation),
                                on_report_store_error: report_store_error,
                                on_continue: move |_| actions.prepare(inputs, source, prepare_store.clone(), None, firmica_core::preferences::SignatureLevel::BaselineB, false, &open_cancellation),
                                on_select_source: select_source,
                            }
                        }
                    }
                }
            } else {
                SigningLayout {
                    step: current_step,
                    es: spanish,
                    finished: saved,
                    document: document_summary,
                    certificate_label: selected_certificate_label,
                    busy: busy(),
                    on_back: move |_| {
                        if !busy() {
                            if let Some(previous) = current_step.previous() {
                                step.set(previous);
                            }
                        }
                    },
                    match current_step {
                        SigningStep::Document => rsx! {
                            Card {
                                id: "sign-drop-zone",
                                class: "document-entry drop-zone".to_owned(),
                                "data-drop-active": if drop_active() { "true" } else { "false" },
                                ondragover: move |event: DragEvent| {
                                    event.prevent_default();
                                    if !busy() && !*drop_active.peek() {
                                        drop_active.set(true);
                                    }
                                },
                                ondragleave: move |_| drop_active.set(false),
                                ondrop: move |event: DragEvent| {
                                    event.prevent_default();
                                    drop_active.set(false);
                                    if busy() {
                                        return;
                                    }
                                    let paths: Vec<PathBuf> = event
                                        .files()
                                        .into_iter()
                                        .map(|file| file.path())
                                        .collect();
                                    if !paths.is_empty() {
                                        add_documents.call(paths);
                                    }
                                },
                                span { class: "entry-icon", ui::AppIcon { icon: ui::Icon::Document } }
                                h2 {
                                    {tr(spanish, "Elige o arrastra uno o varios archivos", "Choose or drop one or more files")}
                                }
                                p { class: "supporting-text",
                                    {tr(
                                        spanish,
                                        "PDF, XML u otros documentos (hasta 16 MiB por archivo, máximo 20).",
                                        "PDF, XML or other documents (up to 16 MiB each, up to 20 files).",
                                    )}
                                }
                                label { class: "field-label",
                                    DocumentPickerButton {
                                        id: "sign-document",
                                        busy,
                                        has_documents: !queued_docs.is_empty(),
                                        spanish,
                                        on_select: add_documents,
                                    }
                                }
                                if queued_docs.is_empty() {
                                    p { class: "supporting-text",
                                        {tr(spanish, "¿Solo necesitas sellar la fecha de un PDF sin certificado personal? ", "Need only a PDF timestamp without a personal certificate? ")}
                                        Link { class: "inline-setup-link", to: crate::Route::TsaSetup {},
                                            {tr(spanish, "Sellar PDF (ETSI.RFC3161)", "Timestamp PDF (ETSI.RFC3161)")}
                                        }
                                    }
                                }
                            }
                            if !queued_docs.is_empty() {
                                Card { class: "doc-queue".to_owned(),
                                    div { class: "doc-queue-header",
                                        h3 {
                                            if queued_docs.len() == 1 {
                                                {tr(spanish, "1 documento seleccionado", "1 document selected")}
                                            } else if spanish {
                                                "{queued_docs.len()} documentos seleccionados"
                                            } else {
                                                "{queued_docs.len()} documents selected"
                                            }
                                        }
                                        span { class: "supporting-text", "{format_bytes(total_queue_bytes)}" }
                                    }
                                    ul { class: "doc-queue-list", role: "list",
                                        aria_label: tr(spanish, "Documentos seleccionados", "Selected documents"),
                                        for (idx, item) in queued_docs.iter().enumerate() {
                                            {
                                                let name = item.document.name().to_owned();
                                                let size = item.document.bytes().len();
                                                let format_label = item.format.label();
                                                rsx! {
                                                    li { key: "selected-{item.id}", class: "doc-queue-item",
                                                        span { class: "doc-queue-index", "{idx + 1}" }
                                                        span { class: "doc-queue-meta",
                                                            span { class: "doc-queue-name", title: "{name}", "{name}" }
                                                            span { class: "doc-queue-sub", "{format_bytes(size)}" }
                                                        }
                                                        span { class: "doc-queue-trailing",
                                                            Badge { variant: BadgeVariant::Secondary, "{format_label}" }
                                                            Button {
                                                                variant: ButtonVariant::Ghost,
                                                                size: ButtonSize::Icon,
                                                                disabled: busy(),
                                                                aria_label: tr(spanish, "Quitar documento", "Remove document"),
                                                                onclick: move |_| remove_document.call(idx),
                                                                AppIcon { icon: Icon::Close }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    div { class: "actions",
                                        ContinueSigning { es: spanish, disabled: busy(), onclick: move |_| enter_certificates.call(()) }
                                        Button { variant: ButtonVariant::Ghost, disabled: busy(), onclick: reset_documents,
                                            if queued_docs.len() == 1 {
                                                {tr(spanish, "Quitar", "Remove")}
                                            } else {
                                                {tr(spanish, "Vaciar lista", "Clear list")}
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        SigningStep::Certificate => {
                            let change_store = browser_store.clone();
                            rsx! {
                                SigningForm { inputs, spanish, external, busy, browser_store: browser_store.clone(), source,
                                    on_change_keystore: move |_| actions.change_keystore(inputs, source, file_type, change_store.clone(), &keystore_cancellation),
                                    on_report_store_error: report_store_error,
                                    on_continue: move |_| step.set(SigningStep::Signature),
                                    on_select_source: select_source,
                                }
                            }
                        },
                        SigningStep::Signature => {
                            let prepare_store = browser_store.clone();
                            let retry_store = browser_store.clone();
                            let retry_cancel = open_cancellation.clone();
                            rsx! {
                                if let Some(retries_left) = inline_pin_retry {
                                    Card {
                                        h3 { {tr(spanish, "Reintentar PIN sin perder tu configuración", "Retry PIN without losing your placement")} }
                                        p { class: "supporting-text",
                                            match retries_left {
                                                Some(1) => tr(
                                                    spanish,
                                                    "Queda 1 intento antes de bloquear la tarjeta o DNIe. Tu posición y formato siguen guardados.",
                                                    "1 attempt remaining before the card locks. Your placement and format are preserved.",
                                                ).to_owned(),
                                                Some(n) if spanish => format!("Quedan {n} intentos de PIN. Tu posición y formato siguen guardados."),
                                                Some(n) => format!("{n} PIN attempts remaining. Your placement and format are preserved."),
                                                None => tr(
                                                    spanish,
                                                    "Introduce de nuevo el PIN de tu DNIe o tarjeta inteligente. Tu posición y formato siguen guardados.",
                                                    "Re-enter your DNIe or smart card PIN. Your placement and format are preserved.",
                                                ).to_owned(),
                                            }
                                        }
                                        label { class: "field-label",
                                            {tr(spanish, "PIN del DNIe / tarjeta", "DNIe / smart card PIN")}
                                            for generation in [password_generation()] {
                                                Input {
                                                    key: "inline-retry-pin-{generation}",
                                                    id: "sign-inline-retry-pin",
                                                    r#type: "password".to_owned(),
                                                    autocomplete: "off".to_owned(),
                                                    maxlength: "4096".to_owned(),
                                                    disabled: busy(),
                                                    oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                                                }
                                            }
                                        }
                                        div { class: "actions",
                                            Button {
                                                id: "sign-inline-retry-submit",
                                                variant: ButtonVariant::Primary,
                                                disabled: busy(),
                                                onclick: move |_| {
                                                    let level = signature_level();
                                                    let requested_tsa = level
                                                        .requires_tsa()
                                                        .then(|| tsa_url.peek().trim().to_owned())
                                                        .filter(|url| !url.is_empty());
                                                    actions.prepare(
                                                        inputs,
                                                        source,
                                                        retry_store.clone(),
                                                        requested_tsa,
                                                        level,
                                                        bundle_asice(),
                                                        &retry_cancel,
                                                    );
                                                },
                                                {tr(spanish, "Reintentar con este PIN", "Retry with this PIN")}
                                            }
                                        }
                                    }
                                }
                                QueueSignatureWorkspace {
                                    documents,
                                    active_index: active_doc_index,
                                    certificate: selected_certificate_fields,
                                    signature_level,
                                    tsa_url,
                                    bundle_asice,
                                    es: spanish,
                                    busy: busy(),
                                    on_remove: remove_document,
                                    on_next: move |_| {
                                        let level = signature_level();
                                        let requested_tsa = level
                                            .requires_tsa()
                                            .then(|| tsa_url.peek().trim().to_owned())
                                            .filter(|url| !url.is_empty());
                                        actions.prepare(
                                            inputs,
                                            source,
                                            prepare_store.clone(),
                                            requested_tsa,
                                            level,
                                            bundle_asice(),
                                            &open_cancellation,
                                        );
                                    },
                                }
                            }
                        },
                        SigningStep::Review => rsx! {
                            if let Some(details) = details {
                                Review { details, spanish, external, save_browser_copy: false, busy: busy(), acknowledged,
                                    on_sign: move |_| actions.sign(inputs, spanish, bundle_asice(), &signing_cancellation),
                                    on_cancel: on_cancel_review,
                                }
                            } else if let Some(outputs) = saved_outputs {
                                result::SavedResult { es: spanish, paths: outputs, on_reset: reset_documents }
                            }
                        },
                    }
                }
            }
        }
    }
}
