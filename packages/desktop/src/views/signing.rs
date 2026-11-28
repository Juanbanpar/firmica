use super::home::{BrowserCompletion, BrowserOperation};
use crate::signing::{
    java::{requested_format, JavaSelection},
    native::{browser_allows_file, NativeSource},
    packaged_worker,
    pkcs8::Pkcs8Paths,
    read_document, Error, Prepared,
};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_providers::{pkcs11::Pkcs11Pins, Authentication, CertificateCandidate, Credentials};
use firmica_signing::format::{ContentMode, Format};
use firmica_signing::SignatureAlgorithm;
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
mod messages;
mod native;
pub(super) mod review;

use browser::{browser_reply, finish_browser, BrowserConsent, RequestSummary};
use form::{file_dialog, Inputs, SigningForm};
pub(super) use messages::tr;
use messages::Status;
use review::{algorithm_name, Details, Review};

const BUTTON: &str = "rounded border px-4 py-3 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-4";
const FIELD: &str = "mt-2 block w-full rounded border bg-transparent px-3 py-2";

enum CertificateInput {
    Pkcs8(Pkcs8Paths, SecretString),
    Java(JavaSelection, SecretString),
    Pkcs12(PathBuf, SecretString),
    Native(
        crate::signing::native::NativeSource,
        CertificateCandidate,
        Credentials,
    ),
}

#[component]
pub fn LocalSigning(
    browser: Option<Signal<Option<BrowserOperation>>>,
    completion: Option<Signal<Option<BrowserCompletion>>>,
    #[props(default)] java_file: bool,
    #[props(default)] pkcs8_file: bool,
) -> Element {
    let mut es = use_signal(|| true);
    let mut document = use_signal(|| None::<PathBuf>);
    let mut certificate = use_signal(|| None::<PathBuf>);
    let key_file = use_signal(|| None::<PathBuf>);
    let chain_file = use_signal(|| None::<PathBuf>);
    let mut password = use_signal(SecretString::default);
    let mut context_pin = use_signal(|| None::<SecretString>);
    let mut password_generation = use_signal(|| 0_u64);
    let mut native_certificates = use_signal(native::Picker::default);
    let algorithm = use_signal(|| SignatureAlgorithm::RsaPkcs1v15Sha256);
    let format = use_signal(|| Format::Cades(ContentMode::Detached));
    let mut java = use_signal(|| None::<JavaSelection>);
    let mut prepared = use_signal(|| None::<Prepared>);
    let mut busy = use_signal(|| false);
    let mut acknowledged = use_signal(|| false);
    let mut status = use_signal(|| Status::Idle);
    let cancelled = use_hook(|| Arc::new(AtomicBool::new(false)));
    let on_unmount = cancelled.clone();
    use_drop(move || on_unmount.store(true, Ordering::Release));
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
                        prepared.set(None);
                        java.set(None);
                        if let Some(mut completion) = completion {
                            completion.set(Some(BrowserCompletion::Expired));
                        }
                        browser.set(None);
                    }
                }
            }
        }
    });
    let spanish = es();
    let external = browser.is_some();
    let pkcs8_mode = pkcs8_file && !external;
    let browser_request = browser.and_then(|browser| {
        browser.read().as_ref().map(|operation| {
            (
                operation.version,
                operation.browser_origin.clone(),
                RequestSummary {
                    size: operation.request.document().len(),
                    algorithm: algorithm_name(operation.request.algorithm()),
                    format: operation.request.format().label(),
                },
                native::BrowserStore {
                    store: operation.request.store(),
                    algorithm: operation.request.algorithm(),
                },
            )
        })
    });
    let browser_store = browser_request.as_ref().map(|(_, _, _, store)| *store);
    let expected_java = browser_store.and_then(|request| requested_format(request.store));
    let java_mode = java_file || expected_java.is_some();
    let request_reply = browser_reply(browser);
    let report_store_error = EventHandler::new(move |outcome| {
        finish_browser(browser, completion, request_reply.clone(), outcome);
    });
    let reject_cancellation = cancelled.clone();

    let details = prepared.read().as_ref().map(|pending| {
        let file = if pkcs8_mode {
            tr(spanish, "PKCS#8 cifrado", "Encrypted PKCS#8")
        } else if java_mode {
            tr(spanish, "Almacén Java", "Java keystore")
        } else {
            "PKCS#12 / PFX"
        };
        let source = pending
            .native_source()
            .map_or(file, |store| native::source_label(store, spanish));
        Details::from_review(pending.review(), source)
    });
    let text = status.read().text(external, spanish);
    let failed = matches!(&*status.read(), Status::Failed(_));
    let can_stop = matches!(
        &*status.read(),
        Status::Discovering | Status::Opening | Status::Signing
    );
    let signing_cancellation = cancelled.clone();
    let stop_cancellation = cancelled.clone();
    let stop = move |_: MouseEvent| {
        if matches!(
            &*status.peek(),
            Status::Discovering | Status::Opening | Status::Signing
        ) {
            stop_cancellation.store(true, Ordering::Release);
            status.set(Status::Cancelling);
        }
    };

    let reject = move |_: MouseEvent| {
        if busy() {
            return;
        }
        reject_cancellation.store(true, Ordering::Release);
        let reply = browser_reply(browser);
        let pending = prepared.write().take();
        busy.set(true);
        status.set(Status::Cancelling);
        spawn(async move {
            let result = if let Some(pending) = pending {
                tokio::task::spawn_blocking(move || pending.cancel())
                    .await
                    .unwrap_or(Err(Error::Task))
            } else {
                Ok(())
            };
            finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
            if let Err(error) = result {
                status.set(Status::Failed(error));
            }
            busy.set(false);
        });
    };

    let sign = move |_: MouseEvent| {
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
            let destination_defaults = prepared.peek().as_ref().map(|pending| {
                let review = pending.review();
                let extension = review.format().extension();
                (
                    format!("{}.signed.{extension}", review.document_name()),
                    extension,
                )
            });
            let Some((filename, extension)) = destination_defaults else {
                busy.set(false);
                return;
            };
            status.set(Status::ChoosingDestination);
            let destination = file_dialog()
                .set_title(tr(spanish, "Guardar firma", "Save signature"))
                .set_file_name(filename)
                .add_filter("Signature", &[extension])
                .save_file()
                .await;
            if let Some(destination) = destination {
                let pending = prepared.write().take();
                if let Some(pending) = pending {
                    status.set(Status::Signing);
                    let destination = destination.path().to_owned();
                    let result = tokio::task::spawn_blocking(move || {
                        pending.sign_and_save(&destination, &cancellation)
                    })
                    .await
                    .unwrap_or(Err(Error::Task));
                    status.set(match result {
                        Ok(()) => {
                            document.set(None);
                            certificate.set(None);
                            native_certificates.write().clear_selection();
                            Status::Saved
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
    };

    let cancel = move |_: MouseEvent| {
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
    };

    let java_cancellation = cancelled.clone();
    let change_java = move |_: MouseEvent| {
        if busy() || !java_mode {
            return;
        }
        let reply = browser_reply(browser);
        if external && reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        let closing = java.write().take();
        let path = certificate.peek().clone();
        let Some(path) = path else {
            return;
        };
        let secret = std::mem::take(&mut *password.write());
        *password_generation.write() += 1;
        java_cancellation.store(false, Ordering::Release);
        let active = java_cancellation.clone();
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
                JavaSelection::load(
                    &path,
                    secret,
                    expected_java,
                    browser_store.map(|request| request.algorithm),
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
                    java.set(loaded);
                    status.set(Status::Idle);
                }
                Err(Error::Cancelled) => {
                    status.set(Status::Cancelled);
                    finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
                }
                Err(error) => status.set(Status::Failed(error)),
            }
            busy.set(false);
        });
    };

    let discovery_cancellation = cancelled.clone();
    let on_discover = move |source: Option<NativeSource>| {
        if busy() || java_mode || pkcs8_mode {
            return;
        }
        let browser_discovery = if let Some(requested) = browser_store {
            if !source.map_or_else(
                || browser_allows_file(requested.store),
                |source| NativeSource::for_browser(requested.store).contains(&source),
            ) {
                return;
            }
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
        native::load(
            native_certificates,
            busy,
            status,
            source,
            discovery_cancellation.clone(),
            browser_discovery,
        );
    };
    let open_cancellation = cancelled;
    let prepare = move |_: MouseEvent| {
        if busy() {
            return;
        }
        let document_path = document.peek().clone();
        let inline = browser.and_then(|browser| {
            browser
                .peek()
                .as_ref()
                .filter(|operation| !operation.reply.is_closed())
                .map(|operation| {
                    (
                        operation.request.document().to_vec(),
                        operation.request.algorithm(),
                        operation.request.format().clone(),
                    )
                })
        });
        if external && inline.is_none() {
            return;
        }
        let mut select_file = || {
            let path = certificate.peek().clone()?;
            let secret = std::mem::take(&mut *password.write());
            *password_generation.write() += 1;
            Some(CertificateInput::Pkcs12(path, secret))
        };
        let input = if pkcs8_mode {
            let Some(key) = key_file.peek().clone() else {
                return;
            };
            let Some(leaf) = certificate.peek().clone() else {
                return;
            };
            let paths = Pkcs8Paths {
                key,
                leaf,
                additional: chain_file.peek().clone(),
            };
            let secret = std::mem::take(&mut *password.write());
            *password_generation.write() += 1;
            Some(CertificateInput::Pkcs8(paths, secret))
        } else if java_mode {
            if !java.peek().as_ref().is_some_and(JavaSelection::ready) {
                return;
            }
            let loaded = java.write().take().expect("selected Java keystore");
            let secret = std::mem::take(&mut *password.write());
            *password_generation.write() += 1;
            Some(CertificateInput::Java(loaded, secret))
        } else if native_certificates.peek().source().is_some() {
            native_certificates
                .peek()
                .selected()
                .filter(|(source, _)| {
                    browser_store.is_none_or(|request| {
                        NativeSource::for_browser(request.store).contains(source)
                    })
                })
                .map(|(source, candidate)| {
                    let credentials = if source == crate::signing::native::NativeSource::Pkcs11 {
                        let user = std::mem::take(&mut *password.write());
                        let context = context_pin.write().take();
                        *password_generation.write() += 1;
                        Credentials::Token(Pkcs11Pins { user, context })
                    } else if candidate.authentication() == Authentication::Password {
                        let secret = std::mem::take(&mut *password.write());
                        *password_generation.write() += 1;
                        Credentials::Password(secret)
                    } else {
                        Credentials::None
                    };
                    CertificateInput::Native(source, candidate, credentials)
                })
        } else if browser_store.is_none_or(|request| browser_allows_file(request.store)) {
            select_file()
        } else {
            None
        };
        let Some(input) = input else {
            return;
        };
        let algorithm = algorithm();
        let format = format();
        open_cancellation.store(false, Ordering::Release);
        let cancellation = open_cancellation.clone();
        let reply = browser_reply(browser);
        busy.set(true);
        status.set(Status::Opening);
        spawn(async move {
            let opening = cancellation.clone();
            let original = reply.clone();
            let result = tokio::task::spawn_blocking(move || {
                let invalidated = || {
                    opening.load(Ordering::Acquire)
                        || original.as_ref().is_some_and(|reply| reply.is_closed())
                };
                match input {
                    CertificateInput::Pkcs8(paths, secret) => Prepared::open_pkcs8(
                        &document_path.ok_or(Error::ReadInput)?,
                        paths,
                        secret,
                        format,
                        &invalidated,
                    ),
                    CertificateInput::Java(keystore, secret) => {
                        if let Some((document, algorithm, format)) = inline {
                            keystore.prepare(
                                (
                                    "Browser document / Documento del navegador".into(),
                                    document,
                                ),
                                secret,
                                format,
                                Some(algorithm),
                                &invalidated,
                            )
                        } else {
                            let document = read_document(&document_path.ok_or(Error::ReadInput)?)?;
                            keystore.prepare(document, secret, format, None, &invalidated)
                        }
                    }
                    CertificateInput::Pkcs12(certificate_path, secret) => {
                        let worker = packaged_worker()?;
                        if let Some((document, algorithm, format)) = inline {
                            Prepared::open_document_if_active(
                                &worker,
                                (
                                    "Browser document / Documento del navegador".into(),
                                    document,
                                ),
                                &certificate_path,
                                secret,
                                algorithm,
                                format,
                                &invalidated,
                            )
                        } else {
                            Prepared::open_if_active(
                                &worker,
                                &document_path.ok_or(Error::ReadInput)?,
                                &certificate_path,
                                secret,
                                algorithm,
                                format,
                                &invalidated,
                            )
                        }
                    }
                    CertificateInput::Native(source, candidate, credentials) => {
                        if let Some((document, algorithm, format)) = inline {
                            Prepared::open_browser_native(
                                document,
                                source,
                                &candidate,
                                credentials,
                                algorithm,
                                format,
                                &invalidated,
                            )
                        } else {
                            Prepared::open_native_if_active(
                                &document_path.ok_or(Error::ReadInput)?,
                                source,
                                &candidate,
                                credentials,
                                format,
                                &invalidated,
                            )
                        }
                    }
                }
            })
            .await
            .unwrap_or(Err(Error::Task));
            let result = match result {
                Ok(pending) if cancellation.load(Ordering::Acquire) => {
                    let cleanup = tokio::task::spawn_blocking(move || pending.cancel())
                        .await
                        .unwrap_or(Err(Error::Task));
                    Err(cleanup.err().unwrap_or(Error::Cancelled))
                }
                result => result,
            };
            match result {
                Ok(pending) => {
                    prepared.set(Some(pending));
                    status.set(Status::Ready);
                }
                Err(Error::Cancelled) => {
                    status.set(Status::Cancelled);
                    if external {
                        finish_browser(browser, completion, reply, ReviewOutcome::Rejected);
                    }
                }
                Err(error) => {
                    status.set(Status::Failed(error));
                    if external && cancellation.load(Ordering::Acquire) {
                        finish_browser(browser, completion, reply, ReviewOutcome::Failed);
                    }
                }
            }
            busy.set(false);
        });
    };

    rsx! {
        main { class: "mx-auto max-w-3xl p-6 sm:p-12", lang: if spanish { "es" } else { "en" },
            header { class: "mb-6 flex items-center justify-between gap-4",
                h1 { class: "text-3xl font-semibold tracking-tight", {tr(spanish, "Firmar un documento", "Sign a document")} }
                button { id: "sign-language", class: BUTTON, onclick: move |_| es.toggle(), if spanish { "English" } else { "Español" } }
            }
            if let Some((version, origin, summary, request)) = browser_request {
                BrowserConsent { spanish, busy: busy(), version, origin, store: request.store, summary: details.is_none().then_some(summary), on_reject: reject }
            } else if !external {
                if java_mode || pkcs8_mode {
                    Link { to: crate::Route::LocalSigning {}, class: "underline", {tr(spanish, "Otros certificados", "Other certificate sources")} }
                } else {
                    div { class: "flex flex-wrap gap-3",
                        Link { to: crate::Route::JavaSigning {}, class: "underline", {tr(spanish, "Firmar con un almacén Java", "Sign with a Java keystore")} }
                        Link { to: crate::Route::Pkcs8Signing {}, class: "underline", {tr(spanish, "Firmar con PKCS#8", "Sign with PKCS#8")} }
                        Link { to: crate::Route::PublicCertificates {}, class: "underline", {tr(spanish, "Inspeccionar certificados", "Inspect certificates")} }
                    }
                }
                p { class: "mb-6", {tr(spanish, "Firma local. Revisa el documento y el certificado antes de autorizar la operación.", "Local signing. Review the document and certificate before authorizing the operation.")} }
            }
            div { class: "mb-6 flex flex-wrap items-center gap-3",
                p { id: "sign-status", role: if failed { "alert" } else { "status" }, "{text}" }
                if can_stop {
                    button { id: "sign-stop", class: BUTTON, onclick: stop,
                        {tr(spanish, "Detener operación", "Stop operation")}
                    }
                }
            }
            if let Some(details) = details {
                Review { details, spanish, external, busy: busy(), acknowledged, on_sign: sign, on_cancel: cancel }
            } else {
                SigningForm {
                    inputs: Inputs {
                        document, certificate, password, context_pin, password_generation, algorithm, format,
                        native_certificates, java, key_file, chain_file,
                    },
                    spanish, external, busy, browser_store, java_mode, pkcs8_mode, on_change_java: change_java,
                    on_report_store_error: report_store_error, on_prepare: prepare, on_discover,
                }
            }
        }
    }
}
