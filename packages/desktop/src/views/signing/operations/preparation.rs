use super::{
    super::{native::BrowserStore, selection::CertificateSource},
    Operations,
};
use crate::{
    csc_session::CscRemoteCredential,
    signing::{
        csc::CscSigningAuth,
        keystore::{FileType, KeyStoreSelection},
        native::NativeSource,
        packaged_worker,
        pkcs8::Pkcs8Paths,
        DocumentInput, Error, Prepared,
    },
    views::{
        home::BrowserRequest,
        signing::{
            browser::{browser_reply, finish_browser},
            form::Inputs,
            messages::Status,
            queue::QueuedDocument,
        },
        CscSessionStore,
    },
};
use dioxus::prelude::*;
use firmica_core::{signing::matches_certificate_filters, ReviewOutcome};
use firmica_providers::{Authentication, CertificateCandidate, Credentials};
use secrecy::{ExposeSecret, SecretString};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

enum CertificateInput {
    Pkcs8(Pkcs8Paths, SecretString),
    KeyStore(KeyStoreSelection, SecretString),
    Native(NativeSource, CertificateCandidate, Credentials),
    RemoteCsc(Box<CscRemoteCredential>, CscSigningAuth),
}

impl Operations {
    pub(in crate::views::signing) fn change_keystore(
        &self,
        inputs: Inputs,
        source: CertificateSource,
        file_type: FileType,
        browser_store: Option<BrowserStore>,
        keystore_cancellation: &Arc<AtomicBool>,
    ) {
        let Self {
            browser,
            completion,
            mut busy,
            mut status,
            ..
        } = *self;
        let Inputs {
            mut certificate,
            mut keystore,
            mut password,
            mut password_generation,
            ..
        } = inputs;
        let external = browser.is_some();
        let java_mode = source == CertificateSource::Java;
        let pkcs12_mode = source == CertificateSource::Pkcs12;
        if busy() || !(java_mode || pkcs12_mode) {
            return;
        }
        let reply = browser_reply(browser);
        if external && reply.as_ref().is_none_or(|reply| reply.is_closed()) {
            return;
        }
        let closing = keystore.write().take();
        let path = certificate.peek().clone();
        let Some(path) = path else {
            return;
        };
        let secret = std::mem::take(&mut *password.write());
        *password_generation.write() += 1;
        keystore_cancellation.store(false, Ordering::Release);
        let active = keystore_cancellation.clone();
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
                KeyStoreSelection::load_filtered(
                    &packaged_worker()?,
                    &path,
                    secret,
                    file_type,
                    browser_store.as_ref().and_then(|request| request.algorithm),
                    browser_store.as_ref().map(|request| &request.filters),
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
                    keystore.set(loaded);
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
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::views::signing) fn prepare(
        &self,
        inputs: Inputs,
        source: CertificateSource,
        browser_store: Option<BrowserStore>,
        tsa_url: Option<String>,
        signature_level: firmica_core::preferences::SignatureLevel,
        bundle_asice: bool,
        open_cancellation: &Arc<AtomicBool>,
    ) {
        let Self {
            browser,
            completion,
            mut prepared,
            mut busy,
            mut status,
            ..
        } = *self;
        let Inputs {
            documents,
            certificate,
            key_file,
            chain_file,
            mut password,
            mut context_pin,
            mut csc_otp,
            selected_csc,
            mut password_generation,
            native_certificates,
            mut keystore,
        } = inputs;
        let csc_store = try_use_context::<CscSessionStore>();
        let external = browser.is_some();
        let java_mode = source == CertificateSource::Java;
        let pkcs12_mode = source == CertificateSource::Pkcs12;
        let pkcs8_mode = source == CertificateSource::Pkcs8;
        let csc_mode = source == CertificateSource::RemoteCsc;
        if busy() {
            return;
        }
        let queued = documents.peek().clone();
        let inline = browser.and_then(|browser| {
            browser
                .peek()
                .as_ref()
                .filter(|operation| !operation.reply.is_closed())
                .and_then(|operation| match &operation.request {
                    BrowserRequest::Sign(request) => Some((
                        vec![DocumentInput {
                            name: "Browser document / Documento del navegador".into(),
                            bytes: request.document().to_vec(),
                            format: request.format().clone(),
                            pdf_password: None,
                        }],
                        request.algorithm(),
                    )),
                    BrowserRequest::SignAndSave(request) => Some((
                        vec![DocumentInput {
                            name: request
                                .filename()
                                .unwrap_or("Browser document / Documento del navegador")
                                .to_owned(),
                            bytes: request.sign().document().to_vec(),
                            format: request.sign().format().clone(),
                            pdf_password: None,
                        }],
                        request.sign().algorithm(),
                    )),
                    BrowserRequest::Batch(request) => {
                        let docs = if let Some(remote) = request.remote() {
                            let summary = format!(
                                "Remote triphase batch ({} items)\nPre-signer: {}\nPost-signer: {}\nItems: {}",
                                remote.items().len(),
                                remote.presigner_url(),
                                remote.postsigner_url(),
                                remote
                                    .items()
                                    .iter()
                                    .map(|item| format!("{} ({})", item.id, item.format_name))
                                    .collect::<Vec<_>>()
                                    .join(", "),
                            );
                            vec![DocumentInput {
                                name: "Remote triphase batch / Lote trifásico remoto".into(),
                                bytes: summary.into_bytes(),
                                format: firmica_signing::format::Format::cades(
                                    firmica_signing::format::ContentMode::Detached,
                                ),
                                pdf_password: None,
                            }]
                        } else {
                            request
                                .items()
                                .iter()
                                .map(|item| DocumentInput {
                                    name: item.id().to_owned(),
                                    bytes: item.document().to_vec(),
                                    format: item.format().clone(),
                                    pdf_password: None,
                                })
                                .collect()
                        };
                        Some((docs, request.algorithm()))
                    }
                    BrowserRequest::DeferredSign(_)
                    | BrowserRequest::DeferredSignAndSave(_)
                    | BrowserRequest::Intermediate(_)
                    | BrowserRequest::SelectCert(_)
                    | BrowserRequest::Save(_)
                    | BrowserRequest::Load(_) => None,
                })
        });
        if external && inline.is_none() {
            return;
        }
        if !external
            && (queued.is_empty()
                || (!(bundle_asice && queued.len() > 1)
                    && queued.iter().any(|item| item.visible_incomplete)))
        {
            return;
        }
        let input = if csc_mode {
            let Some((pid, cid)) = selected_csc.peek().clone() else {
                return;
            };
            let Some(store) = csc_store else {
                return;
            };
            let Some(access_token) = store.access_token_for(&pid) else {
                return;
            };
            let Some((_, cred)) = store
                .all_credentials()
                .into_iter()
                .find(|(p, c)| p == &pid && c.credential_id == cid)
            else {
                return;
            };
            let raw_pin = std::mem::take(&mut *password.write());
            let pin = (!raw_pin.expose_secret().is_empty()).then_some(raw_pin);
            let otp = csc_otp.write().take();
            *password_generation.write() += 1;
            Some(CertificateInput::RemoteCsc(
                Box::new(cred),
                CscSigningAuth {
                    access_token,
                    pin,
                    otp,
                    preauthorized_sad: None,
                },
            ))
        } else if pkcs8_mode {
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
        } else if java_mode || pkcs12_mode {
            if !keystore
                .peek()
                .as_ref()
                .is_some_and(KeyStoreSelection::ready)
            {
                return;
            }
            let loaded = keystore.write().take().expect("selected keystore");
            let secret = std::mem::take(&mut *password.write());
            *password_generation.write() += 1;
            Some(CertificateInput::KeyStore(loaded, secret))
        } else if native_certificates.peek().source().is_some() {
            native_certificates
                .peek()
                .selected()
                .filter(|(source, _)| {
                    browser_store.as_ref().is_none_or(|request| {
                        NativeSource::for_browser(request.store).contains(source)
                    })
                })
                .map(|(source, candidate)| {
                    let is_pcsc_dnie = candidate.reference().provider().as_str()
                        == firmica_providers::pcsc_dnie::PROVIDER_ID
                        || candidate.authentication() == Authentication::PinAndCan;
                    let credentials = if is_pcsc_dnie {
                        let pin = std::mem::take(&mut *password.write());
                        let can = native_certificates.peek().pace_can();
                        *password_generation.write() += 1;
                        Credentials::PcscDnie { pin, can }
                    } else if candidate.authentication() == Authentication::Pin {
                        let user = std::mem::take(&mut *password.write());
                        let context = context_pin.write().take();
                        *password_generation.write() += 1;
                        Credentials::Token { user, context }
                    } else if candidate.authentication() == Authentication::Password {
                        let secret = std::mem::take(&mut *password.write());
                        *password_generation.write() += 1;
                        Credentials::Password(secret)
                    } else {
                        Credentials::None
                    };
                    CertificateInput::Native(source, candidate, credentials)
                })
        } else {
            None
        };
        let Some(input) = input else {
            return;
        };
        open_cancellation.store(false, Ordering::Release);
        let cancellation = open_cancellation.clone();
        let reply = browser_reply(browser);
        busy.set(true);
        status.set(Status::Opening);
        spawn(async move {
            let opening = cancellation.clone();
            let original = reply.clone();
            let filters = browser_store.map(|request| request.filters);
            let result = tokio::task::spawn_blocking(move || {
                let invalidated = || {
                    opening.load(Ordering::Acquire)
                        || original.as_ref().is_some_and(|reply| reply.is_closed())
                };
                let local_batch = || -> Result<Vec<DocumentInput>, Error> {
                    if queued.is_empty() {
                        return Err(Error::ReadInput);
                    }
                    if bundle_asice && queued.len() > 1 {
                        let mut first = queued
                            .into_iter()
                            .next()
                            .expect("non-empty")
                            .into_signing_input();
                        if !matches!(
                            first.format,
                            firmica_signing::format::Format::Asic(ref o)
                                if o.kind == firmica_signing::format::AsicContainerKind::Extended
                        ) {
                            first.format = firmica_signing::format::Format::asic(
                                firmica_signing::format::AsicContainerKind::Extended,
                                firmica_signing::format::AsicSignatureFormat::Cades,
                            );
                        }
                        return Ok(vec![first]);
                    }
                    Ok(queued
                        .into_iter()
                        .map(QueuedDocument::into_signing_input)
                        .collect())
                };
                let prepared = match input {
                    CertificateInput::Pkcs8(paths, secret) => Prepared::open_pkcs8_documents(
                        &packaged_worker()?,
                        local_batch()?,
                        paths,
                        secret,
                        &invalidated,
                    ),
                    CertificateInput::KeyStore(keystore, secret) => {
                        let (documents, algorithm) = if let Some((documents, algorithm)) = inline {
                            (documents, Some(algorithm))
                        } else {
                            (local_batch()?, None)
                        };
                        keystore.prepare_batch(documents, secret, algorithm, &invalidated)
                    }
                    CertificateInput::Native(source, candidate, credentials) => {
                        let (documents, algorithm) = if let Some((documents, algorithm)) = inline {
                            (documents, Some(algorithm))
                        } else {
                            (local_batch()?, None)
                        };
                        let (source, registry) = source.resolve(&candidate, &invalidated)?;
                        Prepared::open_native_batch(
                            documents,
                            source,
                            &candidate,
                            credentials,
                            algorithm,
                            registry,
                            &invalidated,
                        )
                    }
                    CertificateInput::RemoteCsc(cred, auth) => {
                        let proxy = crate::signing_config::load()
                            .ok()
                            .and_then(|c| c.active_proxy());
                        let (documents, _alg) = if let Some((documents, algorithm)) = inline {
                            (documents, Some(algorithm))
                        } else {
                            (local_batch()?, None)
                        };
                        Prepared::open_csc_batch(documents, *cred, auth, proxy)
                    }
                }?;
                if let Some(filters) = filters.as_ref().filter(|f| !f.is_empty()) {
                    if !matches_certificate_filters(prepared.review().certificate(), filters) {
                        prepared.cancel()?;
                        return Err(firmica_providers::Error::NotSigningIdentity.into());
                    }
                }
                let prepared = if external {
                    let proxy = crate::signing_config::load()
                        .ok()
                        .and_then(|c| c.active_proxy());
                    prepared.with_proxy(proxy)
                } else {
                    prepared
                        .with_tsa_url(tsa_url)?
                        .with_signature_level(signature_level)
                };
                Ok(prepared)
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
    }
}
