use std::{cell::RefCell, rc::Rc, sync::Arc};

use dioxus::{dioxus_core::Task, prelude::*};
use firmica_core::preferences::SignatureLevel;
use firmica_core::signing::{ApprovalError, SigningReview};
use firmica_signing::{
    certificate_fingerprint,
    format::{ContentMode, Format},
    limits::MAX_CONTENT_BYTES,
    DigestAlgorithm, SigningKey,
};
use mobile::ios::{
    documents::{self, DeviceAuthorization, Document, PickerError},
    import_pkcs12, ImportedSigningIdentity, Keychain, StoredSigningIdentity, MAX_PKCS12_BYTES,
};
use secrecy::{ExposeSecret, SecretString};
use security_framework::certificate::SecCertificate;
use ui::{
    hex_upper as hex, tr, Alert, AlertVariant, Button, ButtonVariant, Card, ContinueSigning, Input,
    SelectedDocument, SignatureStep, SigningLayout, SigningStep,
};
use zeroize::Zeroizing;

use super::nfc_dnie::{
    error_message as nfc_error_message, NfcDniePinInput, NfcDnieSelection, NfcDnieSelector,
};
use super::signing_review::{template_fields_from_der, ReviewDetails, ReviewSummary};
use crate::browser_signing::LocalDraft;

type Identities = Vec<(String, StoredSigningIdentity)>;

#[derive(Clone)]
enum SelectedIosIdentity {
    Keychain(StoredSigningIdentity),
    NfcDnie(NfcDnieSelection),
}

impl SelectedIosIdentity {
    fn identity(&self) -> firmica_signing::CertificateIdentity {
        match self {
            Self::Keychain(item) => item.identity().clone(),
            Self::NfcDnie(sel) => sel.cert.identity(),
        }
    }

    fn capabilities(&self) -> &[firmica_signing::SigningCapability] {
        match self {
            Self::Keychain(item) => item.capabilities(),
            Self::NfcDnie(sel) => &sel.cert.capabilities,
        }
    }

    fn algorithm(&self) -> firmica_signing::SignatureAlgorithm {
        match self {
            Self::Keychain(item) => item.algorithm(),
            Self::NfcDnie(sel) => sel.cert.default_algorithm,
        }
    }

    fn source_name(&self, es: bool) -> &'static str {
        match self {
            Self::Keychain(_) => tr(es, "Llavero de iOS", "iOS Keychain"),
            Self::NfcDnie(_) => tr(es, "DNIe 3.0 / 4.0 (NFC)", "Spanish DNIe 3.0 / 4.0 (NFC)"),
        }
    }

    fn is_nfc(&self) -> bool {
        matches!(self, Self::NfcDnie(_))
    }

    fn nfc_retries_left(&self) -> Option<u8> {
        match self {
            Self::NfcDnie(sel) => sel.cert.pin_retries_left,
            Self::Keychain(_) => None,
        }
    }
}

fn load_ios_prefs() -> firmica_core::preferences::AppPreferences {
    mobile::config::ios_storage_dir()
        .and_then(|dir| mobile::config::load_from_dir(&dir).ok())
        .unwrap_or_default()
}

#[component]
pub(crate) fn SignDocument(mut flow_active: Signal<bool>) -> Element {
    let es = ui::use_spanish();
    let mut verify_input = ui::use_verification_input();
    let navigator = use_navigator();
    let mut result_error = use_signal(|| false);
    let mut signed_copy = use_signal(|| None::<SelectedDocument>);
    let mut saved_to_files = use_signal(|| false);
    let mut document = use_signal(|| None::<SelectedDocument>);
    let mut step = use_signal(|| SigningStep::Document);
    let mut draft = use_signal(|| None::<LocalDraft>);
    let mut container = use_signal(|| None::<Arc<Document>>);
    let mut password = use_signal(|| Zeroizing::new(String::new()));
    let mut candidates = use_signal(Vec::<String>::new);
    let pending_import = use_hook(|| Rc::new(RefCell::new(Vec::<ImportedSigningIdentity>::new())));
    let accept_import = pending_import.clone();
    let cancel_import = pending_import.clone();
    let mut identities = use_signal(Identities::new);
    let mut selected = use_signal(|| None::<SelectedIosIdentity>);
    let mut delete_confirmation = use_signal(|| false);
    let mut format = use_signal(|| Format::cades(ContentMode::Attached));
    let mut pending = use_signal(|| None::<(SigningReview, SelectedIosIdentity)>);
    let mut review = use_signal(|| None::<(ReviewDetails, bool, Option<u8>, &'static str)>);
    let mut consent = use_signal(|| false);
    let mut preview_ready = use_signal(|| false);
    let mut nfc_pin = use_signal(String::new);
    let mut nfc_pin_gen = use_signal(|| 0_u64);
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

    let mut choose_document = move |is_container: bool| {
        if operation.peek().is_some() || review.peek().is_some() {
            return;
        }
        if !is_container && draft.peek().is_none() {
            let Some(local) = LocalDraft::begin() else {
                return;
            };
            draft.set(Some(local));
        }
        let task = spawn(async move {
            let size = if is_container {
                MAX_PKCS12_BYTES
            } else {
                MAX_CONTENT_BYTES
            };
            match documents::open(size).await {
                Ok(mut input) => {
                    if is_container {
                        container.set(Some(Arc::new(input)));
                    } else {
                        let snapshot =
                            SelectedDocument::new(input.name, std::mem::take(&mut *input.bytes));
                        format.set(snapshot.default_format());
                        document.set(Some(snapshot));
                        step.set(SigningStep::Certificate);
                    }
                    status.set(Status::Idle);
                }
                Err(error) => status.set(error.into()),
            }
            if document.peek().is_none() {
                draft.set(None);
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
        let Some(input) = container.peek().clone() else {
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
                    container.set(None);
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
                    selected.set(Some(SelectedIosIdentity::Keychain(item.clone())));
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
        let Some(SelectedIosIdentity::Keychain(item)) = selected.peek().clone() else {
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
        let Some(input) = document.peek().clone() else {
            return;
        };
        let fmt = format();
        let task = spawn(async move {
            match tokio::task::spawn_blocking(move || {
                let (name, bytes) = input.into_signing_input();
                let cert_id = identity.identity();
                SigningReview::prepare(
                    name,
                    bytes,
                    &cert_id,
                    identity.capabilities(),
                    identity.algorithm(),
                    fmt,
                )
                .map(|review| (review, identity))
            })
            .await
            {
                Ok(Ok((prepared, identity))) => {
                    preview_ready.set(prepared.pdf_preview().is_none());
                    let is_nfc = identity.is_nfc();
                    let retries = identity.nfc_retries_left();
                    let src = identity.source_name(es);
                    review.set(Some((ReviewDetails::from(&prepared), is_nfc, retries, src)));
                    pending.set(Some((prepared, identity)));
                    consent.set(false);
                    nfc_pin.set(String::new());
                    *nfc_pin_gen.write() += 1;
                    status.set(Status::Idle);
                }
                Ok(Err(error)) => {
                    if matches!(
                        error,
                        ApprovalError::CertificateRestricted(_)
                            | ApprovalError::UnsupportedAlgorithm
                    ) {
                        step.set(SigningStep::Certificate);
                    }
                    status.set(Status::ReviewError(review_error_text(&error, es)));
                }
                Err(_) => status.set(Status::ReviewError(
                    tr(
                        es,
                        "El documento o el certificado no cumplen las condiciones de firma.",
                        "The document or certificate does not meet the signing requirements.",
                    )
                    .to_owned(),
                )),
            }
            operation.set(None);
        });
        operation.set(Some(Operation::cancellable(task)));
    };

    let sign = move |_| {
        if !consent() || operation.peek().is_some() {
            return;
        }
        let is_nfc = pending.peek().as_ref().is_some_and(|(_, id)| id.is_nfc());
        if is_nfc && nfc_pin.peek().is_empty() {
            status.set(Status::NfcMessage(
                tr(
                    es,
                    "Introduce el PIN de tu DNIe antes de firmar.",
                    "Enter your DNIe PIN before signing.",
                )
                .to_owned(),
            ));
            return;
        }
        let Some((approved_review, identity)) = pending.write().take() else {
            return;
        };
        consent.set(false);
        let filename = ui::signed_filename(
            approved_review.document_name(),
            approved_review.format().extension(),
        );
        let fmt_for_retry = approved_review.format().clone();
        let prefs = load_ios_prefs();
        let level = prefs.signing.default_level;
        let tsa_url = mobile::config::active_tsa_url(&prefs);
        let proxy = mobile::config::active_proxy(&prefs);

        match identity {
            SelectedIosIdentity::Keychain(keychain_id) => {
                let Some(authorization) = DeviceAuthorization::new(es).map(Arc::new) else {
                    status.set(Status::Failed);
                    review.set(None);
                    return;
                };
                let context = authorization.clone();
                *start_authorization.borrow_mut() = Some(authorization);
                let finish_authorization = start_authorization.clone();
                status.set(Status::Authorizing);
                let task = spawn(async move {
                    let tsa_for_sign = tsa_url.clone();
                    let proxy_for_sign = proxy.clone();
                    let handle = tokio::runtime::Handle::current();
                    let output = tokio::task::spawn_blocking(move || {
                        if !context.authorize() {
                            return Err(Status::AuthorizationDenied);
                        }
                        let mut key = keychain_id.with_authorization(&context);
                        let result = sign_approved_with_optional_tsa(
                            approved_review,
                            &mut key,
                            tsa_for_sign.as_deref(),
                            proxy_for_sign.as_ref(),
                            &handle,
                        );
                        context.cancel();
                        result.map_err(|_| Status::Failed)
                    })
                    .await;
                    let result = match output {
                        Ok(Ok(mut bytes)) => {
                            if level.requires_ltv() {
                                let archive_tsa = (level == SignatureLevel::BaselineLta)
                                    .then_some(tsa_url)
                                    .flatten();
                                if let Ok(upgraded) = mobile::verify::upgrade_document_ltv(
                                    bytes.clone(),
                                    None,
                                    Vec::new(),
                                    true,
                                    archive_tsa,
                                    DigestAlgorithm::Sha256,
                                    proxy,
                                )
                                .await
                                {
                                    bytes = upgraded;
                                }
                            }
                            // Preserve signed bytes BEFORE presenting Save dialog so cancelling
                            // Save never destroys the signature!
                            signed_copy
                                .set(Some(SelectedDocument::new(filename.clone(), bytes.clone())));
                            status.set(Status::Exporting);
                            match documents::export_named(&filename, bytes).await {
                                Ok(()) => {
                                    saved_to_files.set(true);
                                    Status::Saved
                                }
                                Err(_) => {
                                    saved_to_files.set(false);
                                    Status::Saved
                                }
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
            }
            SelectedIosIdentity::NfcDnie(sel) => {
                let raw_pin = std::mem::take(&mut *nfc_pin.write());
                *nfc_pin_gen.write() += 1;
                let pin_val = SecretString::from(raw_pin);
                let can_val = SecretString::from(sel.can.expose_secret().to_owned());
                let sel_for_retry = sel.clone();
                let doc_snapshot = document.peek().clone();
                status.set(Status::Authorizing);
                let task = spawn(async move {
                    let tsa_for_sign = tsa_url.clone();
                    let proxy_for_sign = proxy.clone();
                    let handle = tokio::runtime::Handle::current();
                    let signed = tokio::task::spawn_blocking(move || {
                        mobile::ios::nfc::sign_with_dnie(
                            &sel.cert,
                            can_val,
                            pin_val,
                            es,
                            move |nfc_key| {
                                sign_approved_with_optional_tsa(
                                    approved_review,
                                    nfc_key,
                                    tsa_for_sign.as_deref(),
                                    proxy_for_sign.as_ref(),
                                    &handle,
                                )
                                .map_err(|_| firmica_signing::SigningError::BackendFailure)
                            },
                        )
                    })
                    .await
                    .unwrap_or(Err(mobile::nfc_dnie::NfcDnieError::SigningFailed));
                    match signed {
                        Ok(mut bytes) => {
                            if level.requires_ltv() {
                                let archive_tsa = (level == SignatureLevel::BaselineLta)
                                    .then_some(tsa_url)
                                    .flatten();
                                if let Ok(upgraded) = mobile::verify::upgrade_document_ltv(
                                    bytes.clone(),
                                    None,
                                    Vec::new(),
                                    true,
                                    archive_tsa,
                                    DigestAlgorithm::Sha256,
                                    proxy,
                                )
                                .await
                                {
                                    bytes = upgraded;
                                }
                            }
                            signed_copy
                                .set(Some(SelectedDocument::new(filename.clone(), bytes.clone())));
                            review.set(None);
                            status.set(Status::Exporting);
                            match documents::export_named(&filename, bytes).await {
                                Ok(()) => saved_to_files.set(true),
                                Err(_) => saved_to_files.set(false),
                            }
                            status.set(Status::Saved);
                        }
                        Err(err) => {
                            // Keep user on Step 4 Review for PIN/tap retry without losing placement!
                            if let Some(doc) = doc_snapshot {
                                let mut retry_sel = sel_for_retry;
                                if let mobile::nfc_dnie::NfcDnieError::PinIncorrect {
                                    retries_left,
                                } = err
                                {
                                    if retries_left.is_some() {
                                        retry_sel.cert.pin_retries_left = retries_left;
                                    }
                                }
                                let (name, bytes) = doc.into_signing_input();
                                let id = retry_sel.cert.identity();
                                if let Ok(rebuilt) = SigningReview::prepare(
                                    name,
                                    bytes,
                                    &id,
                                    &retry_sel.cert.capabilities,
                                    retry_sel.cert.default_algorithm,
                                    fmt_for_retry,
                                ) {
                                    let retries = retry_sel.cert.pin_retries_left;
                                    let src = SelectedIosIdentity::NfcDnie(retry_sel.clone())
                                        .source_name(es);
                                    review.set(Some((
                                        ReviewDetails::from(&rebuilt),
                                        true,
                                        retries,
                                        src,
                                    )));
                                    pending.set(Some((
                                        rebuilt,
                                        SelectedIosIdentity::NfcDnie(retry_sel),
                                    )));
                                }
                            }
                            status.set(Status::NfcMessage(nfc_error_message(err, es)));
                        }
                    }
                    operation.set(None);
                });
                operation.set(Some(Operation::cancellable(task)));
            }
        }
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
        nfc_pin.set(String::new());
        *nfc_pin_gen.write() += 1;
        if document.peek().is_none() {
            draft.set(None);
        }
        status.set(Status::Cancelled);
    };

    let busy = operation.read().is_some();
    let cancellable = operation
        .read()
        .as_ref()
        .is_some_and(|active| active.can_cancel);
    let cancel = EventHandler::new(cancel);
    let review = review.read();
    let editing_identity =
        container.read().is_some() || !candidates.read().is_empty() || delete_confirmation();
    let show_cancel = cancellable || review.is_some() || editing_identity;
    let snapshot = document.read().clone();
    let summary = snapshot
        .as_ref()
        .map(|value| (value.name().to_owned(), value.bytes().len()));
    let saved = matches!(&*status.read(), Status::Saved);
    use_effect(move || {
        let is_saved = matches!(&*status.read(), Status::Saved);
        if is_saved {
            draft.set(None);
        }
        flow_active.set(step() != SigningStep::Document);
    });
    let current_step = if review.is_some() || saved {
        SigningStep::Review
    } else {
        step()
    };
    let cert_fields = selected
        .read()
        .as_ref()
        .and_then(|item| template_fields_from_der(&item.identity().certificate_der));
    let cert_label = cert_fields.as_ref().and_then(|f| f.subject_cn.clone());
    let selected_keychain_fp = match selected.read().as_ref() {
        Some(SelectedIosIdentity::Keychain(k)) => Some(*k.fingerprint()),
        _ => None,
    };
    let selected_nfc = match selected.read().as_ref() {
        Some(SelectedIosIdentity::NfcDnie(sel)) => Some(sel.clone()),
        _ => None,
    };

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
                busy: busy || editing_identity,
                on_back: move |_| {
                    if !busy && !editing_identity {
                        if let Some(previous) = current_step.previous() { step.set(previous); }
                    }
                },
                match current_step {
                    SigningStep::Document => rsx! {
                        Card { class: "document-entry",
                            span { class: "entry-icon", ui::AppIcon { icon: ui::Icon::Document } }
                            h2 { {tr(es, "Elige el documento", "Choose the document")} }
                            Button { variant: ButtonVariant::Primary, onclick: move |_| choose_document(false), disabled: busy,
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
                        if !busy {
                        Card {
                            h2 { {tr(es, "Elige tu certificado", "Choose your certificate")} }
                        if delete_confirmation() {
                            p { {tr(es, "¿Eliminar el certificado seleccionado del llavero de Firmica?", "Delete the selected certificate from Firmica’s Keychain?")} }
                            Button { variant: ButtonVariant::Destructive, onclick: delete, {tr(es, "Eliminar", "Delete")} }
                        } else if let Some(input) = container.read().as_ref() {
                            p { class: "wrap-value", "{input.name}" }
                            form { class: "stack", onsubmit: unlock,
                                label { class: "field-label", {tr(es, "Contraseña del archivo .p12", ".p12 file password")}
                                    Input { r#type: "password", autocomplete: "off", maxlength: "4096",
                                        oninput: move |event: FormEvent| password.set(Zeroizing::new(event.value())),
                                    }
                                }
                                Button { variant: ButtonVariant::Primary, r#type: "submit", {tr(es, "Abrir archivo", "Open file")} }
                            }
                        } else if !candidates.read().is_empty() {
                            p { {tr(es, "Elige el certificado que quieres guardar.", "Choose the certificate to save.")} }
                            ul { class: "stack",
                                for (index, identity) in candidates.read().iter().enumerate() {
                                    li { key: "{index}",
                                        Button { class: "identity-option", onclick: move |_| store.call(index), "{identity}" }
                                    }
                                }
                            }
                        } else {
                            label { class: "field-label", {tr(es, "Certificado guardado en el llavero", "Saved Keychain certificate")}
                                select {
                                    class: "dx-input",
                                    onchange: move |event| {
                                        let chosen = identities
                                            .peek()
                                            .iter()
                                            .find(|(_, item)| hex(item.fingerprint()) == event.value())
                                            .map(|(_, item)| SelectedIosIdentity::Keychain(item.clone()));
                                        selected.set(chosen);
                                    },
                                    option { value: "", selected: selected_keychain_fp.is_none(), {tr(es, "Selecciona un certificado", "Select a certificate")} }
                                    for (label, item) in identities.read().iter() {
                                        option { key: "{hex(item.fingerprint())}", value: hex(item.fingerprint()),
                                            selected: selected_keychain_fp.is_some_and(|fp| fp == *item.fingerprint()),
                                            "{label}"
                                        }
                                    }
                                }
                            }
                            NfcDnieSelector {
                                es,
                                busy,
                                selected: selected_nfc,
                                on_select: move |sel| {
                                    selected.set(Some(SelectedIosIdentity::NfcDnie(sel)));
                                    status.set(Status::Idle);
                                },
                            }
                            ui::Collapsible { title: tr(es, "Gestionar certificados", "Manage certificates").to_owned(),
                                div { class: "actions",
                                    Button { onclick: move |_| choose_container(true),
                                        {tr(es, "Importar archivo .p12…", "Import .p12 file…")}
                                    }
                                    if selected_keychain_fp.is_some() {
                                        Button { variant: ButtonVariant::Destructive, onclick: move |_| delete_confirmation.set(true),
                                            {tr(es, "Eliminar certificado…", "Delete certificate…")}
                                        }
                                    }
                                }
                            }
                            ContinueSigning { es, disabled: selected.read().is_none(), onclick: move |_| step.set(SigningStep::Signature) }
                        }
                        }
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
                        if let Some((review_details, is_nfc, retries_left, source)) = review.as_ref() {
                            Card {
                                ReviewSummary { review: review_details.clone(), source: *source, es, on_preview: move |ready| preview_ready.set(ready) }
                                if *is_nfc {
                                    NfcDniePinInput {
                                        es,
                                        busy,
                                        retries_left: *retries_left,
                                        pin: nfc_pin,
                                        pin_generation: nfc_pin_gen(),
                                    }
                                }
                                if !busy {
                                    ui::CheckField { checked: consent(), disabled: !preview_ready(),
                                        on_change: move |checked| consent.set(checked),
                                        {tr(es, "Autorizo firmar este documento con el certificado mostrado.", "I authorize signing this document with the certificate shown.")}
                                    }
                                    Button {
                                        variant: ButtonVariant::Primary,
                                        disabled: !preview_ready() || !consent() || (*is_nfc && nfc_pin().is_empty()),
                                        onclick: sign,
                                        if *is_nfc {
                                            {tr(es, "Acercar DNIe y firmar", "Tap DNIe and sign")}
                                        } else {
                                            {tr(es, "Firmar y guardar", "Sign and save")}
                                        }
                                    }
                                }
                            }
                        } else if saved {
                            if !saved_to_files() {
                                Alert { variant: AlertVariant::Warning,
                                    div { class: "stack",
                                        p {
                                            {tr(
                                                es,
                                                "Tu documento ya está firmado. Puedes compartirlo, guardarlo en Archivos o verificarlo sin volver a firmar.",
                                                "Your document is signed. You can share it, save it to Files, or verify it without re-signing.",
                                            )}
                                        }
                                        Button {
                                            variant: ButtonVariant::Primary,
                                            onclick: move |_| async move {
                                                let file = signed_copy.peek().clone();
                                                if let Some(file) = file {
                                                    let (name, bytes) = file.into_signing_input();
                                                    if documents::export_named(&name, bytes).await.is_ok() {
                                                        saved_to_files.set(true);
                                                    }
                                                }
                                            },
                                            {tr(es, "Guardar en Archivos…", "Save to Files…")}
                                        }
                                    }
                                }
                            }
                            ui::SigningResult { es, action_error: result_error(),
                                on_open: move |_| async move {
                                    let file = signed_copy.peek().clone();
                                    if let Some(file) = file {
                                        let (name, bytes) = file.into_signing_input();
                                        result_error.set(documents::show_export(&name, bytes, false).await.is_err());
                                    }
                                },
                                on_share: move |_| async move {
                                    let file = signed_copy.peek().clone();
                                    if let Some(file) = file {
                                        let (name, bytes) = file.into_signing_input();
                                        result_error.set(documents::show_export(&name, bytes, true).await.is_err());
                                    }
                                },
                                on_verify: move |_| {
                                    verify_input.set(signed_copy.write().take());
                                    flow_active.set(false);
                                    navigator.push(crate::Route::Verify {});
                                },
                                on_reset: move |_| {
                                    signed_copy.set(None);
                                    saved_to_files.set(false);
                                    document.set(None);
                                    selected.set(None);
                                    draft.set(None);
                                    step.set(SigningStep::Document);
                                    status.set(Status::Idle);
                                }
                            }
                        }
                    },
                }
                if show_cancel && (current_step != SigningStep::Review || busy) {
                    Button { onclick: cancel, {tr(es, "Cancelar", "Cancel")} }
                }
            }
            if !saved && !status.read().text(es, busy).is_empty() {
                p { role: "status", {status.read().text(es, busy)} }
            }
        }
    }
}

fn sign_approved_with_optional_tsa(
    pending: SigningReview,
    key: &mut dyn SigningKey,
    tsa_url: Option<&str>,
    proxy: Option<&firmica_net::ProxyConfig>,
    handle: &tokio::runtime::Handle,
) -> Result<Vec<u8>, ApprovalError> {
    if let Some(url) = tsa_url {
        if let Ok(validated) = firmica_net::validate_tsa_url(url) {
            let nonce = mobile::verify::random_tsa_nonce();
            let client = firmica_net::NetClient::for_proxy(proxy.cloned())
                .map_err(|_| ApprovalError::TimestampFailed)?;
            return pending.approve().sign_with_timestamp(
                key,
                DigestAlgorithm::Sha256,
                nonce,
                |req_der| {
                    handle
                        .block_on(client.request_timestamp(&validated, req_der))
                        .map_err(|_| ApprovalError::TimestampFailed)
                },
            );
        }
    }
    pending.approve().sign(key)
}

fn review_error_text(error: &ApprovalError, es: bool) -> String {
    match error {
        ApprovalError::CertificateRestricted(_) => tr(
            es,
            "El certificado está caducado o no es apto para firmar documentos.",
            "The selected certificate is expired or restricted from document signing.",
        ),
        ApprovalError::UnsupportedAlgorithm => tr(
            es,
            "El certificado no admite el algoritmo requerido.",
            "The selected certificate does not support the required algorithm.",
        ),
        ApprovalError::Pades(_) => tr(
            es,
            "No se puede firmar este PDF (puede estar protegido, bloqueado o tener una posición inválida).",
            "Cannot sign this PDF (it may be locked, encrypted, or have an invalid signature placement).",
        ),
        ApprovalError::Xades(_) => tr(
            es,
            "No se puede firmar este XML (comprueba que sea un XML válido sin DTD).",
            "Cannot sign this XML (check that it is valid XML without a DTD).",
        ),
        _ => tr(
            es,
            "El documento o el certificado no cumplen las condiciones de firma.",
            "The document or certificate does not meet the signing requirements.",
        ),
    }
    .to_owned()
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
    if let Ok(assessment) =
        firmica_validation::assess_document_signing(der, std::time::SystemTime::now())
    {
        let holder = assessment
            .subject_name()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| assessment.subject());
        let issuer = assessment.issuer_name().filter(|s| !s.is_empty());
        let expiry = x509_cert::der::DateTime::from_system_time(assessment.not_after())
            .map(|dt| format!("{:04}-{:02}-{:02}", dt.year(), dt.month(), dt.day()))
            .ok();
        let fp = hex(&certificate_fingerprint(der));
        let short_fp = &fp[..8.min(fp.len())];
        let mut parts = vec![holder.to_owned()];
        if let Some(iss) = issuer {
            parts.push(iss.to_owned());
        }
        if let Some(exp) = expiry {
            parts.push(exp);
        }
        parts.push(format!("#{short_fp}"));
        return parts.join(" · ");
    }
    let subject = SecCertificate::from_der(der)
        .map(|cert| cert.subject_summary())
        .unwrap_or_default();
    let fp = hex(&certificate_fingerprint(der));
    let short_fp = &fp[..8.min(fp.len())];
    format!("{subject} · #{short_fp}")
}

pub(super) fn load_identities() -> Result<Identities, mobile::ios::KeychainError> {
    Keychain::identities().map(|items| {
        items
            .into_iter()
            .map(|item| (identity_label(&item.identity().certificate_der), item))
            .collect()
    })
}

#[derive(Clone)]
enum Status {
    Idle,
    Authorizing,
    Exporting,
    Saved,
    Cancelled,
    Unavailable,
    TooLarge,
    Failed,
    ReviewError(String),
    NfcMessage(String),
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
    fn text(&self, es: bool, busy: bool) -> String {
        match self {
            Self::Idle if busy => tr(es, "Esperando…", "Waiting…").to_owned(),
            Self::Idle => String::new(),
            Self::Authorizing => tr(es, "Esperando la autorización del dispositivo…", "Waiting for device authorization…").to_owned(),
            Self::Exporting => tr(es, "Selecciona dónde guardar la firma.", "Choose where to save the signature.").to_owned(),
            Self::Saved => tr(es, "Firma completada.", "Signing complete.").to_owned(),
            Self::Cancelled => tr(es, "Operación cancelada.", "Operation cancelled.").to_owned(),
            Self::Unavailable => tr(es, "No se pudo acceder al archivo o destino.", "The file or destination could not be accessed.").to_owned(),
            Self::TooLarge => tr(es, "El archivo supera el tamaño permitido.", "The file exceeds the size limit.").to_owned(),
            Self::Failed => tr(es, "No se pudo completar la operación.", "The operation could not be completed.").to_owned(),
            Self::ReviewError(msg) | Self::NfcMessage(msg) => msg.clone(),
            Self::ImportFailed => tr(
                es,
                "Comprueba la contraseña y que el archivo contenga una clave RSA, P-256, P-384 o P-521 admitida.",
                "Check the password and that the file contains a supported RSA, P-256, P-384, or P-521 key.",
            ).to_owned(),
            Self::StorageFailed => tr(es, "No se pudo guardar la identidad. Comprueba que el dispositivo tenga un código activo.", "The identity could not be saved. Check that the device has a passcode.").to_owned(),
            Self::Imported => tr(es, "Identidad guardada en el llavero de Firmica.", "Identity saved in Firmica’s Keychain.").to_owned(),
            Self::Deleted => tr(es, "Identidad eliminada.", "Identity deleted.").to_owned(),
            Self::AuthorizationDenied => tr(es, "La autorización del dispositivo se canceló o no está disponible.", "Device authorization was cancelled or unavailable.").to_owned(),
        }
    }
}
