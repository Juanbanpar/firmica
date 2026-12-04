use super::{
    queue::QueuedDocument,
    selection::{
        candidate_badge, certificate_details, holder_display, validity_summary, CertificateCard,
        CertificateSource,
    },
    tr,
};
use crate::signing::keystore::KeyStoreSelection;
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_providers::Authentication;
use secrecy::SecretString;
use std::path::PathBuf;
use ui::{
    Alert, AlertVariant, AppIcon, Button, ButtonSize, ButtonVariant, Card, Collapsible, Icon, Input,
};

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Inputs {
    pub(super) documents: Signal<Vec<QueuedDocument>>,
    pub(super) certificate: Signal<Option<PathBuf>>,
    pub(super) password: Signal<SecretString>,
    pub(super) context_pin: Signal<Option<SecretString>>,
    pub(super) password_generation: Signal<u64>,
    pub(super) native_certificates: Signal<super::native::Picker>,
    pub(super) keystore: Signal<Option<KeyStoreSelection>>,
    pub(super) key_file: Signal<Option<PathBuf>>,
    pub(super) chain_file: Signal<Option<PathBuf>>,
}

#[component]
pub(super) fn SigningForm(
    inputs: Inputs,
    spanish: bool,
    external: bool,
    busy: Signal<bool>,
    browser_store: Option<super::native::BrowserStore>,
    source: CertificateSource,
    on_change_keystore: EventHandler<MouseEvent>,
    on_report_store_error: EventHandler<ReviewOutcome>,
    on_continue: EventHandler<MouseEvent>,
    on_select_source: EventHandler<CertificateSource>,
) -> Element {
    let Inputs {
        documents,
        certificate,
        mut password,
        mut context_pin,
        password_generation,
        native_certificates,
        keystore,
        key_file,
        mut chain_file,
    } = inputs;
    let native_source = source.native();
    let authentication = native_certificates.read().authentication();
    let java_mode = source == CertificateSource::Java;
    let pkcs8_mode = source == CertificateSource::Pkcs8;
    let use_pkcs12 = source == CertificateSource::Pkcs12;
    let sources = {
        let mut generation = password_generation;
        rsx! {
            super::selection::SourcePicker {
                source,
                busy: busy(),
                source_locked: keystore.read().is_some(),
                store: browser_store.map(|request| request.store),
                spanish,
                on_select: on_select_source,
            }
            if let Some(source) = native_source {
                super::native::CertificatePicker {
                    picker: native_certificates,
                    busy,
                    spanish,
                    browser_store,
                    on_report_store_error,
                    on_refresh: move |_| on_select_source.call(CertificateSource::Native(source)),
                    on_selection_change: move |_| {
                        password.set(SecretString::default());
                        context_pin.set(None);
                        *generation.write() += 1;
                    }
                }
            }
        }
    };
    let certificate_ready = if pkcs8_mode {
        key_file.read().is_some() && certificate.read().is_some()
    } else if java_mode || use_pkcs12 {
        keystore
            .read()
            .as_ref()
            .is_some_and(KeyStoreSelection::ready)
    } else {
        native_certificates.read().has_selection()
    };
    rsx! {
        Card {
            h2 { {tr(spanish, "Elige tu certificado", "Choose your certificate")} }
            {sources}
            if pkcs8_mode {
                label { class: "field-label", {tr(spanish, "Clave privada (PKCS#8 cifrado)", "Private key (encrypted PKCS#8)")}
                    FileSelection { id: "sign-pkcs8-key", selected: key_file, busy, certificate: false, spanish }
                }
                label { class: "field-label", {tr(spanish, "Certificado (X.509)", "Certificate (X.509)")}
                    FileSelection { id: "sign-pkcs8-leaf", selected: certificate, busy, certificate: false, spanish }
                }
                label { class: "field-label", {tr(spanish, "Cadena adicional (opcional)", "Additional chain (optional)")}
                    FileSelection { id: "sign-pkcs8-chain", selected: chain_file, busy, certificate: false, spanish }
                }
                if chain_file.read().is_some() {
                    Button { variant: ButtonVariant::Ghost, size: ButtonSize::Small, disabled: busy(), onclick: move |_| chain_file.set(None),
                        {tr(spanish, "Quitar cadena adicional", "Clear additional chain")}
                    }
                }
                label { class: "field-label", {tr(spanish, "Contraseña de la clave", "Key password")}
                    for generation in [password_generation()] {
                        Input { key: "pkcs8-password-{generation}", id: "sign-pkcs8-password", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                        }
                    }
                }
            }
            if java_mode || use_pkcs12 {
                KeystoreCredentials { keystore, certificate, password, password_generation, spanish, busy, on_change_keystore, java_mode }
            }
            if native_source.is_some() && authentication == Some(Authentication::Password) {
                label { class: "field-label", {tr(spanish, "Contraseña maestra del almacén", "Store primary password")}
                    for generation in [password_generation()] {
                        Input { key: "nss-password-{generation}", id: "sign-nss-password", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                        }
                    }
                }
            }
            if native_source.is_some() && authentication == Some(Authentication::Pin) {
                label { class: "field-label", {tr(spanish, "PIN de la tarjeta (déjalo vacío si usas lector con teclado)", "Card PIN (leave blank for PIN-pad reader)")}
                    for generation in [password_generation()] {
                        Input { key: "token-pin-{generation}", id: "sign-token-pin", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                        }
                    }
                }
                Collapsible { title: tr(spanish, "PIN de firma adicional (opcional)", "Separate signing PIN (optional)").to_owned(),
                    label { class: "field-label", {tr(spanish, "PIN de firma", "Signing PIN")}
                        for generation in [password_generation()] {
                            Input { key: "context-pin-{generation}", id: "sign-context-pin", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                                oninput: move |event: FormEvent| {
                                    let value = event.value();
                                    context_pin.set((!value.is_empty()).then(|| SecretString::from(value)));
                                },
                            }
                        }
                    }
                }
            }
            div { class: "actions",
                Button {
                    variant: ButtonVariant::Primary,
                    id: if external { "sign-prepare" } else { "sign-next-signature" },
                    disabled: busy() || (!external && documents.read().is_empty()) || !certificate_ready,
                    onclick: move |event| on_continue.call(event),
                    if external {
                        {tr(spanish, "Revisar solicitud", "Review request")}
                    } else {
                        {tr(spanish, "Continuar", "Continue")}
                    }
                    AppIcon { icon: Icon::Next }
                }
            }
        }
    }
}

#[component]
fn KeystoreCredentials(
    mut keystore: Signal<Option<KeyStoreSelection>>,
    certificate: Signal<Option<PathBuf>>,
    mut password: Signal<SecretString>,
    mut password_generation: Signal<u64>,
    spanish: bool,
    busy: Signal<bool>,
    on_change_keystore: EventHandler<MouseEvent>,
    java_mode: bool,
) -> Element {
    let state = keystore.read();
    let file_label = if java_mode {
        tr(spanish, "Archivo de almacén Java", "Java keystore file")
    } else {
        tr(
            spanish,
            "Archivo de certificado (.p12 / .pfx)",
            "Certificate file (.p12 / .pfx)",
        )
    };
    let secret_label = if state.is_some() {
        tr(spanish, "Contraseña del certificado", "Entry password")
    } else {
        tr(spanish, "Contraseña del archivo", "File password")
    };
    rsx! {
        if let Some(loaded) = state.as_ref() {
            div { id: "sign-keystore-entry", class: "cert-list", role: "group",
                aria_label: tr(spanish, "Certificados en el archivo", "Certificates in file"),
                for (index, entry) in loaded.entries.iter().enumerate() {
                    {
                        let holder = holder_display(entry.assessment.as_ref(), &entry.alias);
                        let issuer = entry
                            .assessment
                            .as_ref()
                            .and_then(|a| a.issuer_name().map(ToOwned::to_owned));
                        let validity = validity_summary(entry.assessment.as_ref(), spanish);
                        let (badge_text, badge_variant) = candidate_badge(
                            &entry.candidate,
                            entry.assessment.as_ref(),
                            entry.eligible,
                            false,
                            spanish,
                        );
                        rsx! {
                            CertificateCard {
                                key: "ks-{index}",
                                holder,
                                issuer,
                                validity,
                                extra: (!entry.alias.is_empty()).then(|| entry.alias.clone()),
                                badge_text,
                                badge_variant,
                                selected: loaded.selected == Some(index),
                                selectable: entry.eligible,
                                disabled: busy(),
                                onclick: move |_| {
                                    if !busy() {
                                        if let Some(loaded) = keystore.write().as_mut() {
                                            loaded.selected = Some(index);
                                        }
                                        password.set(SecretString::default());
                                        *password_generation.write() += 1;
                                    }
                                },
                            }
                        }
                    }
                }
            }
            if let Some(entry) = loaded.selected.and_then(|index| loaded.entries.get(index)) {
                {certificate_details(&entry.candidate, entry.assessment.as_ref(), file_source(java_mode, spanish), Some(&entry.alias), spanish)}
            }
            if loaded.entries.iter().all(|entry| !entry.eligible) {
                Alert { variant: AlertVariant::Warning,
                    {tr(spanish, "No hay certificados aptos para firmar en este archivo.", "This file has no eligible signing certificates.")}
                }
            }
        } else {
            label { class: "field-label", "{file_label}"
                FileSelection { id: "sign-certificate", selected: certificate, busy, certificate: !java_mode, spanish }
            }
        }
        if state.as_ref().is_none_or(KeyStoreSelection::needs_password) {
            label { class: "field-label", "{secret_label}"
                for generation in [password_generation()] {
                    Input { key: "keystore-password-{generation}", id: "sign-password", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                        oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                    }
                }
            }
        }
        div { class: "actions",
            Button {
                variant: if state.is_some() { ButtonVariant::Ghost } else { ButtonVariant::Secondary },
                size: ButtonSize::Small,
                disabled: busy() || certificate.read().is_none(),
                onclick: move |event| on_change_keystore.call(event),
                if state.is_some() {
                    {tr(spanish, "Cambiar archivo", "Change file")}
                } else {
                    {tr(spanish, "Abrir archivo", "Open file")}
                }
            }
        }
    }
}

fn file_source(java_mode: bool, spanish: bool) -> &'static str {
    if java_mode {
        tr(spanish, "Almacén Java", "Java keystore")
    } else {
        "PKCS#12 / PFX"
    }
}

pub(in crate::views) fn file_dialog() -> rfd::AsyncFileDialog {
    let dialog = rfd::AsyncFileDialog::new();
    #[cfg(any(windows, target_os = "macos"))]
    let dialog = dialog.set_parent(dioxus::desktop::window().window.as_ref());
    dialog
}

#[component]
pub(super) fn DocumentPickerButton(
    id: &'static str,
    mut busy: Signal<bool>,
    has_documents: bool,
    spanish: bool,
    on_select: EventHandler<Vec<PathBuf>>,
) -> Element {
    let mut generation = use_signal(|| 0_u64);
    let label = if has_documents {
        tr(spanish, "Añadir más archivos…", "Add more files…")
    } else {
        tr(spanish, "Seleccionar documentos…", "Choose documents…")
    };
    #[cfg(target_os = "linux")]
    {
        rsx! {
            for gen in [generation()] {
                input {
                    key: "{id}-{gen}",
                    id,
                    class: "file-input",
                    r#type: "file",
                    multiple: true,
                    disabled: busy(),
                    onchange: move |event| {
                        let paths: Vec<PathBuf> = event
                            .files()
                            .into_iter()
                            .map(|file| file.path())
                            .collect();
                        *generation.write() += 1;
                        if !paths.is_empty() {
                            on_select.call(paths);
                        }
                    },
                }
            }
            span {
                id: "{id}-selected",
                class: if has_documents { "file-picker" } else { "file-picker file-picker-primary" },
                "{label}"
            }
        }
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        let _ = &mut generation;
        rsx! {
            Button {
                id,
                variant: if has_documents { ButtonVariant::Outline } else { ButtonVariant::Primary },
                class: if has_documents { "file-picker" } else { "file-picker file-picker-primary" },
                disabled: busy(),
                onclick: move |_| {
                    if busy() {
                        return;
                    }
                    busy.set(true);
                    let dialog = file_dialog();
                    spawn(async move {
                        let chosen = dialog.pick_files().await;
                        busy.set(false);
                        if let Some(files) = chosen {
                            let paths: Vec<PathBuf> =
                                files.into_iter().map(|file| file.path().to_owned()).collect();
                            if !paths.is_empty() {
                                on_select.call(paths);
                            }
                        }
                    });
                },
                "{label}"
            }
        }
    }
}

#[component]
pub(super) fn FileSelection(
    id: &'static str,
    mut selected: Signal<Option<PathBuf>>,
    mut busy: Signal<bool>,
    certificate: bool,
    spanish: bool,
    on_select: Option<EventHandler<PathBuf>>,
) -> Element {
    let name = selected
        .read()
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    #[cfg(target_os = "linux")]
    {
        rsx! { input { id, class: "file-input", r#type: "file",
            accept: if certificate { ".p12,.pfx" } else { "" }, disabled: busy(),
            onchange: move |event| {
                if let Some(file) = event.files().into_iter().next() {
                    let path = file.path();
                    selected.set(Some(path.clone()));
                    if let Some(handler) = on_select {
                        handler.call(path);
                    }
                }
            },
        }
        span { id: "{id}-selected",
            class: if id == "sign-document" { "file-picker file-picker-primary" } else { "file-picker" },
            if let Some(name) = name { "{name}" }
            else if id == "sign-document" { {tr(spanish, "Seleccionar documento…", "Choose document…")} }
            else { {tr(spanish, "Seleccionar archivo…", "Choose file…")} }
        } }
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        rsx! {
            Button { id,
                variant: if id == "sign-document" { ButtonVariant::Primary } else { ButtonVariant::Outline },
                class: if id == "sign-document" { "file-picker file-picker-primary" } else { "file-picker" }, disabled: busy(),
                onclick: move |_| {
                    if busy() { return; }
                    busy.set(true);
                    let mut dialog = file_dialog();
                    if certificate { dialog = dialog.add_filter("PKCS#12", &["p12", "pfx"]); }
                    spawn(async move {
                        let chosen = dialog.pick_file().await;
                        busy.set(false);
                        if let Some(file) = chosen {
                            let path = file.path().to_owned();
                            selected.set(Some(path.clone()));
                            if let Some(handler) = on_select {
                                handler.call(path);
                            }
                        }
                    });
                },
                if let Some(name) = name { "{name}" }
                else if id == "sign-document" { {tr(spanish, "Seleccionar documento…", "Choose document…")} }
                else { {tr(spanish, "Seleccionar archivo…", "Choose file…")} }
            }
        }
    }
}
