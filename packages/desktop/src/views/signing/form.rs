use super::{
    selection::{certificate_details, CertificateSource},
    tr,
};
use crate::signing::keystore::KeyStoreSelection;
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_providers::Authentication;
use firmica_signing::format::{Appearance, ContentMode, Format, PdfOptions, XmlMode};
use secrecy::SecretString;
use std::path::PathBuf;
use ui::{algorithm_name, hex_lower, Button, ButtonVariant, Card, Input};

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Inputs {
    pub(super) document: Signal<Option<PathBuf>>,
    pub(super) certificate: Signal<Option<PathBuf>>,
    pub(super) password: Signal<SecretString>,
    pub(super) context_pin: Signal<Option<SecretString>>,
    pub(super) password_generation: Signal<u64>,
    pub(super) format: Signal<Format>,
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
    on_prepare: EventHandler<MouseEvent>,
    on_select_source: EventHandler<CertificateSource>,
) -> Element {
    let Inputs {
        document,
        certificate,
        mut password,
        mut context_pin,
        mut password_generation,
        mut format,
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
    let selected_algorithm = if use_pkcs12 || java_mode {
        keystore
            .read()
            .as_ref()
            .and_then(KeyStoreSelection::algorithm)
    } else {
        native_certificates.read().algorithm()
    };
    let sources = {
        let mut generation = password_generation;
        rsx! {
            super::selection::SourcePicker {
                source, busy: busy(), source_locked: keystore.read().is_some(),
                store: browser_store.map(|request| request.store), spanish, on_select: on_select_source,
            }
            if let Some(source) = native_source {
                super::native::CertificatePicker {
                    picker: native_certificates, busy, spanish, browser_store, on_report_store_error,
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
            if !external && source != CertificateSource::Public {
            label { class: "field-label", {tr(spanish, "Documento (hasta 16 MiB)", "Document (up to 16 MiB)")}
                FileSelection { id: "sign-document", selected: document, busy, certificate: false, spanish }
            }
            }
            {sources}
            if source == CertificateSource::Public {
                Link { to: crate::Route::PublicCertificates {},
                    {tr(spanish, "Abrir inspector de certificados", "Open certificate inspector")}
                }
            }
            if pkcs8_mode {
                label { class: "field-label", {tr(spanish, "Clave PKCS#8 cifrada", "Encrypted PKCS#8 key")}
                    FileSelection { id: "sign-pkcs8-key", selected: key_file, busy, certificate: false, spanish }
                }
                label { class: "field-label", {tr(spanish, "Certificado X.509 correspondiente", "Matching X.509 certificate")}
                    FileSelection { id: "sign-pkcs8-leaf", selected: certificate, busy, certificate: false, spanish }
                }
                label { class: "field-label", {tr(spanish, "Certificados adicionales (opcional)", "Additional certificates (optional)")}
                    FileSelection { id: "sign-pkcs8-chain", selected: chain_file, busy, certificate: false, spanish }
                }
                if chain_file.read().is_some() {
                    Button { disabled: busy(), onclick: move |_| chain_file.set(None),
                        {tr(spanish, "Quitar certificados adicionales", "Clear additional certificates")}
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
                label { class: "field-label", {tr(spanish, "Contraseña principal de NSS", "NSS primary password")}
                    for generation in [password_generation()] {
                        Input { key: "nss-password-{generation}", id: "sign-nss-password", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                        }
                    }
                }
            }
            if native_source.is_some() && authentication == Some(Authentication::Pin) {
                label { class: "field-label", {tr(spanish, "PIN del token (deja en blanco para usar el lector)", "Token PIN (leave blank to use the reader)")}
                    for generation in [password_generation()] {
                        Input { key: "token-pin-{generation}", id: "sign-token-pin", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                        }
                    }
                }
                label { class: "field-label", {tr(spanish, "PIN de firma (solo si la clave lo requiere)", "Signing PIN (only if the key requires one)")}
                    for generation in [password_generation()] {
                        Input { key: "context-pin-{generation}", id: "sign-context-pin", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event: FormEvent| {
                                let value = event.value();
                                context_pin.set((!value.is_empty()).then(|| SecretString::from(value)));
                            },
                        }
                    }
                }
                Button { disabled: busy(),
                    onclick: move |_| {
                        password.set(SecretString::default());
                        context_pin.set(None);
                        *password_generation.write() += 1;
                        let mut picker = native_certificates;
                        picker.write().clear_selection();
                    },
                    {tr(spanish, "Cancelar la selección", "Cancel selection")}
                }
            }
            if !external && source != CertificateSource::Public {
            if let Some(algorithm) = selected_algorithm {
                p { {tr(spanish, "Algoritmo de firma", "Signing algorithm")} " · " {algorithm_name(algorithm)} }
            }
            label { class: "field-label", {tr(spanish, "Formato", "Format")}
                select { id: "sign-format", class: "dx-input", disabled: busy(), value: format_value(&format()),
                    onchange: move |event| format.set(match event.value().as_str() {
                        "pades" => Format::Pades(PdfOptions::default()),
                        "enveloped" => Format::Xades(XmlMode::Enveloped),
                        "enveloping" => Format::Xades(XmlMode::Enveloping),
                        "detached" => Format::Xades(XmlMode::Detached),
                        _ => Format::Cades(ContentMode::Detached),
                    }),
                    option { value: "cades", "CAdES" }
                    option { value: "pades", "PAdES" }
                    option { value: "enveloped", "XAdES (enveloped)" }
                    option { value: "enveloping", "XAdES (enveloping)" }
                    option { value: "detached", "XAdES (internally detached)" }
                }
            }
            if let Format::Cades(mode) = format() {
                label { class: "check-label",
                    input { id: "sign-attached", r#type: "checkbox", checked: mode == ContentMode::Attached, disabled: busy(),
                        onchange: move |event| format.set(Format::Cades(if event.checked() {ContentMode::Attached} else {ContentMode::Detached})) }
                    {tr(spanish, "Incluir el documento en la firma", "Embed the document in the signature")}
                }
            }
            if let Format::Pades(options) = format() {
                label { class: "check-label",
                    input { id: "sign-visible", r#type: "checkbox", checked: options.appearance.is_some(), disabled: busy(),
                        onchange: move |event| format.set(Format::Pades(PdfOptions{appearance:event.checked().then(||Appearance{page:1,rectangle:[40.,30.,400.,70.],text:tr(spanish, "Firmado con Firmica", "Signed with Firmica").into()})})) }
                    {tr(spanish, "Firma visible", "Visible signature")}
                }
                if let Some(appearance) = options.appearance.clone() {
                    fieldset { class: "field-group", disabled: busy(),
                    legend { {tr(spanish, "Posición de la firma", "Signature placement")} }
                    label { class: "field-label", {tr(spanish, "Texto (ASCII)", "Text (ASCII)")}
                        Input { id: "sign-visible-text", value: appearance.text, maxlength: "120",
                            oninput: move |event: FormEvent| { if let Format::Pades(options)=&mut *format.write() {if let Some(a)=&mut options.appearance {a.text=event.value();}} } }
                    }
                    label { class: "field-label", {tr(spanish, "Número de página (desde 1)", "Page number (starting at 1)")}
                        Input { id: "sign-visible-page", r#type: "number", min: "1", value: appearance.page,
                            oninput: move |event: FormEvent| { if let Format::Pades(options)=&mut *format.write() {if let Some(a)=&mut options.appearance {a.page=event.value().parse().unwrap_or(0);}} } }
                    }
                    p { class: "supporting-text", {tr(spanish, "Indica las dos esquinas del rectángulo en puntos PDF (72 puntos por pulgada).", "Enter both corners of the rectangle in PDF points (72 points per inch).")} }
                    div { class: "field-grid",
                        for (index, label) in [
                            tr(spanish, "Izquierda (X)", "Left (X)"),
                            tr(spanish, "Abajo (Y)", "Bottom (Y)"),
                            tr(spanish, "Derecha (X)", "Right (X)"),
                            tr(spanish, "Arriba (Y)", "Top (Y)"),
                        ].into_iter().enumerate() {
                            label { class: "field-label", "{label}"
                                Input { r#type: "number", step: "any",
                                    value: if appearance.rectangle[index].is_finite() { appearance.rectangle[index].to_string() } else { String::new() },
                                    oninput: move |event: FormEvent| { if let Format::Pades(options)=&mut *format.write() {if let Some(a)=&mut options.appearance {a.rectangle[index]=event.value().parse().unwrap_or(f32::NAN);}} } }
                            }
                        }
                    }
                    }
                }
            }
            }
            if source != CertificateSource::Public {
            Button { variant: ButtonVariant::Primary, id: "sign-prepare", disabled: busy() || (!external && document.read().is_none()) || !certificate_ready,
                onclick: move |event| on_prepare.call(event), {tr(spanish, "Abrir y revisar", "Open and review")}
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
        tr(
            spanish,
            "Almacén Java (hasta 8 MiB)",
            "Java keystore (up to 8 MiB)",
        )
    } else {
        tr(
            spanish,
            "PKCS#12 / PFX (hasta 8 MiB)",
            "PKCS#12 / PFX (up to 8 MiB)",
        )
    };
    let secret_label = if state.is_some() {
        tr(spanish, "Contraseña de la entrada", "Entry password")
    } else {
        tr(spanish, "Contraseña del almacén", "Keystore password")
    };
    rsx! {
        if let Some(loaded) = state.as_ref() {
            label { class: "field-label", {tr(spanish, "Entrada del almacén", "Keystore entry")}
                select { class: "dx-input", id: "sign-keystore-entry", disabled: busy(), value: loaded.selected.map(|index| index.to_string()).unwrap_or_default(),
                    onchange: move |event| {
                        if !busy() {
                            if let Some(loaded) = keystore.write().as_mut() {
                                loaded.selected = event.value().parse().ok()
                                    .filter(|index: &usize| loaded.entries.get(*index).is_some());
                            }
                            password.set(SecretString::default());
                            *password_generation.write() += 1;
                        }
                    },
                    option { value: "", {tr(spanish, "Selecciona un certificado", "Select a certificate")} }
                    for (index, entry) in loaded.entries.iter().enumerate() {
                        option { key: "{index}", value: "{index}",
                            "{entry.alias} · {hex_lower(entry.candidate.fingerprint())}"
                            if !entry.eligible { " · " {tr(spanish, "No disponible para firmar", "Unavailable for signing")} }
                        }
                    }
                }
            }
            if let Some(entry) = loaded.selected.and_then(|index| loaded.entries.get(index)) {
                {certificate_details(&entry.candidate, entry.assessment.as_ref(), file_source(java_mode, spanish), Some(&entry.alias), spanish)}
            }
            if loaded.entries.iter().all(|entry| !entry.eligible) {
                p { role: "status", {tr(spanish, "No hay certificados aptos en este almacén.", "This keystore has no eligible signing certificates.")} }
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
        Button { disabled: busy() || certificate.read().is_none(),
            onclick: move |event| on_change_keystore.call(event),
            if state.is_some() {
                {tr(spanish, "Cerrar almacén", "Close keystore")}
            } else {
                {tr(spanish, "Cargar entradas", "Load entries")}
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

fn format_value(format: &Format) -> &'static str {
    match format {
        Format::Cades(_) => "cades",
        Format::Pades(_) => "pades",
        Format::Xades(XmlMode::Enveloped) => "enveloped",
        Format::Xades(XmlMode::Enveloping) => "enveloping",
        Format::Xades(XmlMode::Detached) => "detached",
    }
}

pub(in crate::views) fn file_dialog() -> rfd::AsyncFileDialog {
    let dialog = rfd::AsyncFileDialog::new();
    #[cfg(any(windows, target_os = "macos"))]
    let dialog = dialog.set_parent(dioxus::desktop::window().window.as_ref());
    dialog
}

#[component]
fn FileSelection(
    id: &'static str,
    mut selected: Signal<Option<PathBuf>>,
    mut busy: Signal<bool>,
    certificate: bool,
    spanish: bool,
) -> Element {
    let name = selected
        .read()
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned());
    // Linux's WebView picker retains its portal/zenity fallback. Other desktops use
    // the same rfd dependency as saving, with a native parented item dialog.
    #[cfg(target_os = "linux")]
    {
        rsx! { input { id, class: "file-input", r#type: "file",
            accept: if certificate { ".p12,.pfx" } else { "" }, disabled: busy(),
            onchange: move |event| {
                if let Some(file) = event.files().into_iter().next() {
                    selected.set(Some(file.path()));
                }
            },
        }
        span { id: "{id}-selected",
            class: "file-picker",
            if let Some(name) = name { "{name}" }
            else { {tr(spanish, "Seleccionar archivo…", "Choose file…")} }
        } }
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        rsx! {
            Button { id, class: "file-picker", disabled: busy(),
                onclick: move |_| {
                    if busy() { return; }
                    busy.set(true);
                    let mut dialog = file_dialog();
                    if certificate { dialog = dialog.add_filter("PKCS#12", &["p12", "pfx"]); }
                    spawn(async move {
                        if let Some(file) = dialog.pick_file().await {
                            selected.set(Some(file.path().to_owned()));
                        }
                        busy.set(false);
                    });
                },
                if let Some(name) = name { "{name}" }
                else { {tr(spanish, "Seleccionar archivo…", "Choose file…")} }
            }
        }
    }
}
