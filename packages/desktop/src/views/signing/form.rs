use super::{tr, BUTTON, FIELD};
use crate::signing::{
    java::JavaSelection,
    native::{browser_allows_file, NativeSource},
};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_providers::Authentication;
use firmica_signing::{
    format::{Appearance, ContentMode, Format, PdfOptions, XmlMode},
    SignatureAlgorithm,
};
use secrecy::SecretString;
use std::path::PathBuf;

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Inputs {
    pub(super) document: Signal<Option<PathBuf>>,
    pub(super) certificate: Signal<Option<PathBuf>>,
    pub(super) password: Signal<SecretString>,
    pub(super) context_pin: Signal<Option<SecretString>>,
    pub(super) password_generation: Signal<u64>,
    pub(super) algorithm: Signal<SignatureAlgorithm>,
    pub(super) format: Signal<Format>,
    pub(super) native_certificates: Signal<super::native::Picker>,
    pub(super) java: Signal<Option<JavaSelection>>,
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
    java_mode: bool,
    pkcs8_mode: bool,
    on_change_java: EventHandler<MouseEvent>,
    on_report_store_error: EventHandler<ReviewOutcome>,
    on_prepare: EventHandler<MouseEvent>,
    on_discover: EventHandler<Option<NativeSource>>,
) -> Element {
    let Inputs {
        document,
        certificate,
        mut password,
        mut context_pin,
        mut password_generation,
        mut algorithm,
        mut format,
        native_certificates,
        java,
        key_file,
        mut chain_file,
    } = inputs;
    let native_source = native_certificates.read().source();
    let use_pkcs12 = !java_mode
        && !pkcs8_mode
        && native_source.is_none()
        && browser_store.is_none_or(|request| browser_allows_file(request.store));
    let native_algorithm = if use_pkcs12 {
        None
    } else {
        native_certificates.read().algorithm()
    };
    let sources = {
        let mut generation = password_generation;
        rsx! {
            if !java_mode && !pkcs8_mode && browser_store.is_none_or(|request| !NativeSource::for_browser(request.store).is_empty()) {
                super::native::CertificatePicker {
                    picker: native_certificates, busy, spanish, browser_store, on_report_store_error, on_discover,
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
    } else if java_mode {
        java.read().as_ref().is_some_and(JavaSelection::ready)
    } else if use_pkcs12 {
        certificate.read().is_some()
    } else {
        native_certificates.read().has_selection()
    };
    rsx! {
        div { class: "space-y-5",
            if !external {
            label { class: "block", {tr(spanish, "Documento (hasta 16 MiB)", "Document (up to 16 MiB)")}
                FileSelection { id: "sign-document", selected: document, busy, certificate: false, spanish }
            }
            }
            {sources}
            if pkcs8_mode {
                label { class: "block", {tr(spanish, "Clave PKCS#8 cifrada", "Encrypted PKCS#8 key")}
                    FileSelection { id: "sign-pkcs8-key", selected: key_file, busy, certificate: false, spanish }
                }
                label { class: "block", {tr(spanish, "Certificado X.509 correspondiente", "Matching X.509 certificate")}
                    FileSelection { id: "sign-pkcs8-leaf", selected: certificate, busy, certificate: false, spanish }
                }
                label { class: "block", {tr(spanish, "Certificados adicionales (opcional)", "Additional certificates (optional)")}
                    FileSelection { id: "sign-pkcs8-chain", selected: chain_file, busy, certificate: false, spanish }
                }
                if chain_file.read().is_some() {
                    button { class: BUTTON, r#type: "button", disabled: busy(), onclick: move |_| chain_file.set(None),
                        {tr(spanish, "Quitar certificados adicionales", "Clear additional certificates")}
                    }
                }
                label { class: "block", {tr(spanish, "Contraseña de la clave", "Key password")}
                    for generation in [password_generation()] {
                        input { key: "pkcs8-password-{generation}", id: "sign-pkcs8-password", class: FIELD, r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event| password.set(SecretString::from(event.value())),
                        }
                    }
                }
            }
            if java_mode {
                JavaCredentials { java, certificate, password, password_generation, spanish, busy, on_change_java }
            }
            if use_pkcs12 {
            label { class: "block", {tr(spanish, "Certificado PKCS#12 (hasta 8 MiB)", "PKCS#12 certificate (up to 8 MiB)")}
                FileSelection { id: "sign-certificate", selected: certificate, busy, certificate: true, spanish }
            }
            label { class: "block", {tr(spanish, "Contraseña del certificado", "Certificate password")}
                // A keyed dynamic child replaces the actual input on submission,
                // clearing the DOM value without rendering the secret as a prop.
                for generation in [password_generation()] {
                    input { key: "password-{generation}", id: "sign-password", class: FIELD, r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                        oninput: move |event| password.set(SecretString::from(event.value())),
                    }
                }
            }
            }
            if !use_pkcs12 && native_certificates.read().authentication() == Some(Authentication::Password) {
                label { class: "block", {tr(spanish, "Contraseña principal de NSS", "NSS primary password")}
                    for generation in [password_generation()] {
                        input { key: "nss-password-{generation}", id: "sign-nss-password", class: FIELD, r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event| password.set(SecretString::from(event.value())),
                        }
                    }
                }
            }
            if native_source == Some(NativeSource::Pkcs11) && certificate_ready {
                label { class: "block", {tr(spanish, "PIN del token (deja en blanco para usar el lector)", "Token PIN (leave blank to use the reader)")}
                    for generation in [password_generation()] {
                        input { key: "token-pin-{generation}", id: "sign-token-pin", class: FIELD, r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event| password.set(SecretString::from(event.value())),
                        }
                    }
                }
                label { class: "block", {tr(spanish, "PIN de firma (solo si la clave lo requiere)", "Signing PIN (only if the key requires one)")}
                    for generation in [password_generation()] {
                        input { key: "context-pin-{generation}", id: "sign-context-pin", class: FIELD, r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event| {
                                let value = event.value();
                                context_pin.set((!value.is_empty()).then(|| SecretString::from(value)));
                            },
                        }
                    }
                }
                button { class: BUTTON, r#type: "button", disabled: busy(),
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
            if !external {
            if use_pkcs12 {
            label { class: "block", {tr(spanish, "Algoritmo", "Algorithm")}
                select { id: "sign-algorithm", class: FIELD, disabled: busy(), value: if algorithm() == SignatureAlgorithm::RsaPkcs1v15Sha256 { "rsa" } else { "ec" },
                    onchange: move |event| algorithm.set(if event.value() == "ec" { SignatureAlgorithm::EcdsaP256Sha256 } else { SignatureAlgorithm::RsaPkcs1v15Sha256 }),
                    option { value: "rsa", "RSA PKCS#1 v1.5 / SHA-256" }
                    option { value: "ec", "ECDSA P-256 / SHA-256" }
                }
            }
            } else if let Some(algorithm) = native_algorithm {
                p { {tr(spanish, "Algoritmo de firma", "Signing algorithm")} " · " {super::review::algorithm_name(algorithm)} }
            }
            label { class: "block", {tr(spanish, "Formato", "Format")}
                select { id: "sign-format", class: FIELD, disabled: busy(), value: format_value(&format()),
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
                label { class: "flex items-center gap-3",
                    input { id: "sign-attached", r#type: "checkbox", checked: mode == ContentMode::Attached, disabled: busy(),
                        onchange: move |event| format.set(Format::Cades(if event.checked() {ContentMode::Attached} else {ContentMode::Detached})) }
                    {tr(spanish, "Incluir el documento en la firma", "Embed the document in the signature")}
                }
            }
            if let Format::Pades(options) = format() {
                label { class: "flex items-center gap-3",
                    input { id: "sign-visible", r#type: "checkbox", checked: options.appearance.is_some(), disabled: busy(),
                        onchange: move |event| format.set(Format::Pades(PdfOptions{appearance:event.checked().then(||Appearance{page:1,rectangle:[40.,30.,400.,70.],text:tr(spanish, "Firmado con Firmica", "Signed with Firmica").into()})})) }
                    {tr(spanish, "Firma visible", "Visible signature")}
                }
                if let Some(appearance) = options.appearance.clone() {
                    fieldset { class: "space-y-3 rounded border p-4", disabled: busy(),
                    legend { class: "px-2", {tr(spanish, "Posición de la firma", "Signature placement")} }
                    label { class: "block", {tr(spanish, "Texto (ASCII)", "Text (ASCII)")}
                        input { id: "sign-visible-text", class: FIELD, value: appearance.text, maxlength: "120",
                            oninput: move |event| { if let Format::Pades(options)=&mut *format.write() {if let Some(a)=&mut options.appearance {a.text=event.value();}} } }
                    }
                    label { class: "block", {tr(spanish, "Número de página (desde 1)", "Page number (starting at 1)")}
                        input { id: "sign-visible-page", class: FIELD, r#type: "number", min: "1", value: appearance.page,
                            oninput: move |event| { if let Format::Pades(options)=&mut *format.write() {if let Some(a)=&mut options.appearance {a.page=event.value().parse().unwrap_or(0);}} } }
                    }
                    p { class: "text-sm", {tr(spanish, "Indica las dos esquinas del rectángulo en puntos PDF (72 puntos por pulgada).", "Enter both corners of the rectangle in PDF points (72 points per inch).")} }
                    div { class: "grid gap-3 sm:grid-cols-2",
                        for (index, label) in [
                            tr(spanish, "Izquierda (X)", "Left (X)"),
                            tr(spanish, "Abajo (Y)", "Bottom (Y)"),
                            tr(spanish, "Derecha (X)", "Right (X)"),
                            tr(spanish, "Arriba (Y)", "Top (Y)"),
                        ].into_iter().enumerate() {
                            label { class: "block", "{label}"
                                input { class: FIELD, r#type: "number", step: "any",
                                    value: if appearance.rectangle[index].is_finite() { appearance.rectangle[index].to_string() } else { String::new() },
                                    oninput: move |event| { if let Format::Pades(options)=&mut *format.write() {if let Some(a)=&mut options.appearance {a.rectangle[index]=event.value().parse().unwrap_or(f32::NAN);}} } }
                            }
                        }
                    }
                    }
                }
            }
            }
            button { id: "sign-prepare", class: BUTTON, disabled: busy() || (!external && document.read().is_none()) || !certificate_ready,
                onclick: move |event| on_prepare.call(event), {tr(spanish, "Abrir y revisar", "Open and review")}
            }
        }
    }
}

#[component]
fn JavaCredentials(
    mut java: Signal<Option<JavaSelection>>,
    certificate: Signal<Option<PathBuf>>,
    mut password: Signal<SecretString>,
    mut password_generation: Signal<u64>,
    spanish: bool,
    busy: Signal<bool>,
    on_change_java: EventHandler<MouseEvent>,
) -> Element {
    let state = java.read();
    let secret_label = if state.is_some() {
        tr(spanish, "Contraseña de la entrada", "Entry password")
    } else {
        tr(spanish, "Contraseña del almacén", "Keystore password")
    };
    rsx! {
        if let Some(loaded) = state.as_ref() {
            label { class: "block", {tr(spanish, "Entrada del almacén", "Keystore entry")}
                select { class: FIELD, id: "sign-java-entry", disabled: busy(), value: loaded.selected.map(|index| index.to_string()).unwrap_or_default(),
                    onchange: move |event| {
                        if !busy() {
                            if let Some(loaded) = java.write().as_mut() {
                                loaded.selected = event.value().parse().ok()
                                    .filter(|index: &usize| loaded.entries.get(*index).is_some_and(|entry| entry.eligible));
                            }
                            password.set(SecretString::default());
                            *password_generation.write() += 1;
                        }
                    },
                    option { value: "", {tr(spanish, "Selecciona un certificado", "Select a certificate")} }
                    for (index, entry) in loaded.entries.iter().enumerate() {
                        option { value: "{index}", disabled: !entry.eligible,
                            "{entry.alias} · {super::review::hex(entry.candidate.fingerprint())}"
                            if !entry.eligible { " · " {tr(spanish, "No disponible para firmar", "Unavailable for signing")} }
                        }
                    }
                }
            }
            if loaded.entries.iter().all(|entry| !entry.eligible) {
                p { role: "status", {tr(spanish, "No hay certificados aptos en este almacén.", "This keystore has no eligible signing certificates.")} }
            }
        } else {
            label { class: "block", {tr(spanish, "Almacén Java (hasta 8 MiB)", "Java keystore (up to 8 MiB)")}
                FileSelection { id: "sign-java-file", selected: certificate, busy, certificate: false, spanish }
            }
        }
        if state.as_ref().is_none_or(JavaSelection::ready) {
            label { class: "block", "{secret_label}"
                for generation in [password_generation()] {
                    input { key: "java-password-{generation}", id: "sign-java-password", class: FIELD, r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                        oninput: move |event| password.set(SecretString::from(event.value())),
                    }
                }
            }
        }
        button { class: BUTTON, r#type: "button", disabled: busy() || certificate.read().is_none(),
            onclick: move |event| on_change_java.call(event),
            if state.is_some() {
                {tr(spanish, "Cerrar almacén", "Close keystore")}
            } else {
                {tr(spanish, "Cargar entradas", "Load entries")}
            }
        }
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
        rsx! { input { id, class: "peer sr-only", r#type: "file",
            accept: if certificate { ".p12,.pfx" } else { "" }, disabled: busy(),
            onchange: move |event| {
                if let Some(file) = event.files().into_iter().next() {
                    selected.set(Some(file.path()));
                }
            },
        }
        span { id: "{id}-selected",
            class: "mt-2 block w-full cursor-pointer break-all rounded border px-3 py-2 peer-disabled:cursor-default peer-disabled:opacity-50 peer-focus-visible:outline-2 peer-focus-visible:outline-offset-4",
            if let Some(name) = name { "{name}" }
            else { {tr(spanish, "Seleccionar archivo…", "Choose file…")} }
        } }
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        rsx! {
            button { id, class: FIELD, r#type: "button", disabled: busy(),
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
