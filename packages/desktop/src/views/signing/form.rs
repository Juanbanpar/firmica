use super::{
    queue::QueuedDocument,
    selection::{
        candidate_badge, certificate_details, holder_display, validity_summary, CertificateCard,
        CertificateSource,
    },
    tr,
};
use crate::{signing::keystore::KeyStoreSelection, views::CscSessionStore, Route};
use dioxus::prelude::*;
use firmica_core::ReviewOutcome;
use firmica_providers::Authentication;
use secrecy::SecretString;
use std::path::PathBuf;
use ui::{
    algorithm_name, Alert, AlertVariant, AppIcon, BadgeVariant, Button, ButtonSize, ButtonVariant,
    Card, Collapsible, Icon, Input,
};

#[derive(Clone, Copy, PartialEq)]
pub(super) struct Inputs {
    pub(super) documents: Signal<Vec<QueuedDocument>>,
    pub(super) certificate: Signal<Option<PathBuf>>,
    pub(super) password: Signal<SecretString>,
    pub(super) context_pin: Signal<Option<SecretString>>,
    pub(super) csc_otp: Signal<Option<SecretString>>,
    pub(super) selected_csc: Signal<Option<(String, String)>>,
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
        mut csc_otp,
        mut selected_csc,
        mut password_generation,
        native_certificates,
        keystore,
        key_file,
        mut chain_file,
    } = inputs;
    let csc_store = try_use_context::<CscSessionStore>();
    let csc_credentials = csc_store
        .map(|store| store.all_credentials())
        .unwrap_or_default();
    let native_source = source.native();
    let authentication = native_certificates.read().authentication();
    let selected_pin_retries = native_certificates.read().selected_pin_retries();
    let selected_is_pcsc_dnie = native_certificates.read().selected_is_pcsc_dnie();
    let java_mode = source == CertificateSource::Java;
    let pkcs8_mode = source == CertificateSource::Pkcs8;
    let csc_mode = source == CertificateSource::RemoteCsc;
    let use_pkcs12 = source == CertificateSource::Pkcs12;
    let selected_csc_cred = selected_csc.read().as_ref().and_then(|(pid, cid)| {
        csc_credentials
            .iter()
            .find(|(p, c)| p == pid && &c.credential_id == cid)
            .map(|(_, c)| c.clone())
    });
    let sources = {
        let mut generation = password_generation;
        rsx! {
            super::selection::SourcePicker {
                source,
                busy: busy(),
                source_locked: keystore.read().is_some(),
                store: browser_store.as_ref().map(|request| request.store),
                spanish,
                on_select: on_select_source,
            }
            if let Some(source) = native_source {
                super::native::CertificatePicker {
                    picker: native_certificates,
                    busy,
                    spanish,
                    browser_store: browser_store.clone(),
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
    } else if csc_mode {
        selected_csc_cred.is_some()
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
            if csc_mode {
                if csc_credentials.is_empty() {
                    Alert { variant: AlertVariant::Info,
                        div { class: "stack",
                            p {
                                {tr(
                                    spanish,
                                    "No hay ninguna sesión remota CSC API v2 activa. Conecta tu proveedor QTSP en Ajustes para cargar tus credenciales cualificadas remotas.",
                                    "No active CSC API v2 remote session. Sign in to your QTSP provider in Settings to load your remote qualified credentials.",
                                )}
                            }
                            div { class: "actions",
                                Link { class: "dx-button", "data-style": "primary", "data-size": "sm", to: Route::CscSetup {},
                                    {tr(spanish, "Configurar firma remota (CSC v2)…", "Set up remote signing (CSC v2)…")}
                                }
                            }
                        }
                    }
                } else {
                    div { id: "sign-csc-list", class: "cert-list", role: "group",
                        aria_label: tr(spanish, "Credenciales remotas CSC API v2", "Remote CSC API v2 credentials"),
                        for (pid, cred) in csc_credentials.iter() {
                            {
                                let pid_click = pid.clone();
                                let cid_click = cred.credential_id.clone();
                                let is_sel = selected_csc
                                    .read()
                                    .as_ref()
                                    .is_some_and(|(p, c)| p == pid && c == &cred.credential_id);
                                let scal = cred.scal.as_deref().unwrap_or("2");
                                let algos = cred
                                    .algorithms
                                    .iter()
                                    .map(|a| algorithm_name(*a))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                let extra = format!(
                                    "{} · CSC v2 (SCAL{scal}){}",
                                    cred.profile_name,
                                    if algos.is_empty() { String::new() } else { format!(" · {algos}") }
                                );
                                let badge_text = if cred.requires_explicit_auth() {
                                    tr(spanish, "Remoto · PIN/OTP", "Remote · PIN/OTP")
                                } else {
                                    tr(spanish, "QES Remoto", "Remote QES")
                                };
                                let badge_variant = if cred.requires_explicit_auth() {
                                    BadgeVariant::Secondary
                                } else {
                                    BadgeVariant::Success
                                };
                                rsx! {
                                    CertificateCard {
                                        key: "csc-{pid}-{cred.credential_id}",
                                        holder: cred.subject_display.clone(),
                                        issuer: (!cred.issuer_display.is_empty()).then(|| cred.issuer_display.clone()),
                                        validity: None,
                                        extra: Some(extra),
                                        badge_text,
                                        badge_variant,
                                        selected: is_sel,
                                        selectable: !cred.algorithms.is_empty(),
                                        disabled: busy(),
                                        onclick: move |_| {
                                            if !busy() {
                                                selected_csc.set(Some((pid_click.clone(), cid_click.clone())));
                                                password.set(SecretString::default());
                                                csc_otp.set(None);
                                                *password_generation.write() += 1;
                                            }
                                        },
                                    }
                                }
                            }
                        }
                    }
                    if let Some(ref cred) = selected_csc_cred {
                        if cred.expects_pin() {
                            label { class: "field-label",
                                {tr(spanish, "PIN de firma remota (CSC)", "Remote signing PIN (CSC)")}
                                for generation in [password_generation()] {
                                    Input {
                                        key: "csc-pin-{generation}",
                                        id: "sign-csc-pin",
                                        r#type: "password",
                                        autocomplete: "off",
                                        maxlength: "128",
                                        disabled: busy(),
                                        oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                                    }
                                }
                            }
                        }
                        if cred.expects_otp() {
                            label { class: "field-label",
                                {tr(spanish, "Código de un solo uso (OTP)", "One-time password (OTP)")}
                                for generation in [password_generation()] {
                                    Input {
                                        key: "csc-otp-{generation}",
                                        id: "sign-csc-otp",
                                        r#type: "password",
                                        autocomplete: "off",
                                        maxlength: "128",
                                        disabled: busy(),
                                        oninput: move |event: FormEvent| {
                                            let v = event.value();
                                            csc_otp.set((!v.is_empty()).then(|| SecretString::from(v)));
                                        },
                                    }
                                }
                            }
                        }
                        if !cred.expects_pin() && !cred.expects_otp() {
                            Collapsible {
                                title: tr(spanish, "Autorización PIN / OTP opcional (CSC)", "Optional CSC PIN / OTP authorization").to_owned(),
                                label { class: "field-label",
                                    {tr(spanish, "PIN (opcional)", "PIN (optional)")}
                                    for generation in [password_generation()] {
                                        Input {
                                            key: "csc-opt-pin-{generation}",
                                            id: "sign-csc-opt-pin",
                                            r#type: "password",
                                            autocomplete: "off",
                                            maxlength: "128",
                                            disabled: busy(),
                                            oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                                        }
                                    }
                                }
                                label { class: "field-label",
                                    {tr(spanish, "OTP (opcional)", "OTP (optional)")}
                                    for generation in [password_generation()] {
                                        Input {
                                            key: "csc-opt-otp-{generation}",
                                            id: "sign-csc-opt-otp",
                                            r#type: "password",
                                            autocomplete: "off",
                                            maxlength: "128",
                                            disabled: busy(),
                                            oninput: move |event: FormEvent| {
                                                let v = event.value();
                                                csc_otp.set((!v.is_empty()).then(|| SecretString::from(v)));
                                            },
                                        }
                                    }
                                }
                            }
                        }
                    }
                    div { class: "actions",
                        Link { class: "dx-button", "data-style": "ghost", "data-size": "sm", to: Route::CscSetup {},
                            {tr(spanish, "Gestionar proveedores remotos (CSC v2)…", "Manage remote providers (CSC v2)…")}
                        }
                    }
                }
            }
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
                KeystoreCredentials { keystore, certificate, password, password_generation, spanish, busy, on_change_keystore, java_mode, show_entry_password: true }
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
            if native_source.is_some()
                && matches!(
                    authentication,
                    Some(Authentication::Pin | Authentication::PinAndCan)
                )
            {
                if let Some(retries) = selected_pin_retries {
                    if retries == 0 {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(
                                spanish,
                                "El PIN del DNIe o tarjeta está bloqueado (0 intentos restantes). Desbloquéalo antes de firmar.",
                                "The DNIe or smart card PIN is blocked (0 attempts remaining). Unlock it before signing.",
                            )}
                        }
                    } else if retries == 1 {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(
                                spanish,
                                "¡Atención! Solo queda 1 intento de PIN antes de bloquear la tarjeta.",
                                "Warning: Only 1 PIN attempt remaining before the card locks.",
                            )}
                        }
                    } else if retries == 2 {
                        Alert { variant: AlertVariant::Warning,
                            {tr(
                                spanish,
                                "Quedan 2 intentos de PIN en la tarjeta.",
                                "2 PIN attempts remaining on the card.",
                            )}
                        }
                    }
                }
                label { class: "field-label",
                    if selected_is_pcsc_dnie {
                        {tr(spanish, "PIN del DNIe / tarjeta", "DNIe / smart card PIN")}
                    } else {
                        {tr(spanish, "PIN de la tarjeta (déjalo vacío si usas lector con teclado)", "Card PIN (leave blank for PIN-pad reader)")}
                    }
                    for generation in [password_generation()] {
                        Input { key: "token-pin-{generation}", id: "sign-token-pin", r#type: "password", autocomplete: "off", maxlength: "4096", disabled: busy(),
                            oninput: move |event: FormEvent| password.set(SecretString::from(event.value())),
                        }
                    }
                }
                if authentication == Some(Authentication::PinAndCan) {
                    p { class: "supporting-text",
                        {tr(
                            spanish,
                            "Canal seguro NFC PACE activo con el código CAN de 6 dígitos introducido.",
                            "NFC PACE secure channel active with the entered 6-digit CAN.",
                        )}
                    }
                }
                if authentication == Some(Authentication::Pin) && !selected_is_pcsc_dnie {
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
pub(super) fn KeystoreCredentials(
    mut keystore: Signal<Option<KeyStoreSelection>>,
    certificate: Signal<Option<PathBuf>>,
    mut password: Signal<SecretString>,
    mut password_generation: Signal<u64>,
    spanish: bool,
    busy: Signal<bool>,
    on_change_keystore: EventHandler<MouseEvent>,
    java_mode: bool,
    show_entry_password: bool,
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
                            entry.filtered_out,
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
        if state.as_ref().is_none_or(|loaded| show_entry_password && loaded.needs_password()) {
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

pub(crate) fn file_dialog() -> rfd::AsyncFileDialog {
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
        span { id: "{id}-selected", class: "file-picker",
            if let Some(name) = name { "{name}" }
            else { {tr(spanish, "Seleccionar archivo…", "Choose file…")} }
        } }
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        rsx! {
            Button { id,
                variant: ButtonVariant::Outline,
                class: "file-picker", disabled: busy(),
                onclick: move |_| {
                    if busy() { return; }
                    busy.set(true);
                    let mut dialog = file_dialog();
                    if certificate { dialog = dialog.add_filter("PKCS#12", &["p12", "pfx"]); }
                    spawn(async move {
                        let chosen = dialog.pick_file().await;
                        busy.set(false);
                        if let Some(file) = chosen {
                            selected.set(Some(file.path().to_owned()));
                        }
                    });
                },
                if let Some(name) = name { "{name}" }
                else { {tr(spanish, "Seleccionar archivo…", "Choose file…")} }
            }
        }
    }
}
