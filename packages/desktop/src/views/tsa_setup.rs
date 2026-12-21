use crate::{
    signing::{self, Error as SigningError},
    tsa_config::{self, TsaConfig, TsaConfigError},
    views::file_dialog,
    Route,
};
use dioxus::prelude::*;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    sync::Arc,
};
use ui::{
    format_bytes, hex_lower, tr, use_verification_input, Alert, AlertVariant, AppIcon, Button,
    ButtonVariant, Card, CheckField, Icon, Input, PageHeading, SelectedDocument,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Notice {
    Saved,
    Cleared,
    InvalidUrl,
    StorageFailed,
}

enum StampNotice {
    Stamped {
        path: PathBuf,
        document: SelectedDocument,
    },
    DestinationExists,
    InvalidPdf,
    TsaFailed,
    ReadFailed,
    SaveFailed,
}

fn sha256_hex(bytes: &[u8]) -> String {
    openssl::sha::sha256(bytes).as_slice().pipe_hex()
}

trait HexPipe {
    fn pipe_hex(&self) -> String;
}

impl HexPipe for [u8] {
    fn pipe_hex(&self) -> String {
        hex_lower(self)
    }
}

#[component]
pub fn TsaSetup() -> Element {
    let es = ui::use_spanish();
    let navigator = use_navigator();
    let mut verification_input = use_verification_input();
    let (initial, tsa_digest_label, active_proxy_display) = use_hook(|| {
        if let Ok(cfg) = crate::signing_config::load() {
            let digest_label = match cfg.crypto_agility_policy().tsa_digest {
                firmica_signing::DigestAlgorithm::Sha1 => "SHA-1",
                firmica_signing::DigestAlgorithm::Sha224 => "SHA-224",
                firmica_signing::DigestAlgorithm::Sha256 => "SHA-256",
                firmica_signing::DigestAlgorithm::Sha384 => "SHA-384",
                firmica_signing::DigestAlgorithm::Sha512 => "SHA-512",
                firmica_signing::DigestAlgorithm::Sha3_224 => "SHA3-224",
                firmica_signing::DigestAlgorithm::Sha3_256 => "SHA3-256",
                firmica_signing::DigestAlgorithm::Sha3_384 => "SHA3-384",
                firmica_signing::DigestAlgorithm::Sha3_512 => "SHA3-512",
                firmica_signing::DigestAlgorithm::Shake256 => "SHAKE256",
                firmica_signing::DigestAlgorithm::Ripemd160 => "RIPEMD-160",
            };
            let proxy = cfg.active_proxy().map(|p| p.redacted_url());
            (
                TsaConfig {
                    enabled: cfg.tsa.enabled,
                    url: (!cfg.tsa.url.trim().is_empty()).then_some(cfg.tsa.url),
                },
                digest_label,
                proxy,
            )
        } else {
            (tsa_config::load().unwrap_or_default(), "SHA-256", None)
        }
    });
    let mut enabled = use_signal(|| initial.enabled);
    let mut url = use_signal(|| initial.url.clone().unwrap_or_default());
    let mut saved_config = use_signal(move || initial);
    let mut notice = use_signal(|| None::<Notice>);

    // Standalone PDF Document Timestamp state (ETSI.RFC3161).
    let mut stamp_pdf = use_signal(|| None::<(String, Vec<u8>, String)>);
    let mut stamp_ack = use_signal(|| false);
    let mut stamp_busy = use_signal(|| false);
    let mut stamp_notice = use_signal(|| None::<StampNotice>);
    let stamp_cancel = use_hook(|| Arc::new(AtomicBool::new(false)));
    let cancel_on_drop = stamp_cancel.clone();
    use_drop(move || {
        cancel_on_drop.store(true, Ordering::Release);
    });

    let url_trimmed = url.read().trim().to_owned();
    let url_valid =
        url_trimmed.is_empty() || firmica_transport::tsa::validate_tsa_url(&url_trimmed).is_ok();
    let has_valid_tsa_url =
        !url_trimmed.is_empty() && firmica_transport::tsa::validate_tsa_url(&url_trimmed).is_ok();
    let can_save = if enabled() {
        has_valid_tsa_url
    } else {
        url_valid
    };

    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            Link { class: "back-link", to: Route::Settings {},
                AppIcon { icon: Icon::Back }
                {tr(es, "Ajustes", "Settings")}
            }
            PageHeading {
                title: tr(es, "Sellado de tiempo (TSA)", "Timestamping (TSA)").to_owned(),
                subtitle: tr(
                    es,
                    "Configura un servidor RFC 3161 opcional para generar firmas CAdES-T, PAdES-T o XAdES-T al firmar localmente, o sella un PDF con ETSI.RFC3161.",
                    "Configure an optional RFC 3161 server to produce CAdES-T, PAdES-T, or XAdES-T signatures when signing locally, or apply a standalone ETSI.RFC3161 PDF document timestamp.",
                ).to_owned(),
            }
            Card {
                if let Some(active_url) = saved_config.read().active_url() {
                    Alert { variant: AlertVariant::Success,
                        {tr(es, "Sellado de tiempo activado por defecto:", "Timestamping enabled by default:")}
                        " "
                        span { class: "technical-value", "{active_url}" }
                    }
                } else {
                    Alert { variant: AlertVariant::Info,
                        {tr(
                            es,
                            "Desactivado por defecto. Firmica nunca contacta con servidores externos sin tu confirmación en la pantalla de revisión.",
                            "Disabled by default. Firmica never contacts external servers without your confirmation on the review screen.",
                        )}
                    }
                }
                CheckField {
                    id: "tsa-setup-enabled".to_owned(),
                    checked: enabled(),
                    on_change: move |checked: bool| {
                        notice.set(None);
                        enabled.set(checked);
                    },
                    {tr(
                        es,
                        "Solicitar sello de tiempo RFC 3161 al firmar localmente",
                        "Request an RFC 3161 timestamp when signing locally",
                    )}
                }
                label { class: "field-label",
                    {tr(es, "URL del servidor TSA (HTTPS)", "TSA server URL (HTTPS)")}
                    Input {
                        id: "tsa-setup-url".to_owned(),
                        r#type: "url".to_owned(),
                        value: url(),
                        placeholder: "https://tsa.example.org/tsr".to_owned(),
                        oninput: move |event: FormEvent| {
                            notice.set(None);
                            stamp_ack.set(false);
                            url.set(event.value());
                        },
                    }
                }
                p { class: "supporting-text",
                    if es {
                        "Solo se admiten direcciones públicas https:// sin credenciales incrustadas. Al firmar únicamente se envía el resumen {tsa_digest_label} de la firma, nunca el documento, y la respuesta se verifica criptográficamente (firma, resumen y nonce) antes de incrustarla."
                    } else {
                        "Only public https:// endpoints without embedded credentials are accepted. Only the {tsa_digest_label} digest of the signature value is sent (never the document), and the response is cryptographically verified (signature, digest, and nonce) before embedding."
                    }
                }
                if !url_valid {
                    Alert { variant: AlertVariant::Warning,
                        {tr(
                            es,
                            "Introduce una URL pública con esquema https:// válida (sin direcciones locales ni privadas).",
                            "Enter a valid public https:// URL (local and private addresses are rejected).",
                        )}
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Primary,
                        id: "tsa-setup-save",
                        disabled: !can_save,
                        onclick: move |_| {
                            let current_url = url.peek().trim().to_owned();
                            let raw = (!current_url.is_empty()).then_some(current_url.as_str());
                            match tsa_config::save(enabled(), raw) {
                                Ok(saved) => {
                                    if let Ok(mut cfg) = crate::signing_config::load() {
                                        cfg.tsa.enabled = saved.enabled;
                                        cfg.tsa.url = saved.url.clone().unwrap_or_default();
                                        let _ = crate::signing_config::save(&cfg);
                                    }
                                    saved_config.set(saved);
                                    notice.set(Some(Notice::Saved));
                                }
                                Err(TsaConfigError::InvalidUrl) => {
                                    notice.set(Some(Notice::InvalidUrl));
                                }
                                Err(TsaConfigError::Storage(_)) => {
                                    notice.set(Some(Notice::StorageFailed));
                                }
                            }
                        },
                        {tr(es, "Guardar", "Save")}
                    }
                    if saved_config.read().url.is_some() || saved_config.read().enabled {
                        Button {
                            variant: ButtonVariant::Ghost,
                            id: "tsa-setup-clear",
                            onclick: move |_| match tsa_config::clear() {
                                Ok(()) => {
                                    if let Ok(mut cfg) = crate::signing_config::load() {
                                        cfg.tsa.enabled = false;
                                        cfg.tsa.url.clear();
                                        let _ = crate::signing_config::save(&cfg);
                                    }
                                    enabled.set(false);
                                    url.set(String::new());
                                    saved_config.set(TsaConfig::default());
                                    notice.set(Some(Notice::Cleared));
                                }
                                Err(_) => notice.set(Some(Notice::StorageFailed)),
                            },
                            {tr(es, "Borrar configuración", "Clear settings")}
                        }
                    }
                }
                match notice() {
                    Some(Notice::Saved) => rsx! {
                        Alert { variant: AlertVariant::Success,
                            {tr(es, "Configuración de sellado de tiempo guardada.", "Timestamping settings saved.")}
                        }
                    },
                    Some(Notice::Cleared) => rsx! {
                        Alert { variant: AlertVariant::Info,
                            {tr(es, "Configuración de sellado de tiempo eliminada.", "Timestamping settings cleared.")}
                        }
                    },
                    Some(Notice::InvalidUrl) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "La URL TSA no es válida o no utiliza https:// público.", "The TSA URL is invalid or not a public https:// endpoint.")}
                        }
                    },
                    Some(Notice::StorageFailed) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "No se pudo guardar la configuración en el directorio privado.", "Could not save settings to the private configuration directory.")}
                        }
                    },
                    None => rsx! {},
                }
            }

            Card {
                h2 { {tr(es, "Sellar un PDF (ETSI.RFC3161)", "Timestamp a PDF (ETSI.RFC3161)")} }
                p { class: "supporting-text",
                    if es {
                        "Añade un sello de tiempo de documento RFC 3161 (/Type /DocTimeStamp) a un PDF firmado o sin firmar, sin necesidad de certificado personal. Únicamente se envía el resumen {tsa_digest_label} al servidor TSA HTTPS indicado arriba."
                    } else {
                        "Append an RFC 3161 document timestamp (/Type /DocTimeStamp) to a signed or unsigned PDF without requiring a personal certificate. Only the {tsa_digest_label} hash is sent to the HTTPS TSA server above."
                    }
                }
                div { class: "actions",
                    Button {
                        variant: ButtonVariant::Outline,
                        id: "tsa-pdf-pick",
                        disabled: stamp_busy(),
                        onclick: move |_| {
                            if stamp_busy() { return; }
                            stamp_notice.set(None);
                            stamp_ack.set(false);
                            spawn(async move {
                                let picked = file_dialog()
                                    .set_title(tr(es, "Elegir PDF para sellar", "Choose PDF to timestamp"))
                                    .add_filter("PDF", &["pdf"])
                                    .pick_file()
                                    .await;
                                let Some(file) = picked else { return; };
                                let path = file.path().to_owned();
                                stamp_busy.set(true);
                                let loaded = tokio::task::spawn_blocking(move || {
                                    signing::read_document(&path)
                                        .map(|(name, bytes)| {
                                            let digest = sha256_hex(&bytes);
                                            (name, bytes, digest)
                                        })
                                })
                                .await;
                                match loaded {
                                    Ok(Ok(doc)) => stamp_pdf.set(Some(doc)),
                                    _ => stamp_notice.set(Some(StampNotice::ReadFailed)),
                                }
                                stamp_busy.set(false);
                            });
                        },
                        {tr(es, "Elegir PDF…", "Choose PDF…")}
                    }
                }
                if let Some((name, bytes, digest)) = stamp_pdf.read().as_ref() {
                    dl { class: "details",
                        dt { {tr(es, "Documento", "Document")} }
                        dd { "{name} · {format_bytes(bytes.len())}" }
                        dt { "SHA-256" }
                        dd { class: "technical-value", "{digest}" }
                        if has_valid_tsa_url {
                            dt { {tr(es, "Servidor TSA", "TSA server")} }
                            dd { class: "technical-value wrap-value", "{url_trimmed} ({tsa_digest_label})" }
                            if let Some(proxy) = &active_proxy_display {
                                dt { {tr(es, "Proxy HTTP(S)", "HTTP(S) proxy")} }
                                dd { class: "technical-value wrap-value", "{proxy}" }
                            }
                        }
                    }
                    if !has_valid_tsa_url {
                        Alert { variant: AlertVariant::Warning,
                            {tr(
                                es,
                                "Introduce arriba una URL TSA HTTPS pública válida para sellar este PDF.",
                                "Enter a valid public HTTPS TSA URL above to timestamp this PDF.",
                            )}
                        }
                    } else {
                        CheckField {
                            id: "tsa-pdf-ack".to_owned(),
                            checked: stamp_ack(),
                            disabled: stamp_busy(),
                            on_change: move |checked: bool| stamp_ack.set(checked),
                            if es {
                                "Autorizo enviar únicamente el resumen {tsa_digest_label} de este PDF al servidor TSA indicado."
                            } else {
                                "I authorize sending only the {tsa_digest_label} hash of this PDF to the TSA server shown above."
                            }
                        }
                        div { class: "actions",
                            Button {
                                variant: ButtonVariant::Primary,
                                id: "tsa-pdf-stamp",
                                disabled: stamp_busy() || !stamp_ack(),
                                onclick: move |_| {
                                    if stamp_busy() || !stamp_ack() { return; }
                                    let Some((name, bytes, _)) = stamp_pdf.peek().clone() else { return; };
                                    let tsa = url.peek().trim().to_owned();
                                    let suggested = ui::signed_filename(&name, "pdf");
                                    let cancel = stamp_cancel.clone();
                                    cancel.store(false, Ordering::Release);
                                    stamp_busy.set(true);
                                    stamp_notice.set(None);
                                    spawn(async move {
                                        let dest = file_dialog()
                                            .set_title(tr(es, "Guardar PDF sellado", "Save timestamped PDF"))
                                            .set_file_name(suggested)
                                            .add_filter("PDF", &["pdf"])
                                            .save_file()
                                            .await
                                            .map(|file| file.path().to_owned());
                                        let Some(dest_path) = dest else {
                                            stamp_busy.set(false);
                                            return;
                                        };
                                        let out_name = dest_path
                                            .file_name()
                                            .map(|n| n.to_string_lossy().into_owned())
                                            .unwrap_or(name);
                                        let saved_path = dest_path.clone();
                                        let result = tokio::task::spawn_blocking(move || {
                                            signing::timestamp_pdf_and_save(
                                                &bytes,
                                                &tsa,
                                                &dest_path,
                                                &cancel,
                                            )
                                        })
                                        .await
                                        .unwrap_or(Err(SigningError::Task));
                                        match result {
                                            Ok(stamped_bytes) => {
                                                stamp_pdf.set(None);
                                                stamp_ack.set(false);
                                                stamp_notice.set(Some(StampNotice::Stamped {
                                                    path: saved_path,
                                                    document: SelectedDocument::new(out_name, stamped_bytes),
                                                }));
                                            }
                                            Err(SigningError::DestinationExists) => {
                                                stamp_notice.set(Some(StampNotice::DestinationExists));
                                            }
                                            Err(SigningError::Approval(_)) => {
                                                stamp_notice.set(Some(StampNotice::InvalidPdf));
                                            }
                                            Err(SigningError::Timestamp) => {
                                                stamp_notice.set(Some(StampNotice::TsaFailed));
                                            }
                                            Err(_) => {
                                                stamp_notice.set(Some(StampNotice::SaveFailed));
                                            }
                                        }
                                        stamp_busy.set(false);
                                    });
                                },
                                if stamp_busy() {
                                    {tr(es, "Sellando PDF…", "Timestamping PDF…")}
                                } else {
                                    {tr(es, "Sellar y guardar…", "Timestamp and save…")}
                                }
                            }
                        }
                    }
                }
                match &*stamp_notice.read() {
                    Some(StampNotice::Stamped { path, document }) => {
                        let doc_for_verify = document.clone();
                        rsx! {
                            Alert { variant: AlertVariant::Success,
                                div { class: "stack",
                                    span {
                                        {tr(es, "PDF sellado y guardado:", "Timestamped PDF saved:")}
                                        " "
                                        span { class: "technical-value", "{path.display()}" }
                                    }
                                    Button {
                                        variant: ButtonVariant::Outline,
                                        onclick: move |_| {
                                            verification_input.set(Some(doc_for_verify.clone()));
                                            navigator.push(Route::Verify {});
                                        },
                                        {tr(es, "Verificar archivo", "Verify file")}
                                    }
                                }
                            }
                        }
                    }
                    Some(StampNotice::DestinationExists) => rsx! {
                        Alert { variant: AlertVariant::Warning,
                            {tr(es, "El archivo de destino ya existe. No se ha reemplazado.", "Destination file already exists. It was not overwritten.")}
                        }
                    },
                    Some(StampNotice::InvalidPdf) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "No se puede sellar este PDF (puede estar cifrado con contraseña de apertura, bloqueado contra cambios o contener XFA).", "Cannot timestamp this PDF (it may be password-locked, no-changes certified, or contain XFA).")}
                        }
                    },
                    Some(StampNotice::TsaFailed) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "No se pudo obtener o verificar el sello de tiempo del servidor TSA.", "Could not obtain or verify the timestamp from the TSA server.")}
                        }
                    },
                    Some(StampNotice::ReadFailed) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "No se pudo leer el PDF seleccionado (máximo 16 MiB).", "Could not read the selected PDF (maximum 16 MiB).")}
                        }
                    },
                    Some(StampNotice::SaveFailed) => rsx! {
                        Alert { variant: AlertVariant::Destructive,
                            {tr(es, "No se pudo guardar el PDF sellado.", "Could not save the timestamped PDF.")}
                        }
                    },
                    None => rsx! {},
                }
            }
        }
    }
}
