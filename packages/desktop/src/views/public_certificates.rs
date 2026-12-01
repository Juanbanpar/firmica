use super::signing::{form::file_dialog, review::date};
use crate::{signing::read_bounded, Route};
use dioxus::prelude::*;
#[cfg(windows)]
use firmica_providers::windows::{SystemStore, WindowsProvider};
use firmica_providers::{
    public_file::{PublicCertificateSource, MAX_PUBLIC_CERTIFICATE_FILE_BYTES},
    Provider,
};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use secrecy::ExposeSecret;
use std::{path::Path, time::SystemTime};
use ui::{hex_lower as hex, tr};

enum Inspection {
    Empty,
    FileFailed,
    #[cfg(windows)]
    StoreFailed,
    Loaded(Vec<CertificateAssessment>),
}

fn inspect(path: &Path) -> Result<Vec<CertificateAssessment>, ()> {
    let bytes = read_bounded(path, MAX_PUBLIC_CERTIFICATE_FILE_BYTES).map_err(|_| ())?;
    let source = PublicCertificateSource::parse(bytes.expose_secret()).map_err(|_| ())?;
    assess(&source)
}

fn assess(source: &impl Provider) -> Result<Vec<CertificateAssessment>, ()> {
    let now = SystemTime::now();
    source
        .discover()
        .map_err(|_| ())?
        .iter()
        .map(|entry| {
            assess_document_signing(&entry.identity().certificate_der, now).map_err(|_| ())
        })
        .collect()
}

#[component]
pub fn PublicCertificates() -> Element {
    let mut spanish = use_signal(|| true);
    let es = spanish();
    let mut status = use_signal(|| Inspection::Empty);
    let mut busy = use_signal(|| false);
    rsx! {
        main { class: "mx-auto max-w-3xl space-y-5 p-6 sm:p-12", lang: if es { "es" } else { "en" },
            header { class: "flex flex-wrap items-center justify-between gap-3",
                h1 { class: "text-2xl font-semibold", {tr(es, "Inspeccionar certificados", "Inspect certificates")} }
                button { class: "rounded border px-3 py-2", onclick: move |_| spanish.toggle(), if es { "English" } else { "Español" } }
            }
            p { {tr(es, "Certificados públicos. La identidad del emisor y la confianza no se verifican.", "Public certificates. Issuer identity and trust are unchecked.")} }
            button { class: "rounded border px-3 py-2", disabled: busy(),
                onclick: move |_| {
                    if busy() { return; }
                    busy.set(true);
                    spawn(async move {
                        if let Some(file) = file_dialog().pick_file().await {
                            let path = file.path().to_owned();
                            let result = tokio::task::spawn_blocking(move || inspect(&path)).await;
                            status.set(match result {
                                Ok(Ok(certificates)) => Inspection::Loaded(certificates),
                                _ => Inspection::FileFailed,
                            });
                        }
                        busy.set(false);
                    });
                },
                {tr(es, "Abrir certificado X.509 o PKCS#7", "Open X.509 or PKCS#7")}
            }
            {windows_stores(status, busy, es)}
            match &*status.read() {
                Inspection::Empty => rsx! {},
                Inspection::FileFailed => rsx! {
                    p { role: "alert", {tr(es, "No se pudo leer el archivo de certificados.", "Could not read the certificate file.")} }
                },
                #[cfg(windows)]
                Inspection::StoreFailed => rsx! {
                    p { role: "alert", {tr(es, "No se pudo leer el almacén de Windows.", "Could not read the Windows certificate store.")} }
                },
                Inspection::Loaded(entries) if entries.is_empty() => rsx! {
                    p { role: "status", {tr(es, "No hay certificados en el almacén.", "This store contains no certificates.")} }
                },
                Inspection::Loaded(entries) => rsx! {
                    for (index, entry) in entries.iter().enumerate() {
                        dl { key: "{index}", class: "grid gap-2 break-all rounded border p-4 sm:grid-cols-[10rem_1fr]",
                            dt { {tr(es, "Titular declarado", "Claimed subject")} }
                            dd { "{entry.subject()}" }
                            dt { {tr(es, "Emisor declarado", "Claimed issuer")} }
                            dd { "{entry.issuer()}" }
                            dt { {tr(es, "Número de serie", "Serial number")} }
                            dd { class: "font-mono text-sm", "{hex(entry.serial())}" }
                            dt { {tr(es, "Huella SHA-256", "SHA-256 fingerprint")} }
                            dd { class: "font-mono text-sm", "{hex(entry.fingerprint())}" }
                            dt { {tr(es, "Validez", "Validity")} }
                            dd { "{date(entry.not_before())} – {date(entry.not_after())}" }
                        }
                    }
                }
            }
            Link { class: "underline", to: Route::LocalSigning {}, {tr(es, "Volver a firmar", "Back to signing")} }
        }
    }
}

#[cfg(windows)]
fn windows_stores(
    mut status: Signal<Inspection>,
    mut busy: Signal<bool>,
    spanish: bool,
) -> Element {
    let stores = [
        (
            SystemStore::AddressBook,
            tr(spanish, "Libreta de direcciones", "Address book"),
        ),
        (
            SystemStore::IntermediateAuthorities,
            tr(spanish, "Entidades intermedias", "Intermediate authorities"),
        ),
        (
            SystemStore::Roots,
            tr(spanish, "Entidades raíz", "Root authorities"),
        ),
    ];
    rsx! {
        fieldset { class: "flex flex-wrap gap-2",
            legend { class: "mb-2", {tr(spanish, "Almacenes públicos de Windows", "Windows public certificate stores")} }
            for (store, label) in stores {
                button { key: "{label}", class: "rounded border px-3 py-2", disabled: busy(),
                    onclick: move |_| {
                        if busy() { return; }
                        busy.set(true);
                        spawn(async move {
                            let result = tokio::task::spawn_blocking(move || assess(&WindowsProvider::new(store))).await;
                            status.set(match result {
                                Ok(Ok(certificates)) => Inspection::Loaded(certificates),
                                _ => Inspection::StoreFailed,
                            });
                            busy.set(false);
                        });
                    },
                    "{label}"
                }
            }
        }
    }
}

#[cfg(not(windows))]
fn windows_stores(_: Signal<Inspection>, _: Signal<bool>, _: bool) -> Element {
    VNode::empty()
}
