use super::signing::{
    form::file_dialog,
    review::{date, hex},
    tr,
};
use crate::{signing::read_bounded, Route};
use dioxus::prelude::*;
use firmica_providers::{
    public_file::{PublicCertificateSource, MAX_PUBLIC_CERTIFICATE_FILE_BYTES},
    Provider,
};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use secrecy::ExposeSecret;
use std::{path::Path, time::SystemTime};

enum Inspection {
    Empty,
    Failed,
    Loaded(Vec<CertificateAssessment>),
}

fn inspect(path: &Path) -> Result<Vec<CertificateAssessment>, ()> {
    let bytes = read_bounded(path, MAX_PUBLIC_CERTIFICATE_FILE_BYTES).map_err(|_| ())?;
    let source = PublicCertificateSource::parse(bytes.expose_secret()).map_err(|_| ())?;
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
                                _ => Inspection::Failed,
                            });
                        }
                        busy.set(false);
                    });
                },
                {tr(es, "Abrir certificado X.509 o PKCS#7", "Open X.509 or PKCS#7")}
            }
            match &*status.read() {
                Inspection::Empty => rsx! {},
                Inspection::Failed => rsx! {
                    p { role: "alert", {tr(es, "No se pudo leer el archivo de certificados.", "Could not read the certificate file.")} }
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
