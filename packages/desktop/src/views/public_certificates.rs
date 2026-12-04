use super::signing::{form::file_dialog, review::date};
use crate::signing::read_bounded;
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
use ui::{
    hex_lower as hex, tr, Alert, AlertVariant, Button, ButtonVariant, Card, Collapsible,
    PageHeading,
};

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
    let es = ui::use_spanish();
    let mut status = use_signal(|| Inspection::Empty);
    let mut busy = use_signal(|| false);
    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            PageHeading {
                title: tr(es, "Certificados", "Certificates").to_owned(),
                subtitle: tr(es, "Inspecciona certificados públicos X.509 o PKCS#7 sin verificar su cadena de confianza.", "Inspect public X.509 or PKCS#7 certificates without verifying trust chains.").to_owned(),
            }
            Card {
                Button { variant: ButtonVariant::Primary, disabled: busy(),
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
                    {tr(es, "Abrir certificado…", "Open certificate…")}
                }
                {windows_stores(status, busy, es)}
            }
            match &*status.read() {
                Inspection::Empty => rsx! {},
                Inspection::FileFailed => rsx! {
                    Alert { variant: AlertVariant::Destructive, {tr(es, "No se pudo leer el archivo de certificados.", "Could not read the certificate file.")} }
                },
                #[cfg(windows)]
                Inspection::StoreFailed => rsx! {
                    Alert { variant: AlertVariant::Destructive, {tr(es, "No se pudo leer el almacén de Windows.", "Could not read the Windows certificate store.")} }
                },
                Inspection::Loaded(entries) if entries.is_empty() => rsx! {
                    Alert { variant: AlertVariant::Info, {tr(es, "No hay certificados en esta ubicación.", "No certificates found here.")} }
                },
                Inspection::Loaded(entries) => rsx! {
                    for (index, entry) in entries.iter().enumerate() {
                        Card { key: "{index}",
                            h2 { {entry.subject_name().unwrap_or(entry.subject())} }
                            dl { class: "details",
                                dt { {tr(es, "Emisor", "Issuer")} }
                                dd { {entry.issuer_name().unwrap_or(entry.issuer())} }
                                dt { {tr(es, "Validez", "Validity")} }
                                dd { "{date(entry.not_before())} – {date(entry.not_after())}" }
                            }
                            Collapsible { title: tr(es, "Detalles técnicos", "Technical details").to_owned(),
                                dl { class: "details",
                                    dt { {tr(es, "Titular (DN)", "Subject (DN)")} }
                                    dd { "{entry.subject()}" }
                                    dt { {tr(es, "Emisor (DN)", "Issuer (DN)")} }
                                    dd { "{entry.issuer()}" }
                                    dt { {tr(es, "Número de serie", "Serial number")} }
                                    dd { class: "technical-value", "{hex(entry.serial())}" }
                                    dt { {tr(es, "Huella SHA-256", "SHA-256 fingerprint")} }
                                    dd { class: "technical-value", "{hex(entry.fingerprint())}" }
                                }
                            }
                        }
                    }
                }
            }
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
        fieldset { class: "actions",
            legend { {tr(spanish, "Almacenes públicos de Windows", "Windows public stores")} }
            for (store, label) in stores {
                Button { key: "{label}", disabled: busy(),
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
