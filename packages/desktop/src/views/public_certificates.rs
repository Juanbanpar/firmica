use super::signing::{form::file_dialog, review::date};
use crate::{
    cert_import::{self, ImportError, ImportedCertificate},
    signing::read_bounded,
};
use dioxus::prelude::*;
#[cfg(windows)]
use firmica_providers::windows::{SystemStore, WindowsProvider};
use firmica_providers::{
    public_file::{PublicCertificateSource, MAX_PUBLIC_CERTIFICATE_FILE_BYTES},
    Provider,
};
use firmica_validation::{assess_document_signing, CertificateAssessment};
use secrecy::{ExposeSecret, SecretString};
use std::{
    path::{Path, PathBuf},
    time::SystemTime,
};
use ui::{
    hex_lower as hex, tr, Alert, AlertVariant, Button, ButtonVariant, Card, Collapsible, Input,
    PageHeading,
};

enum Inspection {
    Empty,
    FileFailed,
    #[cfg(windows)]
    StoreFailed,
    Loaded(Vec<CertificateAssessment>),
}

enum ImportStatus {
    Idle,
    Importing,
    Imported(ImportedCertificate),
    Failed(ImportError),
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

fn import_error_text(error: &ImportError, es: bool) -> &'static str {
    match error {
        ImportError::ReadInput => tr(
            es,
            "No se puede leer el archivo seleccionado. Debe ser un archivo normal.",
            "Cannot read the selected file. It must be a regular file.",
        ),
        ImportError::InputTooLarge => tr(
            es,
            "El archivo supera el límite permitido (1 MiB).",
            "The file exceeds the maximum size limit (1 MiB).",
        ),
        ImportError::InvalidArchive => tr(
            es,
            "El archivo no es un contenedor PKCS#12 / PFX válido.",
            "The file is not a valid PKCS#12 / PFX container.",
        ),
        ImportError::InvalidPasswordFormat => tr(
            es,
            "La contraseña contiene caracteres de control no admitidos.",
            "The password contains unsupported control characters.",
        ),
        ImportError::MissingPrivateKey => tr(
            es,
            "El archivo no contiene una clave privada junto al certificado.",
            "The file does not contain both a private key and certificate.",
        ),
        ImportError::ToolUnavailable => tr(
            es,
            "Falta la herramienta del sistema necesaria para importar (en Linux, instala libnss3-tools / nss-tools).",
            "The system tool required to import is unavailable (on Linux, install libnss3-tools / nss-tools).",
        ),
        ImportError::NotSupportedOnPlatform => tr(
            es,
            "La importación automática no está disponible en esta plataforma.",
            "Automatic store import is not supported on this platform.",
        ),
        ImportError::OperationFailed => tr(
            es,
            "No se pudo importar el certificado. Comprueba la contraseña o desbloquea el almacén del sistema.",
            "Could not import the certificate. Check the password or unlock the system store.",
        ),
    }
}

#[component]
pub fn PublicCertificates() -> Element {
    let es = ui::use_spanish();
    let mut status = use_signal(|| Inspection::Empty);
    let mut busy = use_signal(|| false);

    let mut p12_path = use_signal(|| None::<PathBuf>);
    let mut p12_password = use_signal(SecretString::default);
    let mut p12_pw_generation = use_signal(|| 0_u64);
    let mut import_status = use_signal(|| ImportStatus::Idle);
    let mut importing = use_signal(|| false);

    use_drop(move || {
        p12_password.set(SecretString::default());
    });

    let target_store_label = if cfg!(target_os = "linux") {
        tr(
            es,
            "Almacén compartido del sistema (~/.pki/nssdb)",
            "Shared system store (~/.pki/nssdb)",
        )
    } else if cfg!(windows) {
        tr(
            es,
            "Almacén personal de Windows (Usuario actual)",
            "Windows Personal Store (Current User)",
        )
    } else {
        tr(es, "Llavero del sistema", "System Keychain")
    };

    let selected_file_name = p12_path
        .read()
        .as_ref()
        .and_then(|path| path.file_name())
        .map(|name| name.to_string_lossy().into_owned());

    rsx! {
        main { class: "page", lang: if es { "es" } else { "en" },
            PageHeading {
                title: tr(es, "Certificados", "Certificates").to_owned(),
                subtitle: tr(
                    es,
                    "Instala tu certificado personal (.p12 / .pfx) en el almacén del sistema o inspecciona certificados públicos sin verificar su cadena de confianza.",
                    "Install your personal certificate (.p12 / .pfx) into the system store or inspect public certificates without verifying trust chains.",
                ).to_owned(),
            }
            Card {
                h2 { {tr(es, "Instalar certificado personal (.p12 / .pfx)", "Install personal certificate (.p12 / .pfx)")} }
                if cert_import::is_supported() {
                    p { class: "supporting-text",
                        {tr(es, "Destino:", "Destination:")} " " strong { "{target_store_label}" }
                    }
                    div { class: "actions",
                        Button {
                            id: "cert-import-pick",
                            variant: ButtonVariant::Outline,
                            disabled: importing(),
                            onclick: move |_| {
                                if importing() { return; }
                                import_status.set(ImportStatus::Idle);
                                spawn(async move {
                                    let picked = file_dialog()
                                        .set_title(tr(es, "Elegir certificado (.p12 / .pfx)", "Choose certificate (.p12 / .pfx)"))
                                        .add_filter("PKCS#12 / PFX", &["p12", "pfx"])
                                        .pick_file()
                                        .await;
                                    if let Some(file) = picked {
                                        p12_path.set(Some(file.path().to_owned()));
                                    }
                                });
                            },
                            {tr(es, "Elegir archivo .p12 / .pfx…", "Choose .p12 / .pfx file…")}
                        }
                        if let Some(name) = selected_file_name.as_deref() {
                            span { class: "technical-value", "{name}" }
                        }
                    }
                    if p12_path.read().is_some() {
                        label { class: "field-label",
                            {tr(es, "Contraseña del archivo", "File password")}
                            Input {
                                key: "p12-import-pw-{p12_pw_generation()}",
                                id: "cert-import-password".to_owned(),
                                r#type: "password".to_owned(),
                                disabled: importing(),
                                placeholder: tr(es, "Contraseña de importación", "Import password").to_owned(),
                                oninput: move |event: FormEvent| {
                                    p12_password.set(SecretString::from(event.value()));
                                },
                            }
                        }
                        div { class: "actions",
                            Button {
                                id: "cert-import-submit",
                                variant: ButtonVariant::Primary,
                                disabled: importing(),
                                onclick: move |_| {
                                    if importing() { return; }
                                    let Some(path) = p12_path.peek().clone() else { return; };
                                    let secret = std::mem::take(&mut *p12_password.write());
                                    *p12_pw_generation.write() += 1;
                                    importing.set(true);
                                    import_status.set(ImportStatus::Importing);
                                    spawn(async move {
                                        let result = tokio::task::spawn_blocking(move || {
                                            cert_import::import_pkcs12_file(&path, &secret)
                                        })
                                        .await
                                        .unwrap_or(Err(ImportError::OperationFailed));
                                        match result {
                                            Ok(info) => {
                                                p12_path.set(None);
                                                import_status.set(ImportStatus::Imported(info));
                                            }
                                            Err(error) => {
                                                import_status.set(ImportStatus::Failed(error));
                                            }
                                        }
                                        importing.set(false);
                                    });
                                },
                                {tr(es, "Importar al almacén", "Import into store")}
                            }
                        }
                    }
                    match &*import_status.read() {
                        ImportStatus::Idle => rsx! {},
                        ImportStatus::Importing => rsx! {
                            Alert { variant: AlertVariant::Info,
                                {tr(es, "Importando certificado…", "Importing certificate…")}
                            }
                        },
                        ImportStatus::Imported(info) => rsx! {
                            Alert { id: "cert-import-success".to_owned(), variant: AlertVariant::Success,
                                if let Some(holder) = info.holder.as_deref() {
                                    {tr(es, "Certificado importado correctamente:", "Certificate imported successfully:")}
                                    " " strong { "{holder}" }
                                    if let Some(issuer) = info.issuer.as_deref() {
                                        " ({issuer})"
                                    }
                                    ". "
                                } else {
                                    {tr(es, "Certificado importado correctamente. ", "Certificate imported successfully. ")}
                                }
                                {tr(
                                    es,
                                    "Ya está disponible en los almacenes del sistema al firmar.",
                                    "It is now available in your system certificate stores when signing.",
                                )}
                            }
                        },
                        ImportStatus::Failed(error) => rsx! {
                            Alert { id: "cert-import-error".to_owned(), variant: AlertVariant::Destructive,
                                {import_error_text(error, es)}
                            }
                        },
                    }
                } else {
                    Alert { variant: AlertVariant::Info,
                        {tr(
                            es,
                            "En macOS haz doble clic sobre el archivo .p12 o .pfx en el Finder para importarlo directamente en Acceso a Llaveros, o selecciónalo directamente desde Firmar sin instalarlo.",
                            "On macOS, double-click the .p12 or .pfx file in Finder to import it into Keychain Access directly, or select it from Sign without installing.",
                        )}
                    }
                }
            }
            Card {
                h2 { {tr(es, "Inspeccionar certificados públicos", "Inspect public certificates")} }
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
